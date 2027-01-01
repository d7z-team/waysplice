// Package diagnostics queries the running service over its local management socket.
package diagnostics

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"time"

	"gopkg.d7z.net/waysplice/cmd/internal/command"
	"gopkg.d7z.net/waysplice/service/localapi"

	"github.com/spf13/cobra"
)

type query struct {
	client localapi.Client
	ip     netip.Addr
	out    io.Writer
	json   *json.Encoder
}

func (q query) print(value any, text func() string) error {
	if q.json != nil {
		return q.json.Encode(value)
	}
	_, err := io.WriteString(q.out, text())
	return err
}

func newCommand(use, short string, run func(context.Context, query) error) *cobra.Command {
	cmd := command.New(use, short)
	var client localapi.Client
	var asJSON bool
	cmd.Flags().StringVar(&client.SocketPath, "socket", "", "absolute path to the local management socket")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	command.Files(cmd, "socket")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		q := query{client: client, out: cmd.OutOrStdout()}
		if asJSON {
			q.json = json.NewEncoder(q.out)
		}
		if len(args) > 0 {
			ip, err := netip.ParseAddr(args[0])
			if err != nil || ip.Is4In6() || ip.Zone() != "" {
				return fmt.Errorf("expected a native IPv4 or IPv6 address without a zone, got %q", args[0])
			}
			q.ip = ip
		}
		return run(cmd.Context(), q)
	}
	return cmd
}

func Commands() []*cobra.Command {
	var verboseStatus, allPaths, verbosePaths, verboseLookup bool
	status := newCommand("status", "Show local node health and activity", func(ctx context.Context, q query) error {
		s, err := q.client.Status(ctx)
		if err != nil {
			return err
		}
		return q.print(s, func() string { return formatStatus(s, verboseStatus) })
	})
	status.Flags().BoolVar(&verboseStatus, "verbose", false, "include credentials, revocation evidence, forwards and counters")

	paths := newCommand("paths [member-IP]", "List sending and receiving paths or inspect all paths to a member", func(ctx context.Context, q query) error {
		established, err := q.client.Paths(ctx)
		if err != nil {
			return err
		}
		selected := selectPaths(established, q.ip, allPaths)
		return q.print(selected, func() string { return formatPaths(established, selected, q.ip, verbosePaths) })
	})
	paths.Args = cobra.MaximumNArgs(1)
	paths.Flags().BoolVar(&allPaths, "all", false, "include idle standby paths in the member list")
	paths.Flags().BoolVar(&verbosePaths, "verbose", false, "include QUIC stream checks and recovery times")
	paths.Example = "  waysplice paths --all\n  waysplice paths fd13::2"

	routes := newCommand("routes", "Show local routes and default gateway availability", func(ctx context.Context, q query) error {
		r, err := q.client.Routes(ctx)
		if err != nil {
			return err
		}
		return q.print(r, func() string { return formatRoutes(r) })
	})

	lookup := newCommand("lookup IP", "Inspect local address, route and path observations without dialing", func(ctx context.Context, q query) error {
		d, err := q.client.Lookup(ctx, q.ip)
		if err != nil {
			return err
		}
		return q.print(d, func() string { return formatLookup(d, verboseLookup) })
	})
	lookup.Args = cobra.ExactArgs(1)
	lookup.Flags().BoolVar(&verboseLookup, "verbose", false, "include recent lookup failures, observations, endpoints and certificate fingerprints")
	lookup.Example = "  waysplice lookup 172.30.0.2 --verbose"

	trace := newCommand("traceroute member-IP", "Trace physical hops to a member or the first relay on its path", func(ctx context.Context, q query) error {
		return q.client.Traceroute(ctx, q.ip, func(event localapi.TraceEvent) error {
			return q.print(event, func() string { return formatTrace(event, q.ip) })
		})
	})
	trace.Args = cobra.ExactArgs(1)
	trace.Example = "  waysplice traceroute 10.13.0.2"
	trace.Long = `Specify a remote member's primary IP. The service connects if needed and
sends ICMP Echo probes to the peer or the first relay. The service needs
raw ICMP socket permissions (CAP_NET_RAW on Linux).`
	trace.Flags().Lookup("json").Usage = "print one JSON event per line"
	var dot bool
	topology := newCommand("topology", "Collect the cluster graph using an authorized grant", func(ctx context.Context, q query) error {
		snapshot, err := q.client.QueryTopology(ctx)
		if err != nil {
			return err
		}
		return q.print(snapshot, func() string { return formatTopology(snapshot, dot) })
	})
	topology.Flags().BoolVar(&dot, "dot", false, "print a Graphviz directed graph")
	topology.MarkFlagsMutuallyExclusive("dot", "json")
	return []*cobra.Command{status, paths, routes, lookup, trace, topology}
}

func timestamp(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format(time.RFC3339)
}

func latency(d time.Duration) string {
	if d == 0 {
		return "-"
	}
	return fmt.Sprintf("%.3fms", float64(d)/float64(time.Millisecond))
}
