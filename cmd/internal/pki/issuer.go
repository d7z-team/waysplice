package pki

import (
	"bytes"
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"

	"gopkg.d7z.net/waysplice/cmd/internal/command"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/pki/issuer"
	"gopkg.d7z.net/waysplice/pki/issuerhttp"

	"github.com/spf13/cobra"
)

func newIssuerCommand(op, short string) *cobra.Command {
	cmd := command.New(op, short)
	flags := cmd.Flags()
	var caFile, keyFile, passwordFile, stateDir string
	var inventoryFile, listen, tlsCertFile, tlsKeyFile string
	var certFile, serialText, newCAFile, dst string
	var first, refresh, successors bool
	var peer pki.PeerID
	var reason int
	readOnly := op == "status" || op == "inventory"
	flags.StringVar(&caFile, "ca", "", "complete CA PEM chain, issuer first and trusted root last")
	if !readOnly {
		flags.StringVar(&keyFile, "key", "", "CA PKCS#8 private key")
		flags.StringVar(&passwordFile, "password-file", "", "non-empty CA key password file")
		command.Required(cmd, "key")
		command.Files(cmd, "key", "password-file")
	}
	flags.StringVar(&stateDir, "state", "", "CA state directory (default: .waysplice/issuers/signing-identity)")
	command.Required(cmd, "ca")
	command.Files(cmd, "ca")
	command.Directories(cmd, "state")
	switch op {
	case "init":
		flags.BoolVar(&first, "first", false, "explicitly declare this CA's first issuance")
		flags.StringVar(&inventoryFile, "inventory", "", "complete JSON inventory with CRL baseline")
		cmd.MarkFlagsOneRequired("first", "inventory")
		cmd.MarkFlagsMutuallyExclusive("first", "inventory")
		command.Files(cmd, "inventory")
	case "serve":
		flags.StringVar(&listen, "listen", "127.0.0.1:8081", "numeric IP:port (default loopback; mesh mapping or HTTPS)")
		flags.StringVar(&tlsCertFile, "tls-cert", "", "HTTPS certificate chain")
		flags.StringVar(&tlsKeyFile, "tls-key", "", "HTTPS private key")
		cmd.MarkFlagsRequiredTogether("tls-cert", "tls-key")
		command.Files(cmd, "tls-cert", "tls-key")
	case "unblock":
		flags.TextVar(&peer, "peer", pki.PeerID{}, "public key to permit for future issuance")
		command.Required(cmd, "peer")
	case "rebind":
		flags.StringVar(&newCAFile, "new-ca", "", "replacement chain with the same signing identity")
		command.Required(cmd, "new-ca")
		command.Files(cmd, "new-ca")
	case "inventory":
		command.Output(cmd, &dst, true)
	case "revoke":
		flags.StringVar(&certFile, "cert", "", "direct certificate to revoke")
		flags.StringVar(&serialText, "serial", "", "direct serial number in decimal")
		flags.IntVar(&reason, "reason", 0, "RFC 5280 CRL reason code")
		flags.BoolVar(&successors, "successors", false, "also revoke automatic successors")
		flags.TextVar(&peer, "peer", pki.PeerID{}, "revoke and block every registered certificate of this public key")
		cmd.MarkFlagsOneRequired("cert", "serial", "peer")
		cmd.MarkFlagsMutuallyExclusive("cert", "serial", "peer")
		cmd.MarkFlagsMutuallyExclusive("peer", "successors")
		command.Files(cmd, "cert")
		if err := cmd.RegisterFlagCompletionFunc("reason", cobra.FixedCompletions([]string{"0", "1", "2", "3", "4", "5", "6", "9", "10"}, cobra.ShellCompDirectiveNoFileComp)); err != nil {
			panic(err)
		}
		command.Output(cmd, &dst, true)
	case "crl":
		flags.BoolVar(&refresh, "refresh", false, "publish a fresh signed CRL")
		command.Output(cmd, &dst, true)
	}
	if flag := flags.Lookup("peer"); flag != nil {
		flag.DefValue = ""
	}
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		ctx, out, diagnostics := cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr()
		peerSet := flags.Changed("peer")
		if op == "init" && !first && inventoryFile == "" {
			return errors.New("choose --first or a complete --inventory")
		}
		if op == "revoke" && (reason < 0 || reason > 10 || reason == 7 || reason == 8) {
			return errors.New("invalid RFC 5280 reason code")
		}
		if op == "revoke" && certFile == "" && serialText == "" && !peerSet {
			return errors.New("choose --cert, --serial or --peer with a non-empty value")
		}
		var serial *big.Int
		if serialText != "" {
			var ok bool
			serial, ok = new(big.Int).SetString(serialText, 10)
			if !ok || serial.Sign() <= 0 {
				return errors.New("--serial must be a positive decimal integer")
			}
		}
		if op == "serve" {
			if _, err := netip.ParseAddrPort(listen); err != nil {
				return errors.New("certificate listener requires a numeric IP:port")
			}
			if (flags.Changed("tls-cert") || flags.Changed("tls-key")) && (tlsCertFile == "" || tlsKeyFile == "") {
				return errors.New("--tls-cert and --tls-key are required together")
			}
		}
		chain, err := readChain(caFile)
		if err != nil {
			return err
		}
		if stateDir == "" {
			stateDir = defaultStateDir(chain[0])
		}
		if op == "status" {
			receipts, err := issuer.ReadStatus(ctx, stateDir, chain)
			if err != nil {
				return err
			}
			return json.NewEncoder(out).Encode(receipts)
		}
		var key crypto.Signer
		if !readOnly {
			key, err = readKey(keyFile, passwordFile)
		}
		if err != nil {
			return err
		}
		opts := issuer.Options{Authority: pki.Issuer{Chain: chain, Signer: key}}
		if op == "init" {
			var inventory issuer.Inventory
			if inventoryFile != "" {
				data, e := os.ReadFile(inventoryFile)
				if e != nil {
					return e
				}
				if e = json.Unmarshal(data, &inventory); e != nil {
					return e
				}
				if len(inventory.CRL) == 0 {
					return errors.New("inventory requires a complete CRL baseline")
				}
			}
			if err = issuer.Initialize(ctx, stateDir, opts, inventory); err != nil {
				return err
			}
		}
		store, err := issuer.Open(ctx, stateDir, opts)
		if err != nil {
			return err
		}
		switch op {
		case "inventory":
			inventory, e := store.Export(ctx)
			if e != nil {
				return e
			}
			data, e := json.Marshal(inventory)
			if e != nil {
				return e
			}
			return writeOutput(dst, data, out)
		case "unblock":
			if peer == (pki.PeerID{}) {
				return errors.New("--peer required")
			}
			return store.Unblock(ctx, peer)
		case "rebind":
			next, e := readChain(newCAFile)
			if e != nil {
				return e
			}
			return store.Rebind(ctx, next)
		case "init":
			_, err = store.CRL(ctx, false)
			return err
		case "crl":
			data, err := store.CRL(ctx, refresh)
			if err != nil {
				return err
			}
			return writeOutput(dst, data, out)
		case "revoke":
			if certFile != "" {
				certs, e := readChain(certFile)
				if e != nil {
					return e
				}
				if e = certs[0].CheckSignatureFrom(chain[0]); e != nil || !bytes.Equal(certs[0].RawIssuer, chain[0].RawSubject) {
					return errors.New("certificate is not directly issued by this CA")
				}
				serial = certs[0].SerialNumber
			}
			selection := issuer.Revocation{Serial: serial, Reason: reason, Successors: successors}
			if peerSet {
				selection.Peer = &peer
			}
			data, err := store.Revoke(ctx, selection)
			if err != nil {
				return err
			}
			return writeOutput(dst, data, out)
		case "serve":
			if _, err = store.CRL(ctx, false); err != nil {
				return err
			}
			listener, err := net.Listen("tcp", listen)
			if err != nil {
				return err
			}
			defer listener.Close()
			server := &http.Server{Handler: issuerhttp.Handler(store), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 32 << 10}
			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			done := make(chan error, 2)
			go func() {
				if tlsCertFile != "" {
					done <- server.ServeTLS(listener, tlsCertFile, tlsKeyFile)
				} else {
					done <- server.Serve(listener)
				}
			}()
			go func() { done <- store.Maintain(ctx) }()
			scheme := "http"
			if tlsCertFile != "" {
				scheme = "https"
			}
			if _, err = fmt.Fprintf(diagnostics, "waysplice certificate service: %s://%s\n", scheme, listener.Addr()); err != nil {
				cancel()
			}
			remaining := 2
			if err == nil {
				select {
				case <-ctx.Done():
					err = ctx.Err()
				case err = <-done:
					remaining--
				}
			}
			if errors.Is(err, context.Canceled) || errors.Is(err, http.ErrServerClosed) {
				err = nil
			}
			cancel()
			shutdown, stop := context.WithTimeout(context.Background(), 5*time.Second)
			defer stop()
			if e := server.Shutdown(shutdown); e != nil {
				_ = server.Close()
				err = errors.Join(err, e)
			}
			// Both workers must stop before their shared state is released.
			for i := 0; i < remaining; i++ {
				if workerErr := <-done; workerErr != nil && !errors.Is(workerErr, context.Canceled) && !errors.Is(workerErr, http.ErrServerClosed) {
					err = errors.Join(err, workerErr)
				}
			}
			return err
		default:
			return errors.New("unknown issuer operation")
		}
	}
	return cmd
}
