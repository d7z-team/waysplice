package ui

import (
	"cmp"
	"fmt"
	"runtime"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/issuer"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/client/internal/workspace"
	"gopkg.d7z.net/waysplice/pki"

	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

type cliStep struct{ label, command string }

func shellQuote(value string, powershell bool) string {
	if powershell {
		// PowerShell also interprets typographic quotation marks as delimiters.
		return "'" + strings.NewReplacer("'", "''", "‘", "‘‘", "’", "’’", "‚", "‚‚", "‛", "‛‛").Replace(value) + "'"
	}
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

func cliArg(value string) string { return shellQuote(value, runtime.GOOS == "windows") }

func (c *client) cliGuide(note string, steps ...cliStep) {
	cd := "cd "
	if runtime.GOOS == "windows" {
		cd = "Set-Location -LiteralPath "
	}
	steps = append([]cliStep{{"workspace.title", cd + cliArg(c.store.Dir)}}, steps...)
	body := container.NewVBox()
	if note == "cli.external" {
		body.Add(bodyText(c.T("cli.ledger")))
	}
	if note != "" {
		body.Add(bodyText(c.T(note)))
	}
	for _, step := range steps {
		title := container.NewBorder(nil, nil, nil, c.newCopyButton(c.T("action.copy"), func() string { return step.command }), centerY(bodyText(c.T(step.label))))
		body.Add(card(panel, container.NewVBox(title, monoText(step.command))))
	}
	c.openPage(c.T("cli.title"), body, false)
}

func inspectCSR(file string) cliStep {
	return cliStep{"cli.csr", "waysplice pki inspect --in " + cliArg(file) + " --fingerprint spki"}
}

func (c *client) networkCLI(r profile.Record) {
	dir := "networks/" + r.ID + "/"
	if len(r.CSR) > 0 {
		c.cliGuide("", inspectCSR(dir+"pki/node.csr"))
		return
	}
	file := cliArg(dir + "node.yml")
	root := cliArg(dir + "pki/root.pem")
	steps := []cliStep{
		{"identity.root", "waysplice pki inspect --in " + root + " --fingerprint certificate"},
		{"ca.nodeCert", "waysplice pki verify --root " + root + " --peer " + r.Info.Member.ID.String() + " --in " + cliArg(dir+"pki/node.pem")},
	}
	store := issuer.Store{Dir: c.store.Dir}
	readInput(c, "error.load", func() (string, error) {
		return store.FindCertificate(r.Info.Cluster)
	}, func(pin string) error {
		if pin != "" {
			steps = append(steps, cliStep{"ca.grantCert", "waysplice pki verify --role grant --root " + root + " --cluster-ca " + cliArg(pin) + " --peer " + r.Info.Member.ID.String() + " --in " + cliArg(dir+"pki/grant.pem")})
		}
		check := "waysplice run --check -c " + file
		if r.Locked() {
			check += " --password-stdin"
		}
		steps = append(steps, cliStep{"cli.check", check},
			cliStep{"ca.signed", "waysplice config export -c " + file + " --out " + cliArg("./"+workspace.PortableName(r.Name)+"-signed.yml")})
		c.cliGuide("cli.overrides", steps...)
		return nil
	})
}

func (s *signing) caCLI(a issuer.Authority) {
	path := cliArg("authorities/" + a.Directory + "/ca.pem")
	steps := []cliStep{
		{"ca.certificates", "waysplice pki inspect --in " + path + " --fingerprint certificate"},
		{"action.details", "waysplice pki inspect --in " + path + " --format json"},
	}
	note := ""
	if a.RemainingDepth() != 0 {
		note = "cli.requester"
		steps = append(steps, cliStep{"ca.request", "waysplice pki keygen --algorithm ml-dsa-87 --password-stdin --out ca.key"},
			cliStep{"request.export", "waysplice pki request --key ca.key --password-stdin --out request.csr"},
			inspectCSR("request.csr"))
	}
	s.cliGuide(note, steps...)
}

func issueCommand(a issuer.Authority, role, csr string, approved pki.PeerID, start, end time.Time) string {
	dir := "authorities/" + a.Directory + "/"
	days := max(1, int(end.Sub(start)/(24*time.Hour)))
	command := fmt.Sprintf("waysplice pki issue %s --ca %s --ca-key %s --password-stdin --in %s --approved-key %s --days %d --out %s.pem", role, cliArg(dir+"ca.pem"), cliArg(dir+"ca.key"), cliArg(csr), approved, days, role)
	for _, u := range a.CRL {
		command += " --crl-url " + cliArg(u)
	}
	for _, u := range a.OCSP {
		command += " --ocsp-url " + cliArg(u)
	}
	return command
}

func cliScopeFlags(scope pki.Scope, groups string) string {
	var flags string
	if len(scope.Groups) > 0 {
		flags += " --" + groups + " " + cliArg(strings.Join(scope.Groups, ","))
	}
	if len(scope.RoutedPrefixes) > 0 {
		flags += " --routes " + cliArg(strings.Join(addressStrings(scope.RoutedPrefixes), ","))
	}
	return flags
}

func (s *signing) memberCLI(req issuanceDraft) {
	csr := "request.csr"
	note := "cli.external"
	if req.Previous != "" {
		old := s.Latest(req.Record)
		signer := cmp.Or(old.GrantID, old.IdentityID)
		csr = "authorities/" + s.CAs[signer].Directory + "/records/" + old.ID() + "/node.csr"
		note = "cli.ledger"
	} else if req.requestID != "" {
		csr = "networks/" + req.requestID + "/pki/node.csr"
		note = "cli.ledger"
	}
	steps := []cliStep{inspectCSR(csr)}
	if req.IdentityID != "" {
		steps = append(steps, cliStep{"ca.nodeOnly", issueCommand(s.CAs[req.IdentityID], "node", csr, req.Approved, req.Issued, req.Expires)})
	}
	if req.GrantID != "" {
		m := req.Member
		command := issueCommand(s.CAs[req.GrantID], "grant", csr, req.Approved, req.Issued, req.Expires)
		command += " --name " + cliArg(req.Name) + " --ipv4 " + m.IPv4.String() + " --ipv6 " + m.IPv6.String() + cliScopeFlags(m.Scope, "groups")
		if m.TopologyRead {
			command += " --topology-read"
		}
		if len(m.AnycastIPs) > 0 {
			command += " --anycast-ips " + cliArg(strings.Join(addressStrings(m.AnycastIPs), ","))
		}
		steps = append(steps, cliStep{"ca.grantOnly", command})
	}
	s.cliGuide(note, steps...)
}

func (s *signing) childCLI(a issuer.Authority, r issuer.CARequest) {
	cfg := r.Profile
	command := issueCommand(a, "ca", "request.csr", r.Approved, cfg.NotBefore, cfg.NotAfter)
	command += fmt.Sprintf(" --name %s --path-len %d", cliArg(r.Name), cfg.MaxPathLen)
	if scope := cfg.Scope; scope != nil {
		if scope.Cluster {
			command += " --cluster --network " + cliArg(scope.Network)
		}
		command += " --permit-ips " + cliArg(strings.Join(addressStrings(cfg.PermittedIPs), ",")) + cliScopeFlags(*scope, "permit-groups")
		if len(scope.AnycastPools) > 0 {
			command += " --anycast-pools " + cliArg(strings.Join(addressStrings(scope.AnycastPools), ","))
		}
	}
	s.cliGuide("cli.external", inspectCSR("request.csr"), cliStep{"ca.issue", command})
}

func (c *client) cliButton(show func()) *widget.Button {
	return action(c.T("cli.title"), theme.ComputerIcon(), show)
}
