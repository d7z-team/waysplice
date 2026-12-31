package ui

import (
	"cmp"
	"context"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/internal/sets"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/service"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

func (c *client) nodeConfig(rec profile.Record) {
	data, err := rec.Deployment().ExportTemplate(nil)
	if err != nil {
		c.details(c.T("config.title"), bodyText(c.Explain(err)))
		return
	}
	effective := string(data)
	copyButton := c.newCopyButton(c.T("action.copy"), func() string { return effective })
	edit := action(c.T("ca.yml"), theme.DocumentCreateIcon(), func() {
		c.editNodeYAML(rec.Profile.Config, func(raw []byte) error {
			next, err := rec.UpdateProfile(context.Background(), service.Profile{Config: raw})
			if err != nil {
				return err
			}
			c.reviewUpdate(rec, next, true)
			return nil
		})
	})
	templates := action(c.T("template.title"), theme.DocumentIcon(), func() { c.networkTemplates(rec, data) })
	title := container.NewBorder(nil, nil, nil, copyButton, centerY(heading(c.T("config.effective"))))
	body := container.NewVBox(edit, templates, title, monoText(effective))
	c.openPage(c.T("config.title"), body, false)
}

func (c *client) editNodeYAML(config []byte, apply func([]byte) error) {
	input := newFormEntry()
	input.MultiLine = true
	input.TextStyle.Monospace = true
	input.SetMinRowsVisible(12)
	input.SetText(string(config))
	e := c.edit("node.yml", input)
	e.watch(input)
	e.submit.OnTapped = func() {
		if err := apply([]byte(input.Text)); err != nil {
			e.fail(c.Explain(err))
		}
	}
}

func (c *client) deploymentChanges(old, next profile.Record, warnings []string) *fyne.Container {
	box := container.NewVBox()
	var fields []string
	if !profile.SamePEM(old.Profile.Node, next.Profile.Node) {
		fields = append(fields, c.T("ca.nodeCert"))
	}
	if !profile.SamePEM(old.Profile.Grant, next.Profile.Grant) {
		fields = append(fields, c.T("ca.grantCert"))
	}
	for _, category := range old.Differences(next) {
		fields = append(fields, c.T(string(category)))
	}
	before, after := old.Settings(), next.Settings()
	if !sets.Equal(before.DenyPeers, after.DenyPeers) {
		fields = append(fields, c.T("deny.title"))
	} else {
		after.DenyPeers = before.DenyPeers
	}
	if !sets.Equal(before.DenyCertificates, after.DenyCertificates) {
		fields = append(fields, c.T("deny.certificates"))
	} else {
		after.DenyCertificates = before.DenyCertificates
	}
	if len(fields) > 0 {
		box.Add(bodyText(c.T("import.changed", strings.Join(fields, " · "))))
	}
	a, b := old.Info, next.Info
	c.appendChange(box, "identity.nodeExpiry", a.NodeExpires.Local().Format(time.DateTime), b.NodeExpires.Local().Format(time.DateTime))
	c.appendChange(box, "identity.grantExpiry", a.GrantExpires.Local().Format(time.DateTime), b.GrantExpires.Local().Format(time.DateTime))
	c.appendGrantChanges(box, a.Member, b.Member)
	if slices.ContainsFunc(b.Member.Groups, func(group string) bool { return !slices.Contains(a.Member.Groups, group) }) {
		box.Add(bodyText(c.T("import.groups")))
	}
	for _, warning := range warnings {
		box.Add(bodyText(warning))
	}
	if next.Profile.Mode == service.ModeForward {
		for _, rule := range next.Profile.Forwards {
			if old.Profile.Mode != service.ModeForward || !slices.Contains(old.Profile.Forwards, rule) {
				box.Add(c.forwardLabel(rule))
			}
		}
	}
	c.appendChange(box, "identity.peers", strings.Join(old.Entrypoints(), "\n"), strings.Join(next.Entrypoints(), "\n"))
	current := c.nodeDetails(before)
	for i, detail := range c.nodeDetails(after) {
		original := current[i].text
		if original != detail.text {
			fallback := c.T(detail.fallback)
			c.appendChange(box, detail.key, cmp.Or(original, fallback), cmp.Or(detail.text, fallback))
		}
	}
	return box
}

func (c *client) appendChange(box *fyne.Container, key, before, after string) {
	if before != after {
		box.Add(kvRow(c.T(key), bodyText(cmp.Or(before, c.T("label.none"))+" → "+cmp.Or(after, c.T("label.none")))))
	}
}

func (c *client) onOff(enabled bool) string {
	if enabled {
		return c.T("label.on")
	}
	return c.T("label.off")
}

func (c *client) appendGrantChanges(box *fyne.Container, old, next pki.Identity) {
	c.appendChange(box, "topology.title", c.onOff(old.TopologyRead), c.onOff(next.TopologyRead))
	c.appendChange(box, "identity.groups", strings.Join(old.Groups, " · "), strings.Join(next.Groups, " · "))
	c.appendChange(box, "identity.allowedVIP", addressLines(old.AnycastIPs), addressLines(next.AnycastIPs))
	c.appendChange(box, "identity.prefixes", addressLines(old.RoutedPrefixes), addressLines(next.RoutedPrefixes))
}

func (c *client) deploymentSummary(rec profile.Record) *fyne.Container {
	box := container.NewVBox(bodyText(c.routeScope(rec)), c.identityFields(rec))
	c.appendDeployment(box, rec)
	return box
}

func (c *client) appendDeployment(box *fyne.Container, rec profile.Record) {
	box.Add(kvRow(c.T("identity.peers"), bodyText(c.entryHint(rec))))
	for _, detail := range c.nodeDetails(rec.Settings()) {
		if detail.text != "" {
			box.Add(kvRow(c.T(detail.key), bodyText(detail.text)))
		}
	}
	if rec.Profile.Mode == service.ModeForward {
		for _, rule := range rec.Profile.Forwards {
			box.Add(c.forwardLabel(rule))
		}
		box.Add(widget.NewLabel(c.T("network.subnets")))
	} else {
		box.Add(widget.NewLabel(c.T("network.routes")))
	}
	routes := c.fixedRouteRows(rec)
	for _, route := range rec.Imports() {
		routes.Add(c.routeRow(route))
	}
	if len(routes.Objects) == 0 {
		routes.Add(bodyText(c.T("route.empty")))
	}
	box.Add(routes)
	policy := rec.Paths()
	box.Add(kvRow(c.T("lookup.pathPolicy"), bodyText(c.translateLabel(policy.Default.String()))))
	for _, rule := range sortedPathRules(policy) {
		box.Add(c.pathRuleRow(rule))
	}
	f := rec.Firewall()
	rules := container.NewVBox()
	for _, section := range firewallSections(f) {
		rules.Add(heading(c.T(section.key)))
		if len(section.rules) == 0 {
			rules.Add(bodyText(c.T(section.empty)))
		}
		for _, r := range section.rules {
			rules.Add(c.ruleSummary(r))
		}
	}
	box.Add(widget.NewAccordion(widget.NewAccordionItem(c.T("network.firewall")+" · "+c.firewallSummary(f), rules)))
}

type settingDetail struct{ key, text, fallback string }

func (c *client) deliveryText(d service.GroupDelivery) string {
	var lines []string
	if d.Broadcast {
		lines = append(lines, c.T("delivery.broadcast"))
	}
	if d.Multicast {
		lines = append(lines, c.T("delivery.multicast"))
		if len(d.Groups) > 0 {
			lines = append(lines, addressLines(d.Groups))
		}
	}
	return strings.Join(lines, "\n")
}

func (c *client) nodeDetails(s service.NodeSettings) []settingDetail {
	publication := endpointLines(s.Publication.List())
	if s.UpstreamPeer != (pki.PeerID{}) {
		publication = c.T("publish.hide")
	} else if s.Publication.Hide {
		publication = strings.TrimSpace(c.T("publish.hide") + "\n" + publication)
	}
	relay := ""
	if s.Relay {
		relay = c.T("identity.relayAllowed")
	}
	duration := func(d time.Duration) string {
		if d == 0 {
			return ""
		}
		return d.String()
	}
	number := func(n int) string {
		if n == 0 {
			return ""
		}
		return strconv.Itoa(n)
	}
	rate := number(s.Limits.BytesPerSecond)
	if rate != "" {
		rate += " B/s"
	}
	var certs []string
	for _, pem := range s.DenyCertificates {
		certs = append(certs, c.deniedCertificateText(pem))
	}
	return []settingDetail{
		{"paths.upstream", peerIDText(s.UpstreamPeer), "label.none"},
		{"paths.keepalive", addressLines(s.KeepalivePeers), "label.none"},
		{"paths.listen", c.listenerText(s.Listen), "label.auto"},
		{"publish.title", publication, "label.auto"},
		{"relay.title", relay, "label.off"},
		{"route.advertised", addressLines(s.Announcements.Prefixes), "label.none"},
		{"identity.anycast", addressLines(s.Announcements.AnycastIPs), "label.none"},
		{"delivery.title", c.deliveryText(s.Delivery), "label.off"},
		{"deny.title", addressLines(s.DenyPeers), "label.none"},
		{"deny.certificates", strings.Join(certs, "\n"), "label.none"},
		{"forward.tcpIdle", duration(s.Forwarding.TCPIdleTimeout), "label.auto"},
		{"forward.udpIdle", duration(s.Forwarding.UDPIdleTimeout), "label.auto"},
		{"advanced.mtu", number(int(s.MTU)), "label.auto"},
		{"advanced.timeout", duration(s.Timing.DialTimeout), "label.auto"},
		{"advanced.interval", duration(s.Timing.Interval), "label.auto"},
		{"advanced.threshold", number(s.Timing.FailureThreshold), "label.auto"},
		{"advanced.sessions", number(s.Limits.MaxSessions), "label.auto"},
		{"advanced.circuits", number(s.Limits.MaxCircuits), "label.auto"},
		{"advanced.neighbor", number(s.Limits.CircuitsPerNeighbor), "label.auto"},
		{"advanced.rate", rate, "advanced.unlimited"},
		{"ALPN", strings.Join(s.TLS.ALPN, "\n"), "label.auto"},
		{"advanced.groups", strings.Join(s.TLS.CurvePreferences, " · "), "label.auto"},
	}
}
