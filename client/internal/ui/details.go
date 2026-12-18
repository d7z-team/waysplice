package ui

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/client/internal/platform"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/firewall"
	"gopkg.d7z.net/waysplice/service/localapi"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

func (c *client) dialogSize(maxHeight float32) fyne.Size {
	size := c.window.Canvas().Size()
	w := min(560, size.Width-24)
	h := min(504, size.Height-32)
	if maxHeight > 0 {
		h = min(h, maxHeight)
	}
	return fyne.NewSize(max(240, w), max(164, h))
}

func (c *client) fitDialog(d dialog.Dialog, scroll *container.Scroll) {
	// Wrapped labels only report their final height once the viewport has a width.
	size := c.dialogSize(0)
	d.Resize(size)
	height := scroll.Content.MinSize().Height + size.Height - scroll.Size().Height + 8
	d.Resize(c.dialogSize(height))
}

func (c *client) details(title string, body fyne.CanvasObject) *dialog.CustomDialog {
	scroll := container.NewVScroll(body)
	d := dialog.NewCustom(title, "关闭", scroll, c.window)
	c.fitDialog(d, scroll)
	d.Show()
	return d
}

func addressLines[T fmt.Stringer](values []T) string {
	parts := make([]string, len(values))
	for i, v := range values {
		parts[i] = v.String()
	}
	return strings.Join(parts, "\n")
}

func identityFields(rec profile.Record) *fyne.Container {
	info := rec.Info
	expiry := func(t time.Time) *widget.Label {
		label := monoText(t.Local().Format(time.DateTime))
		label.Wrapping = fyne.TextWrapWord
		return label
	}
	view := container.NewVBox(
		kvRow("网络", bodyText(info.Member.Network)),
		kvRow("IPv4", monoText(info.Member.IPv4.String())),
		kvRow("IPv6", monoText(info.Member.IPv6.String())),
		kvRow("分组", bodyText(cmp.Or(strings.Join(info.Member.Groups, " · "), "无"))),
		kvRow("节点证书至", expiry(info.NodeExpires)),
		kvRow("成员授权至", expiry(info.GrantExpires)),
		kvRow("入口", monoText(cmp.Or(strings.Join(info.Entrypoints, "\n"), "等待入站连接"))),
	)
	if info.Relay {
		view.Add(kvRow("中继能力", bodyText("允许转发中继流量")))
	}
	if len(info.AnycastIPs) > 0 {
		view.Add(kvRow("本机任播", monoText(addressLines(info.AnycastIPs))))
	}
	if len(info.Member.RoutedPrefixes) > 0 {
		view.Add(kvRow("可通告网段", monoText(addressLines(info.Member.RoutedPrefixes))))
	}
	return view
}

func (c *client) fingerprint(label, digest string) fyne.CanvasObject {
	copyValue := newCopyButton(c.app, "", func() string { return digest })
	value := monoText(digest)
	if len(digest) == 64 {
		value.Wrapping = fyne.TextWrapWord
		value.SetText(fmt.Sprintf("%s %s\n%s %s", digest[:16], digest[16:32], digest[32:48], digest[48:]))
	}
	return container.NewVBox(container.NewBorder(nil, nil, nil, copyValue, widget.NewLabel(label+" SHA-256")), value)
}

func (c *client) identityDetails(rec profile.Record) {
	info := rec.Info
	view := identityFields(rec)
	ids := container.NewVBox(
		c.fingerprint("根证书", info.Root), c.fingerprint("集群证书", info.Cluster),
		widget.NewLabel("节点标识"), monoText(info.Member.ID.String()),
	)
	view.Add(widget.NewAccordion(widget.NewAccordionItem("指纹与标识", ids)))
	var d *dialog.CustomDialog
	replaceBtn := widget.NewButtonWithIcon("替换证书", theme.FolderOpenIcon(), func() {
		d.Hide()
		c.importFile(&rec)
	})
	view.Add(pad(0, 4, replaceBtn))
	d = c.details("身份与授权", view)
}

func routeListView(rec profile.Record) fyne.CanvasObject {
	gateways := make(map[netip.Prefix]string, len(rec.Info.Imports))
	for _, route := range rec.Info.Imports {
		name := "自动选择网关"
		if route.Via.IsValid() {
			name = "经 " + route.Via.String()
		}
		gateways[route.Prefix] = name
	}
	box := container.NewVBox()
	for _, p := range rec.Info.Routes {
		box.Add(monoText(p.String() + "  ·  " + cmp.Or(gateways[p], "网络")))
	}
	for _, p := range rec.Info.Advertise {
		box.Add(monoText(p.String() + "  ·  本机通告"))
	}
	if len(box.Objects) == 0 {
		box.Add(bodyText("无路由条目"))
	}
	return box
}

func (c *client) firewall(rec profile.Record) {
	f := rec.Info.Firewall
	if f == nil {
		c.details("防火墙", bodyText("未启用防火墙，默认允许成员间通信。"))
		return
	}
	view := container.NewVBox(bodyText("默认策略：未匹配以下放行规则的流量将被拒绝。"))
	for _, direction := range []struct {
		name  string
		rules []firewall.Rule
	}{{"入站规则", f.Inbound}, {"出站规则", f.Outbound}} {
		view.Add(pad(0, 4, heading(direction.name)))
		if len(direction.rules) == 0 {
			view.Add(bodyText("无放行规则"))
			continue
		}
		for _, rule := range direction.rules {
			proto := strings.ToUpper(rule.Proto)
			if proto == "" || proto == "ANY" {
				proto = "全部协议"
			}
			if rule.Port != "" && rule.Port != "any" {
				proto += "  ·  端口 " + rule.Port
			}
			ruleBox := container.NewVBox(bodyText(proto))
			if len(rule.Groups) > 0 {
				ruleBox.Add(bodyText("分组：" + strings.Join(rule.Groups, " · ")))
			}
			if rule.CIDR != "" {
				ruleBox.Add(monoText("对端：" + rule.CIDR))
			}
			if rule.LocalCIDR != "" {
				ruleBox.Add(monoText("本机：" + rule.LocalCIDR))
			}
			if rule.Peer != "" && rule.Peer != "any" {
				ruleBox.Add(widget.NewAccordion(widget.NewAccordionItem("限定节点", monoText(rule.Peer))))
			}
			view.Add(card(panel, ruleBox))
		}
	}
	c.details("防火墙", view)
}

func formatRTT(rtt time.Duration) string {
	if rtt <= 0 {
		return "-"
	}
	if rtt < time.Millisecond {
		return "<1ms"
	}
	return rtt.Round(time.Millisecond).String()
}

func pathSummary(p waysplice.PathStatus) string {
	kind := strings.ToUpper(p.Transport) + " 直连"
	if p.Transport == "relay" {
		kind = fmt.Sprintf("%d 跳中继", max(0, len(p.Circuit)-2))
	}
	return fmt.Sprintf("%s  ·  %s  ·  %s", p.Addresses.IPv4, kind, formatRTT(p.RTT))
}

func (c *client) paths(id string) {
	if c.activeID != id {
		c.details("连接路径", bodyText("连接此网络后可查看直连和中继路径。"))
		return
	}
	type pathRow struct {
		card           *themedCard
		title, details *widget.Label
	}
	rows := make(map[string]pathRow)
	view := container.NewVBox()
	render := func() {
		paths := c.update.Result.Paths
		if c.activeID != id || len(paths) == 0 {
			view.Objects = []fyne.CanvasObject{bodyText("暂无已建立的路径")}
			clear(rows)
			view.Refresh()
			return
		}
		// Keep expanded identifiers, text selection and scroll position across polls.
		previous := rows
		rows = make(map[string]pathRow, len(paths))
		objects := make([]fyne.CanvasObject, 0, len(paths))
		addresses := make(map[waysplice.PeerID]netip.Addr, len(paths))
		for _, p := range paths {
			addresses[p.Peer] = p.Addresses.IPv4
		}
		for _, p := range paths {
			var hops, ids []string
			for i, peer := range p.Circuit {
				if i == 0 || i == len(p.Circuit)-1 {
					continue
				}
				name := fmt.Sprintf("中继 %d", i)
				if addr := addresses[peer]; addr.IsValid() {
					name = addr.String()
				}
				hops = append(hops, name)
				ids = append(ids, name+"  "+peer.String())
			}
			details := fmt.Sprintf("%s\n授权至 %s\n分组 %s", p.Addresses.IPv6, p.AuthorizedUntil.Local().Format(time.DateTime), cmp.Or(strings.Join(p.Groups, " · "), "无"))
			if len(hops) > 0 {
				details += "\n经 " + strings.Join(hops, " → ")
			} else if p.Endpoint.IsValid() {
				details += "\n端点 " + p.Endpoint.String()
			}
			ids = append(ids, "节点 "+p.Peer.String(), "证书 "+p.NodeSerial, "授权 "+p.GrantSerial)
			titleText := pathSummary(p)
			if p.Active {
				titleText = "首选 · " + titleText
			}
			idText := strings.Join(ids, "\n")
			key := p.Transport + p.Endpoint.String() + idText
			row, ok := previous[key]
			if !ok {
				row.title = bodyText(titleText)
				row.title.TextStyle.Bold = true
				row.details = bodyText(details)
				identifiers := widget.NewAccordion(widget.NewAccordionItem("路径标识", monoText(idText)))
				row.card = card(panel, container.NewVBox(row.title, row.details, identifiers))
			} else {
				if row.title.Text != titleText {
					row.title.SetText(titleText)
				}
				if row.details.Text != details {
					row.details.SetText(details)
				}
			}
			rows[key] = row
			objects = append(objects, row.card)
		}
		if !slices.Equal(objects, view.Objects) {
			view.Objects = objects
			view.Refresh()
		}
	}
	render()
	d := c.details("连接路径", view)
	d.SetOnClosed(c.subscribe(render))
}

func translateLabel(v string) string {
	switch strings.ToLower(v) {
	case "valid":
		return "有效"
	case "cached":
		return "缓存有效"
	case "expired":
		return "已过期"
	case "revoked":
		return "已吊销"
	case "unknown":
		return "未知"
	case "direct":
		return "直连"
	case "relay":
		return "中继"
	case "auto":
		return "自动"
	case "allow", "allowed":
		return "放行"
	case "deny", "denied", "drop":
		return "拒绝"
	default:
		return v
	}
}

func destinationText(d *localapi.Destination) string {
	kind := map[string]string{
		"primary": "成员地址", "anycast": "任播地址", "broadcast": "广播",
		"multicast": "组播", "downstream": "下游网络", "reserved": "保留地址",
	}
	lines := []string{d.IP.String() + "  ·  " + cmp.Or(kind[d.Kind], d.Kind)}
	if d.Route != nil {
		lines = append(lines, "匹配路由："+d.Route.Prefix.String())
		if d.Route.Via.IsValid() {
			lines = append(lines, "指定网关："+d.Route.Via.String())
		}
		if d.Gateway == nil {
			lines = append(lines, "状态：等待网关通告")
		}
	} else if d.Kind == "downstream" {
		lines = append(lines, "状态：未匹配导入路由")
	}
	if p := d.PathPolicy; p != nil {
		lines = append(lines, "路径策略："+translateLabel(cmp.Or(p.Effective, p.Configured)))
	}
	if d.Path != nil {
		lines = append(lines, "首选路径："+pathSummary(*d.Path))
	} else {
		lines = append(lines, "首选路径：暂无")
	}
	for _, o := range d.Observations {
		lines = append(lines, fmt.Sprintf("%s  ·  %s  ·  %s  ·  %s",
			o.Addresses.IPv4, translateLabel(o.Source), translateLabel(o.Decision), o.LastSeen.Local().Format(time.DateTime)))
	}
	return strings.Join(lines, "\n")
}

func (c *client) lookup(id string) {
	input := widget.NewEntry()
	input.SetPlaceHolder("输入 IPv4 或 IPv6 地址")
	result := monoText("输入目标地址，查看本机路由和首选路径。")
	queryButton := widget.NewButton("查询", nil)
	scroll := container.NewVScroll(container.NewVBox(container.NewBorder(nil, nil, nil, queryButton, input), result))
	d := dialog.NewCustom("查询目标 IP", "关闭", scroll, c.window)
	var query uint64
	queryButton.OnTapped = func() {
		query++
		current := query
		if c.activeID != id || c.cancel == nil {
			result.SetText("连接已结束")
			return
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(input.Text))
		if err != nil || ip.Zone() != "" || ip.Is4In6() {
			result.SetText("请输入有效的 IPv4 或 IPv6 地址")
			return
		}
		result.SetText("查询中…")
		c.send(platform.Request{IP: ip}, func(r platform.Result, err error) {
			if query != current || c.activeID != id {
				return
			}
			defer c.fitDialog(d, scroll)
			if err != nil {
				result.SetText(err.Error())
				return
			}
			if r.Snapshot.Destination == nil {
				result.SetText("正在恢复连接")
				return
			}
			result.SetText(destinationText(r.Snapshot.Destination))
		})
	}
	input.OnChanged = func(string) { query++; result.SetText("") }
	input.OnSubmitted = func(string) { queryButton.OnTapped() }
	unsubscribe := c.subscribe(func() {
		if c.activeID != id || c.update.State == platform.Stopping {
			query++
			input.Disable()
			queryButton.Disable()
			result.SetText("连接已结束")
		}
	})
	d.SetOnClosed(func() { query++; unsubscribe() })
	c.fitDialog(d, scroll)
	d.Show()
	c.window.Canvas().Focus(input)
}

func (c *client) diagnostics(rec profile.Record) {
	summary := monoText("")
	lastError := bodyText("")
	lastError.Importance = widget.DangerImportance
	evidence, events := bodyText(""), monoText("")
	checks := card(panel, container.NewVBox(widget.NewLabelWithStyle("吊销检查", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}), evidence))
	logs := card(panel, container.NewVBox(widget.NewLabelWithStyle("状态事件（最新在前）", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}), events))
	var currentLog string
	render := func() {
		if c.activeID != rec.ID && c.eventsID != rec.ID {
			return
		}
		s := c.update.Result.Snapshot
		t := s.Traffic
		report := fmt.Sprintf("发送 %s  ·  接收 %s\n直连 %d  ·  中继 %d\n拨号失败 %d  ·  入站握手拒绝 %d\n防火墙丢弃  入 %d  ·  出 %d",
			formatBytes(t.SentBytes), formatBytes(t.ReceivedBytes),
			s.DirectPaths, s.RelayPaths, s.Node.DialFailures, s.Node.RejectedInboundHandshakes,
			t.FirewallInbound, t.FirewallOutbound)
		if c.activeID != rec.ID {
			report = "连接已结束"
		}
		if report != summary.Text {
			summary.SetText(report)
		}
		if msg := cmp.Or(c.failure, s.Node.LastError); msg != "" {
			lastError.SetText("最近错误：" + msg)
			lastError.Show()
		} else {
			lastError.Hide()
		}
		var status []string
		for _, e := range s.Evidence {
			line := e.Protocol + "  ·  " + translateLabel(e.State)
			if !e.NextUpdate.IsZero() {
				line += "  ·  下次更新 " + e.NextUpdate.Local().Format(time.DateTime)
			}
			if e.LastError != "" {
				line += "\n" + e.LastError
			}
			status = append(status, line)
		}
		if len(status) > 0 {
			evidence.SetText(strings.Join(status, "\n"))
			checks.Show()
		} else {
			checks.Hide()
		}
		if len(c.events) > 0 {
			reversed := slices.Clone(c.events)
			slices.Reverse(reversed)
			if text := strings.Join(reversed, "\n"); text != events.Text {
				events.SetText(text)
			}
			logs.Show()
		} else {
			logs.Hide()
		}
		currentLog = report
		if c.activeID == rec.ID {
			currentLog += fmt.Sprintf("\n发送 %d B  ·  接收 %d B", t.SentBytes, t.ReceivedBytes)
		}
		currentLog += "\n\n" + strings.Join(c.events, "\n")
	}
	render()
	view := container.NewVBox(card(panel, container.NewVBox(summary, lastError)), checks, logs,
		container.NewGridWithColumns(2,
			newCopyButton(c.app, "复制日志", func() string { return currentLog }),
			widget.NewButtonWithIcon("导出日志", theme.DocumentSaveIcon(), func() {
				c.export(sanitizeFilename(rec.Name)+".log", []byte(currentLog))
			}),
		))
	d := c.details("诊断", view)
	d.SetOnClosed(c.subscribe(render))
}
