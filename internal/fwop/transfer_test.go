package fwop

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestRulesExportShape 导出包结构：格式版本、条目计数自洽、空表导出空数组。
func TestRulesExportShape(t *testing.T) {
	rt := newForwardRuntime(t, map[string]struct{}{"203.0.113.10": {}})
	raw, perr := rt.Call("firewall.rulesExport", json.RawMessage(`{"format":"json"}`))
	if perr != nil {
		t.Fatalf("rulesExport 失败: %+v", perr)
	}
	result := decodeResult[ExportResult](t, raw)
	if result.Format != "json" {
		t.Fatalf("format 应为 json，实际 %q", result.Format)
	}
	if result.JSON == "" {
		t.Fatal("json 字段不应为空")
	}
	var bundle ExportBundle
	if err := json.Unmarshal([]byte(result.JSON), &bundle); err != nil {
		t.Fatalf("导出 JSON 不可解析: %v", err)
	}
	if bundle.Format != ExportBundleFormat {
		t.Fatalf("格式版本不符: %q，期望 %q", bundle.Format, ExportBundleFormat)
	}
	if bundle.Stats.Total != bundle.Stats.PortRules+bundle.Stats.IPRules+bundle.Stats.Forwards {
		t.Fatalf("stats 不自洽: %+v", bundle.Stats)
	}
	// 空表必须序列化为 []，不能是 null：前端/导入侧对 null 遍历会崩。
	for name, value := range map[string]any{
		"port_rules": bundle.PortRules, "ip_rules": bundle.IPRules, "forward_rules": bundle.Forwards,
	} {
		if value == nil {
			t.Fatalf("%s 空表应为空数组而不是 null", name)
		}
	}
	if !strings.Contains(result.JSON, `"forward_rules": []`) {
		t.Fatalf("序列化结果应为 []，实际: %s", result.JSON)
	}
}

// TestRulesExportText 文本格式便于 diff/入库，一行一条。
func TestRulesExportText(t *testing.T) {
	rt := newForwardRuntime(t, map[string]struct{}{"203.0.113.10": {}})
	rt.forward.mu.Lock()
	rt.forward.rules = append(rt.forward.rules, ForwardRule{ID: "fwd-t", LocalPort: 8080,
		Proto: ProtoTCP, TargetAddr: "10.0.0.5", TargetPort: 80, Comment: "web"})
	rt.forward.mu.Unlock()

	raw, perr := rt.Call("firewall.rulesExport", json.RawMessage(`{"format":"text"}`))
	if perr != nil {
		t.Fatalf("rulesExport text 失败: %+v", perr)
	}
	result := decodeResult[ExportResult](t, raw)
	if !strings.Contains(result.Text, "forward tcp/8080 -> 10.0.0.5:80") {
		t.Fatalf("文本导出缺转发行: %q", result.Text)
	}
	if !strings.Contains(result.Text, ExportBundleFormat) {
		t.Fatalf("文本导出缺格式头: %q", result.Text)
	}
}

// TestRulesExportInvalidFormat 非法格式给出可操作提示。
func TestRulesExportInvalidFormat(t *testing.T) {
	rt := newForwardRuntime(t, nil)
	_, perr := rt.Call("firewall.rulesExport", json.RawMessage(`{"format":"yaml"}`))
	requireCode(t, perr, "E_INVALID")
	if !strings.Contains(perr.Message, "json") {
		t.Fatalf("提示应列出支持的格式: %q", perr.Message)
	}
}

// TestRulesImportDryRunNoWrite dry_run 只报统计，绝不写状态。
func TestRulesImportDryRunNoWrite(t *testing.T) {
	rt := newForwardRuntime(t, map[string]struct{}{"203.0.113.10": {}})
	bundle := `{"format":"` + ExportBundleFormat + `","ip_rules":[{"id":"x","mode":"allow","ip":"198.51.100.0/24","created_at":"2026-12-01T00:00:00Z"}],"forward_rules":[],"port_rules":[]}`
	params, _ := json.Marshal(map[string]any{"bundle": bundle, "dry_run": true})
	raw, perr := rt.Call("firewall.rulesImport", params)
	if perr != nil {
		t.Fatalf("rulesImport dry_run 失败: %+v", perr)
	}
	result := decodeResult[ImportResult](t, raw)
	if !result.DryRun || result.Applied {
		t.Fatalf("dry_run 结果不符: %+v", result)
	}
	if result.Imported != 1 {
		t.Fatalf("应统计 1 条待导入，实际 %d", result.Imported)
	}
	if rules := rt.iplist.snapshot().Rules; len(rules) != 0 {
		t.Fatalf("dry_run 不得写入状态，实际 %d 条: %+v", len(rules), rules)
	}
}

// TestRulesImportConflicts 冲突逐条列出：非法端口、非法协议、非法 IP、成环转发。
func TestRulesImportConflicts(t *testing.T) {
	rt := newForwardRuntime(t, map[string]struct{}{"203.0.113.10": {}})
	bundle := `{"format":"` + ExportBundleFormat + `",
		"port_rules":[
			{"port":0,"proto":"tcp","from":"any","action":"allow"},
			{"port":80,"proto":"sctp","from":"any","action":"allow"}
		],
		"ip_rules":[
			{"id":"a","mode":"allow","ip":"not-an-ip","created_at":"2026-12-01T00:00:00Z"},
			{"id":"b","mode":"ban","ip":"198.51.100.5","created_at":"2026-12-01T00:00:00Z"}
		],
		"forward_rules":[
			{"id":"f","local_port":8080,"proto":"tcp","target_addr":"127.0.0.1","target_port":80}
		]}`
	params, _ := json.Marshal(map[string]any{"bundle": bundle, "dry_run": true})
	raw, perr := rt.Call("firewall.rulesImport", params)
	if perr != nil {
		t.Fatalf("rulesImport 失败: %+v", perr)
	}
	result := decodeResult[ImportResult](t, raw)
	if len(result.Conflicts) != 5 {
		t.Fatalf("应有 5 条冲突，实际 %d: %+v", len(result.Conflicts), result.Conflicts)
	}
	kinds := map[string]int{}
	for _, conflict := range result.Conflicts {
		kinds[conflict.Kind]++
		if conflict.Item == "" || conflict.Reason == "" {
			t.Fatalf("冲突项必须带条目与原因: %+v", conflict)
		}
	}
	if kinds["invalid"] != 5 {
		t.Fatalf("全部应为 invalid 类，实际: %+v", kinds)
	}
}

// TestRulesImportRequiresConfirm 真导入缺 confirm → E_CONFIRM_REQUIRED，且不落状态。
func TestRulesImportRequiresConfirm(t *testing.T) {
	rt := newForwardRuntime(t, map[string]struct{}{"203.0.113.10": {}})
	bundle := `{"format":"` + ExportBundleFormat + `","ip_rules":[],"forward_rules":[],"port_rules":[]}`
	params, _ := json.Marshal(map[string]any{"bundle": bundle, "dry_run": false})
	_, perr := rt.Call("firewall.rulesImport", params)
	requireCode(t, perr, CodeConfirmRequired)
	if !strings.Contains(perr.Message, "两级确认") {
		t.Fatalf("错误应说明两级确认: %q", perr.Message)
	}
}

// TestRulesImportRejectsBadFormat 未知格式版本直接拒（不猜不迁移）。
func TestRulesImportRejectsBadFormat(t *testing.T) {
	rt := newForwardRuntime(t, nil)
	params, _ := json.Marshal(map[string]any{
		"bundle": `{"format":"kore.firewall.rules/v99","port_rules":[]}`})
	_, perr := rt.Call("firewall.rulesImport", params)
	requireCode(t, perr, "E_INVALID")
	if !strings.Contains(perr.Message, ExportBundleFormat) {
		t.Fatalf("提示应写明期望版本: %q", perr.Message)
	}
}

// TestRulesImportForwardLoop 导入路径同样执行环检测（不在导入处开后门）。
func TestRulesImportForwardLoop(t *testing.T) {
	rt := newForwardRuntime(t, map[string]struct{}{"203.0.113.10": {}})
	// 已有一条 8080 → 本机 9090。
	rt.forward.mu.Lock()
	rt.forward.rules = append(rt.forward.rules, ForwardRule{ID: "fwd-a", LocalPort: 8080,
		Proto: ProtoTCP, TargetAddr: "203.0.113.10", TargetPort: 9090})
	rt.forward.mu.Unlock()
	// 导入 9090 → 本机 8080：成环，必须进冲突而不是落状态。
	bundle := `{"format":"` + ExportBundleFormat + `","port_rules":[],"ip_rules":[],
		"forward_rules":[{"id":"fwd-b","local_port":9090,"proto":"tcp","target_addr":"203.0.113.10","target_port":8080}]}`
	params, _ := json.Marshal(map[string]any{"bundle": bundle, "dry_run": true})
	raw, perr := rt.Call("firewall.rulesImport", params)
	if perr != nil {
		t.Fatalf("rulesImport 失败: %+v", perr)
	}
	result := decodeResult[ImportResult](t, raw)
	found := false
	for _, conflict := range result.Conflicts {
		if conflict.Kind == "loop" && strings.Contains(conflict.Reason, "成环") {
			found = true
		}
	}
	if !found {
		t.Fatalf("导入成环规则应报 loop 冲突，实际: %+v", result.Conflicts)
	}
	if rules := rt.forward.snapshot(); len(rules) != 1 {
		t.Fatalf("成环规则不得落状态，实际 %d 条", len(rules))
	}
}

// TestParseNftSetMembers 解析集合成员并归一化地址。
func TestParseNftSetMembers(t *testing.T) {
	output := `table inet kore_fw {
	set allow4 {
		type ipv4_addr
		flags interval
		elements = { 10.0.0.0/8, 203.0.113.7 }
	}
}
`
	members := parseNftSetMembers(output)
	if len(members) != 2 {
		t.Fatalf("应解析 2 个成员，实际 %d: %+v", len(members), members)
	}
	for _, want := range []string{"10.0.0.0/8", "203.0.113.7"} {
		if !members[want] {
			t.Fatalf("缺少成员 %s: %+v", want, members)
		}
	}
}

// TestParseNatRuleVariants 解析 dnat 规则体：v4 / v6、udp。
func TestParseNatRuleVariants(t *testing.T) {
	cases := []struct {
		body                  string
		proto                 string
		localPort, targetPort int
		targetAddr            string
	}{
		{"tcp dport 8080 dnat to 10.0.0.5:80 comment \"kore:fwd-1\"", "tcp", 8080, 80, "10.0.0.5"},
		{"udp dport 53 dnat to [2001:db8::5]:53 comment \"kore:fwd-2\"", "udp", 53, 53, "2001:db8::5"},
	}
	for _, c := range cases {
		proto, localPort, targetAddr, targetPort := parseNatRule(c.body)
		if proto != c.proto || localPort != c.localPort || targetAddr != c.targetAddr || targetPort != c.targetPort {
			t.Fatalf("%q 解析结果不符: proto=%q local=%d target=%s:%d", c.body, proto, localPort, targetAddr, targetPort)
		}
	}
}

// TestRulesSyncReadOnly 同步比对只读：结果标记 read_only，且绝不执行写命令。
func TestRulesSyncReadOnly(t *testing.T) {
	runner := &fakeRunner{handler: func(argv []string) (string, string, error) {
		joined := strings.Join(argv, " ")
		switch {
		case strings.HasSuffix(joined, "status verbose"):
			return "Status: active\nDefault: deny (incoming)\n", "", nil
		case strings.HasSuffix(joined, "status numbered"):
			return ufwNumberedFixture, "", nil
		}
		return "", "", nil
	}}
	rt := newForwardRuntime(t, map[string]struct{}{"203.0.113.10": {}})
	rt.runner = runner
	rt.resolve = stubResolver(BackendUFW, "nft")

	raw, perr := rt.Call("firewall.rulesSync", json.RawMessage(`{}`))
	if perr != nil {
		t.Fatalf("rulesSync 失败: %+v", perr)
	}
	result := decodeResult[SyncResult](t, raw)
	if !result.ReadOnly {
		t.Fatal("rulesSync 必须标记 read_only=true")
	}
	if len(result.Diffs) == 0 && result.Consistent {
		// 一致时不应有差异，这是合法结果。
		t.Log("比对结果一致（无差异）")
	}
	// 差异分类计数必须与 diffs 自洽。
	total := result.Counts.Missing + result.Counts.Orphan + result.Counts.Drift
	if total != len(result.Diffs) {
		t.Fatalf("计数不自洽: counts=%d diffs=%d", total, len(result.Diffs))
	}
	// 绝不出现写命令。
	for _, command := range runner.commandStrings() {
		for _, verb := range []string{" allow ", " deny ", " delete ", " add ", " insert "} {
			if strings.Contains(command, verb) {
				t.Fatalf("rulesSync 不得执行写命令: %q", command)
			}
		}
	}
}

// TestRulesSyncReportsDrift 宿主侧被手工改动时差异必须报 drift（只报不改）。
func TestRulesSyncReportsDrift(t *testing.T) {
	rt := newForwardRuntime(t, map[string]struct{}{"203.0.113.10": {}})
	rt.forward.mu.Lock()
	rt.forward.rules = append(rt.forward.rules, ForwardRule{ID: "fwd-drift", LocalPort: 8080,
		Proto: ProtoTCP, TargetAddr: "10.0.0.5", TargetPort: 80})
	rt.forward.mu.Unlock()

	// 宿主 nat 表里同 ID 但目标被改成 10.0.0.9:90。
	rt.runner = &fakeRunner{handler: func(argv []string) (string, string, error) {
		joined := strings.Join(argv, " ")
		switch {
		case strings.Contains(joined, "list table inet kore_fw_nat"):
			return `table inet kore_fw_nat {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		tcp dport 8080 dnat to 10.0.0.9:90 comment "kore:fwd-drift" # handle 3
	}
}
`, "", nil
		case strings.Contains(joined, "list set inet"):
			return "", "Operation not permitted", errString("denied")
		case strings.HasSuffix(joined, "status verbose"):
			return "Status: active\nDefault: deny (incoming)\n", "", nil
		case strings.HasSuffix(joined, "status numbered"):
			return ufwNumberedFixture, "", nil
		}
		return "", "", nil
	}}
	rt.resolve = func(name string) (string, bool) {
		if name == BackendUFW || name == "nft" {
			return "/usr/sbin/" + name, true
		}
		return "", false
	}

	raw, perr := rt.Call("firewall.rulesSync", json.RawMessage(`{}`))
	if perr != nil {
		t.Fatalf("rulesSync 失败: %+v", perr)
	}
	result := decodeResult[SyncResult](t, raw)
	var drift *SyncDiff
	for index := range result.Diffs {
		if result.Diffs[index].Kind == "drift" {
			drift = &result.Diffs[index]
		}
	}
	if drift == nil {
		t.Fatalf("应报 drift 差异，实际: %+v", result.Diffs)
	}
	if drift.Declared == "" || drift.Actual == "" || drift.Detail == "" {
		t.Fatalf("drift 必须同时给声明值、实际值与说明: %+v", drift)
	}
	if !strings.Contains(drift.Actual, "10.0.0.9:90") {
		t.Fatalf("实际值应反映宿主侧改动: %+v", drift)
	}
}

// errString 是极简 error 实现（测试夹具用）。
type errString string

func (e errString) Error() string { return string(e) }
