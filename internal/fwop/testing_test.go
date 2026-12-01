package fwop

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestRuleTestMatchesAllowRule 命中链：白名单优先 → 端口规则首条匹配即终止。
func TestRuleTestMatchesAllowRule(t *testing.T) {
	runner := &fakeRunner{handler: func(argv []string) (string, string, error) {
		joined := strings.Join(argv, " ")
		switch {
		case strings.HasSuffix(joined, "status verbose"):
			return "Status: active\nDefault: deny (incoming), allow (outgoing)\n", "", nil
		case strings.HasSuffix(joined, "status numbered"):
			return ufwNumberedFixture, "", nil
		}
		return "", "", nil
	}}
	rt := newTestRuntime(t, runner, BackendUFW)

	raw, perr := rt.Call("firewall.ruleTest", json.RawMessage(`{"source_ip":"203.0.113.7","target_port":22}`))
	if perr != nil {
		t.Fatalf("ruleTest 失败: %+v", perr)
	}
	result := decodeResult[RuleTestResult](t, raw)
	if !result.Simulated {
		t.Fatal("ruleTest 必须标记 simulated=true（不碰真实防火墙）")
	}
	if result.Decision != ActionAllow {
		t.Fatalf("22/tcp 应命中 ALLOW，实际 decision=%q", result.Decision)
	}
	if result.Stage != "host_rule" || result.MatchedAt != 1 {
		t.Fatalf("应命中第 1 条规则，实际 stage=%q matched_at=%d", result.Stage, result.MatchedAt)
	}
	if !strings.Contains(result.MatchedRule, "22") {
		t.Fatalf("命中规则描述不符: %q", result.MatchedRule)
	}
	// 命中即终止：命中链不应包含第 2 条及之后的规则。
	if result.Evaluated != 1 {
		t.Fatalf("首条命中后不应继续求值，actual evaluated=%d", result.Evaluated)
	}
}

// TestRuleTestDefaultPolicy 无规则命中时落到默认策略。
func TestRuleTestDefaultPolicy(t *testing.T) {
	runner := &fakeRunner{handler: func(argv []string) (string, string, error) {
		joined := strings.Join(argv, " ")
		switch {
		case strings.HasSuffix(joined, "status verbose"):
			return "Status: active\nDefault: deny (incoming), allow (outgoing)\n", "", nil
		case strings.HasSuffix(joined, "status numbered"):
			return ufwNumberedFixture, "", nil
		}
		return "", "", nil
	}}
	rt := newTestRuntime(t, runner, BackendUFW)
	raw, perr := rt.Call("firewall.ruleTest", json.RawMessage(`{"source_ip":"198.51.100.9","target_port":9999}`))
	if perr != nil {
		t.Fatalf("ruleTest 失败: %+v", perr)
	}
	result := decodeResult[RuleTestResult](t, raw)
	if result.Decision != ActionDeny {
		t.Fatalf("无命中且默认 deny 应判定拒绝，实际 %q", result.Decision)
	}
	if result.Stage != "default_policy" {
		t.Fatalf("stage 应为 default_policy，实际 %q", result.Stage)
	}
	if result.Evaluated == 0 {
		t.Fatal("应至少求值过规则")
	}
	if len(result.Notes) == 0 {
		t.Fatal("应给出判定说明")
	}
}

// TestRuleTestKoreWhitelistShortCircuits kore 白名单短路：先于宿主端口规则直接放行。
func TestRuleTestKoreWhitelistShortCircuits(t *testing.T) {
	runner := &fakeRunner{handler: func(argv []string) (string, string, error) {
		joined := strings.Join(argv, " ")
		switch {
		case strings.HasSuffix(joined, "status verbose"):
			return "Status: active\nDefault: deny (incoming), allow (outgoing)\n", "", nil
		case strings.HasSuffix(joined, "status numbered"):
			return ufwNumberedFixture, "", nil
		}
		return "", "", nil
	}}
	rt := newTestRuntime(t, runner, BackendUFW)
	// 加一条白名单覆盖该源 IP。
	if _, err := rt.addIP(ipAddParams{Mode: string(IPModeAllow), IP: "203.0.113.0/24"}); err != nil {
		// 非 root 无 nft：状态仍可能未写入，此时本用例只验证「装配了名单就会短路」。
		t.Logf("addIP 在非 root 环境失败（预期）: %v", err)
	}
	rt.iplist.mu.Lock()
	rt.iplist.state.Rules = append(rt.iplist.state.Rules,
		IPRule{ID: "ip-seed", Mode: IPModeAllow, IP: "203.0.113.0/24"})
	rt.iplist.mu.Unlock()

	raw, perr := rt.Call("firewall.ruleTest", json.RawMessage(`{"source_ip":"203.0.113.7","target_port":9999}`))
	if perr != nil {
		t.Fatalf("ruleTest 失败: %+v", perr)
	}
	result := decodeResult[RuleTestResult](t, raw)
	if result.Decision != ActionAllow {
		t.Fatalf("命中 kore 白名单应直接放行（不落到默认 deny），实际 %q", result.Decision)
	}
	if result.Stage != "kore_iplist" {
		t.Fatalf("stage 应为 kore_iplist，实际 %q", result.Stage)
	}
}

// TestRuleTestKoreDenylistDrops kore 黑名单先于宿主放行规则生效。
func TestRuleTestKoreDenylistDrops(t *testing.T) {
	runner := &fakeRunner{handler: func(argv []string) (string, string, error) {
		joined := strings.Join(argv, " ")
		switch {
		case strings.HasSuffix(joined, "status verbose"):
			return "Status: active\nDefault: allow (incoming)\n", "", nil
		case strings.HasSuffix(joined, "status numbered"):
			return ufwNumberedFixture, "", nil
		}
		return "", "", nil
	}}
	rt := newTestRuntime(t, runner, BackendUFW)
	rt.iplist.mu.Lock()
	rt.iplist.state.Rules = append(rt.iplist.state.Rules,
		IPRule{ID: "ip-deny", Mode: IPModeDeny, IP: "203.0.113.0/24"})
	rt.iplist.mu.Unlock()

	raw, perr := rt.Call("firewall.ruleTest", json.RawMessage(`{"source_ip":"203.0.113.7","target_port":22}`))
	if perr != nil {
		t.Fatalf("ruleTest 失败: %+v", perr)
	}
	result := decodeResult[RuleTestResult](t, raw)
	if result.Decision != ActionDeny {
		t.Fatalf("命中 kore 黑名单应判定拒绝（即使宿主有 22 放行），实际 %q", result.Decision)
	}
	if result.Stage != "kore_iplist" {
		t.Fatalf("stage 应为 kore_iplist，实际 %q", result.Stage)
	}
}

// TestRuleTestInvalid 输入校验：非法 IP、端口越界、非法协议全部 E_INVALID。
func TestRuleTestInvalid(t *testing.T) {
	rt := newTestRuntime(t, &fakeRunner{}, BackendUFW)
	cases := []struct{ name, params string }{
		{"空 IP", `{"source_ip":"","target_port":80}`},
		{"主机名", `{"source_ip":"example.com","target_port":80}`},
		{"网段", `{"source_ip":"10.0.0.0/8","target_port":80}`},
		{"端口 0", `{"source_ip":"203.0.113.7","target_port":0}`},
		{"端口越界", `{"source_ip":"203.0.113.7","target_port":70000}`},
		{"非法协议", `{"source_ip":"203.0.113.7","target_port":80,"proto":"sctp"}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, perr := rt.Call("firewall.ruleTest", json.RawMessage(c.params))
			requireCode(t, perr, "E_INVALID")
		})
	}
}

// TestRuleTestIPv6Family 地址族：IPv6 源 IP 不命中 IPv4 来源规则。
func TestRuleTestIPv6Family(t *testing.T) {
	runner := &fakeRunner{handler: func(argv []string) (string, string, error) {
		joined := strings.Join(argv, " ")
		switch {
		case strings.HasSuffix(joined, "status verbose"):
			return "Status: active\nDefault: deny (incoming)\n", "", nil
		case strings.HasSuffix(joined, "status numbered"):
			return "Status: active\n\n     To                         Action      From\n" +
				"     --                         ------      ----\n" +
				"[ 1] 80/tcp                     ALLOW IN    10.0.0.0/8\n", "", nil
		}
		return "", "", nil
	}}
	rt := newTestRuntime(t, runner, BackendUFW)
	raw, perr := rt.Call("firewall.ruleTest", json.RawMessage(`{"source_ip":"2001:db8::1","target_port":80}`))
	if perr != nil {
		t.Fatalf("ruleTest 失败: %+v", perr)
	}
	result := decodeResult[RuleTestResult](t, raw)
	if result.Decision == ActionAllow {
		t.Fatal("IPv6 源不应命中仅 IPv4 的放行规则")
	}
	if result.Decision != ActionDeny {
		t.Fatalf("应落到默认 deny，实际 %q", result.Decision)
	}
}

// TestRuleTestNoWrite 规则测试绝不执行写命令（只读诊断）。
func TestRuleTestNoWrite(t *testing.T) {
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
	rt := newTestRuntime(t, runner, BackendUFW)
	if _, perr := rt.Call("firewall.ruleTest", json.RawMessage(`{"source_ip":"203.0.113.7","target_port":22}`)); perr != nil {
		t.Fatalf("ruleTest 失败: %+v", perr)
	}
	for _, command := range runner.commandStrings() {
		for _, verb := range []string{" allow ", " deny ", " delete ", " add ", " insert "} {
			if strings.Contains(command, verb) {
				t.Fatalf("ruleTest 不得执行写命令，实际执行了: %q", command)
			}
		}
	}
}
