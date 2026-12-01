package fwop

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// nftCall 记录一次经 root-action 通道下发的 nft 动作（id + 追加参数）。
type nftCall struct {
	id   string
	args []string
}

// v6TestRuntime 构造带 admin 能力的执行面：root-action 通道用桩记录动作，
// 绝不触碰宿主真实防火墙（测试进程非 root，走通道而非直跑 nft）。
func v6TestRuntime(t *testing.T) (*Runtime, *[]nftCall) {
	t.Helper()
	calls := &[]nftCall{}
	runtime, err := New(Options{
		Capabilities: []string{CapabilityAdmin}, SSHPorts: []int{DefaultSSHPort},
		Runner: &fakeRunner{}, Resolve: stubResolver(BackendUFW), StateDir: t.TempDir(),
		RootAction: func(id string, args []string) ([]byte, int, error) {
			*calls = append(*calls, nftCall{id: id, args: append([]string(nil), args...)})
			return nil, 0, nil
		},
	})
	if err != nil {
		t.Fatalf("构造执行面失败: %v", err)
	}
	return runtime, calls
}

func lastCallWithPrefix(calls []nftCall, prefix string) (nftCall, bool) {
	for index := len(calls) - 1; index >= 0; index-- {
		if strings.HasPrefix(calls[index].id, prefix) {
			return calls[index], true
		}
	}
	return nftCall{}, false
}

func countCalls(calls []nftCall, id string) int {
	total := 0
	for _, call := range calls {
		if call.id == id {
			total++
		}
	}
	return total
}

// TestIPListV4V6Mixed 是主用例：v4 与 v6 混合添加时，地址族决定集合与动作，
// 状态里存归一化值，删除时同样按地址族回到对应集合。
func TestIPListV4V6Mixed(t *testing.T) {
	runtime, calls := v6TestRuntime(t)
	steps := []struct {
		method string
		ip     string
		wantID string
		wantIP string
	}{
		{"firewall.ipAllow", "203.0.113.7", "nft-add-allow4", "203.0.113.7"},
		{"firewall.ipAllow", "2001:DB8:0:0::1", "nft-add-allow6", "2001:db8::1"},
		{"firewall.ipDeny", "2001:db8::/32", "nft-add-deny6", "2001:db8::/32"},
		{"firewall.ipDeny", "10.0.0.0/8", "nft-add-deny4", "10.0.0.0/8"},
	}
	for _, step := range steps {
		raw, perr := runtime.Call(step.method, json.RawMessage(`{"ip":"`+step.ip+`"}`))
		if perr != nil {
			t.Fatalf("%s %s 失败: %+v", step.method, step.ip, perr)
		}
		var result IPWriteResult
		if err := json.Unmarshal(raw, &result); err != nil {
			t.Fatalf("%s 结果解析失败: %v", step.method, err)
		}
		if !result.Applied || result.Rule.IP != step.wantIP {
			t.Fatalf("%s 结果不符: %+v", step.method, result)
		}
		call, ok := lastCallWithPrefix(*calls, "nft-add-")
		if !ok || call.id != step.wantID {
			t.Fatalf("%s 应下发 %s，实际 %+v", step.ip, step.wantID, *calls)
		}
		if len(call.args) != 3 || call.args[0] != "{" || call.args[1] != step.wantIP || call.args[2] != "}" {
			t.Fatalf("%s 的追加参数形状不符: %v", step.ip, call.args)
		}
	}
	// v6 集合与规则必须被补齐（stub 的 list 输出为空 → 视为 v4-only 老表）。
	if countCalls(*calls, nftActionInit6) == 0 || countCalls(*calls, nftActionInit6R) == 0 {
		t.Fatalf("缺少 IPv6 集合/规则补齐动作: %+v", *calls)
	}
	// 删除 v6 白名单要回到 allow6，不能误删 allow4 的同值元素。
	raw, perr := runtime.Call("firewall.ipList", nil)
	if perr != nil {
		t.Fatalf("ipList 失败: %+v", perr)
	}
	var list IPListResult
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	var v6ID string
	for _, rule := range list.Rules {
		if rule.IP == "2001:db8::1" {
			v6ID = rule.ID
		}
	}
	if v6ID == "" || list.Count != 4 {
		t.Fatalf("回读不符: count=%d rules=%+v", list.Count, list.Rules)
	}
	if _, perr := runtime.Call("firewall.ipRemove", json.RawMessage(`{"id":"`+v6ID+`"}`)); perr != nil {
		t.Fatalf("删除 v6 规则失败: %+v", perr)
	}
	call, ok := lastCallWithPrefix(*calls, "nft-del-")
	if !ok || call.id != "nft-del-allow6" || call.args[1] != "2001:db8::1" {
		t.Fatalf("删除 v6 白名单应走 nft-del-allow6，实际 %+v", call)
	}
}

// TestIPListWhitelistPriorityAndFamilyMatch 白名单规则必须排在黑名单之前，
// 且 v4 规则只用 ip saddr、v6 规则只用 ip6 saddr（两族互不误伤）。
func TestIPListWhitelistPriorityAndFamilyMatch(t *testing.T) {
	initArgv := strings.Join(nftInitOp().argv, " ")
	if !strings.Contains(initArgv, "ip saddr @allow4 counter accept") ||
		!strings.Contains(initArgv, "ip saddr @deny4 counter drop") {
		t.Fatalf("IPv4 集合或规则缺失: %s", initArgv)
	}
	allowAt := strings.Index(initArgv, "@"+nftSetAllow4)
	denyAt := strings.Index(initArgv, "@"+nftSetDeny4)
	if allowAt < 0 || denyAt < 0 || allowAt > denyAt {
		t.Fatalf("IPv4 白名单必须先于黑名单: %s", initArgv)
	}
	if strings.Contains(initArgv, "ip6 saddr") {
		t.Fatalf("nft-init 不应混入 v6 规则（语句数上限 8）: %s", initArgv)
	}

	v6Argv := strings.Join(nftInit6RulesOp().argv, " ")
	if !strings.Contains(v6Argv, "ip6 saddr @allow6 counter accept") ||
		!strings.Contains(v6Argv, "ip6 saddr @deny6 counter drop") {
		t.Fatalf("IPv6 规则缺失或未用 ip6 saddr: %s", v6Argv)
	}
	v6AllowAt := strings.Index(v6Argv, "@"+nftSetAllow6)
	v6DenyAt := strings.Index(v6Argv, "@"+nftSetDeny6)
	if v6AllowAt < 0 || v6DenyAt < 0 || v6AllowAt > v6DenyAt {
		t.Fatalf("IPv6 白名单必须先于黑名单: %s", v6Argv)
	}

	setsArgv := strings.Join(nftInit6Op().argv, " ")
	if strings.Count(setsArgv, "type ipv6_addr") != 2 {
		t.Fatalf("IPv6 集合必须按 ipv6_addr 定型: %s", setsArgv)
	}
	if !strings.Contains(setsArgv, nftSetDeny6+" { type ipv6_addr ; flags interval,timeout ; }") {
		t.Fatalf("deny6 必须带 timeout 标志（临时封禁共用）: %s", setsArgv)
	}
	// 单条动作语句数上限 8：两个 v6 动作各 2 句，留足余量。
	for name, argv := range map[string][]string{"nft-init": nftInitOp().argv, "nft-init6": nftInit6Op().argv,
		"nft-init6-rules": nftInit6RulesOp().argv} {
		statements := 1
		for _, token := range argv {
			if token == ";" {
				statements++
			}
		}
		if statements > 8 {
			t.Fatalf("%s 有 %d 句，超过 root-action 单动作 8 句上限", name, statements)
		}
	}
}

// TestIPListV6InitIdempotent 探活成功后不重复补 v6（nft add 不幂等，重复下发会失败）；
// 三次写入只允许一次集合补齐 + 一次规则补齐。
func TestIPListV6InitIdempotent(t *testing.T) {
	runtime, calls := v6TestRuntime(t)
	for index := 0; index < 3; index++ {
		if _, perr := runtime.Call("firewall.ipAllow", json.RawMessage(`{"ip":"2001:db8::2"}`)); perr != nil {
			t.Fatalf("第 %d 次 ipAllow 失败: %+v", index, perr)
		}
	}
	if got := countCalls(*calls, nftActionInit6); got != 1 {
		t.Fatalf("nft-init6 应只下发 1 次，实际 %d 次（动作序列 %+v）", got, *calls)
	}
	if got := countCalls(*calls, nftActionInit6R); got != 1 {
		t.Fatalf("nft-init6-rules 应只下发 1 次，实际 %d 次（动作序列 %+v）", got, *calls)
	}
	if got := countCalls(*calls, nftActionInit); got != 0 {
		t.Fatalf("探活成功时不应重建表，实际 nft-init %d 次", got)
	}
}

// TestIPListV6BanUsesDeny6 防爆破封禁 v6 来源时，元素带 timeout 落到 deny6。
func TestIPListV6BanUsesDeny6(t *testing.T) {
	runtime, calls := v6TestRuntime(t)
	if _, perr := runtime.Call("firewall.bruteSet", json.RawMessage(`{"enabled":true,"threshold":2,"ban_min":5}`)); perr != nil {
		t.Fatalf("bruteSet 失败: %+v", perr)
	}
	var banned IPFailResult
	for index := 0; index < 2; index++ {
		raw, perr := runtime.Call("firewall.recordFail", json.RawMessage(`{"ip":"2001:db8::beef"}`))
		if perr != nil {
			t.Fatalf("recordFail 失败: %+v", perr)
		}
		if err := json.Unmarshal(raw, &banned); err != nil {
			t.Fatal(err)
		}
	}
	if !banned.Banned || banned.BanUntil == "" {
		t.Fatalf("v6 来源达到阈值应封禁: %+v", banned)
	}
	call, ok := lastCallWithPrefix(*calls, "nft-add-deny6")
	if !ok {
		t.Fatalf("v6 封禁应下发 nft-add-deny6，实际 %+v", *calls)
	}
	if len(call.args) != 5 || call.args[1] != "2001:db8::beef" || call.args[2] != "timeout" || call.args[3] != "300s" {
		t.Fatalf("v6 封禁元素形状不符: %v", call.args)
	}
}

// TestIPListV6RejectsMalformed 畸形 v6 必须 E_INVALID 且不下发通道。
func TestIPListV6RejectsMalformed(t *testing.T) {
	runtime, calls := v6TestRuntime(t)
	for _, ip := range []string{"2001:db8::/129", "2001:db8::zz", "fe80::1%eth0", "::1::2", "::ffff:10.0.0.0/104"} {
		_, perr := runtime.Call("firewall.ipAllow", json.RawMessage(`{"ip":"`+ip+`"}`))
		if perr == nil || perr.Code != pluginapi.E_INVALID {
			t.Fatalf("%q 应 E_INVALID，实际 %+v", ip, perr)
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("畸形 v6 被拒时不应下发通道: %+v", *calls)
	}
}
