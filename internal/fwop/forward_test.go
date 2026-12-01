package fwop

import (
	"encoding/json"
	"net"
	"strings"
	"testing"
)

// TestNormalizeForwardTarget 转发目标校验：回环/未指定/组播/链路本地/主机名全部拒收。
func TestNormalizeForwardTarget(t *testing.T) {
	accepted := []struct {
		addr   string
		port   int
		want   string
		family string
	}{
		{"10.0.0.5", 80, "10.0.0.5", "ip"},
		{"192.168.1.10", 8080, "192.168.1.10", "ip"},
		{"2001:DB8:0:0::5", 443, "2001:db8::5", "ip6"},
		{"::ffff:10.1.2.3", 22, "10.1.2.3", "ip"}, // IPv4-mapped 归一成 v4
	}
	for _, c := range accepted {
		addr, family, err := normalizeForwardTarget(c.addr, c.port)
		if err != nil {
			t.Fatalf("%s 应被接受，实际错误: %v", c.addr, err)
		}
		if addr != c.want || family != c.family {
			t.Fatalf("%s 归一化=%q family=%q，期望 %q/%q", c.addr, addr, family, c.want, c.family)
		}
	}

	rejected := []struct {
		addr string
		hint string
	}{
		{"", "必填"},
		{"127.0.0.1", "回环"},
		{"127.1.2.3", "回环"},
		{"::1", "回环"},
		{"0.0.0.0", "未指定"},
		{"::", "未指定"},
		{"224.0.0.1", "组播"},
		{"ffe8::1", "组播"},
		{"169.254.1.1", "链路本地"},
		{"fe80::1", "链路本地"},
		{"example.com", "IP 字面量"},
		{"10.0.0.5:80", "IP 字面量"},
		{"10.0.0.5; rm -rf /", "IP 字面量"},
	}
	for _, c := range rejected {
		_, _, err := normalizeForwardTarget(c.addr, 80)
		if err == nil {
			t.Fatalf("%q 应被拒绝", c.addr)
		}
		if !strings.Contains(err.Error(), c.hint) {
			t.Fatalf("%q 错误信息 %q 未含关键词 %q", c.addr, err.Error(), c.hint)
		}
	}

	// 端口越界。
	if _, _, err := normalizeForwardTarget("10.0.0.5", 0); err == nil {
		t.Fatal("target_port=0 应被拒绝")
	}
	if _, _, err := normalizeForwardTarget("10.0.0.5", 65536); err == nil {
		t.Fatal("target_port=65536 应被拒绝")
	}
}

// TestDetectForwardLoopSelf 自环：目标本机且目标端口 == 本地端口。
func TestDetectForwardLoopSelf(t *testing.T) {
	local := map[string]struct{}{"203.0.113.10": {}, "2001:db8::10": {}}
	candidate := ForwardRule{ID: "fwd-1", LocalPort: 8080, Proto: ProtoTCP,
		TargetAddr: "203.0.113.10", TargetPort: 8080}
	err := detectForwardLoop(nil, candidate, local)
	if err == nil {
		t.Fatal("目标本机同端口应判定为成环")
	}
	if !strings.Contains(err.Error(), "成环") {
		t.Fatalf("错误信息应含「成环」: %v", err)
	}
}

// TestDetectForwardLoopIndirect 间接环：8080→本机9090，再想把 9090→本机8080。
func TestDetectForwardLoopIndirect(t *testing.T) {
	local := map[string]struct{}{"203.0.113.10": {}}
	existing := []ForwardRule{
		{ID: "fwd-a", LocalPort: 8080, Proto: ProtoTCP, TargetAddr: "203.0.113.10", TargetPort: 9090},
	}
	candidate := ForwardRule{ID: "fwd-b", LocalPort: 9090, Proto: ProtoTCP,
		TargetAddr: "203.0.113.10", TargetPort: 8080}
	if err := detectForwardLoop(existing, candidate, local); err == nil {
		t.Fatal("8080→9090 后再 9090→8080 应判定为成环")
	}
	// 更长的环：9090→7070，再把 7070→8080 也成环。
	existing = append(existing, ForwardRule{ID: "fwd-c", LocalPort: 9090, Proto: ProtoTCP,
		TargetAddr: "203.0.113.10", TargetPort: 7070})
	deepLoop := ForwardRule{ID: "fwd-d", LocalPort: 7070, Proto: ProtoTCP,
		TargetAddr: "203.0.113.10", TargetPort: 8080}
	if err := detectForwardLoop(existing, deepLoop, local); err == nil {
		t.Fatal("三级环 8080→9090→7070→8080 应被检出")
	}
}

// TestDetectForwardLoopNoFalsePositive 不误报：目标在别的机器上时端口数字重复不是环。
func TestDetectForwardLoopNoFalsePositive(t *testing.T) {
	local := map[string]struct{}{"203.0.113.10": {}}
	existing := []ForwardRule{
		{ID: "fwd-a", LocalPort: 8080, Proto: ProtoTCP, TargetAddr: "10.0.0.5", TargetPort: 9090},
	}
	// 目标 10.0.0.5 不在本机 → 即使本地端口 9090 与别的规则目标端口相同也不成环。
	candidate := ForwardRule{ID: "fwd-b", LocalPort: 9090, Proto: ProtoTCP,
		TargetAddr: "10.0.0.6", TargetPort: 8080}
	if err := detectForwardLoop(existing, candidate, local); err != nil {
		t.Fatalf("目标不在本机不应判定成环: %v", err)
	}
	// 本机 8080→远端，远端另一个端口回本机 8080：两端都在不同机器，不构成本机环。
	remote := ForwardRule{ID: "fwd-c", LocalPort: 7070, Proto: ProtoTCP,
		TargetAddr: "198.51.100.7", TargetPort: 8080}
	if err := detectForwardLoop(existing, remote, local); err != nil {
		t.Fatalf("远端目标不应判定成环: %v", err)
	}
	// 协议不同不构成环：tcp 8080→本机9090 + udp 9090→本机8080。
	udpCandidate := ForwardRule{ID: "fwd-d", LocalPort: 9090, Proto: ProtoUDP,
		TargetAddr: "203.0.113.10", TargetPort: 8080}
	if err := detectForwardLoop(existing, udpCandidate, local); err != nil {
		t.Fatalf("跨协议不应判定成环: %v", err)
	}
}

// TestForwardAddGuards 写路径护栏：SSH 源端口、回环目标、同端口冲突、两级确认。
func TestForwardAddGuards(t *testing.T) {
	rt := newForwardRuntime(t, map[string]struct{}{"203.0.113.10": {}})

	// SSH 源端口保护（dry_run 也要拦）。
	for _, dry := range []bool{true, false} {
		dryRun := dry
		_, err := rt.addForward(forwardAddParams{LocalPort: 22, Proto: ProtoTCP,
			TargetAddr: "10.0.0.5", TargetPort: 2222, DryRun: &dryRun})
		if err == nil || !strings.Contains(err.Error(), "SSH 端口") {
			t.Fatalf("local_port=22 应被 SSH 保护拦截（dry_run=%v），实际: %v", dry, err)
		}
	}

	// 回环目标。
	if _, err := rt.addForward(forwardAddParams{LocalPort: 8080, Proto: ProtoTCP,
		TargetAddr: "127.0.0.1", TargetPort: 80}); err == nil {
		t.Fatal("回环目标应被拒")
	}

	// 预览不要求 confirm，且返回 nft 命令。
	dryRun := true
	preview, err := rt.addForward(forwardAddParams{LocalPort: 8080, Proto: ProtoTCP,
		TargetAddr: "10.0.0.5", TargetPort: 80, DryRun: &dryRun})
	if err != nil {
		t.Fatalf("预览不应失败: %v", err)
	}
	if !preview.DryRun || preview.Applied {
		t.Fatalf("预览结果不符: %+v", preview)
	}
	command := strings.Join(preview.Command, " ")
	if !strings.Contains(command, "dnat to 10.0.0.5:80") || !strings.Contains(command, "masquerade") {
		t.Fatalf("预览命令缺 dnat/masquerade: %q", command)
	}

	// 真执行缺 confirm → E_CONFIRM_REQUIRED。
	noConfirm := false
	_, err = rt.addForward(forwardAddParams{LocalPort: 8080, Proto: ProtoTCP,
		TargetAddr: "10.0.0.5", TargetPort: 80, DryRun: &noConfirm})
	if err == nil {
		t.Fatal("缺 confirm 应被拒")
	}
	if !strings.Contains(err.Error(), "两级确认") {
		t.Fatalf("错误应说明两级确认: %v", err)
	}
}

// TestForwardIdempotentAndConflict 幂等（同目标）与冲突（同端口不同目标）。
func TestForwardIdempotentAndConflict(t *testing.T) {
	rt := newForwardRuntime(t, map[string]struct{}{"203.0.113.10": {}})
	dry := true
	// dry_run 绝不落状态：预览后 store 仍为空（这是幂等判定的前提，先断言）。
	if _, err := rt.addForward(forwardAddParams{LocalPort: 8080, Proto: ProtoTCP,
		TargetAddr: "10.0.0.5", TargetPort: 80, DryRun: &dry}); err != nil {
		t.Fatalf("预览不应失败: %v", err)
	}
	if got := rt.forward.snapshot(); len(got) != 0 {
		t.Fatalf("dry_run 不得写入状态，实际 %d 条: %+v", len(got), got)
	}
	// 种入一条已生效规则（模拟上一次真执行成功后的状态）。
	seed := ForwardRule{ID: "fwd-seed", LocalPort: 8080, Proto: ProtoTCP,
		TargetAddr: "10.0.0.5", TargetPort: 80}
	rt.forward.mu.Lock()
	rt.forward.rules = append(rt.forward.rules, seed)
	rt.forward.mu.Unlock()

	// 同一目标再次新增：幂等，不重复下发。
	second, err := rt.addForward(forwardAddParams{LocalPort: 8080, Proto: ProtoTCP,
		TargetAddr: "10.0.0.5", TargetPort: 80, DryRun: &dry})
	if err != nil {
		t.Fatalf("幂等新增不应报错: %v", err)
	}
	if !strings.Contains(second.Note, "未重复下发") || second.Rule.ID != seed.ID {
		t.Fatalf("应返回既有规则的幂等说明，实际: %+v", second)
	}
	// 同端口不同目标：拒绝并提示先删除。
	_, err = rt.addForward(forwardAddParams{LocalPort: 8080, Proto: ProtoTCP,
		TargetAddr: "10.0.0.6", TargetPort: 80, DryRun: &dry})
	if err == nil || !strings.Contains(err.Error(), "请先删除") {
		t.Fatalf("同端口不同目标应被拒并提示先删除，实际: %v", err)
	}
}

// TestParseNatTable 只识别 kore:fwd- 注释段，宿主规则一律不碰。
func TestParseNatTable(t *testing.T) {
	output := `table inet kore_fw_nat {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		tcp dport 8080 dnat to 10.0.0.5:80 comment "kore:fwd-1001" # handle 3
		tcp dport 9090 dnat to 10.0.0.6:90 comment "admin-manual" # handle 4
	}
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		ip daddr 10.0.0.5 masquerade # handle 5
		ip daddr 10.0.0.6 masquerade # handle 6
	}
}
`
	hits := parseNatTable(output)
	if len(hits) != 1 {
		t.Fatalf("应只识别 1 条 kore 段规则，实际 %d 条: %+v", len(hits), hits)
	}
	// 注释值是 kore:<id>，ID 本身带 fwd- 前缀 → 解析回来必须是完整的 fwd-1001（可逆）。
	if hits[0].ID != "fwd-1001" || hits[0].Chain != "prerouting" || hits[0].Handle != 3 {
		t.Fatalf("解析结果不符: %+v", hits[0])
	}

	proto, localPort, targetAddr, targetPort := parseNatRule(hits[0].Body)
	if proto != "tcp" || localPort != 8080 || targetAddr != "10.0.0.5" || targetPort != 80 {
		t.Fatalf("规则体解析不符: proto=%q local=%d target=%s:%d", proto, localPort, targetAddr, targetPort)
	}

	// 空输出 / 无 kore 段：不得返回任何条目。
	if hits := parseNatTable("table inet kore_fw_nat {\n}\n"); len(hits) != 0 {
		t.Fatalf("空表应返回 0 条，实际 %d", len(hits))
	}
}

// newForwardRuntime 构造带注入本机地址的执行面（不读真实网卡，不碰宿主 nft）。
func newForwardRuntime(t *testing.T, local map[string]struct{}) *Runtime {
	t.Helper()
	addrs := make([]net.IP, 0, len(local))
	for addr := range local {
		if ip := net.ParseIP(addr); ip != nil {
			addrs = append(addrs, ip)
		}
	}
	stateDir := t.TempDir()
	rt, err := New(Options{
		Capabilities: []string{CapabilityAdmin},
		SSHPorts:     []int{DefaultSSHPort},
		Runner:       &fakeRunner{},
		Resolve:      stubResolver(BackendUFW, "nft"),
		StateDir:     stateDir,
		Version:      "test",
		LocalAddrs:   func() []net.IP { return addrs },
	})
	if err != nil {
		t.Fatalf("构造执行面失败: %v", err)
	}
	return rt
}

// TestForwardListEmpty 空列表返回空数组（不是 null），并给出本机地址与数据面状态。
func TestForwardListEmpty(t *testing.T) {
	rt := newForwardRuntime(t, map[string]struct{}{"203.0.113.10": {}})
	raw, perr := rt.Call("firewall.forwardList", json.RawMessage(`{}`))
	if perr != nil {
		t.Fatalf("forwardList 失败: %+v", perr)
	}
	result := decodeResult[ForwardListResult](t, raw)
	if result.Rules == nil || len(result.Rules) != 0 {
		t.Fatalf("空列表应是空数组，实际: %+v", result.Rules)
	}
	if len(result.LocalAddrs) != 1 || result.LocalAddrs[0] != "203.0.113.10" {
		t.Fatalf("本机地址不符: %+v", result.LocalAddrs)
	}
	// 非 root 且 nft 不可解析时数据面必须给出可操作原因（不谎报就绪）。
	if !result.DataPlane.Ready && strings.TrimSpace(result.DataPlane.Reason) == "" {
		t.Fatalf("数据面未就绪时必须给原因: %+v", result.DataPlane)
	}
}

// TestForwardDataPlaneReasonOnNonRoot 非 root 时数据面必须 fail-closed 且说明 nat 链约束。
func TestForwardDataPlaneReasonOnNonRoot(t *testing.T) {
	rt := newForwardRuntime(t, map[string]struct{}{"203.0.113.10": {}})
	plane := rt.forwardDataPlane()
	if plane.Ready {
		t.Skip("当前以 root 运行：本用例只验证非 root 降级路径")
	}
	if !strings.Contains(plane.Reason, "root") {
		t.Fatalf("原因应说明需要 root: %q", plane.Reason)
	}
	// nat 链无法经 root-action 通道创建的约束必须写在原因里（上游协议事实，不隐瞒）。
	if !strings.Contains(plane.Reason, "nat") {
		t.Fatalf("原因应说明 nat 链约束: %q", plane.Reason)
	}
}
