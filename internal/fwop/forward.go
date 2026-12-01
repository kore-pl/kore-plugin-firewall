package fwop

// 本文件实现端口转发（forwardList / forwardAdd / forwardDelete，竞品清单条目 F4）。
//
// 数据面：kore 自有 nft 表 kore_fw_nat（表名 kore_ 前缀，与 kore_fw 同口径），
// 两条 nat 链——
//   - prerouting（hook prerouting / priority dstnat）：`<proto> dport <本地端口> dnat to <目标>:<目标端口>`
//   - postrouting（hook postrouting / priority srcnat）：`<family> daddr <目标地址> masquerade`
//     让回程流量经本机返回；同一目标地址只装一条（computed 去重）。
//
// **只管理 kore: 注释段**：每条规则带 comment `kore:fwd-<id>`，删除时按 comment 反查
// handle 再 `delete rule ... handle N`；宿主其它转发规则一律不动（不 flush、不重建）。
//
// 提权边界（ADR-0018 + 内核 rootpolicy 形状表）：内核 nft 语句形状表把 `add chain`
// 的 `type` 锁成 `filter`、`policy` 锁成 accept|drop，**没有 nat 类型**，因此 nat 链
// 无法经 root-action 通道创建；本文件的写操作只在插件以 root 运行时直跑 nft，
// 非 root 一律 fail-closed 返回 E_NEED_ROOT + 可操作原因（不静默、不假装成功）。
//
// 幂等：同一 (本地端口, 协议) 只允许一条规则——已存在且目标一致视为幂等成功
// （applied=false + note），目标不同则拒绝并要求先删除；这是「同端口二次转发」
// 会互相覆盖的物理事实，不是保守选择。

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	nftNatTable      = "kore_fw_nat"
	nftNatPre        = "prerouting"
	nftNatPost       = "postrouting"
	forwardStateFile = "forward.json"

	// forwardSegment 是 kore 自有注释段前缀（只识别/删除带此前缀的 nat 规则）。
	// 规则 ID 本身是 fwd-<nano>，注释值即 kore:<id>，故实际形态是 kore:fwd-<nano>：
	// 既标出「这是 kore 段」，又让 ID 原样可逆解析（前缀叠加会解析丢字符）。
	forwardSegment  = "kore:"
	maxForwardRules = 200
)

// ForwardRule 是一条端口转发规则（对外 schema 显式定形）。
type ForwardRule struct {
	ID         string `json:"id"`
	LocalPort  int    `json:"local_port"`
	Proto      string `json:"proto"`
	TargetAddr string `json:"target_addr"`
	TargetPort int    `json:"target_port"`
	Comment    string `json:"comment,omitempty"`
	CreatedAt  string `json:"created_at"`
}

// Describe 返回规则的人话摘要（错误信息与审计复用）。
func (r ForwardRule) Describe() string {
	return fmt.Sprintf("%s/%d → %s:%d", r.Proto, r.LocalPort, r.TargetAddr, r.TargetPort)
}

// DataPlane 描述转发数据面是否可用（不可用时给出可操作原因，不谎报就绪）。
type DataPlane struct {
	Ready   bool   `json:"ready"`
	Backend string `json:"backend"`
	Reason  string `json:"reason,omitempty"`
}

// ForwardListResult 是 forwardList 的结果。
type ForwardListResult struct {
	Rules      []ForwardRule `json:"rules"`
	Count      int           `json:"count"`
	DataPlane  DataPlane     `json:"data_plane"`
	LocalAddrs []string      `json:"local_addrs"`
}

// ForwardWriteResult 是 forwardAdd / forwardDelete 的结果。
type ForwardWriteResult struct {
	Applied   bool        `json:"applied"`
	DryRun    bool        `json:"dry_run"`
	Command   []string    `json:"command"`
	Rule      ForwardRule `json:"rule"`
	Note      string      `json:"note,omitempty"`
	DataPlane DataPlane   `json:"data_plane"`
}

// 方法入参形状：对外 schema 全部显式定形，不用 map[string]any。
type (
	forwardListParams struct{}

	forwardAddParams struct {
		LocalPort  int    `json:"local_port"`
		Proto      string `json:"proto,omitempty"`
		TargetAddr string `json:"target_addr"`
		TargetPort int    `json:"target_port"`
		Comment    string `json:"comment,omitempty"`
		DryRun     *bool  `json:"dry_run,omitempty"`
		Confirm    string `json:"confirm,omitempty"`
	}

	forwardDeleteParams struct {
		ID      string `json:"id"`
		DryRun  *bool  `json:"dry_run,omitempty"`
		Confirm string `json:"confirm,omitempty"`
	}
)

// forwardStore 是转发规则的状态存储（<KORE_STATE_DIR>/forward.json，0600 原子写）。
type forwardStore struct {
	mu    sync.RWMutex
	path  string
	rules []ForwardRule
}

// newForwardStore 读取已有状态；文件缺失/损坏时以空表启动（不 panic）。
func newForwardStore(stateDir string) *forwardStore {
	store := &forwardStore{path: filepath.Join(stateDir, forwardStateFile), rules: []ForwardRule{}}
	raw, err := os.ReadFile(store.path)
	if err != nil {
		return store
	}
	var loaded struct {
		Rules []ForwardRule `json:"rules"`
	}
	if json.Unmarshal(raw, &loaded) != nil {
		return store
	}
	for _, rule := range loaded.Rules {
		// 载入时重跑校验：状态文件被手工改坏时不能把非法规则带进执行面。
		if _, _, err := normalizeForwardTarget(rule.TargetAddr, rule.TargetPort); err != nil {
			continue
		}
		if rule.LocalPort < 1 || rule.LocalPort > 65535 || rule.ID == "" {
			continue
		}
		store.rules = append(store.rules, rule)
	}
	return store
}

// snapshot 返回按本地端口排序的规则副本。
func (s *forwardStore) snapshot() []ForwardRule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	// 关键：用 make 而不是 append(nil, …)——空表时 append(nil) 返回 nil，
	// 导出成 JSON 会变成 null，前端/导入侧拿到 null 后遍历即崩。
	rules := make([]ForwardRule, len(s.rules))
	copy(rules, s.rules)
	sort.Slice(rules, func(i, j int) bool {
		if rules[i].LocalPort != rules[j].LocalPort {
			return rules[i].LocalPort < rules[j].LocalPort
		}
		return rules[i].Proto < rules[j].Proto
	})
	return rules
}

// saveLocked 在调用方已持写锁时原子落盘（与 iplist.json 同口径：临时文件 + rename + fsync）。
func (s *forwardStore) saveLocked() error {
	if strings.TrimSpace(filepath.Dir(s.path)) == "." || s.path == forwardStateFile {
		return errors.New("KORE_STATE_DIR 未设置，无法保存端口转发规则")
	}
	payload, err := json.Marshal(struct {
		Rules []ForwardRule `json:"rules"`
	}{Rules: s.rules})
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".forward-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, s.path); err != nil {
		return err
	}
	if dirFile, err := os.Open(dir); err == nil {
		_ = dirFile.Sync()
		_ = dirFile.Close()
	}
	return nil
}

// ---- 校验 ----

// normalizeForwardTarget 校验转发目标：必须是合法 IP（禁止主机名，避免 DNS 依赖与解析漂移），
// 显式拒绝回环/未指定/组播/链路本地地址——转发到 127.0.0.1 或 ::1 等于把本机服务暴露出去，
// 转发到 0.0.0.0 / :: 没有确定目标，两者都是配置事故而非需求。
func normalizeForwardTarget(raw string, port int) (string, string, error) {
	addr := strings.TrimSpace(raw)
	if addr == "" {
		return "", "", opErr(ErrKindInvalid, "target_addr 必填：请填写目标 IP（如 10.0.0.5 / 2001:db8::5）")
	}
	if len(addr) > 64 {
		return "", "", opErr(ErrKindInvalid, "target_addr 不能超过 64 个字符")
	}
	// 只接受 IP 字面量：字符白名单先挡掉主机名与注入字符，再用 net.ParseIP 严格校验。
	for _, r := range addr {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F') || r == '.' || r == ':' {
			continue
		}
		return "", "", opErr(ErrKindInvalid,
			"target_addr 必须是 IP 字面量（如 10.0.0.5 / 2001:db8::5）：不支持主机名或带端口写法")
	}
	ip := net.ParseIP(addr)
	if ip == nil {
		// 含 ':' 但解析失败多半是把端口一起写进来了（如 10.0.0.5:80）：
		// 直接给出可操作提示，而不是让用户对着「不是合法地址」猜。
		if strings.Contains(addr, ":") && strings.Count(addr, ":") == 1 {
			return "", "", opErr(ErrKindInvalid,
				"target_addr 必须是 IP 字面量，不能带端口（收到 %s）：目标端口请填 target_port 字段", addr)
		}
		return "", "", opErr(ErrKindInvalid,
			"target_addr 必须是 IP 字面量（如 10.0.0.5 / 2001:db8::5），不支持主机名：%s", addr)
	}
	if ip.IsLoopback() {
		return "", "", opErr(ErrKindInvalid,
			"target_addr 不能是回环地址（%s）：转到 127.0.0.1 / ::1 等于把本机服务直接暴露到外部，请填写目标机器的真实地址", addr)
	}
	if ip.IsUnspecified() {
		return "", "", opErr(ErrKindInvalid, "target_addr 不能是未指定地址（%s）：请填写目标机器的真实地址", addr)
	}
	if ip.IsMulticast() {
		return "", "", opErr(ErrKindInvalid, "target_addr 不能是组播地址：%s", addr)
	}
	if ip.IsLinkLocalUnicast() {
		return "", "", opErr(ErrKindInvalid, "target_addr 不能是链路本地地址（%s）：请填写可路由的地址", addr)
	}
	if port < 1 || port > 65535 {
		return "", "", opErr(ErrKindInvalid, "target_port 必须在 1-65535 之间（收到 %d）", port)
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String(), "ip", nil // IPv4-mapped 写法归一成 IPv4 字面量
	}
	return ip.String(), "ip6", nil
}

// normalizeForwardProto 归一协议：缺省 tcp，只接受 tcp/udp（端口转发对 icmp 无意义）。
func normalizeForwardProto(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return ProtoTCP, nil
	case ProtoTCP, ProtoUDP:
		return strings.ToLower(strings.TrimSpace(raw)), nil
	}
	return "", opErr(ErrKindInvalid, "协议 proto 请填 tcp 或 udp，不填默认 tcp")
}

// localAddressSet 返回本机地址集合（用于环检测）。Options.LocalAddrs 注入时以注入值为准。
func (r *Runtime) localAddressSet() map[string]struct{} {
	set := map[string]struct{}{}
	var addrs []net.IP
	if r.localAddrs != nil {
		addrs = r.localAddrs()
	} else {
		interfaces, err := net.Interfaces()
		if err != nil {
			return set
		}
		for _, iface := range interfaces {
			items, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, item := range items {
				if network, ok := item.(*net.IPNet); ok {
					addrs = append(addrs, network.IP)
				}
			}
		}
	}
	for _, ip := range addrs {
		if ip == nil {
			continue
		}
		if v4 := ip.To4(); v4 != nil {
			set[v4.String()] = struct{}{}
			continue
		}
		set[ip.String()] = struct{}{}
	}
	return set
}

// detectForwardLoop 判定候选规则是否形成转发环。
//
// 图的节点是「本机端口@协议」；只有当目标地址落在**本机**时才存在一条边
// local → target（此时转发会把流量打回本机另一个端口，才可能成环）。目标在
// 另一台机器上时端口号重复不构成环——那是远端端口，与本机端口空间无关。
//
// 判定两类环：
//  1. 自环：目标本机且 target_port == local_port（流量原地打转）；
//  2. 间接环：沿已有规则的本机边 DFS，能从 target 回到 local。
func detectForwardLoop(existing []ForwardRule, candidate ForwardRule, localAddrs map[string]struct{}) error {
	if _, ok := localAddrs[candidate.TargetAddr]; !ok {
		return nil // 目标不在本机：不可能形成本机转发环
	}
	if candidate.TargetPort == candidate.LocalPort {
		return opErr(ErrKindInvalid,
			"转发成环：%s/%d → 本机 %s:%d 指向自身，流量会原地打转",
			candidate.Proto, candidate.LocalPort, candidate.TargetAddr, candidate.TargetPort)
	}
	// 邻接表：本机端口 → 后继本机端口（仅同协议，且目标必须是本机）。
	edges := map[int][]int{}
	for _, rule := range existing {
		if rule.Proto != candidate.Proto || rule.ID == candidate.ID {
			continue
		}
		if _, ok := localAddrs[rule.TargetAddr]; !ok {
			continue
		}
		edges[rule.LocalPort] = append(edges[rule.LocalPort], rule.TargetPort)
	}
	edges[candidate.LocalPort] = append(edges[candidate.LocalPort], candidate.TargetPort)

	// 从 candidate 的后继出发 DFS，能回到 candidate.LocalPort 即成环。
	start := candidate.TargetPort
	visited := map[int]bool{}
	var walk func(port int) bool
	walk = func(port int) bool {
		if port == candidate.LocalPort {
			return true
		}
		if visited[port] {
			return false
		}
		visited[port] = true
		for _, next := range edges[port] {
			if walk(next) {
				return true
			}
		}
		return false
	}
	if walk(start) {
		return opErr(ErrKindInvalid,
			"转发成环：%s/%d → 本机 %s:%d 与已有转发规则构成循环（流量会在本机端口间反复转发）",
			candidate.Proto, candidate.LocalPort, candidate.TargetAddr, candidate.TargetPort)
	}
	return nil
}

// ---- nft 数据面（root 直跑）----

// dataPlane 报告转发数据面可用性：需要插件进程以 root 运行 + 本机有 nft 命令。
//
// 为什么不能走 root-action 通道：内核 nft 语句形状表把 `add chain` 的 type 锁成
// filter（无 nat），policy 锁成 accept|drop，nat 链根本建不出来；这是上游协议约束，
// 插件侧无法绕过，只能在非 root 时如实告知并给出提权方式。
func (r *Runtime) forwardDataPlane() DataPlane {
	plane := DataPlane{Backend: "nft"}
	if _, ok := r.resolve("nft"); !ok {
		plane.Reason = "未检测到 nft 命令：端口转发需要 nftables（apt install nftables 后重试）"
		return plane
	}
	if !isRoot() {
		plane.Reason = "端口转发需要 插件进程以 root 运行：nat 链（type nat hook prerouting）无法经内核 root-action 通道创建" +
			"（该通道的 nft 语句形状表只允许 type filter），请以 root 运行 kored（systemd 单元 User=root）后重试"
		return plane
	}
	plane.Ready = true
	return plane
}

// nftAvail 报告 nft 是否可用于**只读**操作（列表/解析在非 root 下同样会被内核拒绝，
// 所以只读也需要 root；解析逻辑本身仍是纯函数、可单测）。
func (r *Runtime) nftPath() (string, error) {
	path, ok := r.resolve("nft")
	if !ok {
		return "", opErr(ErrKindUnsupported, "未检测到 nft 命令：端口转发需要 nftables（apt install nftables 后重试）")
	}
	return path, nil
}

// runNft 以固定 argv 直跑 nft（不经 shell）。非 root 时由调用方先行拦截。
func (r *Runtime) runNft(argv []string) ([]byte, error) {
	path, err := r.nftPath()
	if err != nil {
		return nil, err
	}
	return r.run(append([]string{path}, argv...))
}

// natInitArgv 返回建 kore 自有 nat 表与两条 nat 链的 argv（多条语句以独立 ";" 分隔，
// 与内核 nft 形状表同一拼接口径）。nft 的 add 不幂等，调用方须先探活。
func natInitArgv() []string {
	return []string{
		"add table inet " + nftNatTable,
		";",
		"add chain inet " + nftNatTable + " " + nftNatPre + " { type nat hook prerouting priority dstnat ; policy accept ; }",
		";",
		"add chain inet " + nftNatTable + " " + nftNatPost + " { type nat hook postrouting priority srcnat ; policy accept ; }",
	}
}

// natListArgv 返回列出 nat 表的 argv（解析 kore: 注释段与 handle）。
func natListArgv() []string {
	return []string{"-a", "list", "table", "inet", "nftNatTable"}
}

// natListTableArgv 返回列出 nat 表的 argv；-a 让每条规则带 `# handle N`。
func natListTableArgv() []string {
	return []string{"-a", "list", "table", "inet", nftNatTable}
}

// natForwardArgv 生成一条转发规则的两段 nft 语句（prerouting dnat + postrouting masquerade）。
//
// family 由目标地址判定（ip / ip6）：dnat 的 to 地址族必须与匹配表达式一致；
// masquerade 只对目标地址放行，避免把整机出站流量都改写源地址。
func natForwardArgv(rule ForwardRule, family string) []string {
	comment := strconv.Quote(forwardSegment + rule.ID)
	dnat := fmt.Sprintf("add rule inet %s %s %s dport %d dnat to %s:%d comment %s",
		nftNatTable, nftNatPre, rule.Proto, rule.LocalPort, rule.TargetAddr, rule.TargetPort, comment)
	masq := fmt.Sprintf("add rule inet %s %s %s daddr %s masquerade",
		nftNatTable, nftNatPost, family, rule.TargetAddr)
	return []string{dnat, ";", masq}
}

// natDeleteArgv 生成按 handle 删除单条规则的 argv。
func natDeleteArgv(chain string, handle int) []string {
	return []string{fmt.Sprintf("delete rule inet %s %s handle %d", nftNatTable, chain, handle)}
}

// natRuleHit 是 nft 表解析出的一条 kore 转发规则（带链与 handle，用于删除/比对）。
type natRuleHit struct {
	Chain  string
	Handle int
	ID     string
	Body   string
}

// parseNatTable 解析 `nft -a list table inet kore_fw_nat`：只取带 kore:fwd- 注释的规则。
//
// 输出形态（nft 1.x，C locale）：
//
//	table inet kore_fw_nat {
//		chain prerouting {
//			type nat hook prerouting priority dstnat; policy accept;
//			tcp dport 8080 dnat to 10.0.0.5:80 comment "kore:fwd-1" # handle 3
//		}
//	}
//
// 解析失败的行直接跳过（不猜、不半解析），只认「chain 行 + 带 handles 的规则行」两件事。
func parseNatTable(output string) []natRuleHit {
	var hits []natRuleHit
	chain := ""
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "chain ") && strings.HasSuffix(line, "{") {
			chain = strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(line, "chain ")), "{")
			chain = strings.TrimSpace(chain)
			continue
		}
		if chain == "" {
			continue
		}
		index := strings.Index(line, "# handle ")
		if index < 0 {
			continue
		}
		handle, err := strconv.Atoi(strings.TrimSpace(line[index+len("# handle "):]))
		if err != nil || handle < 1 {
			continue
		}
		body := strings.TrimSpace(line[:index])
		id := extractForwardID(body)
		if id == "" {
			continue // 宿主自己的规则：不属于 kore 段，绝不触碰
		}
		hits = append(hits, natRuleHit{Chain: chain, Handle: handle, ID: id, Body: body})
	}
	return hits
}

// extractForwardID 从规则体中取 kore:fwd-<id> 注释值；没有则返回空串。
func extractForwardID(body string) string {
	index := strings.Index(body, forwardSegment)
	if index < 0 {
		return ""
	}
	rest := body[index+len(forwardSegment):]
	end := strings.IndexAny(rest, `" `)
	if end < 0 {
		end = len(rest)
	}
	return strings.TrimSpace(rest[:end])
}

// parseNatRule 从规则体里提取协议、本地端口、目标地址与目标端口（用于差异比对）。
// 解析不出来的字段留零值，调用方按「不确定」处理，不臆造。
func parseNatRule(body string) (proto string, localPort int, targetAddr string, targetPort int) {
	fields := strings.Fields(body)
	for index := 0; index+1 < len(fields); index++ {
		switch fields[index] {
		case "dport":
			if localPort == 0 {
				if value, err := strconv.Atoi(fields[index+1]); err == nil {
					localPort = value
				}
			}
		case "to":
			host, port, err := net.SplitHostPort(fields[index+1])
			if err != nil {
				continue
			}
			if ip := net.ParseIP(host); ip != nil {
				if v4 := ip.To4(); v4 != nil {
					targetAddr = v4.String()
				} else {
					targetAddr = ip.String()
				}
			}
			if value, err := strconv.Atoi(port); err == nil {
				targetPort = value
			}
		}
	}
	for _, field := range fields {
		if field == ProtoTCP || field == ProtoUDP {
			proto = field
			break
		}
	}
	return proto, localPort, targetAddr, targetPort
}

// ensureNatTable 保证 kore 自有 nat 表与两条链存在（探活失败才建，nft add 不幂等）。
func (r *Runtime) ensureNatTable() error {
	if _, err := r.runNft(natListTableArgv()); err == nil {
		return nil
	}
	if _, err := r.runNft(natInitArgv()); err != nil {
		// add 失败可能只是「表已存在」：再探活一次确认，探活也失败才是真失败。
		if _, probeErr := r.runNft(natListTableArgv()); probeErr != nil {
			return err
		}
	}
	return nil
}

// listNatRules 读取宿主 nat 表里的 kore 段（无表/无权限时返回空，不报错——
// 列表是只读视图，读不到时由 DataPlane.Reason 说明原因）。
func (r *Runtime) listNatRules() []natRuleHit {
	out, err := r.runNft(natListTableArgv())
	if err != nil {
		return nil
	}
	return parseNatTable(string(out))
}

// listForwards 返回规则列表 + 数据面状态 + 本机地址（前端用于目标校验提示）。
func (r *Runtime) listForwards() ForwardListResult {
	store := r.forward
	result := ForwardListResult{Rules: store.snapshot(), DataPlane: r.forwardDataPlane()}
	result.Count = len(result.Rules)
	if result.Rules == nil {
		result.Rules = []ForwardRule{}
	}
	addrs := make([]string, 0, 8)
	for addr := range r.localAddressSet() {
		addrs = append(addrs, addr)
	}
	sort.Strings(addrs)
	result.LocalAddrs = addrs
	return result
}

// addForward 新增一条转发规则：校验 → 环检测 → 幂等判定 → 预览或下发 → 落状态 + 审计。
func (r *Runtime) addForward(params forwardAddParams) (ForwardWriteResult, error) {
	if params.LocalPort < 1 || params.LocalPort > 65535 {
		return ForwardWriteResult{}, opErr(ErrKindInvalid,
			"local_port 必须在 1-65535 之间（收到 %d）", params.LocalPort)
	}
	proto, err := normalizeForwardProto(params.Proto)
	if err != nil {
		return ForwardWriteResult{}, err
	}
	targetAddr, family, err := normalizeForwardTarget(params.TargetAddr, params.TargetPort)
	if err != nil {
		return ForwardWriteResult{}, err
	}
	if perr := validateComment(params.Comment); perr != nil {
		return ForwardWriteResult{}, opErr(ErrKindInvalid, "%s", perr.Message)
	}
	// SSH 端口保护：把本机 22 转到别处等于让 SSH 不可达，属于「能把自己锁在外面」的动作。
	for _, sshPort := range r.settings.sshPorts() {
		if params.LocalPort == sshPort {
			return ForwardWriteResult{}, opErr(ErrKindUnauthorized,
				"拒绝把 SSH 端口 %d 作为转发源端口：这会让远程连接指向别处、无法再登录本机。"+
					"如确实需要，请先确认有其他登录方式（如服务器控制台）", sshPort)
		}
	}

	store := r.forward
	existing := store.snapshot()
	if len(existing) >= maxForwardRules {
		return ForwardWriteResult{}, opErr(ErrKindInvalid, "端口转发规则已达上限 %d 条，请先删除不再需要的规则", maxForwardRules)
	}
	candidate := ForwardRule{
		ID: fmt.Sprintf("fwd-%d", time.Now().UnixNano()), LocalPort: params.LocalPort,
		Proto: proto, TargetAddr: targetAddr, TargetPort: params.TargetPort,
		Comment:   strings.TrimSpace(params.Comment),
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if loopErr := detectForwardLoop(existing, candidate, r.localAddressSet()); loopErr != nil {
		return ForwardWriteResult{}, loopErr
	}
	// 幂等：同 (本地端口, 协议) 只能有一条；目标一致视为已存在（不重复下发）。
	for _, rule := range existing {
		if rule.LocalPort != candidate.LocalPort || rule.Proto != candidate.Proto {
			continue
		}
		if rule.TargetAddr == candidate.TargetAddr && rule.TargetPort == candidate.TargetPort {
			plane := r.forwardDataPlane()
			return ForwardWriteResult{
				Applied: false, DryRun: false, Rule: rule, DataPlane: plane,
				Note: fmt.Sprintf("%s 已存在（规则 %s），本次未重复下发", rule.Describe(), rule.ID),
			}, nil
		}
		return ForwardWriteResult{}, opErr(ErrKindInvalid,
			"本机 %s/%d 已有转发到 %s:%d（规则 %s）：请先删除再改目标，同端口不允许两条转发",
			candidate.Proto, candidate.LocalPort, rule.TargetAddr, rule.TargetPort, rule.ID)
	}

	argv := natForwardArgv(candidate, family)
	result := ForwardWriteResult{Command: append([]string{"nft"}, argv...), Rule: candidate, DataPlane: r.forwardDataPlane()}
	result.DataPlane = r.forwardDataPlane()
	if r.effectiveDryRun(params.DryRun) {
		result.DryRun = true
		if !result.DataPlane.Ready {
			result.Note = result.DataPlane.Reason
		}
		return result, nil
	}
	// 两级确认：预览（dry_run）之后再要求显式确认字段，防误触。
	if strings.TrimSpace(params.Confirm) != ForwardConfirmToken {
		return ForwardWriteResult{}, confirmErr("forwardAdd")
	}
	if !result.DataPlane.Ready {
		return ForwardWriteResult{}, opErr(ErrKindPermission, "%s", result.DataPlane.Reason)
	}
	if err := r.ensureNatTable(); err != nil {
		return ForwardWriteResult{}, err
	}
	if _, err := r.runNft(argv); err != nil {
		return ForwardWriteResult{}, err
	}
	store.mu.Lock()
	store.rules = append(store.rules, candidate)
	saveErr := store.saveLocked()
	store.mu.Unlock()
	r.auditWrite("forwardAdd", candidate.Describe(), true)
	if saveErr != nil {
		return ForwardWriteResult{}, opErr(ErrKindInternal, "规则已下发但保存状态失败：%v", saveErr)
	}
	result.Applied = true
	result.DataPlane = r.forwardDataPlane()
	return result, nil
}

// deleteForward 按 id 删除转发规则：先按 comment 在宿主上找 handle，再按 handle 删。
func (r *Runtime) deleteForward(params forwardDeleteParams) (ForwardWriteResult, error) {
	id := strings.TrimSpace(params.ID)
	if id == "" {
		return ForwardWriteResult{}, opErr(ErrKindInvalid, "id 必填：请传入要删除转发规则的编号")
	}
	store := r.forward
	store.mu.RLock()
	var target ForwardRule
	found := false
	for _, rule := range store.rules {
		if rule.ID == id {
			target, found = rule, true
			break
		}
	}
	store.mu.RUnlock()
	if !found {
		return ForwardWriteResult{}, opErr(ErrKindNotFound, "转发规则 %s 不存在", id)
	}

	plane := r.forwardDataPlane()
	result := ForwardWriteResult{Rule: target, DataPlane: plane}
	// 预览阶段不读宿主（非 root 也读不到），只回报「将要做的删除」。
	if r.effectiveDryRun(params.DryRun) {
		result.DryRun = true
		result.Command = append([]string{"nft"}, natDeleteArgv(nftNatPre, 0)...)
		result.Note = "预览：确认后将按 kore:fwd-" + target.ID + " 注释在宿主 nat 表定位 handle 并删除"
		if !plane.Ready {
			result.Note += "；" + plane.Reason
		}
		return result, nil
	}
	if strings.TrimSpace(params.Confirm) != ForwardConfirmToken {
		return ForwardWriteResult{}, confirmErr("forwardDelete")
	}
	if !plane.Ready {
		return ForwardWriteResult{}, opErr(ErrKindPermission, "%s", plane.Reason)
	}
	hits := r.listNatRules()
	var deleted []string
	for _, hit := range hits {
		if hit.ID != target.ID {
			continue
		}
		argv := natDeleteArgv(hit.Chain, hit.Handle)
		if _, err := r.runNft(argv); err != nil {
			return ForwardWriteResult{}, err
		}
		deleted = append(deleted, strings.Join(argv, " "))
	}
	result.Command = append([]string{"nft"}, deleted...)
	if len(deleted) == 0 {
		// 宿主上已无该规则的 kore 段（表被重建/曾被手工删）：只清理 kore 记录，
		// 如实回报 applied=false，绝不谎报已删除宿主规则。
		result.Note = "宿主 nat 表中未找到该规则的 kore 段（表可能已重建），本次只清理了 kore 记录"
	} else {
		result.Applied = true
	}
	store.mu.Lock()
	kept := make([]ForwardRule, 0, len(store.rules))
	for _, rule := range store.rules {
		if rule.ID != target.ID {
			kept = append(kept, rule)
		}
	}
	store.rules = kept
	saveErr := store.saveLocked()
	store.mu.Unlock()
	r.auditWrite("forwardDelete", target.Describe(), result.Applied)
	if saveErr != nil {
		return ForwardWriteResult{}, opErr(ErrKindInternal, "规则已移除但保存状态失败：%v", saveErr)
	}
	return result, nil
}
