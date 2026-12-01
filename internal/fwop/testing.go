package fwop

// 本文件实现规则测试（ruleTest）：给定源 IP + 目标端口，模拟判定会命中哪条规则、
// 最终放行还是拒绝，返回完整命中链。
//
// **不触碰真实防火墙**：不执行任何 nft/ufw/iptables 命令，只读取（rules / ipList
// 已有的只读视图）并在内存里按真实数据面顺序推演：
//
//  1. kore 自有 nft 表 kore_fw 的 input chain 优先级 -10，先于宿主 filter/ufw 生效：
//     命中 allow 集合 → 直接 accept（白名单短路）；命中 deny 集合 → 直接 drop；
//  2. 宿主端口规则按**首条匹配即终止**（ufw / iptables 同一语义）逐条判定；
//  3. 没有任何规则命中 → 落到默认入站策略（default_in）。
//
// 判定口径只做「能证明的匹配」：协议、端口（单端口/区间/逗号列表）、来源 CIDR 与
// 地址族。任何不确定的字段（解析不出的来源、未知协议）按**不匹配**处理并在 notes
// 里写明原因——不猜、不把「拿不准」当成放行。

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// RuleTestParams 是 ruleTest 的入参（显式定形）。
type RuleTestParams struct {
	SourceIP   string `json:"source_ip"`
	TargetPort int    `json:"target_port"`
	Proto      string `json:"proto,omitempty"`
	Backend    string `json:"backend,omitempty"`
}

// RuleTestStep 是命中链上的一步判定。
type RuleTestStep struct {
	Stage   string `json:"stage"`
	Index   int    `json:"index"`
	Rule    string `json:"rule"`
	Action  string `json:"action"`
	Matched bool   `json:"matched"`
	Reason  string `json:"reason"`
}

// RuleTestResult 是 ruleTest 的结果。
type RuleTestResult struct {
	Decision    string         `json:"decision"`
	Stage       string         `json:"stage"`
	MatchedRule string         `json:"matched_rule,omitempty"`
	MatchedAt   int            `json:"matched_at,omitempty"`
	DefaultIn   string         `json:"default_in,omitempty"`
	Chain       []RuleTestStep `json:"chain"`
	Evaluated   int            `json:"evaluated"`
	Backend     string         `json:"backend"`
	Notes       []string       `json:"notes"`
	// Simulated 恒为 true：本方法只推演，不写任何真实防火墙状态。
	Simulated bool `json:"simulated"`
}

// testRule 推演一次「源 IP → 目标端口」的判定。
func (r *Runtime) testRule(params RuleTestParams) (RuleTestResult, error) {
	sourceIP := strings.TrimSpace(params.SourceIP)
	parsed := net.ParseIP(sourceIP)
	if parsed == nil {
		return RuleTestResult{}, opErr(ErrKindInvalid,
			"source_ip 必须是合法 IP（如 203.0.113.7 / 2001:db8::1）：不支持主机名或网段")
	}
	if params.TargetPort < 1 || params.TargetPort > 65535 {
		return RuleTestResult{}, opErr(ErrKindInvalid,
			"target_port 必须在 1-65535 之间（收到 %d）", params.TargetPort)
	}
	proto, perr := normalizeProto(params.Proto)
	if perr != nil {
		return RuleTestResult{}, opErr(ErrKindInvalid, "%s", perr.Message)
	}
	source := parsed
	if v4 := source.To4(); v4 != nil {
		source = v4
	}
	result := RuleTestResult{Backend: params.Backend, Simulated: true, Chain: []RuleTestStep{}, Notes: []string{}}
	if result.Backend == "" {
		result.Backend = r.detect()
	}

	// 1) kore 白/黑名单（nft kore_fw，priority -10，先于宿主规则）。
	koreStage := r.evaluateIPList(source, &result)
	if koreStage != "" {
		result.Decision, result.Stage = koreStage, "kore_iplist"
		return result, nil
	}

	// 2) 宿主端口规则：首条匹配即终止。
	rules := r.snapshotRules(params.Backend)
	hostRules := rules.rules
	if rules.err != nil {
		result.Notes = append(result.Notes,
			"读取宿主规则失败，仅完成 kore 名单判定："+rules.err.Error())
		result.Decision, result.Stage = "unknown", "incomplete"
		return result, nil
	}
	result.DefaultIn = rules.defaultIn
	for _, rule := range hostRules {
		step := RuleTestStep{Stage: "host_rule", Index: rule.Index, Rule: rule.Describe(), Action: rule.Action}
		matched, reason := ruleMatches(rule, source, params.TargetPort, proto, r.settings.sshPorts())
		step.Matched, step.Reason = matched, reason
		result.Chain = append(result.Chain, step)
		result.Evaluated++
		if matched {
			result.Decision, result.Stage = rule.Action, "host_rule"
			result.MatchedRule, result.MatchedAt = rule.Describe(), rule.Index
			return result, nil
		}
	}

	// 3) 默认策略兜底。
	result.Stage = "default_policy"
	switch rules.defaultIn {
	case ActionAllow, "accept":
		result.Decision = ActionAllow
		result.Notes = append(result.Notes, "没有规则命中，落到默认入站策略 accept：放行")
	case ActionDeny, "drop":
		result.Decision = ActionDeny
		result.Notes = append(result.Notes, "没有规则命中，落到默认入站策略 deny：拒绝")
	case ActionReject:
		result.Decision = ActionReject
		result.Notes = append(result.Notes, "没有规则命中，落到默认入站策略 reject：拒绝并回 icmp 不可达")
	default:
		result.Decision = "unknown"
		result.Notes = append(result.Notes, "没有规则命中，且默认入站策略不可读（非 root 或后端不提供）：无法判定")
	}
	return result, nil
}

// rulesSnapshot 是规则读取的容错封装：失败时把原因回给调用方，而不是让 ruleTest
// 整体失败（规则测试是诊断工具，读不到宿主规则时仍应给出「已判定到哪一步」）。
type rulesSnapshot struct {
	rules     []Rule
	defaultIn string
	err       error
}

// snapshotRules 读取规则与默认策略的容错封装（供 ruleTest 使用）。
func (r *Runtime) snapshotRules(backend string) rulesSnapshot {
	value, err := r.rulesWithDefault(backend)
	if err != nil {
		return rulesSnapshot{err: err}
	}
	return rulesSnapshot{rules: value.Rules, defaultIn: value.defaultIn}
}

// rulesWithDefault 读取规则与默认入站策略（ufw 走 status verbose 取 default，
// iptables 走 -S 取 -P INPUT）。
func (r *Runtime) rulesWithDefault(requested string) (struct {
	Rules     []Rule
	defaultIn string
}, error) {
	var out struct {
		Rules     []Rule
		defaultIn string
	}
	selected, err := r.selectBackend(requested)
	if err != nil {
		return out, err
	}
	switch selected {
	case BackendUFW:
		path, ok := r.resolve(BackendUFW)
		if !ok {
			return out, opErr(ErrKindUnsupported, "未检测到 ufw")
		}
		verbose, err := r.run([]string{path, "status", "verbose"})
		if err != nil {
			return out, err
		}
		out.defaultIn = parseUfwStatusVerbose(string(verbose)).defaultIn
		numbered, err := r.numberedRules()
		if err != nil {
			return out, err
		}
		out.Rules = numbered.rules
		return out, nil
	case BackendIptables:
		path, _ := r.resolve(BackendIptables)
		raw, err := r.run([]string{path, "-S"})
		if err != nil {
			return out, err
		}
		parsed := parseIptablesS(string(raw))
		out.defaultIn = parsed.defaultIn
		out.Rules = parsed.rules
		return out, nil
	}
	return out, opErr(ErrKindUnsupported, "不支持的后端: %s", selected)
}

// evaluateIPList 判定 kore 白/黑名单是否短路；命中返回决定，否则返回空串。
func (r *Runtime) evaluateIPList(source net.IP, result *RuleTestResult) string {
	store := r.iplist
	if store == nil {
		result.Notes = append(result.Notes, "kore 名单状态未装配，跳过名单判定")
		return ""
	}
	snapshot := store.snapshot()
	family := "ipv4"
	if source.To4() == nil {
		family = "ipv6"
	}
	type candidate struct {
		mode IPMode
		rule IPRule
	}
	var allowHit, denyHit *candidate
	for index := range snapshot.Rules {
		rule := snapshot.Rules[index]
		if rule.Expired {
			continue
		}
		covers, reason := cidrCovers(rule.IP, source)
		step := RuleTestStep{Stage: "kore_iplist", Index: index + 1,
			Rule: rule.Mode.String() + " " + rule.IP, Action: string(rule.Mode)}
		step.Matched = covers
		if covers {
			step.Reason = reason
			hit := candidate{mode: rule.Mode, rule: rule}
			switch rule.Mode {
			case IPModeAllow:
				if allowHit == nil {
					allowHit = &hit
				}
			case IPModeDeny, IPModeBan:
				if denyHit == nil {
					denyHit = &hit
				}
			}
		} else {
			step.Reason = reason
		}
		result.Chain = append(result.Chain, step)
		result.Evaluated++
	}
	// nft 链规则顺序：白名单 accept 在前，黑名单 drop 在后 → 白名单优先。
	if allowHit != nil {
		result.MatchedRule = "kore " + allowHit.rule.IP
		result.MatchedAt = 0
		result.Notes = append(result.Notes, "命中 kore "+family+" 白名单集合，白名单优先于黑名单与端口规则：直接放行")
		return ActionAllow
	}
	if denyHit != nil {
		result.MatchedRule = "kore " + denyHit.rule.IP
		result.Notes = append(result.Notes, "命中 kore "+family+" 黑名单/封禁集合：直接丢弃（先于宿主端口规则）")
		return ActionDeny
	}
	return ""
}

// cidrCovers 判定规则来源是否覆盖给定 IP：支持单地址、CIDR 与空串（any）。
// 地址族不同一律不匹配（nft 的 ip saddr 与 ip6 saddr 互不命中）。
func cidrCovers(ruleIP string, source net.IP) (bool, string) {
	text := strings.TrimSpace(ruleIP)
	if text == "" || strings.EqualFold(text, "any") || text == "0.0.0.0/0" || text == "::/0" {
		return true, "来源为任意地址，覆盖本 IP"
	}
	if strings.Contains(text, "/") {
		_, network, err := net.ParseCIDR(text)
		if err != nil {
			return false, "规则来源不是合法 CIDR，无法判定（按不匹配处理）"
		}
		if network.Contains(source) {
			return true, "源 IP 落在 " + text + " 内"
		}
		return false, "源 IP 不在 " + text + " 内"
	}
	ip := net.ParseIP(text)
	if ip == nil {
		return false, "规则来源无法解析（按不匹配处理）"
	}
	if ip.To4() != nil && source.To4() == nil {
		return false, "规则是 IPv4，源 IP 是 IPv6：地址族不匹配"
	}
	if ip.To4() == nil && source.To4() != nil {
		return false, "规则是 IPv6，源 IP 是 IPv4：地址族不匹配"
	}
	if ip.Equal(source) {
		return true, "源 IP 与规则地址一致"
	}
	return false, "源 IP 与规则地址不一致"
}

// ruleMatches 判定一条宿主规则是否命中「源 IP + 目标端口 + 协议」。
func ruleMatches(rule Rule, source net.IP, port int, proto string, sshPorts []int) (bool, string) {
	if rule.Direction == DirectionOut {
		return false, "出站规则不参与入站判定"
	}
	if !rule.Port.Covers(port) {
		return false, fmt.Sprintf("端口 %s 不覆盖 %d", showPort(rule.Port), port)
	}
	ruleProto := strings.ToLower(strings.TrimSpace(rule.Proto))
	if ruleProto != "" && ruleProto != ProtoAny && ruleProto != proto {
		return false, "协议 " + ruleProto + " 与查询 " + proto + " 不一致"
	}
	switch rule.Action {
	case ActionAllow, ActionDeny, ActionReject:
	default:
		// LIMIT 等非终止动作不构成「首条匹配即终止」，按不匹配处理并说明。
		return false, "动作 " + rule.Action + " 不是终止动作（allow/deny/reject），不构成判定终点"
	}
	covered, reason := cidrCovers(rule.From, source)
	if !covered {
		return false, reason
	}
	return true, "首条命中：" + reason + "，端口 " + showPort(rule.Port) + " 覆盖 " + strconv.Itoa(port)
}

// showPort 把端口值渲染成可读文本（空值表示 any）。
func showPort(port PortValue) string {
	if strings.TrimSpace(string(port)) == "" {
		return "any"
	}
	return string(port)
}

// String 把 IPMode 渲染为中文标签（ruleTest 命中链展示复用）。
func (m IPMode) String() string {
	switch m {
	case IPModeAllow:
		return "白名单"
	case IPModeDeny:
		return "黑名单"
	case IPModeBan:
		return "临时封禁"
	}
	return string(m)
}
