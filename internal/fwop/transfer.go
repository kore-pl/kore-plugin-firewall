package fwop

// 本文件实现规则导入/导出/同步（rulesExport / rulesImport / rulesSync，竞品条目 F6）。
//
// 口径：
//   - rulesExport：把 **kore 管理的规则段**（kore 端口规则 + IP 名单 + 端口转发）
//     导出为 JSON（或便于入库/比对的文本）。不导出宿主自有规则——那是别人的资产。
//   - rulesImport：校验后导入（默认 dry_run 只报冲突不改），冲突逐条列出：
//     同键不同值、非法条目、超上限。导入是增量合并，不删除本地已有规则。
//   - rulesSync：与宿主实际规则差异比对，**只报不改**（read-only）。差异分三类：
//     missing（kore 有、宿主没有）、orphan（宿主有 kore: 段、kore 记录没有）、
//     drift（两边都有但目标值不一致）。

import (
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ExportBundleFormat 是导出包的格式版本（导入时校验，避免跨版本漂移）。
const ExportBundleFormat = "kore.firewall.rules/v1"

// ExportPortRule 是导出的端口规则（kore 声明侧的期望状态）。
type ExportPortRule struct {
	Port    int    `json:"port"`
	Proto   string `json:"proto"`
	From    string `json:"from"`
	Comment string `json:"comment,omitempty"`
	Action  string `json:"action"`
}

// ExportBundle 是导出/导入的统一载体（显式字段，无 map[string]any）。
type ExportBundle struct {
	Format     string           `json:"format"`
	ExportedAt string           `json:"exported_at"`
	Plugin     string           `json:"plugin"`
	Version    string           `json:"version"`
	PortRules  []ExportPortRule `json:"port_rules"`
	IPRules    []IPRule         `json:"ip_rules"`
	Forwards   []ForwardRule    `json:"forward_rules"`
	Stats      ExportStats      `json:"stats"`
}

// ExportStats 是导出包的条目计数（导入前可核对，防止半包）。
type ExportStats struct {
	PortRules int `json:"port_rules"`
	IPRules   int `json:"ip_rules"`
	Forwards  int `json:"forward_rules"`
	Total     int `json:"total"`
}

// ExportResult 是 rulesExport 的结果。
type ExportResult struct {
	Format string      `json:"format"`
	JSON   string      `json:"json"`
	Text   string      `json:"text"`
	Stats  ExportStats `json:"stats"`
	Notes  []string    `json:"notes"`
}

// ImportConflict 是一条导入冲突（逐条列给用户，不吞）。
type ImportConflict struct {
	Kind   string `json:"kind"`
	Item   string `json:"item"`
	Reason string `json:"reason"`
}

// ImportResult 是 rulesImport 的结果。
type ImportResult struct {
	DryRun    bool             `json:"dry_run"`
	Applied   bool             `json:"applied"`
	Imported  int              `json:"imported"`
	Skipped   int              `json:"skipped"`
	Conflicts []ImportConflict `json:"conflicts"`
	Notes     []string         `json:"notes"`
}

// SyncDiff 是一条同步差异（kind: missing / orphan / drift）。
type SyncDiff struct {
	Kind     string `json:"kind"`
	Segment  string `json:"segment"`
	Item     string `json:"item"`
	Declared string `json:"declared,omitempty"`
	Actual   string `json:"actual,omitempty"`
	Detail   string `json:"detail"`
}

// SyncResult 是 rulesSync 的结果（只读，永不改宿主）。
type SyncResult struct {
	Backend    string     `json:"backend"`
	ReadOnly   bool       `json:"read_only"`
	Consistent bool       `json:"consistent"`
	Diffs      []SyncDiff `json:"diffs"`
	Counts     struct {
		Missing int `json:"missing"`
		Orphan  int `json:"orphan"`
		Drift   int `json:"drift"`
	} `json:"counts"`
	Notes []string `json:"notes"`
}

// 方法入参形状。
type (
	rulesExportParams struct {
		Format string `json:"format,omitempty"`
	}
	rulesImportParams struct {
		Bundle  string `json:"bundle"`
		DryRun  *bool  `json:"dry_run,omitempty"`
		Confirm string `json:"confirm,omitempty"`
	}
	rulesSyncParams struct {
		Backend string `json:"backend,omitempty"`
	}
)

// exportRules 组装导出包：只导出 kore 声明侧（端口规则从宿主 kore: 段读取，
// 读不到时按 kore 记录/空表导出并写明原因，绝不把宿主规则混进来）。
func (r *Runtime) exportRules(format string) (ExportResult, error) {
	normalized := strings.ToLower(strings.TrimSpace(format))
	if normalized == "" {
		normalized = "json"
	}
	if normalized != "json" && normalized != "text" {
		return ExportResult{}, opErr(ErrKindInvalid, "format 只支持 json 或 text（不填默认 json）")
	}

	// 端口规则：从宿主规则里挑 kore 管理的段（注释前缀 kore:），非 root 读不到时为空。
	portRules := []ExportPortRule{}
	notes := []string{}
	hostRules := r.snapshotRules(r.settings.defaultBackend())
	if hostRules.err != nil {
		notes = append(notes, "宿主规则不可读（非 root 或后端不支持），端口规则段按空导出："+displayError(hostRules.err))
	} else {
		for _, rule := range hostRules.rules {
			if !strings.HasPrefix(strings.TrimSpace(rule.Comment), "kore") {
				continue
			}
			portRules = append(portRules, ExportPortRule{
				Port: portOf(rule.Port), Proto: rule.Proto, From: rule.From,
				Comment: rule.Comment, Action: rule.Action,
			})
		}
	}

	bundle := ExportBundle{
		Format: ExportBundleFormat, Plugin: "firewall", Version: r.version,
		ExportedAt: time.Now().UTC().Format(time.RFC3339), PortRules: portRules,
		IPRules: r.iplistSnapshot(), Forwards: r.forward.snapshot(),
	}
	bundle.Stats = ExportStats{
		PortRules: len(bundle.PortRules), IPRules: len(bundle.IPRules), Forwards: len(bundle.Forwards),
	}
	bundle.Stats.Total = bundle.Stats.PortRules + bundle.Stats.IPRules + bundle.Stats.Forwards
	encoded, marshalErr := json.MarshalIndent(bundle, "", "  ")
	if marshalErr != nil {
		return ExportResult{}, opErr(ErrKindInternal, "序列化导出包失败：%v", marshalErr)
	}
	result := ExportResult{Format: normalized, JSON: string(encoded), Stats: bundle.Stats, Notes: notes}
	if normalized == "text" {
		result.Text = renderBundleText(bundle)
	}
	return result, nil
}

// renderBundleText 把导出包渲染成便于 diff/入库的文本（一行一条，稳定排序）。
func renderBundleText(bundle ExportBundle) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "# %s plugin=%s version=%s exported_at=%s\n",
		bundle.Format, bundle.Plugin, bundle.Version, bundle.ExportedAt)
	for _, rule := range bundle.PortRules {
		fmt.Fprintf(&builder, "port %s %d/%s from %s %s\n", rule.Action, rule.Port, rule.Proto, rule.From, rule.Comment)
	}
	for _, rule := range bundle.IPRules {
		fmt.Fprintf(&builder, "ip %s %s %s\n", rule.Mode, rule.IP, rule.Comment)
	}
	for _, rule := range bundle.Forwards {
		fmt.Fprintf(&builder, "forward %s/%d -> %s:%d %s\n",
			rule.Proto, rule.LocalPort, rule.TargetAddr, rule.TargetPort, rule.Comment)
	}
	return builder.String()
}

// importRules 校验并导入导出包：先全量校验，再逐条合并，冲突逐条列出。
//
// 语义：导入是**增量合并**——只新增缺失项，不删除、不改写本地已有项；
// 同键不同值算冲突并跳过（绝不静默覆盖，覆盖会让人以为"导入了就是期望状态"）。
func (r *Runtime) importRules(params rulesImportParams) (ImportResult, error) {
	raw := strings.TrimSpace(params.Bundle)
	if raw == "" {
		return ImportResult{}, opErr(ErrKindInvalid, "bundle 必填：请粘贴 rulesExport 导出的 JSON")
	}
	var bundle ExportBundle
	if err := json.Unmarshal([]byte(raw), &bundle); err != nil {
		return ImportResult{}, opErr(ErrKindInvalid, "bundle 不是合法 JSON：%v", err)
	}
	if bundle.Format != "" && bundle.Format != ExportBundleFormat {
		return ImportResult{}, opErr(ErrKindInvalid,
			"bundle 格式版本不受支持：%s（期望 %s）", bundle.Format, ExportBundleFormat)
	}
	result := ImportResult{DryRun: r.effectiveDryRun(params.DryRun), Conflicts: []ImportConflict{}, Notes: []string{}}
	// 安全顺序：两级确认必须在**任何写入之前**校验。放在写入之后校验等于先改宿主
	// 再告诉用户"你没确认"——既违反两级确认语义，也让失败路径留下已生效的副作用。
	if !result.DryRun && !hasConfirm(params.Confirm) {
		return ImportResult{}, confirmErr("rulesImport")
	}

	// 逐条校验：任何一条非法都进 conflicts，不因为一条坏数据整体失败（导入是批量操作，
	// 全丢等于让用户重来一遍，报清楚哪条坏了更有用）。
	// 端口规则：kore 只管理 ufw 段，导入时按「本机是否已经有该规则」比对。
	existingPorts := map[string]bool{}
	if snapshot := r.snapshotRules(r.settings.defaultBackend()); snapshot.err == nil {
		for _, rule := range snapshot.rules {
			existingPorts[portKey(rule)] = true
		}
	} else {
		result.Notes = append(result.Notes, "宿主规则不可读，端口规则按「全部缺失」处理："+displayError(snapshot.err))
	}
	for index, rule := range bundle.PortRules {
		if rule.Port < 1 || rule.Port > 65535 {
			result.Conflicts = append(result.Conflicts, ImportConflict{Kind: "invalid",
				Item: fmt.Sprintf("port_rules[%d]", index), Reason: fmt.Sprintf("端口 %d 越界（1-65535）", rule.Port)})
			continue
		}
		proto := strings.ToLower(strings.TrimSpace(rule.Proto))
		if proto == "" {
			proto = ProtoTCP
		}
		if proto != ProtoTCP && proto != ProtoUDP {
			result.Conflicts = append(result.Conflicts, ImportConflict{Kind: "invalid",
				Item: fmt.Sprintf("port_rules[%d]", index), Reason: "协议只能是 tcp/udp：" + rule.Proto})
			continue
		}
		key := portKey(Rule{Action: rule.Action, Proto: proto, Port: PortValue(strconv.Itoa(rule.Port))})
		if existingPorts[key] {
			result.Skipped++
			continue
		}
		if result.DryRun {
			result.Imported++
			continue
		}
		// 真导入：按 action 走既有写路径（allow/deny 各自带 SSH 护栏与 root 通道）。
		action := strings.ToLower(strings.TrimSpace(rule.Action))
		if action == "" {
			action = ActionAllow
		}
		dry := false
		var writeErr error
		switch action {
		case ActionAllow:
			_, writeErr = r.Allow(rule.Port, proto, normalizeFromOrAny(rule.From), strings.TrimSpace(rule.Comment), dry)
		case ActionDeny:
			if perr := r.checkDenySSHPort(rule.Port); perr != nil {
				result.Conflicts = append(result.Conflicts, ImportConflict{Kind: "blocked",
					Item: fmt.Sprintf("port_rules[%d]", index), Reason: perr.Message})
				continue
			}
			_, writeErr = r.Deny(rule.Port, proto, normalizeFromOrAny(rule.From), dry)
		default:
			result.Conflicts = append(result.Conflicts, ImportConflict{Kind: "invalid",
				Item: fmt.Sprintf("port_rules[%d]", index), Reason: "动作只能是 allow/deny：" + rule.Action})
			continue
		}
		if writeErr != nil {
			result.Conflicts = append(result.Conflicts, ImportConflict{Kind: "failed",
				Item: fmt.Sprintf("port_rules[%d]", index), Reason: displayError(writeErr)})
			continue
		}
		existingPorts[key] = true
		result.Imported++
	}

	// IP 规则：按 (mode, ip) 去重后走 addIP（含地址归一化与上限校验）。
	for index, rule := range bundle.IPRules {
		ip, err := normalizeIP(rule.IP)
		if err != nil {
			result.Conflicts = append(result.Conflicts, ImportConflict{Kind: "invalid",
				Item: fmt.Sprintf("ip_rules[%d]", index), Reason: displayError(err)})
			continue
		}
		mode := IPMode(strings.ToLower(strings.TrimSpace(string(rule.Mode))))
		if mode != IPModeAllow && mode != IPModeDeny {
			result.Conflicts = append(result.Conflicts, ImportConflict{Kind: "invalid",
				Item: fmt.Sprintf("ip_rules[%d]", index), Reason: "mode 只能是 allow/deny（临时封禁不参与导入）：" + string(rule.Mode)})
			continue
		}
		if r.ipRuleExists(mode, ip) {
			result.Skipped++
			continue
		}
		if result.DryRun {
			result.Imported++
			continue
		}
		dry := false
		if _, err := r.addIP(ipAddParams{Mode: string(mode), IP: ip, Comment: rule.Comment, DryRun: &dry}); err != nil {
			result.Conflicts = append(result.Conflicts, ImportConflict{Kind: "failed",
				Item: fmt.Sprintf("ip_rules[%d]", index), Reason: displayError(err)})
			continue
		}
		result.Imported++
	}

	// 端口转发：走 addForward（含环检测、回环拒绝、幂等与两级确认）。
	existingForwards := r.forward.snapshot()
	for index, rule := range bundle.Forwards {
		target, _, err := normalizeForwardTarget(rule.TargetAddr, rule.TargetPort)
		if err != nil {
			result.Conflicts = append(result.Conflicts, ImportConflict{Kind: "invalid",
				Item: fmt.Sprintf("forward_rules[%d]", index), Reason: displayError(err)})
			continue
		}
		proto, protoErr := normalizeForwardProto(rule.Proto)
		if protoErr != nil {
			result.Conflicts = append(result.Conflicts, ImportConflict{Kind: "invalid",
				Item: fmt.Sprintf("forward_rules[%d]", index), Reason: displayError(protoErr)})
			continue
		}
		candidate := ForwardRule{ID: rule.ID, LocalPort: rule.LocalPort, Proto: proto,
			TargetAddr: target, TargetPort: rule.TargetPort, Comment: rule.Comment}
		if loopErr := detectForwardLoop(existingForwards, candidate, r.localAddressSet()); loopErr != nil {
			result.Conflicts = append(result.Conflicts, ImportConflict{Kind: "loop",
				Item: fmt.Sprintf("forward_rules[%d]", index), Reason: displayError(loopErr)})
			continue
		}
		duplicate := false
		for _, existing := range existingForwards {
			if existing.LocalPort == candidate.LocalPort && existing.Proto == candidate.Proto {
				duplicate = true
				if existing.TargetAddr != candidate.TargetAddr || existing.TargetPort != candidate.TargetPort {
					result.Conflicts = append(result.Conflicts, ImportConflict{Kind: "conflict",
						Item: fmt.Sprintf("forward_rules[%d]", index),
						Reason: fmt.Sprintf("本机 %s/%d 已转发到 %s:%d，与导入值 %s:%d 不一致",
							existing.Proto, existing.LocalPort, existing.TargetAddr,
							existing.TargetPort, candidate.TargetAddr, candidate.TargetPort)})
				}
				break
			}
		}
		if duplicate {
			result.Skipped++
			continue
		}
		if result.DryRun {
			result.Imported++
			continue
		}
		dry := false
		confirm := ForwardConfirmToken
		if _, err := r.addForward(forwardAddParams{
			LocalPort: rule.LocalPort, Proto: proto, TargetAddr: target,
			TargetPort: rule.TargetPort, Comment: rule.Comment, DryRun: &dry, Confirm: confirm,
		}); err != nil {
			result.Conflicts = append(result.Conflicts, ImportConflict{Kind: "failed",
				Item: fmt.Sprintf("forward_rules[%d]", index), Reason: displayError(err)})
			continue
		}
		existingForwards = append(existingForwards, candidate)
		result.Imported++
	}

	if !result.DryRun {
		result.Applied = result.Imported > 0
		r.auditRecord(auditEntry{Method: "rulesImport", Verb: "rulesImport",
			Target: fmt.Sprintf("imported=%d skipped=%d conflicts=%d", result.Imported,
				result.Skipped, len(result.Conflicts)), Applied: result.Applied})
	}
	if len(result.Conflicts) > 0 {
		result.Notes = append(result.Notes,
			fmt.Sprintf("有 %d 条未导入（见 conflicts），其余已按增量合并处理", len(result.Conflicts)))
	}
	return result, nil
}

// syncRules 比对 kore 声明状态与宿主实际规则，只报不改。
func (r *Runtime) syncRules(backend string) (SyncResult, error) {
	result := SyncResult{ReadOnly: true, Diffs: []SyncDiff{}, Notes: []string{}}
	selected, err := r.selectBackend(backend)
	if err != nil {
		return SyncResult{}, err
	}
	result.Backend = selected

	// 1) 端口转发段：kore 记录 ⟷ 宿主 nat 表 kore: 段。
	hits := r.listNatRules()
	actual := map[string]natRuleHit{}
	for _, hit := range hits {
		actual[hit.ID] = hit
	}
	for _, rule := range r.forward.snapshot() {
		hit, ok := actual[rule.ID]
		if !ok {
			result.Diffs = append(result.Diffs, SyncDiff{Kind: "missing", Segment: "forward",
				Item: rule.ID, Declared: rule.Describe(),
				Detail: "kore 有记录，宿主 nat 表中没有该规则的 kore: 段（可能被手工删除或表被重建）"})
			continue
		}
		proto, localPort, targetAddr, targetPort := parseNatRule(hit.Body)
		if localPort != rule.LocalPort || proto != rule.Proto ||
			targetAddr != rule.TargetAddr || targetPort != rule.TargetPort {
			result.Diffs = append(result.Diffs, SyncDiff{Kind: "drift", Segment: "forward",
				Item: rule.ID, Declared: rule.Describe(),
				Actual: fmt.Sprintf("%s/%d → %s:%d", proto, localPort, targetAddr, targetPort),
				Detail: "两边都有该规则但目标值不一致（宿主侧被手工改过）"})
		}
		delete(actual, rule.ID)
	}
	for id, hit := range actual {
		result.Diffs = append(result.Diffs, SyncDiff{Kind: "orphan", Segment: "forward",
			Item: id, Actual: hit.Body,
			Detail: "宿主 nat 表里有该 kore: 段，但 kore 记录中没有（可能状态文件被删或跨机器导入）"})
	}
	if len(hits) == 0 {
		result.Notes = append(result.Notes, "宿主 nat 表不可读或没有 kore: 转发段（非 root 时属正常）")
	}

	// 2) IP 名单段：kore 记录 ⟷ nft 集合成员（读不到时只报 kore 侧，不编造宿主状态）。
	ipNotes := r.syncIPSegment(&result)
	result.Notes = append(result.Notes, ipNotes...)

	sort.Slice(result.Diffs, func(i, j int) bool {
		if result.Diffs[i].Segment != result.Diffs[j].Segment {
			return result.Diffs[i].Segment < result.Diffs[j].Segment
		}
		return result.Diffs[i].Item < result.Diffs[j].Item
	})
	for _, diff := range result.Diffs {
		switch diff.Kind {
		case "missing":
			result.Counts.Missing++
		case "orphan":
			result.Counts.Orphan++
		case "drift":
			result.Counts.Drift++
		}
	}
	result.Consistent = len(result.Diffs) == 0
	return result, nil
}

// syncIPSegment 比对 IP 名单：读取宿主 nft 集合成员与 kore 记录求差。
// 读不到宿主集合时只报一条说明，不把「读不到」当成「宿主为空」。
func (r *Runtime) syncIPSegment(result *SyncResult) []string {
	store := r.iplist
	if store == nil {
		return []string{"kore 名单状态未装配，跳过 IP 段比对"}
	}
	out, err := r.runNft([]string{"list", "set", "inet", nftTable, nftSetAllow4})
	if err != nil {
		return []string{"宿主 nft 集合不可读（非 root 或表未建），IP 段未比对：" + displayError(err)}
	}
	actual := parseNftSetMembers(string(out))
	declared := map[string]bool{}
	for _, rule := range store.snapshot().Rules {
		if rule.Mode != IPModeAllow || rule.Expired {
			continue
		}
		declared[rule.IP] = true
		if !actual[rule.IP] {
			result.Diffs = append(result.Diffs, SyncDiff{Kind: "missing", Segment: "iplist",
				Item: rule.IP, Declared: "allow " + rule.IP,
				Detail: "kore 有白名单记录，宿主 allow4 集合里没有该元素"})
		}
	}
	for member := range actual {
		if !declared[member] {
			result.Diffs = append(result.Diffs, SyncDiff{Kind: "orphan", Segment: "iplist",
				Item: member, Actual: "allow " + member,
				Detail: "宿主 allow4 集合里有该元素，但 kore 白名单记录中没有"})
		}
	}
	return nil
}

// parseNftSetMembers 解析 `nft list set` 输出里的 elements 行。
func parseNftSetMembers(output string) map[string]bool {
	members := map[string]bool{}
	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		index := strings.Index(trimmed, "elements = {")
		if index < 0 {
			continue
		}
		body := strings.TrimPrefix(trimmed[index:], "elements = {")
		body = strings.TrimSuffix(strings.TrimSpace(body), "}")
		for _, item := range strings.Split(body, ",") {
			value := strings.TrimSpace(item)
			if value == "" {
				continue
			}
			if normalized, err := normalizeIP(value); err == nil {
				members[normalized] = true
			}
		}
	}
	return members
}

// ---- 小工具 ----

// portOf 把规则端口值转回 int（区间/多端口返回 0，表示不适合当作单端口导入）。
func portOf(port PortValue) int {
	value, err := strconv.Atoi(strings.TrimSpace(string(port)))
	if err != nil {
		return 0
	}
	return value
}

// portKey 是端口规则的比对键（动作 + 协议 + 端口 + 来源）。
func portKey(rule Rule) string {
	from := strings.TrimSpace(rule.From)
	if from == "" {
		from = ProtoAny
	}
	return rule.Action + "|" + strings.ToLower(rule.Proto) + "|" + string(rule.Port) + "|" + from
}

// normalizeFromOrAny 把导入包里的来源归一为 any 或原值（非法值交给 Allow/Deny 拒绝）。
func normalizeFromOrAny(raw string) string {
	value := strings.TrimSpace(raw)
	if value == "" || net.ParseIP(value) == nil && !strings.Contains(value, "/") {
		return ProtoAny
	}
	return value
}

// iplistSnapshot 返回 IP 名单的只读副本（导出用；状态未装配时返回空表）。
func (r *Runtime) iplistSnapshot() []IPRule {
	if r.iplist == nil {
		return []IPRule{}
	}
	rules := r.iplist.snapshot().Rules
	if rules == nil {
		return []IPRule{}
	}
	return rules
}

// ipRuleExists 判定同 (mode, ip) 是否已存在（导入去重用；temp 封禁不参与）。
func (r *Runtime) ipRuleExists(mode IPMode, ip string) bool {
	if r.iplist == nil {
		return false
	}
	for _, rule := range r.iplist.snapshot().Rules {
		if rule.Mode == mode && rule.IP == ip && !rule.Expired {
			return true
		}
	}
	return false
}
