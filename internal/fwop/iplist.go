package fwop

// 本文件实现 IP 白名单/黑名单与防爆破（竞品清单条目 5）。
//
// 数据面：kore 自有 nft 表 kore_fw，地址族双份集合——IPv4 的 allow4（白名单）/
// deny4（黑名单 + 防爆破临时封禁，元素可带 timeout），IPv6 的 allow6 / deny6；
// base chain input 上按「白名单 accept → 黑名单/封禁 drop」下发四条规则（v4 与 v6
// 各一对，v4 规则不匹配 v6 包，反之亦然），白名单优先避免误封。IPv6 集合与规则
// 走独立的 nft-init6 / nft-init6-rules 动作，root_actions 收敛在协议上限 20 条内。
//
// 走 ADR-0018 root-action 通道：插件自身永不提权、不直接改宿主防火墙。
// 非 root 且通道不可用 → E_NEED_ROOT + 可操作 hint（fail-closed，绝不静默成功）。
// 无 ticker：临时封禁由 nft 集合元素 timeout 自动过期；state 仅作审计视图，
// 过期项在 list 读取时按 expires_at 惰性标记 expired。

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
	nftTable = "kore_fw"
	nftChain = "input"
	// 每族两个集合：白名单 accept、黑名单（含临时封禁）drop。nft 集合按地址族定型
	// （ipv4_addr / ipv6_addr），所以 v4/v6 不能共用一个集合；ip saddr 与 ip6 saddr
	// 也互不匹配，四条链规则各自只命中本族流量。
	nftSetAllow4 = "allow4"
	nftSetDeny4  = "deny4"
	nftSetAllow6 = "allow6"
	nftSetDeny6  = "deny6"
	iplistFile   = "iplist.json"

	DefaultBruteThreshold = 5
	DefaultBruteBanMin    = 10
	maxBruteThreshold     = 1000
	maxBruteBanMin        = 1440
	maxIPRules            = 500
	maxIPRunes            = 64
)

type IPMode string

const (
	IPModeAllow IPMode = "allow"
	IPModeDeny  IPMode = "deny"
	IPModeBan   IPMode = "ban"
)

type IPRule struct {
	ID        string `json:"id"`
	Mode      IPMode `json:"mode"`
	IP        string `json:"ip"`
	Comment   string `json:"comment,omitempty"`
	CreatedAt string `json:"created_at"`
	ExpiresAt string `json:"expires_at,omitempty"`
	Expired   bool   `json:"expired,omitempty"`
}

type BruteConfig struct {
	Enabled   bool `json:"enabled"`
	Threshold int  `json:"threshold"`
	BanMin    int  `json:"ban_min"`
}

type IPListResult struct {
	Rules   []IPRule    `json:"rules"`
	Count   int         `json:"count"`
	Brute   BruteConfig `json:"brute"`
	Backend string      `json:"backend"`
	Error   string      `json:"error,omitempty"`
}

type IPWriteResult struct {
	Applied bool     `json:"applied"`
	DryRun  bool     `json:"dry_run"`
	Command []string `json:"command"`
	Rule    IPRule   `json:"rule"`
	// Note 如实说明「部分生效」的边界（如元素已不在宿主侧，只清理了 kore 记录）。
	Note string `json:"note,omitempty"`
}

type IPFailResult struct {
	IP        string `json:"ip"`
	Failures  int    `json:"failures"`
	Banned    bool   `json:"banned"`
	BanUntil  string `json:"ban_until,omitempty"`
	Threshold int    `json:"threshold"`
}

type (
	ipAddParams struct {
		Mode    string `json:"mode"`
		IP      string `json:"ip"`
		Comment string `json:"comment,omitempty"`
		DryRun  *bool  `json:"dry_run,omitempty"`
	}
	ipRemoveParams struct {
		ID     string `json:"id"`
		DryRun *bool  `json:"dry_run,omitempty"`
	}
	ipListParams struct{}
	ipFailParams struct {
		IP string `json:"ip"`
	}
	bruteSetParams struct {
		Enabled   *bool `json:"enabled,omitempty"`
		Threshold *int  `json:"threshold,omitempty"`
		BanMin    *int  `json:"ban_min,omitempty"`
	}
)

type persistedIPState struct {
	Rules      []IPRule       `json:"rules"`
	Brute      BruteConfig    `json:"brute"`
	FailCounts map[string]int `json:"fail_counts"`
}

type iplistStore struct {
	mu       sync.RWMutex
	path     string
	state    persistedIPState
	failSeen map[string]time.Time
	// readyMu / ready 缓存「kore 自有 nft 表已就绪」的探测结果，避免每次写都探活；
	// 插件进程重启后重新探活（表是运行态，宿主重启即消失）。
	readyMu sync.Mutex
	ready   bool
}

func newIPListStore(stateDir string) *iplistStore {
	s := &iplistStore{
		path:     filepath.Join(stateDir, iplistFile),
		failSeen: map[string]time.Time{},
		state: persistedIPState{
			Rules:      []IPRule{},
			Brute:      BruteConfig{Enabled: false, Threshold: DefaultBruteThreshold, BanMin: DefaultBruteBanMin},
			FailCounts: map[string]int{},
		},
	}
	if raw, err := os.ReadFile(s.path); err == nil {
		var loaded persistedIPState
		if err := json.Unmarshal(raw, &loaded); err == nil {
			if loaded.Rules != nil {
				s.state.Rules = loaded.Rules
			}
			if loaded.Brute.Threshold > 0 {
				s.state.Brute.Threshold = loaded.Brute.Threshold
			}
			if loaded.Brute.BanMin > 0 {
				s.state.Brute.BanMin = loaded.Brute.BanMin
			}
			s.state.Brute.Enabled = loaded.Brute.Enabled
			if loaded.FailCounts != nil {
				s.state.FailCounts = loaded.FailCounts
			}
		}
	}
	return s
}

func (s *iplistStore) save() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.saveLocked()
}

// saveLocked 在调用方已持有 mu 时写盘，不重复加锁（供持写锁的 setBrute 调用）。
func (s *iplistStore) saveLocked() error {
	if strings.TrimSpace(filepath.Dir(s.path)) == "." || s.path == iplistFile {
		return errors.New("KORE_STATE_DIR 未设置，无法保存 IP 名单")
	}
	payload, err := json.Marshal(s.state)
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".iplist-*.tmp")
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

func (s *iplistStore) snapshot() IPListResult {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := time.Now()
	rules := make([]IPRule, 0, len(s.state.Rules))
	for _, r := range s.state.Rules {
		if r.Mode == IPModeBan && r.ExpiresAt != "" {
			if expiry, err := time.Parse(time.RFC3339, r.ExpiresAt); err == nil && now.After(expiry) {
				r.Expired = true
			}
		}
		rules = append(rules, r)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].CreatedAt < rules[j].CreatedAt })
	return IPListResult{Rules: rules, Count: len(rules), Brute: s.state.Brute}
}

// normalizeIP 校验 IPv4/IPv6 地址与 CIDR：字符集只允许 0-9 a-f A-F . : /（无主机名、
// 无注入字符、无 IPv6 zone id），IPv4 / IPv6 都接受并归一化到内核实际生效的形式。
func normalizeIP(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" || len(value) > maxIPRunes {
		return "", opErr(ErrKindInvalid, "ip 不能为空且不超过 %d 个字符", maxIPRunes)
	}
	for _, r := range value {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F') || r == '.' || r == ':' || r == '/' {
			continue
		}
		return "", opErr(ErrKindInvalid, "ip 必须是 IPv4/IPv6 地址或网段（如 203.0.113.7 / 10.0.0.0/8 / 2001:db8::1 / 2001:db8::/32）")
	}
	if strings.Contains(value, "/") {
		_, network, err := net.ParseCIDR(value)
		if err != nil {
			return "", opErr(ErrKindInvalid, "网段不合法（如 10.0.0.0/8 / 2001:db8::/32）：%s", value)
		}
		ones, bits := network.Mask.Size()
		if network.IP.To4() != nil {
			// IPv4 归一化（如 10.1.2.3/8 → 10.0.0.0/8），状态里存的值即内核实际生效的值。
			// IPv4-mapped IPv6 网段（::ffff:10.1.2.3/104）在 nft 的 ip saddr 上没有意义，
			// 直接拒绝，避免把 /104 塞进 IPv4 集合。
			if bits != 32 || ones > 32 {
				return "", opErr(ErrKindInvalid, "IPv4-mapped IPv6 网段请改写为 IPv4 网段（如 10.0.0.0/8）")
			}
			return network.String(), nil
		}
		if bits != 128 || ones > 128 {
			return "", opErr(ErrKindInvalid, "IPv6 网段前缀不合法（0-128）：%s", value)
		}
		return network.String(), nil
	}
	ip := net.ParseIP(value)
	if ip == nil {
		return "", opErr(ErrKindInvalid, "ip 必须是合法 IPv4/IPv6 地址（如 203.0.113.7 / 2001:db8::1）")
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String(), nil // ::ffff:203.0.113.7 之类归一成 IPv4 字面量
	}
	return ip.String(), nil
}

// nftFamilySpec 是一族地址对应的 nft 表达式关键字、集合与 root-action 动作 id。
// 元素增删必须按集合各立一条动作（声明的 argv 里写死集合名），所以 v4/v6 的动作
// id 分开登记在 info.json 的 root_actions 里。
type nftFamilySpec struct {
	match    string // nft 表达式关键字：ip（IPv4）/ ip6（IPv6）
	setAllow string
	setDeny  string
	addOK    string
	delOK    string
	addBad   string
	delBad   string
}

var (
	nftFamily4 = nftFamilySpec{
		match: "ip", setAllow: nftSetAllow4, setDeny: nftSetDeny4,
		addOK: nftActionAddOK, delOK: nftActionDelOK, addBad: nftActionAddBad, delBad: nftActionDelBad,
	}
	nftFamily6 = nftFamilySpec{
		match: "ip6", setAllow: nftSetAllow6, setDeny: nftSetDeny6,
		addOK: nftActionAddOK6, delOK: nftActionDelOK6, addBad: nftActionAddBad6, delBad: nftActionDelBad6,
	}
)

// familyOf 按归一化后的地址判定地址族；normalizeIP 已保证可解析，解析失败按 IPv4 处理
// （调用点都在 normalizeIP 之后，这里不引入新的失败分支）。
func familyOf(ip string) nftFamilySpec {
	address := ip
	if index := strings.IndexByte(ip, '/'); index >= 0 {
		address = ip[:index]
	}
	if parsed := net.ParseIP(address); parsed != nil && parsed.To4() == nil {
		return nftFamily6
	}
	return nftFamily4
}

// nft root-action 的动作表（root_actions 协议上限 20 条；本插件 19 条，含 ufw/iptables 7 条）。
//
// 设计要点：root-action 的声明 argv 就是 exec argv（不经 shell），而 nft 自己把 argv
// 用空格拼成一行再做词法分析，所以「一条 nft 语句」可以写成单个含空格的 argv 元素，
// 多条语句用独立的 ";" 元素分隔（内核 rootpolicy 按顶层 ";" 切语句，单动作 ≤8 句）。
// 这样建表 + 两个 IPv4 集合 + base chain + 两条 v4 链规则压进 1 个动作；
// IPv6 的集合与规则另立两个动作（4 句以内），既能覆盖「新装直接可用」，也能覆盖
// 「0.3.x 老表只有 v4」的升级路径——分开的动作让 v6 集合与 v6 规则各自可单独补齐。
// 元素增删必须按集合各立一条动作：内核 nft 形状表的 "add element" 语句是
// <add element inet kore_fw <集合>> 五段 token，集合名写死在声明 argv 里，
// 追加参数只能是 { <ip> [timeout Ns] }，所以不能用一个动作 + 追加集合名。
const (
	nftActionList    = "nft-list"
	nftActionInit    = "nft-init"
	nftActionInit6   = "nft-init6"
	nftActionInit6R  = "nft-init6-rules"
	nftActionAddOK   = "nft-add-allow4"
	nftActionDelOK   = "nft-del-allow4"
	nftActionAddBad  = "nft-add-deny4"
	nftActionDelBad  = "nft-del-deny4"
	nftActionAddOK6  = "nft-add-allow6"
	nftActionDelOK6  = "nft-del-allow6"
	nftActionAddBad6 = "nft-add-deny6"
	nftActionDelBad6 = "nft-del-deny6"
)

// nftOp 是一次 nft 执行：root-action id + 追加参数 + 直连 argv（插件以 root 运行时用）。
type nftOp struct {
	action string
	args   []string
	argv   []string
}

// nftListOp 探活 kore 自有表：表存在 → 退出码 0；不存在/无权限 → 非零。
func nftListOp() nftOp {
	return nftOp{action: nftActionList, argv: []string{"list", "table", "inet", nftTable}}
}

// nftInitOp 建表 + IPv4 集合 allow4/deny4 + input base chain + 两条 v4 链规则
// （白名单 accept 先于 deny drop）。
//
// 6 条语句（≤8 句上限）：add table / add set allow4 / add set deny4 / add chain /
// add rule allow4 / add rule deny4。IPv6 集合与规则由 nftInit6Op / nftInit6RulesOp
// 补齐（老表升级只跑这两步，不重建已有 v4 规则）。
// nft 的 add 不幂等（对象已存在即失败），所以只在探活失败时下发。
func nftInitOp() nftOp {
	return nftOp{
		action: nftActionInit,
		argv: []string{
			"add table inet " + nftTable,
			";",
			"add set inet " + nftTable + " " + nftSetAllow4 + " { type ipv4_addr ; flags interval ; }",
			";",
			"add set inet " + nftTable + " " + nftSetDeny4 + " { type ipv4_addr ; flags interval,timeout ; }",
			";",
			"add chain inet " + nftTable + " " + nftChain + " { type filter hook input priority -10 ; policy accept ; }",
			";",
			"add rule inet " + nftTable + " " + nftChain + " " + nftFamily4.match + " saddr @" + nftSetAllow4 + " counter accept",
			";",
			"add rule inet " + nftTable + " " + nftChain + " " + nftFamily4.match + " saddr @" + nftSetDeny4 + " counter drop",
		},
	}
}

// nftInit6Op 只建 IPv6 两个集合（allow6 / deny6），不建规则。
//
// 与 nftInit6RulesOp 拆开的理由：老版本（0.3.x）的 kore_fw 表只有 v4 集合，
// 升级后需要「补集合」与「补规则」各自可独立执行；nft 批处理是原子的，
// 合成一个动作时只要其中一步已存在就会整批失败、v6 规则永远补不上。
// 2 条语句：add set allow6 / add set deny6（deny6 带 timeout，临时封禁共用）。
func nftInit6Op() nftOp {
	return nftOp{
		action: nftActionInit6,
		argv: []string{
			"add set inet " + nftTable + " " + nftSetAllow6 + " { type ipv6_addr ; flags interval ; }",
			";",
			"add set inet " + nftTable + " " + nftSetDeny6 + " { type ipv6_addr ; flags interval,timeout ; }",
		},
	}
}

// nftInit6RulesOp 装 IPv6 的两条链规则：白名单 accept 先于黑名单/封禁 drop。
// 2 条语句：add rule ip6 saddr @allow6 counter accept / add rule ip6 saddr @deny6 counter drop。
func nftInit6RulesOp() nftOp {
	return nftOp{
		action: nftActionInit6R,
		argv: []string{
			"add rule inet " + nftTable + " " + nftChain + " " + nftFamily6.match + " saddr @" + nftSetAllow6 + " counter accept",
			";",
			"add rule inet " + nftTable + " " + nftChain + " " + nftFamily6.match + " saddr @" + nftSetDeny6 + " counter drop",
		},
	}
}

// nftElementOp 构造元素增删动作：白名单进本族 allow 集合，黑名单与临时封禁共用本族
// deny 集合（封禁 = 带 timeout 的黑名单元素，到期由内核超时自动移除，插件零 ticker）。
// v4/v6 的集合名与动作 id 由 familyOf 按地址判定。
//
// 追加参数逐位是 { <ip> [timeout Ns] }，由内核 rootpolicy 的 nft 形状表逐位校验
// （禁 ";"、引号、换行，因此追加参数拼不出第二条语句）。
func nftElementOp(verb string, mode IPMode, ip string, ttl int) nftOp {
	family := familyOf(ip)
	set, action := family.setDeny, family.addBad
	if mode == IPModeAllow {
		set, action = family.setAllow, family.addOK
	}
	if verb == "delete" {
		if mode == IPModeAllow {
			action = family.delOK
		} else {
			action = family.delBad
		}
	}
	args := []string{"{", ip}
	if ttl > 0 {
		args = append(args, "timeout", strconv.Itoa(ttl)+"s")
	}
	args = append(args, "}")
	argv := append([]string{verb + " element inet " + nftTable + " " + set}, args...)
	return nftOp{action: action, args: args, argv: argv}
}

// nftExecute 执行一次 nft 动作：root 直跑；否则必须经内核 root-action 通道（fail-closed）。
func (r *Runtime) nftExecute(op nftOp) ([]byte, error) {
	if isRoot() {
		path, ok := r.resolve("nft")
		if !ok {
			return nil, opErr(ErrKindUnsupported, "未检测到 nft 命令：IP 名单需要 nftables（apt install nftables 后重试）")
		}
		return r.run(append([]string{path}, op.argv...))
	}
	if r.rootAction == nil {
		return nil, opErr(ErrKindPermission, "非 root 且内核 root-action 通道不可用，无法下发 %s", op.action)
	}
	out, code, err := r.rootAction(op.action, op.args)
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return out, opErr(ErrKindUpstream, "root-action %s 退出码 %d：%s", op.action, code, nftDiagnostic(out))
	}
	return out, nil
}

// nftDiagnostic 把 nft 的报错压成一行（最多 200 字符），进错误信息给用户看。
func nftDiagnostic(out []byte) string {
	text := strings.TrimSpace(string(out))
	text = strings.ReplaceAll(text, "\n", "; ")
	if text == "" {
		return "（无输出）"
	}
	runes := []rune(text)
	if len(runes) > 200 {
		return string(runes[:200]) + "…"
	}
	return text
}

// ensureNftTable 保证 kore 自有表可用，并在「表是新建的」时回灌持久化规则。
//
// 探活失败不直接报错：表缺失、nft 未安装、非 root 无权限都会让 list 非零，
// 用 init 的结果判定，避免把「表不存在」误报成权限问题（或反之自欺）。
func (r *Runtime) ensureNftTable() error {
	store := r.iplist
	if store == nil {
		return opErr(ErrKindInternal, "IP 名单状态未装配")
	}
	store.readyMu.Lock()
	defer store.readyMu.Unlock()
	if store.ready {
		return nil
	}

	// 1) 探活拿宿主真实形状（表在不在、v6 集合/规则齐不齐都由输出判定，不靠假设）。
	out, probeErr := r.nftExecute(nftListOp())
	created := false
	if probeErr != nil {
		if _, initErr := r.nftExecute(nftInitOp()); initErr != nil {
			// init 失败可能只是「表已存在」（add 不幂等）：再探活一次确认，探活也失败才报错。
			probe, perr := r.nftExecute(nftListOp())
			if perr != nil {
				return initErr
			}
			out = probe
		} else {
			created = true
			// 建表后重新探活：后面按真实形状决定 v6 还差什么。
			probe, perr := r.nftExecute(nftListOp())
			if perr != nil {
				return perr
			}
			out = probe
		}
	}

	// 2) 补齐 IPv6 集合与规则（老版本 0.3.x 建的 v4-only 表也在这里升级）。
	upgraded, err := r.ensureIPV6(out)
	if err != nil {
		return err
	}

	store.ready = true
	if created || upgraded {
		// 新表或刚补了 v6：宿主侧可能为空/缺规则，按持久化状态回灌，避免
		// 「界面有、宿主没有」的静默分叉（元素 add 对同值幂等，不会产生重复规则）。
		return r.reconcileIPRules()
	}
	return nil
}

// ensureIPV6 按 nft list table 的输出补齐 IPv6 集合与链规则；返回是否真的补过。
//
// 集合与规则分两步（nft 批处理原子，混在一起只要一步已存在就整批失败）：
//   - 输出里没有 set allow6 / set deny6 → 下发 nft-init6（2 句）
//   - 集合刚补过，或输出里没有 @allow6 / @deny6 规则 → 下发 nft-init6-rules（2 句）
func (r *Runtime) ensureIPV6(out []byte) (bool, error) {
	text := string(out)
	needSets := !strings.Contains(text, "set "+nftSetAllow6) || !strings.Contains(text, "set "+nftSetDeny6)
	needRules := needSets ||
		!strings.Contains(text, "@"+nftSetAllow6) || !strings.Contains(text, "@"+nftSetDeny6)
	if needSets {
		if _, err := r.nftExecute(nftInit6Op()); err != nil {
			return false, err
		}
	}
	if needRules {
		if _, err := r.nftExecute(nftInit6RulesOp()); err != nil {
			return false, err
		}
	}
	return needSets || needRules, nil
}

// reconcileIPRules 把状态里的规则重新下发到（新建的）nft 表；过期封禁直接跳过。
func (r *Runtime) reconcileIPRules() error {
	store := r.iplist
	store.mu.RLock()
	rules := append([]IPRule(nil), store.state.Rules...)
	store.mu.RUnlock()
	now := time.Now()
	failed := 0
	var firstErr error
	for _, rule := range rules {
		ttl := 0
		if rule.Mode == IPModeBan && rule.ExpiresAt != "" {
			expiry, err := time.Parse(time.RFC3339, rule.ExpiresAt)
			if err == nil && !now.Before(expiry) {
				continue // 已过期：nft 里本来就不该存在
			}
			if err == nil {
				ttl = int(expiry.Sub(now).Seconds())
				if ttl < 1 {
					ttl = 1
				}
			}
		}
		if _, err := r.nftExecute(nftElementOp("add", rule.Mode, rule.IP, ttl)); err != nil {
			failed++
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	if failed > 0 {
		return opErr(ErrKindUpstream, "已重建 nft 表，但回灌 %d 条规则失败（首个错误：%v）；请重新添加这些规则", failed, firstErr)
	}
	return nil
}

// addIP 添加白/黑/封禁规则；写操作要求 system:admin 且必须经 root-action 通道。
func (r *Runtime) addIP(params ipAddParams) (IPWriteResult, error) {
	mode := IPMode(strings.ToLower(strings.TrimSpace(params.Mode)))
	if mode != IPModeAllow && mode != IPModeDeny && mode != IPModeBan {
		return IPWriteResult{}, opErr(ErrKindInvalid, "mode 必须是 allow/deny/ban")
	}
	ip, ierr := normalizeIP(params.IP)
	if ierr != nil {
		return IPWriteResult{}, ierr
	}
	if perr := validateComment(params.Comment); perr != nil {
		return IPWriteResult{}, opErr(ErrKindInvalid, "%s", perr.Message)
	}
	store := r.iplist
	if store == nil {
		return IPWriteResult{}, opErr(ErrKindInternal, "IP 名单状态未装配")
	}
	snap := store.snapshot()
	if len(snap.Rules) >= maxIPRules {
		return IPWriteResult{}, opErr(ErrKindInvalid, "IP 规则已达上限 %d 条，请先删除不再需要的规则", maxIPRules)
	}
	now := time.Now()
	rule := IPRule{ID: fmt.Sprintf("ip-%d", now.UnixNano()), Mode: mode, IP: ip,
		Comment: strings.TrimSpace(params.Comment), CreatedAt: now.UTC().Format(time.RFC3339)}
	if mode == IPModeBan {
		rule.ExpiresAt = now.Add(time.Duration(snap.Brute.BanMin) * time.Minute).UTC().Format(time.RFC3339)
	}
	ttl := 0
	if mode == IPModeBan {
		ttl = snap.Brute.BanMin * 60
	}
	op := nftElementOp("add", mode, ip, ttl)
	result := IPWriteResult{Command: append([]string{"nft"}, op.argv...), Rule: rule}
	if r.effectiveDryRun(params.DryRun) {
		result.DryRun = true
		return result, nil
	}
	if err := r.ensureNftTable(); err != nil {
		return IPWriteResult{}, err
	}
	if _, err := r.nftExecute(op); err != nil {
		return IPWriteResult{}, err
	}
	store.mu.Lock()
	store.state.Rules = append(store.state.Rules, rule)
	store.mu.Unlock()
	if err := store.save(); err != nil {
		return IPWriteResult{}, opErr(ErrKindInternal, "规则已下发但保存状态失败：%v", err)
	}
	result.Applied = true
	return result, nil
}

// removeIP 按 id 删除规则并同步移除 nft 集合元素。
func (r *Runtime) removeIP(params ipRemoveParams) (IPWriteResult, error) {
	store := r.iplist
	if store == nil {
		return IPWriteResult{}, opErr(ErrKindInternal, "IP 名单状态未装配")
	}
	store.mu.RLock()
	var target IPRule
	found := false
	for _, rule := range store.state.Rules {
		if rule.ID == params.ID {
			target, found = rule, true
			break
		}
	}
	store.mu.RUnlock()
	if !found {
		return IPWriteResult{}, opErr(ErrKindNotFound, "规则 %s 不存在", params.ID)
	}
	op := nftElementOp("delete", target.Mode, target.IP, 0)
	result := IPWriteResult{Command: append([]string{"nft"}, op.argv...), Rule: target}
	if r.effectiveDryRun(params.DryRun) {
		result.DryRun = true
		return result, nil
	}
	if err := r.ensureNftTable(); err != nil {
		return IPWriteResult{}, err
	}
	if _, err := r.nftExecute(op); err != nil {
		// 元素已不在宿主侧（宿主重启后表被重建）：删除是「减少封禁」的安全方向，
		// 仍清理 kore 记录，但 applied=false + note 如实说明未真正下发，绝不谎报成功。
		var oe *OpError
		if !errors.As(err, &oe) || oe.Kind != ErrKindUpstream {
			return IPWriteResult{}, err
		}
		result.Note = "nft 中未找到该元素（表可能已重建），已只清理 kore 记录：" + oe.Message
	} else {
		result.Applied = true
	}
	store.mu.Lock()
	kept := store.state.Rules[:0]
	for _, rule := range store.state.Rules {
		if rule.ID != params.ID {
			kept = append(kept, rule)
		}
	}
	store.state.Rules = kept
	store.mu.Unlock()
	if err := store.save(); err != nil {
		return IPWriteResult{}, opErr(ErrKindInternal, "规则已移除但保存状态失败：%v", err)
	}
	return result, nil
}

// recordFail 记录一次登录失败；达阈值自动封禁（防爆破开启时）。
// 调用方负责传精确来源 IP——审计里的 IP 已脱敏，不能复用。
func (r *Runtime) recordFail(params ipFailParams) (IPFailResult, error) {
	ip, ierr := normalizeIP(params.IP)
	if ierr != nil {
		return IPFailResult{}, ierr
	}
	store := r.iplist
	if store == nil {
		return IPFailResult{}, opErr(ErrKindInternal, "IP 名单状态未装配")
	}
	cfg := store.snapshot().Brute
	result := IPFailResult{IP: ip, Threshold: cfg.Threshold}
	if !cfg.Enabled {
		return result, nil
	}
	now := time.Now()
	store.mu.Lock()
	if started, seen := store.failSeen[ip]; !seen || now.Sub(started) > 10*time.Minute {
		store.failSeen[ip] = now
		store.state.FailCounts[ip] = 0
	}
	store.state.FailCounts[ip]++
	result.Failures = store.state.FailCounts[ip]
	alreadyBanned := false
	for _, rule := range store.state.Rules {
		if rule.Mode == IPModeBan && rule.IP == ip {
			if rule.ExpiresAt == "" {
				alreadyBanned = true
			} else if expiry, err := time.Parse(time.RFC3339, rule.ExpiresAt); err == nil && now.Before(expiry) {
				alreadyBanned = true
			}
		}
	}
	store.mu.Unlock()
	_ = store.save()
	if alreadyBanned || result.Failures < cfg.Threshold {
		return result, nil
	}
	added, err := r.addIP(ipAddParams{Mode: string(IPModeBan), IP: ip, Comment: "防爆破自动封禁"})
	if err != nil {
		return result, err
	}
	result.Banned = added.Applied
	result.BanUntil = added.Rule.ExpiresAt
	store.mu.Lock()
	store.state.FailCounts[ip] = 0
	delete(store.failSeen, ip)
	store.mu.Unlock()
	_ = store.save()
	return result, nil
}

// setBrute 更新防爆破阈值与时长（热生效，持久化到状态文件）。
func (r *Runtime) setBrute(params bruteSetParams) (BruteConfig, error) {
	store := r.iplist
	if store == nil {
		return BruteConfig{}, opErr(ErrKindInternal, "IP 名单状态未装配")
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if params.Enabled != nil {
		store.state.Brute.Enabled = *params.Enabled
	}
	if params.Threshold != nil {
		if *params.Threshold < 1 || *params.Threshold > maxBruteThreshold {
			return BruteConfig{}, opErr(ErrKindInvalid, "threshold 必须是 1-%d 的整数", maxBruteThreshold)
		}
		store.state.Brute.Threshold = *params.Threshold
	}
	if params.BanMin != nil {
		if *params.BanMin < 1 || *params.BanMin > maxBruteBanMin {
			return BruteConfig{}, opErr(ErrKindInvalid, "ban_min 必须是 1-%d 的分钟数", maxBruteBanMin)
		}
		store.state.Brute.BanMin = *params.BanMin
	}
	if err := store.saveLocked(); err != nil {
		return BruteConfig{}, opErr(ErrKindInternal, "保存防爆破配置失败：%v", err)
	}
	return store.state.Brute, nil
}

// listIP 返回当前规则与防爆破配置（只读；不触碰宿主防火墙）。
func (r *Runtime) listIP() (IPListResult, error) {
	store := r.iplist
	if store == nil {
		return IPListResult{}, opErr(ErrKindInternal, "IP 名单状态未装配")
	}
	result := store.snapshot()
	if _, ok := r.resolve("nft"); ok {
		result.Backend = "nft"
	} else {
		result.Backend = "none"
	}
	return result, nil
}
