package fwop

// 本文件实现写操作的公共设施：两级确认令牌与 system:admin 审计流水。
//
// 审计口径：所有改变宿主防火墙/本机转发状态的写操作（allowPort / denyPort /
// deleteRule / forwardAdd / forwardDelete / ipAllow / ipDeny / ipRemove /
// rulesImport）在**真正执行后**追加一条 JSONL 到 <KORE_STATE_DIR>/audit.jsonl（0600）。
// 只记事实（谁、做了什么、目标、是否真正下发），不记凭据，不记请求体全文。
//
// 两级确认：预览（dry_run=true）看清真实命令 → 执行时再要求 params.confirm 等于
// 固定确认字面量。缺 confirm 返回 E_CONFIRM_REQUIRED + 可操作提示（与内核
// ConfirmStore 同错误码语义），避免前端单次误触就改写宿主网络。

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// CodeConfirmRequired 是「不可逆写操作缺两级确认」的错误码（与内核同码）。
const CodeConfirmRequired = "E_CONFIRM_REQUIRED"

// ForwardConfirmToken 是端口转发写操作的确认字面量（前端在预览后回填）。
const ForwardConfirmToken = "confirm"

// ImportConfirmToken 是规则导入的确认字面量。
const ImportConfirmToken = "confirm"

// auditFile 是审计流水文件名（与 iplist.json / forward.json 同目录）。
const auditFile = "audit.jsonl"

// maxAuditBytes 是审计文件上限：超过后本轮不再追加（避免磁盘被写满），
// 由运维按需归档；不静默删除用户数据。
const maxAuditBytes = 8 << 20

// auditEntry 是一条审计流水（字段固定，不用 map）。
type auditEntry struct {
	TS           string   `json:"ts"`
	Method       string   `json:"method"`
	Actor        string   `json:"actor"`
	Verb         string   `json:"verb"`
	Target       string   `json:"target"`
	Applied      bool     `json:"applied"`
	DryRun       bool     `json:"dry_run"`
	Note         string   `json:"note,omitempty"`
	Command      []string `json:"command,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`
}

// auditWrite 追加一条审计流水；失败不阻断主流程（写操作已生效，审计失败只记日志面
// 的事实，由 status/诊断暴露，绝不把已成功的写操作回滚成错误）。
func (r *Runtime) auditWrite(method, target string, applied bool) {
	r.auditRecord(auditEntry{
		Method: method, Target: target, Applied: applied,
		Actor: "plugin", Verb: method,
	})
}

// auditRecord 是审计写入的唯一实现（带时间戳与调用方能力快照）。
func (r *Runtime) auditRecord(entry auditEntry) {
	if r.stateDir == "" {
		return
	}
	entry.TS = time.Now().UTC().Format(time.RFC3339)
	entry.Capabilities = append([]string(nil), r.policy.Capabilities...)
	payload, err := json.Marshal(entry)
	if err != nil {
		return
	}
	dir := filepath.Dir(filepath.Join(r.stateDir, auditFile))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	path := filepath.Join(r.stateDir, auditFile)
	if info, err := os.Stat(path); err == nil && info.Size() > maxAuditBytes {
		return
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer func() { _ = file.Close() }()
	_, _ = file.Write(append(payload, '\n'))
}

// confirmError 是可分类的「缺两级确认」错误：由 classify 映射回 E_CONFIRM_REQUIRED，
// 不走 E_INTERNAL（否则安全拒绝会被包装成内部错误，前端拿不到可操作语义）。
type confirmError struct{ method string }

// Error 实现 error 接口。
func (e *confirmError) Error() string {
	return e.method + " 是不可逆写操作：缺少两级确认（确认字面量 confirm），未执行"
}

// confirmErr 构造缺确认错误。
func confirmErr(method string) error { return &confirmError{method: method} }

// confirmRequired 构造「缺两级确认」的错误：文案给出下一步怎么做。
func confirmRequired(method string) *pluginapi.Error {
	detail, _ := json.Marshal(struct {
		Hint string `json:"hint"`
	}{Hint: "先以 dry_run=true 预览真实命令，确认无误后再带 confirm=\"" + ForwardConfirmToken + "\" 执行"})
	return &pluginapi.Error{
		Code:    CodeConfirmRequired,
		Message: method + " 是不可逆写操作：缺少两级确认（确认字面量 confirm），未执行",
		Detail:  detail,
	}
}

// hasConfirm 判定调用方是否带上了确认字面量（大小写不敏感、忽略首尾空白）。
func hasConfirm(raw string) bool {
	return strings.EqualFold(strings.TrimSpace(raw), ForwardConfirmToken)
}
