package fwop

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestAuditWriteRequiresAdminAndRecords 审计流水：写操作落 audit.jsonl，官方字段齐全。
func TestAuditWriteRequiresAdminAndRecords(t *testing.T) {
	stateDir := t.TempDir()
	rt, err := New(Options{
		Capabilities: []string{CapabilityAdmin},
		SSHPorts:     []int{DefaultSSHPort},
		Runner:       &fakeRunner{},
		Resolve:      stubResolver(BackendUFW, "nft"),
		StateDir:     stateDir,
	})
	if err != nil {
		t.Fatalf("构造执行面失败: %v", err)
	}
	rt.auditWrite("forwardAdd", "tcp/8080 → 10.0.0.5:80", true)

	path := filepath.Join(stateDir, auditFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("审计文件未落盘: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 1 {
		t.Fatalf("应有 1 条审计，实际 %d 条: %s", len(lines), raw)
	}
	var entry auditEntry
	if err := json.Unmarshal([]byte(lines[0]), &entry); err != nil {
		t.Fatalf("审计条目不是合法 JSON: %v（原文=%s）", err, lines[0])
	}
	if entry.Method != "forwardAdd" || entry.Target == "" || !entry.Applied {
		t.Fatalf("审计字段不符: %+v", entry)
	}
	if entry.TS == "" {
		t.Fatal("审计必须带时间戳")
	}
	if len(entry.Capabilities) == 0 || entry.Capabilities[0] != CapabilityAdmin {
		t.Fatalf("审计必须记录调用方能力快照: %+v", entry.Capabilities)
	}
	// 0600：审计流水可能含内网地址，不给他人读。
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat 审计文件失败: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("审计文件权限应为 0600，实际 %o", info.Mode().Perm())
	}
}

// TestAuditNoStateDir 未配置状态目录时静默跳过（不 panic、不写当前工作目录）。
func TestAuditNoStateDir(t *testing.T) {
	rt, err := New(Options{Capabilities: []string{CapabilityAdmin}, SSHPorts: []int{DefaultSSHPort},
		Runner: &fakeRunner{}, Resolve: stubResolver(BackendUFW)})
	if err != nil {
		t.Fatalf("构造执行面失败: %v", err)
	}
	rt.auditWrite("forwardAdd", "x", true) // 不得 panic
	if _, err := os.Stat(auditFile); err == nil {
		t.Fatalf("未配置 StateDir 时不得在 cwd 写 %s", auditFile)
	}
}

// TestForwardStatePersistsAcrossRestart 状态持久化：重建 Runtime 后规则仍在。
func TestForwardStatePersistsAcrossRestart(t *testing.T) {
	stateDir := t.TempDir()
	store := newForwardStore(stateDir)
	store.rules = append(store.rules, ForwardRule{ID: "fwd-p", LocalPort: 8080,
		Proto: ProtoTCP, TargetAddr: "10.0.0.5", TargetPort: 80, Comment: "web"})
	store.mu.Lock()
	err := store.saveLocked()
	store.mu.Unlock()
	if err != nil {
		t.Fatalf("保存状态失败: %v", err)
	}

	reloaded := newForwardStore(stateDir)
	rules := reloaded.snapshot()
	if len(rules) != 1 || rules[0].ID != "fwd-p" || rules[0].TargetAddr != "10.0.0.5" {
		t.Fatalf("重载状态不符: %+v", rules)
	}

	// 文件被写坏时以空表启动，不 panic 也不把非法规则带进执行面。
	if err := os.WriteFile(filepath.Join(stateDir, forwardStateFile), []byte("{broken"), 0o600); err != nil {
		t.Fatalf("写坏文件失败: %v", err)
	}
	if got := newForwardStore(stateDir).snapshot(); len(got) != 0 {
		t.Fatalf("损坏状态应回退空表，实际 %+v", got)
	}
}

// TestForwardStateDropsInvalid 载入时重跑校验：非法目标（回环）不得进入执行面。
func TestForwardStateDropsInvalid(t *testing.T) {
	stateDir := t.TempDir()
	payload := `{"rules":[
		{"id":"ok","local_port":8080,"proto":"tcp","target_addr":"10.0.0.5","target_port":80},
		{"id":"bad-loop","local_port":8081,"proto":"tcp","target_addr":"127.0.0.1","target_port":80},
		{"id":"bad-port","local_port":0,"proto":"tcp","target_addr":"10.0.0.5","target_port":80}
	]}`
	if err := os.WriteFile(filepath.Join(stateDir, forwardStateFile), []byte(payload), 0o600); err != nil {
		t.Fatalf("写入状态失败: %v", err)
	}
	rules := newForwardStore(stateDir).snapshot()
	if len(rules) != 1 || rules[0].ID != "ok" {
		t.Fatalf("应只保留合法规则，实际: %+v", rules)
	}
}

// TestConfirmTokenConstant 确认字面量是稳定契约（前端与文档都依赖它）。
func TestConfirmTokenConstant(t *testing.T) {
	if ForwardConfirmToken != "confirm" || ImportConfirmToken != "confirm" {
		t.Fatalf("确认字面量变更属破坏性契约：forward=%q import=%q",
			ForwardConfirmToken, ImportConfirmToken)
	}
	if !hasConfirm("  CONFIRM ") {
		t.Fatal("hasConfirm 应忽略大小写与首尾空白")
	}
	if hasConfirm("") || hasConfirm("yes") {
		t.Fatal("hasConfirm 不得把空串/其它值当成确认")
	}
}
