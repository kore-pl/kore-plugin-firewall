//go:build linux

package fault

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pengtang1024/kore-plugin-firewall/internal/fwop"
)

// TestRealPermissionNonRootIptables 真实 EPERM（非特权）：
//
//	以非 root 身份执行真实 /usr/sbin/iptables -S，内核 netlink 拒绝
//	（Permission denied (you must be root)），生产 commandError 识别为权限类，
//	classify 归 E_NEED_ROOT 并附可操作 detail.hint（ADR-0018）。
//
// 若当前进程是 root / 环境带 CAP_NET_ADMIN，无法复现非特权拒绝：skip 并打印
// 复现命令，不用特判伪造通过。
func TestRealPermissionNonRootIptables(t *testing.T) {
	requireRealFault(t)
	if os.Geteuid() == 0 {
		skipRealFault(t, "不可用环境：当前以 root 运行（euid=0），无法复现非特权 EPERM；复现命令 `setpriv --reuid=1000 --regid=1000 --clear-groups /usr/sbin/iptables -S`")
	}
	iptables := requireRealBin(t, "iptables", "复现命令 `LC_ALL=C /usr/sbin/iptables -S`（非 root 应 exit 4 + Permission denied (you must be root)）")

	// 环境探测：同一条真实命令先跑一次，确认内核真的返回权限拒绝。
	probe := exec.Command(iptables, "-S")
	probe.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	var stderr strings.Builder
	probe.Stderr = &stderr
	probeErr := probe.Run()
	if probeErr == nil {
		skipRealFault(t, "不可用环境：当前非 root 仍能读取 iptables（可能带 CAP_NET_ADMIN），无法复现 EPERM；复现命令 `LC_ALL=C /usr/sbin/iptables -S`")
	}
	probeDetail := strings.ToLower(stderr.String())
	if !strings.Contains(probeDetail, "permission denied") && !strings.Contains(probeDetail, "you must be root") {
		skipRealFault(t, fmt.Sprintf(
			"不可用环境：真实 iptables 未按预期返回权限拒绝（退出 %v；原文：%s）；复现命令 `LC_ALL=C %s -S`",
			probeErr, realLastNonEmptyLine(stderr.String()), iptables))
	}

	runtime := newRealRuntime(t, fwop.Options{
		Resolve: func(name string) (string, bool) {
			if name == fwop.BackendIptables {
				return iptables, true
			}
			return "", false
		},
	})
	raw, perr := runtime.Call("firewall.rules", json.RawMessage(`{"backend":"iptables"}`))
	requireRealFailure(t, realCallOutcome{raw: raw, perr: perr}, fwop.CodeNeedRoot)
	lower := strings.ToLower(perr.Message)
	if !strings.Contains(lower, "permission denied") || !strings.Contains(lower, "you must be root") {
		t.Fatalf("错误信息 %q 未保留内核权限拒绝原文（permission denied / you must be root）", perr.Message)
	}
	requireRealNeedRootHint(t, perr)
	t.Logf("真实 EPERM 证据：非 root 执行 %s -S，内核拒绝（探测退出 %v；原文 %q）；firewall.rules → %s（%q，带 detail.hint）",
		iptables, probeErr, realLastNonEmptyLine(stderr.String()), perr.Code, perr.Message)
}

// TestRealPermissionReadOnlyBinary 真实 EACCES（只读）：ufw 替身文件 0644、无执行位，
// 生产 execRunner 的 fork/exec 被内核拒绝（permission denied），
// 生产 commandError 归为权限类 → E_NEED_ROOT + 可操作 hint。
func TestRealPermissionReadOnlyBinary(t *testing.T) {
	requireRealFault(t)

	dir := t.TempDir()
	script := filepath.Join(dir, "ufw")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexit 0\n"), 0o644); err != nil {
		t.Fatalf("写入只读 ufw 替身失败：%v", err)
	}
	info, err := os.Stat(script)
	if err != nil {
		t.Fatalf("读取只读 ufw 替身属性失败：%v", err)
	}
	if info.Mode().Perm()&0o111 != 0 {
		t.Fatalf("替身权限 = %v，期望无执行位（0644）", info.Mode().Perm())
	}

	// 环境探测：同一只读文件以生产同款方式执行一次，确认内核返回 permission denied。
	probeErr := exec.Command(script).Run()
	if probeErr == nil || !errors.Is(probeErr, fs.ErrPermission) {
		skipRealFault(t, fmt.Sprintf(
			"不可用环境：只读文件执行未返回 permission denied（err=%v）；复现命令 `chmod 0644 %s && %s`",
			probeErr, script, script))
	}

	runtime := newRealRuntime(t, fwop.Options{
		Resolve: func(name string) (string, bool) {
			if name == fwop.BackendUFW {
				return script, true
			}
			return "", false
		},
	})
	raw, perr := runtime.Call("firewall.allowPort", json.RawMessage(`{"port":8080,"proto":"tcp"}`))
	requireRealFailure(t, realCallOutcome{raw: raw, perr: perr}, fwop.CodeNeedRoot)
	if !strings.Contains(strings.ToLower(perr.Message), "permission denied") {
		t.Fatalf("错误信息 %q 未保留内核 EACCES 原文（permission denied）", perr.Message)
	}
	requireRealNeedRootHint(t, perr)
	t.Logf("真实 EACCES 证据：只读替身 %s mode=%v，内核 fork/exec 拒绝（%v）；firewall.allowPort → %s（%q，带 detail.hint）",
		script, info.Mode().Perm(), probeErr, perr.Code, perr.Message)
}
