//go:build linux

// 真实故障用例的公共夹具（KORE_REAL_FAULT=1 门控，ADR-0072 §1.1 c/d）。
//
// 五类真实注入：
//   - kill：生产 execRunner 启动 ufw 替身，测试从外部发送真实 SIGKILL；
//   - 超时：真实慢子进程（exec sleep 30）被生产 commandTimeout=10s 的 context SIGKILL；
//   - EPERM：非特权真实 iptables 被内核拒绝 + 只读（无执行位）替身 EACCES；
//   - ENOSPC：64 KiB tmpfs 打满后，生产 iplist 持久化写触发内核 ENOSPC；
//   - cgroup：MemoryMax=32M 的真实 systemd scope 里 64 MiB 工作负载被内核 OOM killer
//     SIGKILL（systemd-run --user --scope，退出 137），scope 无残留。
//
// 默认 `go test ./tests/fault/...` 只打印 [SKIP] 原因并跳过（exit 0）；
// 真实注入由 `KORE_REAL_FAULT=1 go test -count=1 ./tests/fault/...` 单独验收。
// skip 不是通过：真跑路径的环境探测失败同样 skip，并打印原始输出与复现命令。
package fault

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pengtang1024/kore-plugin-firewall/internal/fwop"
	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// realFaultGate 是真实故障套件的环境门控；只有值为 "1" 时才真正注入。
const realFaultGate = "KORE_REAL_FAULT"

// requireRealFault 检查门控；未开启时打印原因并跳过当前用例。
// 原因用 fmt.Printf 主动打印：`go test` 不加 -v 时不会展示 Skip 消息，
// 门控状态必须在 -v 日志与代码里都显式可核对，不做静默跳过。
func requireRealFault(t *testing.T) {
	t.Helper()
	if os.Getenv(realFaultGate) == "1" {
		return
	}
	reason := fmt.Sprintf(
		"环境门控未开启：只有 %s=1 才运行真实故障用例；当前 %s=%q（默认 go test 不碰真实子进程/真实内核 ENOSPC/真实非特权命令）",
		realFaultGate, realFaultGate, os.Getenv(realFaultGate))
	fmt.Printf("[SKIP] %s: %s\n", t.Name(), reason)
	t.Skip(reason)
}

// skipRealFault 打印 skip 原因（含复现命令与原始输出）并跳过当前用例。
func skipRealFault(t *testing.T, reason string) {
	t.Helper()
	fmt.Printf("[SKIP] %s: %s\n", t.Name(), reason)
	t.Skip(reason)
}

// requireRealBin 返回 PATH 中的可执行文件绝对路径；缺失时 skip 并打印复现命令。
func requireRealBin(t *testing.T, name, hint string) string {
	t.Helper()
	path, err := exec.LookPath(name)
	if err != nil {
		skipRealFault(t, fmt.Sprintf("不可用环境：PATH 中无 %s（%v）；%s", name, err, hint))
	}
	return path
}

// newRealRuntime 构造真实故障用例的执行面：默认 system:admin + 22 保护端口。
func newRealRuntime(t *testing.T, opts fwop.Options) *fwop.Runtime {
	t.Helper()
	if opts.Capabilities == nil {
		opts.Capabilities = []string{fwop.CapabilityAdmin}
	}
	if opts.SSHPorts == nil {
		opts.SSHPorts = []int{fwop.DefaultSSHPort}
	}
	runtime, err := fwop.New(opts)
	if err != nil {
		t.Fatalf("构造真实故障 Runtime 失败：%v", err)
	}
	return runtime
}

// killableUfwStandIn 写入可执行的 ufw 替身脚本：启动后登记真实 PID，再 exec sleep。
// 返回脚本路径与 PID 文件路径；FAKE_UFW_PID_FILE 已通过 t.Setenv 注入子进程环境。
func killableUfwStandIn(t *testing.T) (script, pidPath string) {
	t.Helper()
	requireRealBin(t, "sh", "复现命令 `sh -c 'echo $$ > /tmp/ufw.pid; exec sleep 30' & kill -9 <pid>`")
	dir := t.TempDir()
	pidPath = filepath.Join(dir, "ufw.pid")
	script = filepath.Join(dir, "ufw")
	body := "#!/bin/sh\nprintf '%s\\n' \"$$\" > \"$FAKE_UFW_PID_FILE\"\nexec sleep 30\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatalf("写入 ufw 替身脚本失败：%v", err)
	}
	t.Setenv("FAKE_UFW_PID_FILE", pidPath)
	return script, pidPath
}

// realCallOutcome 是一次方法调用的返回：协议结果与错误二选一。
type realCallOutcome struct {
	raw  json.RawMessage
	perr *pluginapi.Error
}

// callInBackground 在 goroutine 里调用方法，供需要外部动作（如 kill -9）的用例使用。
func callInBackground(runtime *fwop.Runtime, method, params string) <-chan realCallOutcome {
	out := make(chan realCallOutcome, 1)
	go func() {
		raw, perr := runtime.Call(method, json.RawMessage(params))
		out <- realCallOutcome{raw: raw, perr: perr}
	}()
	return out
}

// awaitRealCall 在预算内收结果；超时即失败（真实故障注入后方法必须收敛，不能挂住）。
func awaitRealCall(t *testing.T, out <-chan realCallOutcome, budget time.Duration) realCallOutcome {
	t.Helper()
	select {
	case outcome := <-out:
		return outcome
	case <-time.After(budget):
		t.Fatalf("真实故障注入后方法 %s 内未收敛（挂住）", budget)
		return realCallOutcome{}
	}
}

// requireRealFailure 断言「失败但可读、绝不静默成功」：不得返回结果体、
// 必须有预期协议错误码、message 非空且含指定片段的真实错误原文。
func requireRealFailure(t *testing.T, outcome realCallOutcome, wantCode string, wantMessage ...string) {
	t.Helper()
	if outcome.perr == nil {
		t.Fatalf("真实故障注入后方法返回成功（静默成功），结果体：%s", outcome.raw)
	}
	if outcome.raw != nil {
		t.Fatalf("失败时不得返回结果体：%s", outcome.raw)
	}
	if outcome.perr.Code != wantCode {
		t.Fatalf("错误码 = %q，期望 %q（message=%q）", outcome.perr.Code, wantCode, outcome.perr.Message)
	}
	if strings.TrimSpace(outcome.perr.Message) == "" {
		t.Fatalf("错误码 %q 带空 message：错误不可读", outcome.perr.Code)
	}
	for _, want := range wantMessage {
		if !strings.Contains(outcome.perr.Message, want) {
			t.Fatalf("错误信息 %q 未含真实错误原文 %q", outcome.perr.Message, want)
		}
	}
}

// requireRealNeedRootHint 断言 E_NEED_ROOT 带可操作 detail.hint（ADR-0018 降级硬要求）。
func requireRealNeedRootHint(t *testing.T, perr *pluginapi.Error) {
	t.Helper()
	if perr == nil {
		t.Fatal("错误体为 nil")
	}
	if len(perr.Detail) == 0 {
		t.Fatalf("E_NEED_ROOT 错误缺少 detail.hint（ADR-0018）：%q", perr.Message)
	}
	var detail struct {
		Hint string `json:"hint"`
	}
	if err := json.Unmarshal(perr.Detail, &detail); err != nil {
		t.Fatalf("E_NEED_ROOT detail 不是合法 JSON：%v（detail=%s）", err, perr.Detail)
	}
	if strings.TrimSpace(detail.Hint) == "" || !strings.Contains(detail.Hint, "root") {
		t.Fatalf("E_NEED_ROOT hint 不可操作（未指向 root）：%q", detail.Hint)
	}
}

// waitRealPIDFile 等待真实子进程把自身 PID 写进文件（真实 exec 起来的证据）。
func waitRealPIDFile(t *testing.T, path string, budget time.Duration) int {
	t.Helper()
	deadline := time.Now().Add(budget)
	var lastErr error
	for {
		data, err := os.ReadFile(path)
		if err == nil {
			pid, scanErr := strconv.Atoi(strings.TrimSpace(string(data)))
			if scanErr == nil && pid > 0 {
				return pid
			}
			lastErr = fmt.Errorf("PID 文件内容非法：%q", string(data))
		} else {
			lastErr = err
		}
		if time.Now().After(deadline) {
			t.Fatalf("等待 %s 超时（%s）：%v", path, budget, lastErr)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// requireRealProcessGone 断言真实子进程已被 Wait 回收：kill(pid, 0) 必须是 ESRCH。
func requireRealProcessGone(t *testing.T, pid int) {
	t.Helper()
	if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("真实子进程 pid=%d 未被回收（kill(pid,0)=%v，期望 ESRCH）", pid, err)
	}
}

// realLastNonEmptyLine 取多行输出的最后一条非空行（错误里带原文，不刷屏）。
func realLastNonEmptyLine(text string) string {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	for index := len(lines) - 1; index >= 0; index-- {
		if line := strings.TrimSpace(lines[index]); line != "" {
			return line
		}
	}
	return ""
}
