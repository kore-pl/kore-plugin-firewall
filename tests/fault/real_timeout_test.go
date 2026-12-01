//go:build linux

package fault

import (
	"syscall"
	"testing"
	"time"

	"github.com/pengtang1024/kore-plugin-firewall/internal/fwop"
	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// TestRealTimeoutSlowStandIn 真实超时（真实慢子进程 + 生产预算）：
//
//	生产 execRunner（Runner 留空）启动 ufw 替身，替身登记真实 PID 后
//	`exec sleep 30`（真实慢子进程，远超生产 commandTimeout=10s）。
//	生产 10s context 到期后 exec.CommandContext 发送真实 SIGKILL，
//	生产把 ctx 超时改写为「命令超时（10s）」→ commandError → E_UPSTREAM
//	（stderr 为空，detail 取 err 原文），不经过任何 FaultError 构造注入。
//
// 断言：错误码 E_UPSTREAM 且 message 含生产预算原文「命令超时（10s）」与替身
// argv（allow 路径）、收敛耗时落在 [9s,15s)（10s 预算上下界）、子进程已被
// Wait 回收（kill(pid,0)=ESRCH）、不返回结果体。
func TestRealTimeoutSlowStandIn(t *testing.T) {
	requireRealFault(t)
	script, pidPath := killableUfwStandIn(t)

	runtime := newRealRuntime(t, fwop.Options{
		Resolve: func(name string) (string, bool) {
			if name == fwop.BackendUFW {
				return script, true
			}
			return "", false
		},
		// Runner 留空 = 生产 execRunner：真实 fork/exec + 10s context 上限。
	})

	start := time.Now()
	out := callInBackground(runtime, "firewall.allowPort", `{"port":8080,"proto":"tcp"}`)
	pid := waitRealPIDFile(t, pidPath, 10*time.Second)
	if err := syscall.Kill(pid, 0); err != nil {
		t.Fatalf("ufw 替身 pid=%d 未存活，无法验证真实慢子进程：%v", pid, err)
	}
	outcome := awaitRealCall(t, out, 20*time.Second)
	elapsed := time.Since(start)

	requireRealFailure(t, outcome, pluginapi.E_UPSTREAM, "命令超时（10s）", script, "allow")
	if elapsed < 9*time.Second || elapsed > 15*time.Second {
		t.Fatalf("收敛耗时 %.2fs 落在 [9s,15s) 之外，不像生产 commandTimeout=10s 的真实超时", elapsed.Seconds())
	}
	requireRealProcessGone(t, pid)
	t.Logf("真实超时证据：慢替身 pid=%d（%s exec sleep 30）被生产 commandTimeout=10s 的 context SIGKILL；%.2fs 返回 %s（%q）；子进程已回收（kill(pid,0)=ESRCH）",
		pid, script, elapsed.Seconds(), outcome.perr.Code, outcome.perr.Message)
}
