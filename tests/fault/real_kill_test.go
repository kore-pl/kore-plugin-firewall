//go:build linux

package fault

import (
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pengtang1024/kore-plugin-firewall/internal/fwop"
	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// TestRealSIGKILLStandInUfw 真实 SIGKILL（kill -9）：
//
//	生产 execRunner（Runner 留空）用 exec.CommandContext 启动 ufw 替身脚本，
//	argv 由 Allow 生产代码构造；测试等替身登记真实 PID 后从外部发送 SIGKILL。
//
// 生产 commandError 收到的是 Wait 的原生 *exec.ExitError（"signal: killed"），
// 不是 FaultError 构造注入；classify 归 E_UPSTREAM。断言：方法收敛、不返回结果体、
// 错误原文是 signal: killed、不是 10s 超时路径、子进程已被回收。
func TestRealSIGKILLStandInUfw(t *testing.T) {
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

	out := callInBackground(runtime, "firewall.allowPort", `{"port":8080,"proto":"tcp"}`)
	pid := waitRealPIDFile(t, pidPath, 10*time.Second)
	if err := syscall.Kill(pid, 0); err != nil {
		t.Fatalf("ufw 替身 pid=%d 未存活，无法验证 SIGKILL：%v", pid, err)
	}
	start := time.Now()
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatalf("向 ufw 替身 pid=%d 发送 SIGKILL 失败：%v", pid, err)
	}
	outcome := awaitRealCall(t, out, 5*time.Second)
	elapsed := time.Since(start)

	requireRealFailure(t, outcome, pluginapi.E_UPSTREAM, "signal: killed", script, "allow")
	if strings.Contains(outcome.perr.Message, "超时") {
		t.Fatalf("错误信息走了超时路径而不是 SIGKILL（10s context 未被触发）：%q", outcome.perr.Message)
	}
	requireRealProcessGone(t, pid)
	t.Logf("真实 SIGKILL 证据：生产 execRunner 启动 ufw 替身 pid=%d（argv 含 %s）；外部发送 SIGKILL 后 %.1fms 返回 %s（%q）；子进程已回收（kill(pid,0)=ESRCH）",
		pid, script, float64(elapsed.Microseconds())/1000.0, outcome.perr.Code, outcome.perr.Message)
}

// TestRealSIGKILLStandInStatus 真实 SIGKILL 的只读方法面：status 不返回协议错误，
// 真实信号死亡必须落在 error 字段（available=false），不能被渲染成「无数据」。
func TestRealSIGKILLStandInStatus(t *testing.T) {
	requireRealFault(t)
	script, pidPath := killableUfwStandIn(t)

	runtime := newRealRuntime(t, fwop.Options{
		Resolve: func(name string) (string, bool) {
			if name == fwop.BackendUFW {
				return script, true
			}
			return "", false
		},
	})

	out := callInBackground(runtime, "firewall.status", `{}`)
	pid := waitRealPIDFile(t, pidPath, 10*time.Second)
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatalf("向 ufw 替身 pid=%d 发送 SIGKILL 失败：%v", pid, err)
	}
	outcome := awaitRealCall(t, out, 5*time.Second)
	if outcome.perr != nil {
		t.Fatalf("status 不应返回协议错误：%+v", outcome.perr)
	}
	if outcome.raw == nil {
		t.Fatal("status 未返回结果体")
	}
	text := string(outcome.raw)
	if !strings.Contains(text, "signal: killed") {
		t.Fatalf("status 结果未保留真实 SIGKILL 原文：%s", text)
	}
	if !strings.Contains(text, `"available":false`) {
		t.Fatalf("status 在真实信号死亡后仍报可用：%s", text)
	}
	requireRealProcessGone(t, pid)
	t.Logf("真实 SIGKILL(status) 证据：pid=%d 被 SIGKILL；status 结果=%s", pid, text)
}
