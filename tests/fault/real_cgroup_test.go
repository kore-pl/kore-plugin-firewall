//go:build linux

package fault

import (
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

// TestRealCgroupOOMStandIn 真实 cgroup 超限（内核 OOM → SIGKILL，ADR-0072 §1.1 b）：
//
//	生产 execRunner（Runner 留空）以替身脚本为 argv[0] 执行 `iptables -S`；
//	替身 exec `systemd-run --user --scope -p MemoryMax=32M -p MemorySwapMax=0
//	-p OOMPolicy=continue <工作负载>`，把真实工作负载放进 systemd 创建的
//	真实 cgroup v2 scope。工作负载做 64 MiB 真实内存分配（≫ 32 MiB 限额），
//	内核 OOM killer 发送真实 SIGKILL：systemd-run 以 137（128+SIGKILL）退出，
//	替身进程的 stderr（unit 名、cgroup 路径、memory.max、Broken pipe 旁证）
//	由 systemd-run 透传进生产 execRunner 的 stderr，commandError 归 E_UPSTREAM。
//
// 断言链（每环都是真实内核/真实 systemd 证据，不是进程内构造）：
//  1. 替身 PID 真实存活，/proc/<pid>/cgroup 落在本测试命名的 scope 内（父进程直读内核）；
//  2. 该 scope 的 memory.max == 33554432（父进程直读内核，MemoryMax=32M 已生效）；
//  3. 方法收敛 <9s（不是生产 10s 超时路径），错误码 E_UPSTREAM，message 含真实 unit 名；
//  4. 替身已被回收（kill(pid,0)=ESRCH）；
//  5. scope 无残留：systemctl --user show -p LoadState 收敛到 not-found；
//  6. journal --user 有内核 OOM 原文（systemd 记录「OOM killer killed ...」）。
//
// 环境探测失败（无 systemd-run / 非 cgroup v2 / 用户管理器不可达 / journalctl 缺失）
// 时 skip 并打印复现命令与原始输出；前提满足后机制失败一律硬红，不降级为 skip。
func TestRealCgroupOOMStandIn(t *testing.T) {
	requireRealFault(t)

	systemdRun := requireRealBin(t, "systemd-run",
		"复现命令 `systemd-run --user --scope -p MemoryMax=32M -p MemorySwapMax=0 -p OOMPolicy=continue <替身工作负载>`")
	requireRealBin(t, "sh", "替身脚本解释器（kill -9 <pid> 同类）")
	requireRealBin(t, "dd", "工作负载 `dd if=/dev/zero bs=1M count=64`")
	requireRealBin(t, "tr", "工作负载 NUL→x 转换 `tr '\\0' 'x'`")
	requireRealBin(t, "systemctl", "残留 scope 核对 `systemctl --user show -p LoadState <unit>`")
	journalctl := requireRealBin(t, "journalctl", "内核 OOM journal 证据 `journalctl --user --since <t> --no-pager`")
	requireCgroupV2(t)
	ensureRealUserManager(t, systemdRun)

	dir := t.TempDir()
	payloadPath := filepath.Join(dir, "fw-standin-payload")
	wrapperPath := filepath.Join(dir, "iptables")
	pidPath := filepath.Join(dir, "standin.pid")
	writeRealCgroupScript(t, payloadPath, realCgroupPayloadBody)
	// 统一命名：工作负载 scope 由替身脚本创建，名字在这里预先定好并登记收尾。
	// 命名不影响任何证据链断言——unit 名仍从 /proc/<pid>/cgroup 直读，不从脚本回传。
	workUnit := newFaultScopeUnit("standin")
	registerFaultScopeCleanup(t, workUnit)
	writeRealCgroupScript(t, wrapperPath, fmt.Sprintf(realCgroupWrapperBody, systemdRun, workUnit, payloadPath))
	// 环境经生产 execRunner → 替身 → systemd-run → 工作负载原样传递（commandEnv 只改 locale）。
	t.Setenv(realCgroupPayloadEnv, payloadPath)
	t.Setenv(realCgroupStandInPidEnv, pidPath)

	runtime := newRealRuntime(t, fwop.Options{
		Resolve: func(name string) (string, bool) {
			if name == fwop.BackendIptables {
				return wrapperPath, true
			}
			return "", false
		},
		// Runner 留空 = 生产 execRunner：真实 fork/exec + 10s context 上限。
	})

	start := time.Now()
	since := start.Format("2006-01-02 15:04:05")
	out := callInBackground(runtime, "firewall.rules", `{"backend":"iptables"}`)
	pid := waitRealPIDFile(t, pidPath, 10*time.Second)
	if err := syscall.Kill(pid, 0); err != nil {
		t.Fatalf("替身工作负载 pid=%d 未存活，无法读取内核 cgroup 证据：%v", pid, err)
	}
	relPath := realCgroupRelPath(t, pid)
	if !strings.HasSuffix(relPath, ".scope") {
		t.Fatalf("工作负载 cgroup=%s 不在 systemd scope 内（scope 未生效）", relPath)
	}
	unit := filepath.Base(relPath)
	memoryMax := realScopeMemoryMax(t, relPath)
	if memoryMax != realCgroupMemoryMaxBytes {
		t.Fatalf("scope %s 的 memory.max=%d，期望 %d（MemoryMax=32M 未生效）", relPath, memoryMax, realCgroupMemoryMaxBytes)
	}

	outcome := awaitRealCall(t, out, 20*time.Second)
	elapsed := time.Since(start)

	requireRealFailure(t, outcome, pluginapi.E_UPSTREAM, unit)
	if strings.Contains(outcome.perr.Message, "超时") {
		t.Fatalf("错误走了生产 10s 超时路径而不是内核 OOM 击杀：%q", outcome.perr.Message)
	}
	if elapsed >= 9*time.Second {
		t.Fatalf("方法收敛耗时 %.2fs ≥ 9s，更像生产超时路径而非 OOM 击杀", elapsed.Seconds())
	}
	requireRealProcessGone(t, pid)
	realWaitScopeGone(t, unit)
	realRequireJournalOOMKill(t, journalctl, unit, since)
	t.Logf("真实 cgroup OOM 证据：工作负载 pid=%d 在 %s 内（父进程直读 memory.max=%d 字节）；64 MiB 分配 → 内核 OOM killer SIGKILL，%.2fs 返回 %s（%q）；journal 有 OOM 原文；scope 已 GC（LoadState=not-found，无残留）",
		pid, relPath, memoryMax, elapsed.Seconds(), outcome.perr.Code, outcome.perr.Message)
}

// realCgroupStandInPidEnv 把替身工作负载的 PID 文件路径传进 systemd-run 的 scope 环境。
const realCgroupStandInPidEnv = "KORE_REAL_CGROUP_STANDIN_PID_FILE"

// realCgroupPayloadEnv 把工作负载脚本路径传给替身入口（systemd-run 的目标命令）。
const realCgroupPayloadEnv = "KORE_REAL_CGROUP_PAYLOAD"

// realCgroupMemoryMaxBytes 与 systemd-run -p MemoryMax=32M 一致（内核单位：字节）。
const realCgroupMemoryMaxBytes = int64(32 << 20)

// cgroupV2SuperMagic 是 linux/magic.h 的 CGROUP2_SUPER_MAGIC（0x63677270 = "cgroup"）。
const cgroupV2SuperMagic = 0x63677270

// realCgroupPayloadBody 是替身工作负载：登记真实 PID、把自身 cgroup 与 memory.max
// 写进 stderr（随 systemd-run 透传进生产错误原文），然后做真实内存工作。
// 存活路径的 stderr 会把「MemoryMax 未生效」带进生产错误，测试据此硬红，不静默。
const realCgroupPayloadBody = `#!/bin/sh
printf '%s\n' "$$" > "$KORE_REAL_CGROUP_STANDIN_PID_FILE"
cg=$(tail -1 /proc/$$/cgroup)
echo "kore-fw-cgroup-standin: pid=$$ cgroup=$cg" >&2
echo "kore-fw-cgroup-standin: memory.max=$(cat "/sys/fs/cgroup${cg#0::}/memory.max" 2>&1)" >&2
sleep 2
v=$(dd if=/dev/zero bs=1M count=64 2>/dev/null | tr '\0' 'x')
echo "kore-fw-cgroup-standin: survived ${#v} bytes（MemoryMax=32M 未生效，内核 OOM 未触发）" >&2
sleep 15
`

// realCgroupWrapperBody 是 Resolve 返回的 nft/iptables 替身入口：
// 生产 execRunner 的 argv[0]；真实工作负载在 MemoryMax=32M 的 scope 里执行。
const realCgroupWrapperBody = `#!/bin/sh
# nft/iptables 替身：真实工作负载由 systemd scope 承载（MemoryMax=32M，OOMPolicy=continue）。
exec %s --user --quiet --collect --scope --unit=%s -p MemoryMax=32M -p MemorySwapMax=0 -p OOMPolicy=continue %q
`

// writeRealCgroupScript 写入可执行脚本（t.TempDir 由测试框架清理，不留临时文件）。
func writeRealCgroupScript(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatalf("写入替身脚本 %s 失败：%v", path, err)
	}
}

// requireCgroupV2 探测 /sys/fs/cgroup 是 unified cgroup v2；不是则 skip 并打印探测结论。
func requireCgroupV2(t *testing.T) {
	t.Helper()
	var stat syscall.Statfs_t
	if err := syscall.Statfs("/sys/fs/cgroup", &stat); err != nil {
		skipRealFault(t, fmt.Sprintf("不可用环境：statfs /sys/fs/cgroup 失败（%v）；复现命令 `stat -fc %%T /sys/fs/cgroup`", err))
	}
	if stat.Type != cgroupV2SuperMagic {
		skipRealFault(t, fmt.Sprintf("不可用环境：/sys/fs/cgroup 不是 cgroup v2（magic=0x%x，期望 0x63677270）；复现命令 `stat -fc %%T /sys/fs/cgroup`", stat.Type))
	}
}

// ensureRealUserManager 探测用户 systemd 管理器可达：XDG_RUNTIME_DIR 缺失但标准
// 用户运行时目录存在时补齐（不伪造，仅还原标准会话环境）；探测 systemd-run
// --user --scope true 必须退出 0，否则 skip 并打印原文。
func ensureRealUserManager(t *testing.T, systemdRun string) {
	t.Helper()
	if os.Getenv("XDG_RUNTIME_DIR") == "" {
		runtimeDir := fmt.Sprintf("/run/user/%d", os.Getuid())
		info, err := os.Stat(runtimeDir)
		if err != nil || !info.IsDir() {
			skipRealFault(t, fmt.Sprintf("不可用环境：无用户 systemd 管理器（XDG_RUNTIME_DIR 未设且 %s 不存在）；复现命令 `XDG_RUNTIME_DIR=/run/user/$(id -u) systemd-run --user --scope true`", runtimeDir))
		}
		t.Setenv("XDG_RUNTIME_DIR", runtimeDir)
	}
	// 探测也走统一命名：不带 --unit 会生成不可预测的 run-p*.scope，失败记账无从枚举。
	probeUnit := newFaultScopeUnit("probe")
	registerFaultScopeCleanup(t, probeUnit)
	probeOut, probeErr := exec.Command(systemdRun, "--user", "--scope", "--unit="+probeUnit, "true").CombinedOutput()
	if probeErr != nil {
		skipRealFault(t, fmt.Sprintf(
			"不可用环境：systemd-run --user --scope true 探测失败（退出 %v；原文：%s）；复现命令 `systemd-run --user --scope true`",
			probeErr, realLastNonEmptyLine(string(probeOut))))
	}
}

// realCgroupRelPath 读 /proc/<pid>/cgroup 的 0:: 统一层级行，返回内核 cgroup 相对路径。
func realCgroupRelPath(t *testing.T, pid int) string {
	t.Helper()
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		t.Fatalf("读取 /proc/%d/cgroup 失败（工作负载已死或 pid 非法）：%v", pid, err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if rest, ok := strings.CutPrefix(line, "0::"); ok {
			return strings.TrimSpace(rest)
		}
	}
	t.Fatalf("/proc/%d/cgroup 没有 0:: 统一层级行（非 cgroup v2 命名空间）：%q", pid, string(data))
	return ""
}

// realScopeMemoryMax 直读内核 scope cgroup 的 memory.max（字节），存活期证据。
func realScopeMemoryMax(t *testing.T, relPath string) int64 {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("/sys/fs/cgroup", relPath, "memory.max"))
	if err != nil {
		t.Fatalf("读取 %s/memory.max 失败（cgroup 子树不可读，无法证明 MemoryMax 生效）：%v", relPath, err)
	}
	value := strings.TrimSpace(string(data))
	if value == "max" {
		t.Fatalf("%s/memory.max=max，MemoryMax=32M 未生效", relPath)
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		t.Fatalf("%s/memory.max=%q 不是合法字节数：%v", relPath, value, err)
	}
	return parsed
}

// realWaitScopeGone 断言 scope 单元收敛到 LoadState=not-found（无残留）。
// OOM 后 scope 自动 GC（本机实测即使不加 --collect 也不残留 failed 单元）。
func realWaitScopeGone(t *testing.T, unit string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		out, err := exec.Command("systemctl", "--user", "show", "-p", "LoadState", "--value", unit).Output()
		if err != nil {
			t.Fatalf("查询 scope %s 状态失败：%v", unit, err)
		}
		if state := strings.TrimSpace(string(out)); state == "not-found" {
			return
		} else if time.Now().After(deadline) {
			t.Fatalf("scope %s 收敛 5s 后仍残留（LoadState=%q），存在残留单元", unit, state)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// realRequireJournalOOMKill 在用户 journal 里找本 unit 的内核 OOM 原文
// （systemd 259 原文：`<unit>: The kernel OOM killer killed some processes in this unit.`，
// 按行内含 unit 名 + 不区分大小写 oom 断言，规避 systemd 文案翻译差异）。
func realRequireJournalOOMKill(t *testing.T, journalctl, unit, since string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		out, err := exec.Command(journalctl, "--user", "--since", since, "--no-pager").CombinedOutput()
		if err != nil {
			t.Fatalf("journalctl --user 读取失败：%v（原文：%s）", err, realLastNonEmptyLine(string(out)))
		}
		for _, line := range strings.Split(string(out), "\n") {
			if strings.Contains(line, unit) && strings.Contains(strings.ToLower(line), "oom") {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("journal（--since %s）未找到 %s 的内核 OOM 原文，OOM 击杀证据不完整", since, unit)
		}
		time.Sleep(200 * time.Millisecond)
	}
}
