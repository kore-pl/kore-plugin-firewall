//go:build linux

// 真实 ENOSPC 用例：父进程用 `unshare -rm` 复跑同一测试二进制，在子进程的
// user+mount 命名空间里把 64 KiB tmpfs 挂到状态目录并打满；随后走生产
// firewall.bruteSet → iplistStore.saveLocked 的持久化写，由内核返回真实 ENOSPC。
//
// 子进程里的断言全部硬失败（不 skip），父进程只做环境探测与结论转述——
// 避免「子进程 skip、父进程 exit 0」的假通过。
package fault

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/pengtang1024/kore-plugin-firewall/internal/fwop"
	"github.com/pengtang1024/kore/pkg/pluginapi"
)

const (
	// realENOSPCStateDirEnv 把「已挂 64 KiB tmpfs 的状态目录」传给复用的测试二进制。
	realENOSPCStateDirEnv = "KORE_REAL_ENOSPC_STATE_DIR"
	// realENOSPCChildCase 是子进程过滤表达式：父进程复跑同一二进制时只跑它。
	realENOSPCChildCase = "^TestRealENOSPCStatePersist$"
	// realENOSPCTmpfsSize 是 tmpfs 容量：远小于填充写入量（200 KiB）。
	realENOSPCTmpfsSize = "64k"
	// realENOSPCFillKiB 是打满 tmpfs 的写入量（200 KiB ≫ 64 KiB 限额）。
	realENOSPCFillKiB = 200
)

// TestRealENOSPCStatePersist 真实 ENOSPC（磁盘满）：父进程探测 unshare/tmpfs，
// 在子进程里打满 64 KiB tmpfs 后调用生产 firewall.bruteSet；iplistStore.saveLocked
// 的 os.CreateTemp/Write 由内核返回 ENOSPC，方法归 E_INTERNAL，且无半写残留。
func TestRealENOSPCStatePersist(t *testing.T) {
	requireRealFault(t)
	if stateDir := os.Getenv(realENOSPCStateDirEnv); stateDir != "" {
		requireRealENOSPCStatePersist(t, stateDir)
		return
	}

	unshare := requireRealBin(t, "unshare", "复现命令 `unshare -rm sh -c 'mount -t tmpfs -o size=64k tmpfs <dir> && dd if=/dev/zero of=<dir>/x bs=1024 count=200'`")
	sh := requireRealBin(t, "sh", "复现命令 `dd if=/dev/zero of=/dev/full bs=1024 count=1`")
	binary, err := os.Executable()
	if err != nil {
		t.Fatalf("定位测试二进制失败：%v", err)
	}
	dir := t.TempDir()

	// 环境探测：同一命名空间里挂 64 KiB tmpfs 并写 200 KiB，必须拿到内核 ENOSPC。
	// 不具备 user/mount 命名空间或 tmpfs 限额的宿主在这里 skip，并打印复现命令与原文。
	probe := `mount -t tmpfs -o size=` + realENOSPCTmpfsSize + ` tmpfs "$1" || exit 97
dd if=/dev/zero of="$1/probe.bin" bs=1024 count=` + fmt.Sprint(realENOSPCFillKiB) + `
exit $?`
	probeOut, probeErr := exec.Command(unshare, "-rm", sh, "-c", probe, "sh", dir).CombinedOutput()
	if probeErr == nil || !strings.Contains(string(probeOut), "No space left on device") {
		skipRealFault(t, fmt.Sprintf(
			"不可用环境：user/mount 命名空间或 tmpfs 限额不可用（退出：%v；原文：%s）；复现命令 `unshare -rm sh -c 'mount -t tmpfs -o size=64k tmpfs <dir> && dd if=/dev/zero of=<dir>/x bs=1024 count=200'`",
			probeErr, realLastNonEmptyLine(string(probeOut))))
	}

	// 子用例：同一二进制在新命名空间内只跑本用例，断言落在生产持久化写路径上。
	child := `mount -t tmpfs -o size=` + realENOSPCTmpfsSize + ` tmpfs "$1" || exit 97
exec "$2" -test.run="$3" -test.v -test.timeout=120s`
	cmd := exec.Command(unshare, "-rm", sh, "-c", child, "sh", dir, binary, realENOSPCChildCase)
	cmd.Env = append(os.Environ(), realFaultGate+"=1", realENOSPCStateDirEnv+"="+dir)
	childOut, childErr := cmd.CombinedOutput()
	if childErr != nil {
		t.Fatalf("真实 ENOSPC 子用例失败（退出 %v）：\n%s", childErr, childOut)
	}
	if !strings.Contains(string(childOut), "真实 ENOSPC 证据") {
		t.Fatalf("子用例退出 0 但没有 ENOSPC 证据标记（skip 不等于通过）：\n%s", childOut)
	}
	for _, line := range strings.Split(string(childOut), "\n") {
		if strings.Contains(line, "真实 ENOSPC 证据") {
			t.Logf("子用例证据：%s", strings.TrimSpace(line))
		}
	}
}

// requireRealENOSPCStatePersist 是命名空间内的子用例：状态目录是已满的 64 KiB tmpfs，
// 走生产 firewall.bruteSet → iplistStore.saveLocked，断言内核 ENOSPC 被读成 E_INTERNAL。
func requireRealENOSPCStatePersist(t *testing.T, stateDir string) {
	t.Helper()

	// 证据 0：目录容量确实是 64 KiB（tmpfs 限额已生效，不是普通目录）。
	var stat syscall.Statfs_t
	if err := syscall.Statfs(stateDir, &stat); err != nil {
		t.Fatalf("statfs %s 失败：%v", stateDir, err)
	}
	totalBytes := stat.Blocks * uint64(stat.Bsize)
	if totalBytes == 0 || totalBytes > 128<<10 {
		t.Fatalf("状态目录容量 = %d 字节，期望 ≤128 KiB 的 tmpfs 限额（限额未生效）", totalBytes)
	}

	// 证据 1：控制组——内核对本目录的 200 KiB 写入真的返回 ENOSPC。
	filler := filepath.Join(stateDir, "fill.bin")
	if err := os.WriteFile(filler, make([]byte, realENOSPCFillKiB<<10), 0o600); !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("控制组：写 %d KiB 未返回 ENOSPC，而是 %v", realENOSPCFillKiB, err)
	}
	probePath := filepath.Join(stateDir, "probe.bin")
	probeErr := os.WriteFile(probePath, []byte("kore-firewall-real-enospc-probe"), 0o600)
	_ = os.Remove(probePath)
	if !errors.Is(probeErr, syscall.ENOSPC) {
		t.Fatalf("状态目录已被打满但小写入未返回 ENOSPC（err=%v）", probeErr)
	}

	// 证据 2：生产持久化写路径。bruteSet 只改内存配置后调用 saveLocked，
	// 不依赖 nft / root-action；ENOSPC 来自内核对状态目录的真实写入。
	runtime := newRealRuntime(t, fwop.Options{
		StateDir: stateDir,
		Resolve:  func(string) (string, bool) { return "", false },
	})
	raw, perr := runtime.Call("firewall.bruteSet", json.RawMessage(`{"threshold":6}`))
	requireRealFailure(t, realCallOutcome{raw: raw, perr: perr}, pluginapi.E_INTERNAL, "保存防爆破配置失败", "no space left on device")

	// 证据 3：无半写残留——saveLocked 的 defer 必须删除未 rename 的临时文件。
	entries, err := os.ReadDir(stateDir)
	if err != nil {
		t.Fatalf("读取状态目录失败：%v", err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
		if strings.HasPrefix(entry.Name(), ".iplist-") {
			t.Fatalf("发现半写临时文件残留：%s", entry.Name())
		}
	}
	if len(names) != 1 || names[0] != "fill.bin" {
		t.Fatalf("状态目录残留 = %v，期望只有填充文件 fill.bin", names)
	}
	t.Logf("真实 ENOSPC 证据：tmpfs 容量 %d 字节；%d KiB 填充 → 内核 ENOSPC；firewall.bruteSet → %s（%q）；状态目录无 .iplist-* 半写残留",
		totalBytes, realENOSPCFillKiB, perr.Code, perr.Message)
}
