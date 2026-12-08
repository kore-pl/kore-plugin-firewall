package fwop

import (
	"encoding/json"
	"testing"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// TestSwitchZeroParamWriteIsNotInvalid 是 G-33 判据 A1（写操作零参数不得返回
// E_INVALID）的 in-process 回归证明。
//
// 为什么选 firewall.enable / firewall.disable：它们是 info.json 声明的
// system:admin 写方法（真实会切换宿主 ufw 开关），而入参 switchParams 只有
// 一个可选字段 dry_run —— 空对象 {} 就是它们契约上最诚实、最 irreducible 的
// 调用形态：不指定 dry_run 时按配置默认（本测试为 false），直接走写执行面。
// 本插件其余写方法（allowPort / denyPort / deleteRule）都必须显式给出 port /
// index，传 {} 返回 E_INVALID「缺少必填参数」是正确提示，强行让它成功等于
// 替用户猜端口/猜规则，是 UX 事故；因此不拿它们做零参数断言。
//
// 全程 in-process + fake 级替身：newSwitchRuntime 注入 fakeRunner + stubResolver，
// 并注入记录型 rootAction 假通道。enable/disable 的执行路径由 switch.go:44 的
// isRoot() 决定：root 直接执行固定 argv（fakeRunner 记录），非 root 经假通道
// 记录 action id。两条路径都不碰真实 ufw / 系统状态 / 网络（G-29）。
// 执行面命中由「对应替身记录到 enable / disable 各一次」+ 结果 Applied=true 证明；
// 断言结果不是 E_INVALID（允许 success / E_NEED_ROOT / E_UNAVAILABLE /
// E_CONFIRM_REQUIRED，本用例真实契约是 success），错误时必须有可操作说明。
func TestSwitchZeroParamWriteIsNotInvalid(t *testing.T) {
	var actions []string
	var argCalls int
	rt := newSwitchRuntime(t, func(id string, args []string) ([]byte, int, error) {
		actions = append(actions, id)
		argCalls += len(args)
		return nil, 0, nil
	})

	for _, tc := range []struct{ method, wantVerb string }{
		{"firewall.enable", "enable"},
		{"firewall.disable", "disable"},
	} {
		t.Run(tc.method, func(t *testing.T) {
			// 与真实请求同一入口 Call()：零参数写操作（空对象，无任何字段）。
			raw, perr := rt.Call(tc.method, json.RawMessage(`{}`))
			if perr != nil {
				if perr.Code == pluginapi.E_INVALID {
					t.Fatalf("%s 零参数写返回 E_INVALID（违反 G-33 A1）: %s", tc.method, perr.Message)
				}
				if perr.Code != CodeNeedRoot && perr.Code != "E_UNAVAILABLE" && perr.Code != "E_CONFIRM_REQUIRED" {
					t.Fatalf("%s 零参数写返回不允许的错误: code=%s message=%s", tc.method, perr.Code, perr.Message)
				}
				if perr.Message == "" {
					t.Fatalf("%s 零参数写错误缺少可操作说明: %+v", tc.method, perr)
				}
				if perr.Code == CodeNeedRoot {
					var detail struct {
						Hint string `json:"hint"`
					}
					if err := json.Unmarshal(perr.Detail, &detail); err != nil || detail.Hint == "" {
						t.Fatalf("%s 的 E_NEED_ROOT 必须带可操作 hint: %v / %s", tc.method, err, perr.Detail)
					}
				}
				t.Logf("%s 零参数写返回允许的环境性错误 code=%s message=%s", tc.method, perr.Code, perr.Message)
				return
			}
			result := decodeWrite(t, raw)
			if !result.Applied || result.DryRun || result.Backend != BackendUFW {
				t.Fatalf("%s 零参数写结果不符: %+v", tc.method, result)
			}
			if len(result.Command) != 2 || result.Command[1] != tc.wantVerb {
				t.Fatalf("%s 零参数写命令不符: %v", tc.method, result.Command)
			}
		})
	}

	// 证明写执行面真的被走到。两条合法路径都由同一个零参数入口触发：
	//  root 进程按 ADR-0018 直接执行固定 argv（switch.go:44-50），
	//  非 root 进程经 root-action 通道执行固定 action id（switch.go:51-55）。
	// 测试进程身份不固定，按 isRoot() 断言对应替身，而不是假设非 root。
	runnerCalls := rt.runner.(*fakeRunner).calls
	if isRoot() {
		if len(actions) != 0 || argCalls != 0 {
			t.Fatalf("root 直执行不得走假通道: actions=%v argCalls=%d", actions, argCalls)
		}
		if len(runnerCalls) != 2 {
			t.Fatalf("root 直执行次数=%d，期望 2：%v", len(runnerCalls), runnerCalls)
		}
		for i, verb := range []string{"enable", "disable"} {
			argv := runnerCalls[i]
			if len(argv) != 2 || argv[0] != "/usr/sbin/ufw" || argv[1] != verb {
				t.Fatalf("root 直执行 argv 不符: got %v want [/usr/sbin/ufw %s]", argv, verb)
			}
		}
		return
	}
	want := []string{"ufw-enable", "ufw-disable"}
	if len(actions) != len(want) {
		t.Fatalf("假通道调用次数=%d，期望 %d：%v", len(actions), len(want), actions)
	}
	for i := range want {
		if actions[i] != want[i] {
			t.Fatalf("假通道 action id 不符: got %v want %v", actions, want)
		}
	}
	if argCalls != 0 {
		t.Fatalf("enable/disable 不应附带参数，实际 %d 个", argCalls)
	}
	if len(runnerCalls) != 0 {
		t.Fatalf("非 root 不得直接执行命令（fake 记录）: %v", runnerCalls)
	}
}
