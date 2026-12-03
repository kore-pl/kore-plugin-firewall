package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// TestValidateFirewallIPCases 覆盖地址族、归一化与非法输入。
func TestValidateFirewallIPCases(t *testing.T) {
	cases := []struct {
		name       string
		ip         string
		wantOK     bool
		wantFamily string
		wantNormal string
		wantCIDR   bool
	}{
		{"IPv6 地址", "2001:DB8:0:0::1", true, "ipv6", "2001:db8::1", false},
		{"IPv6 环回", "::1", true, "ipv6", "::1", false},
		{"IPv6 网段", "2001:db8:0:1::/64", true, "ipv6", "2001:db8:0:1::/64", true},
		{"IPv4 地址", "203.0.113.7", true, "ipv4", "203.0.113.7", false},
		{"IPv4 网段归一化", "10.1.2.3/8", true, "ipv4", "10.0.0.0/8", true},
		{"IPv4-mapped 按 v4 处理", "::ffff:203.0.113.7", true, "ipv4", "203.0.113.7", false},
		{"空值", "", false, "", "", false},
		{"主机名", "example.com", false, "", "", false},
		{"注入字符", "1.2.3.4;rm -rf /", false, "", "", false},
		{"IPv4 前缀越界", "0.0.0.0/33", false, "", "", false},
		{"IPv6 前缀越界", "2001:db8::/129", false, "", "", false},
		{"IPv6 zone id", "fe80::1%eth0", false, "", "", false},
		{"IPv4-mapped 网段", "::ffff:10.0.0.0/104", false, "", "", false},
		{"IPv6 双压缩", "::1::2", false, "", "", false},
		{"超长", strings.Repeat("1", 65), false, "", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			check, err := validateFirewallIP(tc.ip)
			if !tc.wantOK {
				if err == nil {
					t.Fatalf("%q 应被拒绝，实际通过：%+v", tc.ip, check)
				}
				return
			}
			if err != nil {
				t.Fatalf("%q 应通过校验：%v", tc.ip, err)
			}
			if !check.Valid || check.Family != tc.wantFamily || check.Normalized != tc.wantNormal || check.CIDR != tc.wantCIDR {
				t.Fatalf("%q 结果不符：%+v", tc.ip, check)
			}
		})
	}
}

// TestValidateFirewallIPFamily 锁死地址族判据：ParseIP 成功且 To4()==nil 才算 IPv6。
func TestValidateFirewallIPFamily(t *testing.T) {
	for _, ip := range []string{"2001:db8::1", "fe80::1", "::", "::1", "2001:db8::/32"} {
		check, err := validateFirewallIP(ip)
		if err != nil || check.Family != "ipv6" {
			t.Fatalf("%s 应判定为 ipv6，实际 %+v（err=%v）", ip, check, err)
		}
	}
	for _, ip := range []string{"203.0.113.7", "10.0.0.0/8", "::ffff:203.0.113.7", "0.0.0.0/0"} {
		check, err := validateFirewallIP(ip)
		if err != nil || check.Family != "ipv4" {
			t.Fatalf("%s 应判定为 ipv4，实际 %+v（err=%v）", ip, check, err)
		}
	}
}

// TestIPValidateParams 验证方法入口的参数解析与错误码。
func TestIPValidateParams(t *testing.T) {
	result, perr := ipValidateParams(json.RawMessage(`{"ip":"2001:db8::1"}`))
	if perr != nil {
		t.Fatalf("合法参数不应失败：%v", perr)
	}
	var check firewallIPCheck
	if err := json.Unmarshal(result, &check); err != nil || check.Family != "ipv6" {
		t.Fatalf("结果不符：%s（err=%v）", result, err)
	}
	if _, perr := ipValidateParams(json.RawMessage(`not-json`)); perr == nil || perr.Code != pluginapi.E_INVALID {
		t.Fatalf("坏 JSON 应返回 E_INVALID，实际 %v", perr)
	}
	if _, perr := ipValidateParams(json.RawMessage(`{"ip":"example.com"}`)); perr == nil || perr.Code != pluginapi.E_INVALID {
		t.Fatalf("非法 IP 应返回 E_INVALID，实际 %v", perr)
	}
}
