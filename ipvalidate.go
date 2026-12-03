package main

// 防火墙 IP 名单地址校验（原主壳 /api/v1/firewall/ip/validate，P2 迁入插件）。
//
// 纯函数、只用 net/strings：不读防火墙状态、不 exec nft/ufw，因此不需要 root-action。
// 前端在预览 allow/deny 命令前调用 firewall.ipValidate，拿地址族与归一化值；
// 真正的名单写入仍走 firewall.ipAllow / ipDeny 的受控通道。

import (
	"encoding/json"
	"errors"
	"net"
	"strings"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// firewallIPCheck 是校验通过后的结构化结果（字段显式，G-24）。
type firewallIPCheck struct {
	// Valid 恒为 true：非法输入返回 E_INVALID，不返回 valid=false，保持错误口径单一。
	Valid bool `json:"valid"`
	// Family 是地址族：ipv4 / ipv6。
	Family string `json:"family"`
	// Normalized 是归一化后的地址/网段（CIDR 归到网络地址，v6 压缩成规范写法）。
	Normalized string `json:"normalized"`
	// CIDR 表示输入是网段而不是单地址。
	CIDR bool `json:"cidr"`
}

// firewallIPValidateRequest 是方法参数。
type firewallIPValidateRequest struct {
	// IP 是待校验的 IPv4/IPv6 地址或网段。
	IP string `json:"ip"`
}

// ipValidateParams 解析参数并返回校验结果；非法输入返回 E_INVALID。
func ipValidateParams(params json.RawMessage) (json.RawMessage, *pluginapi.Error) {
	var request firewallIPValidateRequest
	if err := json.Unmarshal(params, &request); err != nil {
		return nil, &pluginapi.Error{Code: pluginapi.E_INVALID, Message: "请求体解析失败：" + err.Error()}
	}
	check, err := validateFirewallIP(request.IP)
	if err != nil {
		return nil, &pluginapi.Error{Code: pluginapi.E_INVALID, Message: err.Error()}
	}
	data, marshalErr := json.Marshal(check)
	if marshalErr != nil {
		return nil, &pluginapi.Error{Code: pluginapi.E_INTERNAL, Message: "编码校验结果失败：" + marshalErr.Error()}
	}
	return data, nil
}

// validateFirewallIP 是 IPv4/IPv6 地址与 CIDR 的唯一校验实现（插件侧权威口径）。
//
// 口径与 internal/fwop/iplist.go 的 normalizeIP 对齐：
//   - 字符集只允许 0-9 a-f A-F . : /——拒绝主机名、IPv6 zone id（`%eth0`）与注入字符；
//   - 单地址：net.ParseIP 必须成功；IPv4 归一成点分十进制，IPv6 归一成压缩写法；
//     IPv4-mapped IPv6（`::ffff:203.0.113.7`）按 IPv4 处理，与 nft 的 `ip saddr` 一致；
//   - 网段：net.ParseCIDR 必须成功；IPv6 的 mask 必须是 128 位且前缀 ≤128，
//     IPv4-mapped 网段（`::ffff:10.0.0.0/104`）显式拒绝（nft 上没有对应集合语义）；
//     返回的 normalized 一律是网络地址（`10.1.2.3/8` → `10.0.0.0/8`）。
func validateFirewallIP(raw string) (firewallIPCheck, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return firewallIPCheck{}, errors.New("IP 不能为空：请填写 IPv4/IPv6 地址或网段（如 203.0.113.7 / 2001:db8::1）")
	}
	if len(value) > 64 {
		return firewallIPCheck{}, errors.New("IP 不能超过 64 个字符：请检查是否误把备注填进了地址栏")
	}
	for _, r := range value {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F') || r == '.' || r == ':' || r == '/' {
			continue
		}
		return firewallIPCheck{}, errors.New("IP 只能包含数字、字母 a-f、点、冒号与斜杠：不支持主机名、IPv6 zone id（如 fe80::1%eth0）或其它字符")
	}
	if strings.Contains(value, "/") {
		_, network, err := net.ParseCIDR(value)
		if err != nil {
			return firewallIPCheck{}, errors.New("网段不合法（如 10.0.0.0/8 / 2001:db8::/32）：" + value)
		}
		ones, bits := network.Mask.Size()
		if network.IP.To4() != nil {
			if bits != 32 || ones > 32 {
				return firewallIPCheck{}, errors.New("IPv4-mapped IPv6 网段请改写为 IPv4 网段（如 10.0.0.0/8）")
			}
			return firewallIPCheck{Valid: true, Family: "ipv4", Normalized: network.String(), CIDR: true}, nil
		}
		if bits != 128 || ones > 128 {
			return firewallIPCheck{}, errors.New("IPv6 网段前缀不合法（0-128）：" + value)
		}
		return firewallIPCheck{Valid: true, Family: "ipv6", Normalized: network.String(), CIDR: true}, nil
	}
	parsed := net.ParseIP(value)
	if parsed == nil {
		return firewallIPCheck{}, errors.New("IP 必须是合法 IPv4/IPv6 地址（如 203.0.113.7 / 2001:db8::1）")
	}
	if v4 := parsed.To4(); v4 != nil {
		return firewallIPCheck{Valid: true, Family: "ipv4", Normalized: v4.String()}, nil
	}
	return firewallIPCheck{Valid: true, Family: "ipv6", Normalized: parsed.String()}, nil
}
