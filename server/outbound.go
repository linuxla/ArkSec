package server

// 出网目标防护（审计加固 V-02）。
//
// 管理面上有若干「填一个 URL，后端立刻去请求」的出口（LLM 连接测试、MCP/资产
// 数据源、自定义 HTTP 工具）。它们本身是产品功能（自托管集成、渗透测试目标都
// 在内网），不能一刀切禁内网；本层做的是分级网段校验：
//
//	outboundScopeMetadataOnly —— 仅拦云元数据/链路本地地址。面向「目标本就
//	    可能在本机/内网」的配置型出口（本机 ollama、内网 MCP/webhook 是合法用法）。
//	outboundScopeNoLoopback   —— 在前者基础上再拦回环。面向会被 LLM agent 携带
//	    参数触发的自定义 HTTP 工具：防止提示注入把工具变成回头打本机管理面/本地
//	    服务的跳板。
//
// RFC1918 / ULA 内网段一律放行：渗透测试目标与自托管集成天然在内网，拦掉等于
// 废掉产品功能。总开关 ARTEX_OUTBOUND_UNRESTRICTED=1 显式放开全部检查（仅建议
// 全隔离环境使用，开启时打启动日志）。
//
// 范围声明：只做目标地址判定，不解析域名、不做 DNS rebinding 防护——这些 URL
// 全部来自管理员配置或管理员模板，属单管理员信任边界之内；agent 只能通过模板
// 参数间接影响 URL，回环/元数据这两类最高价值目标已在字符串与 IP 字面量两层拦住。
import (
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
)

type outboundScope int

const (
	outboundScopeMetadataOnly outboundScope = iota
	outboundScopeNoLoopback
)

var (
	outboundGuardOnce sync.Once
	outboundGuardOpen bool
)

// outboundUnrestricted 报告是否设置了全局放开开关（结果缓存）。
func outboundUnrestricted() bool {
	outboundGuardOnce.Do(func() {
		v := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_OUTBOUND_UNRESTRICTED")))
		outboundGuardOpen = v == "1" || v == "true" || v == "yes" || v == "on"
		if outboundGuardOpen {
			log.Printf("[outbound] ARTEX_OUTBOUND_UNRESTRICTED=1：出网目标网段校验已整体关闭（仅建议隔离环境使用）")
		}
	})
	return outboundGuardOpen
}

// guardOutboundURL 校验一个即将出网的 URL；违规返回可直接展示给调用方的错误。
func guardOutboundURL(rawURL string, scope outboundScope) error {
	if outboundUnrestricted() {
		return nil
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return fmt.Errorf("出网地址无效：%q", rawURL)
	}
	host := strings.Trim(u.Hostname(), "[]")
	low := strings.ToLower(host)
	// 已知云元数据主机名（未配置成 IP 也拦）。
	if low == "metadata.google.internal" || low == "metadata.goog" {
		return fmt.Errorf("出网目标 %s 属云元数据端点，已拒绝", host)
	}
	if ip := net.ParseIP(host); ip != nil {
		return checkOutboundIP(ip, host, scope)
	}
	if scope == outboundScopeNoLoopback && (low == "localhost" || strings.HasSuffix(low, ".localhost")) {
		return fmt.Errorf("该出口不允许访问回环地址 %s（本地联调可设 ARTEX_OUTBOUND_UNRESTRICTED=1）", host)
	}
	return nil
}

// checkOutboundIP 对 IP 字面量做网段判定。IPv4-mapped IPv6 由 net.IP 的判定方法
// 自动覆盖（To4 后再判链路本地/回环）。
func checkOutboundIP(ip net.IP, host string, scope outboundScope) error {
	if ip.IsLinkLocalUnicast() || isAWSMetadataV6(ip) {
		return fmt.Errorf("出网目标 %s 属云元数据/链路本地网段，已拒绝", host)
	}
	if scope == outboundScopeNoLoopback && ip.IsLoopback() {
		return fmt.Errorf("该出口不允许访问回环地址 %s（本地联调可设 ARTEX_OUTBOUND_UNRESTRICTED=1）", host)
	}
	return nil
}

// isAWSMetadataV6 匹配 fd00:ec2::/32（AWS IMDS 的 IPv6 元数据端点，非链路本地）。
// "ec2" 是 16 位组：字节序为 fd 00 0e c2。
func isAWSMetadataV6(ip net.IP) bool {
	v6 := ip.To16()
	if v6 == nil || ip.To4() != nil {
		return false
	}
	return v6[0] == 0xfd && v6[1] == 0x00 && v6[2] == 0x0e && v6[3] == 0xc2
}
