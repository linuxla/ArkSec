package server

import (
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
)

// ---------- 安全响应头（审计修复 M-2）----------
//
// 此前全站只有报告资产接口设置了 CSP / nosniff，管理后台本身既没有 CSP 也没有
// X-Frame-Options：任何站点都能用 iframe 嵌 /system/settings 并诱导管理员点击
// 「更新 / 回滚 / 删除 / 批准高危命令」（点击劫持）。
//
// CSP 说明：前端是 Next.js 静态导出，页面里带有内联的 __next_f 引导脚本与内联
// 样式，因此 script-src / style-src 必须保留 'unsafe-inline'，否则整站白屏。
// 即便如此，frame-ancestors 'none' + object-src 'none' + base-uri 'self' 仍然
// 关掉了点击劫持、插件注入和 <base> 劫持三类主要面，且新增的注入点不再能加载
// 外部脚本。
const contentSecurityPolicy = "default-src 'self'; " +
	"script-src 'self' 'unsafe-inline'; " +
	"style-src 'self' 'unsafe-inline'; " +
	"img-src 'self' data: blob:; " +
	"font-src 'self' data:; " +
	"connect-src 'self'; " +
	"media-src 'self' blob:; " +
	"worker-src 'self' blob:; " +
	"frame-src 'none'; " +
	"frame-ancestors 'none'; " +
	"object-src 'none'; " +
	"base-uri 'self'; " +
	"form-action 'self'"

// securityHeaders adds the baseline hardening headers to every response. Handlers
// that need a stricter policy (report assets use `default-src 'none'`) set their
// own CSP before writing the body — Set overwrites ours, so the stricter wins.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		if h.Get("Content-Security-Policy") == "" {
			h.Set("Content-Security-Policy", effectiveCSP())
		}
		if h.Get("X-Frame-Options") == "" && !allowIframeEmbedding() {
			h.Set("X-Frame-Options", "DENY")
		}
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		// HSTS 只在确实经 TLS 提供服务时下发：明文 HTTP 下浏览器会忽略它，但把它
		// 写进响应会让"先 HTTP 试用、后上 TLS"的部署在回退时被浏览器锁死。
		if requestIsHTTPS(r) {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

// ---------- 嵌入与 CSP 的运维开关 ----------
//
// 逃生阀：确实需要把后台嵌进自己门户 iframe 的部署，设 ARTEX_ALLOW_IFRAME=1 即可
// 放宽为「仅同源可嵌」。默认 DENY —— 点击劫持的防护不能靠每个部署自己记得配。
var (
	allowIframeOnce sync.Once
	allowIframe     bool
	cspOnce         sync.Once
	cspValue        string
)

// allowIframeEmbedding reports whether ARTEX_ALLOW_IFRAME=1 is set.
func allowIframeEmbedding() bool {
	allowIframeOnce.Do(func() {
		switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_ALLOW_IFRAME"))) {
		case "1", "true", "yes", "on":
			allowIframe = true
			log.Printf("[security] ARTEX_ALLOW_IFRAME=1：已放宽 X-Frame-Options，后台仅允许同源页面嵌入")
		}
	})
	return allowIframe
}

// effectiveCSP returns the CSP matching the current embedding switch.
func effectiveCSP() string {
	cspOnce.Do(func() {
		cspValue = contentSecurityPolicy
		if allowIframeEmbedding() {
			cspValue = strings.Replace(cspValue, "frame-ancestors 'none'", "frame-ancestors 'self'", 1)
		}
	})
	return cspValue
}

// ---------- 请求体大小上限（审计修复 M-6）----------
// // 除上传接口外，JSON handler 此前直接 json.NewDecoder(r.Body)，单个几百 MB 的
// POST /api/tasks 就能把进程打到 OOM（任务全丢）。这里在 API 链路上按 Content-Type
// 统一限长；multipart / octet-stream 上传走各自的 MaxBytesReader，不受影响。
const maxJSONBodyBytes = 8 << 20 // 8 MiB

// maxJSONBody respects ARTEX_MAX_JSON_BODY (integer MiB). 大代码库的联调 /
// 批量导入可能需要放宽，但默认必须有天花板 —— 无限制的 JSON 解码是 OOM 入口。
func maxJSONBody() int64 {
	jsonBodyOnce.Do(func() {
		jsonBodyLimit = maxJSONBodyBytes
		if raw := strings.TrimSpace(os.Getenv("ARTEX_MAX_JSON_BODY")); raw != "" {
			if mb, err := strconv.Atoi(raw); err == nil && mb >= 1 && mb <= 1024 {
				jsonBodyLimit = int64(mb) << 20
				log.Printf("[api] JSON 请求体上限已调整为 %d MiB（ARTEX_MAX_JSON_BODY）", mb)
			} else {
				log.Printf("[api] 忽略无效的 ARTEX_MAX_JSON_BODY=%q（取 1-1024 的整数 MiB）", raw)
			}
		}
	})
	return jsonBodyLimit
}

var (
	jsonBodyOnce  sync.Once
	jsonBodyLimit int64
)

func limitJSONBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil && r.Body != http.NoBody && jsonLikeContentType(r.Header.Get("Content-Type")) {
			r.Body = http.MaxBytesReader(w, r.Body, maxJSONBody())
		}
		next.ServeHTTP(w, r)
	})
}

// jsonLikeContentType reports whether the body should be treated as JSON. An empty
// Content-Type is treated as JSON too: curl/scripts often omit it, and the upload
// endpoints (which legitimately send large bodies) always declare multipart or
// octet-stream.
func jsonLikeContentType(ct string) bool {
	ct = strings.ToLower(strings.TrimSpace(ct))
	if ct == "" {
		return true
	}
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = strings.TrimSpace(ct[:i])
	}
	switch ct {
	case "application/json", "text/json", "application/x-json":
		return true
	}
	// application/*+json (e.g. application/merge-patch+json)
	return strings.HasSuffix(ct, "+json")
}

// ---------- CORS（审计修复：收紧通配）----------
//
// 原来固定回 Access-Control-Allow-Origin: *。虽然没开 Allow-Credentials，浏览器
// 读不到带凭据的响应，但通配本身让"将来某次改动加上 credentials"变成一次静默的
// 全站跨域接管。改为：同源放行 + ARTEX_ALLOWED_ORIGINS 显式白名单，其余不回 ACAO。
func corsAllowedOrigin(r *http.Request) string {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return ""
	}
	if sameOrigin(origin, r.Host) {
		return origin
	}
	// 本地开发：next dev 跑在 :3000，SSE 需要直连后端 :8787（Next 的 /api 重写会
	// 缓冲流式响应）。两边都是回环地址时放行，否则开发者为了跑前端就得把跨域放开
	// 到整个网段。回环地址之外的一律要显式白名单。
	if isLoopbackOrigin(origin) && isLoopbackHost(r.Host) {
		return origin
	}
	for _, allow := range allowedOrigins() {
		if strings.EqualFold(strings.TrimRight(allow, "/"), strings.TrimRight(origin, "/")) {
			return origin
		}
	}
	return ""
}

// isLoopbackHost reports whether host (with or without port) is a loopback address.
func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(host)
	if h == "" {
		return false
	}
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	h = strings.Trim(h, "[]")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// isLoopbackOrigin reports whether an Origin header points at a loopback host.
func isLoopbackOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	return isLoopbackHost(u.Host)
}

func sameOrigin(origin, host string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, host)
}

var (
	allowedOriginsOnce  sync.Once
	cachedAllowedOrigin []string
)

func allowedOrigins() []string {
	allowedOriginsOnce.Do(func() {
		raw := os.Getenv("ARTEX_ALLOWED_ORIGINS")
		for _, item := range strings.Split(raw, ",") {
			if item = strings.TrimSpace(item); item != "" {
				cachedAllowedOrigin = append(cachedAllowedOrigin, item)
			}
		}
		if len(cachedAllowedOrigin) > 0 {
			log.Printf("[cors] 允许的跨域来源: %s", strings.Join(cachedAllowedOrigin, ", "))
		}
	})
	return cachedAllowedOrigin
}

// ---------- 内部错误回显（审计修复 L-2）----------
//
// 以前大量 handler 直接 writeErr(w, 500, err.Error())，把绝对路径、SQL 报错、
// 驱动细节一并回给前端。现在统一走这里：细节只进服务端日志，客户端只拿到一句
// 描述操作意图的通用提示。
func writeInternalErr(w http.ResponseWriter, label string, err error) {
	if err != nil {
		log.Printf("[api] %s: %v", label, err)
	}
	if strings.TrimSpace(label) == "" {
		label = "内部错误"
	}
	writeErr(w, http.StatusInternalServerError, label)
}
