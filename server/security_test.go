package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestExtractTokenIgnoresQuery pins H-2: a long-lived JWT must never be accepted
// from the URL, otherwise it leaks into history / access logs / Referer.
func TestExtractTokenIgnoresQuery(t *testing.T) {
	r := httptest.NewRequest("GET", "/api/tasks?token=leaked-jwt", nil)
	if got := extractToken(r); got != "" {
		t.Fatalf("不应从查询参数取 token，实际 %q", got)
	}

	r = httptest.NewRequest("GET", "/api/tasks", nil)
	r.AddCookie(&http.Cookie{Name: authCookieName, Value: "cookie-jwt"})
	if got := extractToken(r); got != "cookie-jwt" {
		t.Fatalf("应接受会话 cookie，实际 %q", got)
	}

	r = httptest.NewRequest("GET", "/api/tasks", nil)
	r.Header.Set("Authorization", "Bearer header-jwt")
	if got := extractToken(r); got != "header-jwt" {
		t.Fatalf("应接受 Bearer 头，实际 %q", got)
	}
}

// TestClientIPIgnoresForgedXFF pins M-3: a direct (untrusted) client cannot pick
// its own rate-limit bucket, so it cannot lock the admin out by replaying the
// admin's address in X-Forwarded-For.
func TestClientIPIgnoresForgedXFF(t *testing.T) {
	r := httptest.NewRequest("POST", "/api/auth/login", nil)
	r.RemoteAddr = "203.0.113.9:5555"
	r.Header.Set("X-Forwarded-For", "198.51.100.7")
	if got := clientIP(r); got != "203.0.113.9" {
		t.Fatalf("直连请求应使用 RemoteAddr，实际 %q", got)
	}

	// 来自可信反代（回环）时才采信 XFF，并从右往左取第一个非可信地址。
	r = httptest.NewRequest("POST", "/api/auth/login", nil)
	r.RemoteAddr = "127.0.0.1:5555"
	r.Header.Set("X-Forwarded-For", "1.2.3.4, 198.51.100.7")
	if got := clientIP(r); got != "198.51.100.7" {
		t.Fatalf("可信反代后应取最右侧非可信 hop，实际 %q", got)
	}

	// 非法 XFF 不能污染限速键。
	r = httptest.NewRequest("POST", "/api/auth/login", nil)
	r.RemoteAddr = "127.0.0.1:5555"
	r.Header.Set("X-Forwarded-For", "not-an-ip")
	if got := clientIP(r); got != "127.0.0.1" {
		t.Fatalf("非法 XFF 应退回连接地址，实际 %q", got)
	}
}

// TestSSETicketScopedToStreams pins L-4: a ticket is purpose-bound, not a
// general-purpose API credential.
func TestSSETicketScopedToStreams(t *testing.T) {
	allowed := []string{
		"/api/logs/stream",
		"/api/update/stream",
		"/api/exploration/activity/stream",
		"/api/side-questions/abc/events",
	}
	for _, p := range allowed {
		if !sseStreamPath(p) {
			t.Errorf("%s 应允许 ticket", p)
		}
	}
	for _, p := range []string{"/api/tasks", "/api/auth/change-password", "/api/side-questions/abc"} {
		if sseStreamPath(p) {
			t.Errorf("%s 不应允许 ticket", p)
		}
	}
}

// TestSSETicketBindsUAAndIP verifies a ticket cannot be replayed from elsewhere.
func TestSSETicketBindsUAAndIP(t *testing.T) {
	const tk = "ticket-for-test"
	sseTickets.Lock()
	sseTickets.m[tk] = sseTicket{exp: futureTime(), ua: "UA-A", ip: "10.1.1.1"}
	sseTickets.Unlock()

	mk := func(ua, ip string) *http.Request {
		r := httptest.NewRequest("GET", "/api/logs/stream?ticket="+tk, nil)
		r.RemoteAddr = ip + ":1234"
		r.Header.Set("User-Agent", ua)
		return r
	}
	if !sseTicketValid(tk, mk("UA-A", "10.1.1.1")) {
		t.Fatal("同 UA+IP 应通过")
	}
	if sseTicketValid(tk, mk("UA-B", "10.1.1.1")) {
		t.Fatal("不同 UA 不应通过")
	}
	if sseTicketValid(tk, mk("UA-A", "10.1.1.2")) {
		t.Fatal("不同 IP 不应通过")
	}
	// 非流端点即使 ticket 有效也不放行。
	r := mk("UA-A", "10.1.1.1")
	r.URL.Path = "/api/tasks"
	if sseTicketValid(tk, r) {
		t.Fatal("ticket 不应能用于普通 API")
	}
}

// TestSecurityHeadersPresent pins M-2.
func TestSecurityHeadersPresent(t *testing.T) {
	h := securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/function/tasks", nil))

	if got := w.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("X-Frame-Options=%q", got)
	}
	csp := w.Header().Get("Content-Security-Policy")
	for _, want := range []string{"frame-ancestors 'none'", "object-src 'none'", "default-src 'self'"} {
		if !strings.Contains(csp, want) {
			t.Fatalf("CSP 缺少 %q: %s", want, csp)
		}
	}
	if got := w.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options=%q", got)
	}
}

// TestSecurityHeadersKeepsStricterHandlerPolicy ensures the report-asset handler's
// `default-src 'none'` is not weakened by the global middleware.
func TestSecurityHeadersKeepsStricterHandlerPolicy(t *testing.T) {
	h := securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'")
	}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/reports/a/asset.png", nil))
	if got := w.Header().Get("Content-Security-Policy"); got != "default-src 'none'" {
		t.Fatalf("handler 的严格 CSP 被覆盖为 %q", got)
	}
}

// TestLimitJSONBody pins M-6: an oversized JSON body is cut off instead of being
// buffered into memory.
func TestLimitJSONBody(t *testing.T) {
	var readErr error
	h := limitJSONBody(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, readErr = io.ReadAll(r.Body)
	}))
	big := strings.Repeat("a", maxJSONBodyBytes+1024)
	r := httptest.NewRequest("POST", "/api/tasks", strings.NewReader(big))
	r.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(httptest.NewRecorder(), r)
	if readErr == nil {
		t.Fatal("超限请求体应返回错误而不是被完整读入")
	}

	// multipart 上传不受该限制（走各自的 MaxBytesReader）。
	var okErr error
	h2 := limitJSONBody(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, okErr = io.Copy(io.Discard, r.Body)
	}))
	r2 := httptest.NewRequest("POST", "/api/workspace/upload", strings.NewReader(strings.Repeat("b", 4096)))
	r2.Header.Set("Content-Type", "multipart/form-data; boundary=x")
	h2.ServeHTTP(httptest.NewRecorder(), r2)
	if okErr != nil {
		t.Fatalf("multipart 不应被 JSON 限额拦截: %v", okErr)
	}
}

// TestCORSDoesNotEchoForeignOrigin pins the CORS tightening: only same-origin and
// explicitly allowlisted origins get an ACAO header.
func TestCORSDoesNotEchoForeignOrigin(t *testing.T) {
	h := cors(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	r := httptest.NewRequest("GET", "/api/tasks", nil)
	r.Host = "artex.local:8787"
	r.Header.Set("Origin", "https://evil.example")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if got := w.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("非白名单来源不应获得 ACAO，实际 %q", got)
	}

	r2 := httptest.NewRequest("GET", "/api/tasks", nil)
	r2.Host = "artex.local:8787"
	r2.Header.Set("Origin", "http://artex.local:8787")
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, r2)
	if got := w2.Header().Get("Access-Control-Allow-Origin"); got != "http://artex.local:8787" {
		t.Fatalf("同源应获得 ACAO，实际 %q", got)
	}
}

func futureTime() time.Time { return time.Now().Add(time.Minute) }
