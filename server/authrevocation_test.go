package server

// V-08（会话吊销代际）/ V-09（XFP 仅信可信代理）加固的单元测试。不依赖数据库：
// tokenGenNow 在 pg 为 nil 时按 0 兜底，正好覆盖「未吊销」分支。

import (
	"crypto/tls"
	"net/http/httptest"
	"testing"
)

func TestTokenGenRevocation(t *testing.T) {
	s := &Server{m: &Manager{}}

	// 旧格式 token（无 gen claim）：未吊销时必须依然有效（向后兼容）。
	legacy, err := signJWT(s.jwtKeyNow())
	if err != nil {
		t.Fatalf("签发失败: %v", err)
	}
	if !s.verifyAdminJWT(legacy) {
		t.Fatal("无 gen claim 的旧 token 在未吊销时应有效")
	}

	// 吊销后：旧代际（含旧格式）即刻失效，新签 token 有效。
	s.bumpTokenGen()
	if s.verifyAdminJWT(legacy) {
		t.Fatal("吊销后旧 token 应失效")
	}
	fresh, err := s.signAdminJWT()
	if err != nil {
		t.Fatalf("重签失败: %v", err)
	}
	if !s.verifyAdminJWT(fresh) {
		t.Fatal("新代际 token 应有效")
	}

	// 篡改与代际降级攻击：伪造 gen=0 的 token 不应通过。
	if s.verifyAdminJWT(legacy + "x") {
		t.Fatal("篡改后的 token 应无效")
	}
	forged, _ := signJWT(s.jwtKeyNow()) // gen=0，代际已 bump
	if s.verifyAdminJWT(forged) {
		t.Fatal("伪造低代际 token 应被拒绝")
	}
}

func TestRequestIsHTTPSTrustsOnlyProxies(t *testing.T) {
	// 直连客户端自报 XFP: https —— 不可信（V-09）。
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "203.0.113.9:5555"
	r.Header.Set("X-Forwarded-Proto", "https")
	if requestIsHTTPS(r) {
		t.Fatal("直连客户端伪造的 XFP 不应被视为 HTTPS")
	}

	// 可信回环代理（同机 nginx）上报 XFP: https —— 采信。
	r2 := httptest.NewRequest("GET", "/", nil)
	r2.RemoteAddr = "127.0.0.1:4444"
	r2.Header.Set("X-Forwarded-Proto", "https")
	if !requestIsHTTPS(r2) {
		t.Fatal("可信回环代理的 XFP 应被采信")
	}

	// 可信代理但未上报 XFP —— 不是 HTTPS。
	r3 := httptest.NewRequest("GET", "/", nil)
	r3.RemoteAddr = "127.0.0.1:4444"
	if requestIsHTTPS(r3) {
		t.Fatal("可信代理未上报 XFP 时不应视为 HTTPS")
	}

	// TLS 直连 —— 恒为 HTTPS，与代理判定无关。
	r4 := httptest.NewRequest("GET", "/", nil)
	r4.TLS = &tls.ConnectionState{}
	if !requestIsHTTPS(r4) {
		t.Fatal("TLS 连接应视为 HTTPS")
	}
}
