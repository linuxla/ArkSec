package server

// 动态验证执行器回归测试：报文解析、结果判定、沙箱目标守卫三件套。

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

// TestDVHTTPRequest POC 报文模板 → 真实请求的解析与 TARGET 替换。
func TestDVHTTPRequest(t *testing.T) {
	raw := "POST /api/login HTTP/1.1\r\nHost: TARGET\r\nContent-Type: application/json\r\n\r\n{\"u\":\"admin' or 1=1--\"}"
	req, err := dvHTTPRequest(raw, "http://192.168.60.10:8080")
	if err != nil {
		t.Fatalf("构造请求: %v", err)
	}
	if req.Method != http.MethodPost || req.URL.String() != "http://192.168.60.10:8080/api/login" {
		t.Fatalf("请求行不符: %s %s", req.Method, req.URL)
	}
	if req.Host != "192.168.60.10:8080" {
		t.Fatalf("Host 未替换: %s", req.Host)
	}
	if req.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("头解析失败: %v", req.Header)
	}
	body, _ := io.ReadAll(req.Body)
	if !strings.Contains(string(body), "admin' or 1=1--") {
		t.Fatalf("请求体丢失: %s", string(body))
	}

	// 首行非法应报错而非 panic。
	if _, err := dvHTTPRequest("garbage-line", "http://127.0.0.1:1"); err == nil {
		t.Fatalf("非法报文应返回错误")
	}
}

// TestDVEvalVerdict 判定规则：特征命中 / 载荷回显 / 未命中三分支。
func TestDVEvalVerdict(t *testing.T) {
	// 特征标记命中（大小写不敏感）。
	if ok, hit := dvEvalVerdict("SQLSyntaxError|ORA-00933", "x", "error: sqlsyntaxerror near"); !ok || !strings.Contains(hit, "SQLSyntaxError") {
		t.Fatalf("特征命中判定失败: ok=%v hit=%s", ok, hit)
	}
	// 载荷回显：载荷中 ≥8 位探针串出现在响应体。
	if ok, hit := dvEvalVerdict("", "1' UNION SELECT dvprobe2026--", "value: DVPROBE2026 row"); !ok || !strings.Contains(hit, "dvprobe2026") {
		t.Fatalf("载荷回显判定失败: ok=%v hit=%s", ok, hit)
	}
	// 未命中。
	if ok, _ := dvEvalVerdict("notfound", "abcdefgh1", "normal page"); ok {
		t.Fatalf("未命中应返回 false")
	}
}

// TestIsSandboxTarget 沙箱守卫：内网/回环放行，公网与解析失败拒绝。
func TestIsSandboxTarget(t *testing.T) {
	for _, ok := range []string{"192.168.60.10", "127.0.0.1", "10.0.0.5", "172.16.3.9", "172.31.255.255", "::1", "localhost"} {
		if !isSandboxTarget(ok) {
			t.Fatalf("内网/回环 %s 应放行", ok)
		}
	}
	for _, bad := range []string{"8.8.8.8", "1.1.1.1", "example.com", "", "172.32.0.1"} {
		if isSandboxTarget(bad) {
			t.Fatalf("公网/非法目标 %s 应拒绝", bad)
		}
	}
}
