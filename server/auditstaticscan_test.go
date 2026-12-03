package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const gitleaksSampleJSON = `[
  {"RuleID":"aws-access-key-id","Description":"Uncovered AWS API Key","StartLine":12,"File":"cfg/db.py","Secret":"AKIA...","Match":"aws_key = 'AKIA...'"},
  {"RuleID":"generic-api-key","Description":"","StartLine":3,"File":".git/hooks/pre-commit.sample","Secret":"x","Match":"x"},
  {"RuleID":"private-key","Description":"Private Key","StartLine":0,"File":"certs/server.pem","Secret":"x","Match":""},
  {"RuleID":"slack-token","Description":"Slack Token","StartLine":40,"File":"node_modules/pkg/index.js","Secret":"x","Match":"x"},
  {"RuleID":"jwt","Description":"JWT","StartLine":7,"File":"\\\\src\\\\auth\\\\token.go","Secret":"x","Match":"token := \"eyJ...\""}
]`

const opengrepSampleJSON = `{
  "results": [
    {"check_id": "artex.go.sql-concat", "path": "src/user.go", "start": {"line": 88},
     "extra": {"message": "SQL 拼接", "severity": "ERROR", "lines": "db.Query(\"SELECT * FROM u WHERE id=\" + id)",
               "metadata": {"title": "Go SQL 字符串拼接注入", "category": "注入", "cwe": "CWE-89: SQL Injection", "confidence": "HIGH"}}},
    {"check_id": "artex.py.weak-hash", "path": "app/util.py", "start": {"line": 15},
     "extra": {"message": "弱哈希", "severity": "WARNING", "lines": "hashlib.md5(pwd)",
               "metadata": {"title": "Python 弱哈希算法", "category": "弱加密", "cwe": "CWE-327", "confidence": "LOW"}}},
    {"check_id": "artex.php.echo-request", "path": ".git/config", "start": {"line": 2},
     "extra": {"message": "xss", "severity": "ERROR", "lines": "echo $_GET['x']",
               "metadata": {"title": "PHP XSS", "cwe": "CWE-79", "confidence": "HIGH"}}},
    {"check_id": "artex.go.tls-insecure", "path": "net/client.go", "start": {"line": 0},
     "extra": {"message": "tls", "severity": "WARNING", "lines": "InsecureSkipVerify: true",
               "metadata": {"title": "TLS 校验关闭", "cwe": "CWE-295", "confidence": "HIGH"}}}
  ]
}`

func TestGitleaksToFindings(t *testing.T) {
	raw := []byte(strings.ReplaceAll(gitleaksSampleJSON, "\\\\", "\\"))
	var hits []gitleaksHit
	if err := json.Unmarshal(raw, &hits); err != nil {
		t.Fatalf("解析样例失败: %v", err)
	}
	fs := gitleaksToFindings(hits, staticScanGitleaksCap)
	// 5 条原始命中：.git / node_modules 路径过滤 2 条，StartLine=0 过滤 1 条 → 剩 2 条。
	if len(fs) != 2 {
		t.Fatalf("期望 2 条有效发现，实际 %d: %+v", len(fs), fs)
	}
	f := fs[0]
	if f.Category != "硬编码凭据" || f.CWE != "CWE-798" || f.Severity != "high" {
		t.Errorf("归类错误: %+v", f)
	}
	if f.Source != "gitleaks" || f.Engine != "Gitleaks" {
		t.Errorf("来源标记错误: %s/%s", f.Source, f.Engine)
	}
	if f.File != "cfg/db.py" || f.Line != 12 {
		t.Errorf("位置解析错误: %s:%d", f.File, f.Line)
	}
	// Windows 反斜杠路径归一为 slash。
	f2 := fs[1]
	if f2.File != "src/auth/token.go" {
		t.Errorf("路径归一错误: %s", f2.File)
	}
}

func TestGitleaksCap(t *testing.T) {
	var hits []gitleaksHit
	for i := 0; i < staticScanGitleaksCap+10; i++ {
		hits = append(hits, gitleaksHit{RuleID: "r", Description: "d", StartLine: i + 1, File: "a.go"})
	}
	fs := gitleaksToFindings(hits, staticScanGitleaksCap)
	if len(fs) != staticScanGitleaksCap {
		t.Fatalf("截断失败: %d", len(fs))
	}
}

func TestOpengrepToFindings(t *testing.T) {
	var report opengrepReport
	if err := json.Unmarshal([]byte(opengrepSampleJSON), &report); err != nil {
		t.Fatalf("解析样例失败: %v", err)
	}
	fs := opengrepToFindings(report.Results, staticScanOpenGrepCap)
	// 4 条命中：confidence=LOW 过滤 1 条、.git 路径过滤 1 条、StartLine=0 过滤 1 条 → 剩 1 条。
	if len(fs) != 1 {
		t.Fatalf("期望 1 条有效发现，实际 %d: %+v", len(fs), fs)
	}
	f := fs[0]
	if f.Severity != "high" || f.CWE != "CWE-89" || f.Category != "注入" {
		t.Errorf("映射错误: %+v", f)
	}
	if f.Title != "Go SQL 字符串拼接注入" {
		t.Errorf("标题错误: %s", f.Title)
	}
	if f.Source != "opengrep" || f.Engine != "OpenGrep" {
		t.Errorf("来源标记错误: %s/%s", f.Source, f.Engine)
	}
	if f.Cause == "" || f.TriggerCond == "" {
		t.Errorf("详情基线输入缺失: %+v", f)
	}
}

func TestOpengrepSeverityAndCWE(t *testing.T) {
	cases := map[string]string{"ERROR": "high", "WARNING": "medium", "INFO": "low", "": "medium", "other": "medium"}
	for in, want := range cases {
		if got := opengrepSeverity(in); got != want {
			t.Errorf("opengrepSeverity(%q)=%s, want %s", in, got, want)
		}
	}
	if got := opengrepCWE(map[string]any{"cwe": "CWE-89: SQL Injection"}); got != "CWE-89" {
		t.Errorf("CWE 提取错误: %q", got)
	}
	if got := opengrepCWE(map[string]any{"cwe": []any{"CWE-78: Command Injection", "extra"}}); got != "CWE-78" {
		t.Errorf("CWE 数组提取错误: %q", got)
	}
	if got := opengrepCWE(map[string]any{}); got != "" {
		t.Errorf("缺 CWE 应为空: %q", got)
	}
}

func TestStaticScanSkipPath(t *testing.T) {
	yes := []string{"node_modules/pkg/index.js", ".git/hooks/pre-commit", "vendor/x/y.go",
		"src/.git/config", "dist/a.min.js", "C:\\repo\\target\\classes\\A.class"}
	for _, p := range yes {
		if !staticScanSkipPath(p) {
			t.Errorf("%q 应被过滤", p)
		}
	}
	no := []string{"src/main.go", "app/views/index.php", "cfg/db.py", "internal\\server\\engine.go"}
	for _, p := range no {
		if staticScanSkipPath(p) {
			t.Errorf("%q 不应被过滤", p)
		}
	}
}

func TestFindToolBinProbeChain(t *testing.T) {
	t.Setenv("ARTEX_GITLEAKS_BIN", "")
	// 显式路径不存在 → 明确关闭，不向下探测（返回空）。
	t.Setenv("ARTEX_GITLEAKS_BIN", filepath.Join(t.TempDir(), "missing-bin"))
	if got := findToolBin("ARTEX_GITLEAKS_BIN", "gitleaks"); got != "" {
		t.Errorf("显式路径缺失应返回空，got %q", got)
	}
	// 显式路径存在 → 直接命中。
	dir := t.TempDir()
	p := filepath.Join(dir, "gitleaks")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_GITLEAKS_BIN", p)
	if got := findToolBin("ARTEX_GITLEAKS_BIN", "gitleaks"); got != p {
		t.Errorf("显式路径应命中，got %q", got)
	}
}

func TestOpengrepRulesEmbedded(t *testing.T) {
	path, cleanup, err := opengrepRules()
	if err != nil {
		t.Fatalf("内置规则不可用: %v", err)
	}
	defer cleanup()
	st, err := os.Stat(path)
	if err != nil || !st.IsDir() {
		t.Fatalf("规则路径异常: %v", err)
	}
	entries, err := os.ReadDir(path)
	if err != nil || len(entries) == 0 {
		t.Fatalf("规则目录为空: %v", err)
	}
	// 内置规则文件内容必须包含规则头，防 embed 挂空目录。
	data, err := os.ReadFile(filepath.Join(path, entries[0].Name()))
	if err != nil || !strings.Contains(string(data), "rules:") {
		t.Fatalf("规则内容异常: %v", err)
	}
}
