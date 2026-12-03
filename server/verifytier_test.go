package server

// Phase A 六档终认回归测试：档位映射、重放基线差异、LLM 代码提取。

import (
	"strings"
	"testing"
)

func TestTierFromVerdictText(t *testing.T) {
	cases := map[string]string{
		"已确认（特征命中且与基线存在差异）":     tierConfirmed,
		"部分确认（响应与基线存在差异，属诊断信号）": tierPartial,
		"代码可达（白盒推演通过）":          tierReachable,
		"未复现（与基线无差异）":           tierNotReproduced,
		"误报（白盒推演不通）":            tierFalsePositive,
		"执行失败（脚本异常退出）":          "",
		"执行被拒绝":                 "",
	}
	for v, want := range cases {
		if got := tierFromVerdictText(v); got != want {
			t.Fatalf("tierFromVerdictText(%q)=%q want %q", v, got, want)
		}
	}
}

func TestReplayTier(t *testing.T) {
	if got := replayTier(true, true); got != tierConfirmed {
		t.Fatalf("命中+差异应 confirmed: %s", got)
	}
	if got := replayTier(true, false); got != tierPartial {
		t.Fatalf("命中无差异应 partial: %s", got)
	}
	if got := replayTier(false, true); got != tierPartial {
		t.Fatalf("无命中有差异应 partial: %s", got)
	}
	if got := replayTier(false, false); got != tierNotReproduced {
		t.Fatalf("无命中无差异应 not_reproduced: %s", got)
	}
}

func TestBaselineRaw(t *testing.T) {
	raw := "GET /a?id=1' AND SLEEP(5)-- HTTP/1.1\r\nHost: TARGET\r\n\r\n"
	payload := "1' AND SLEEP(5)--"
	b := baselineRaw(raw, payload)
	if b == "" || strings.Contains(b, "SLEEP") {
		t.Fatalf("基线应剥离载荷: %q", b)
	}
	if !strings.Contains(b, strings.Repeat("A", len(payload))) {
		t.Fatal("基线应用等长无害填充替换载荷")
	}
	// 载荷不在报文中 → 跳过基线
	if b := baselineRaw(raw, "NOT-IN-RAW"); b != "" {
		t.Fatalf("载荷不在报文时应返回空串: %q", b)
	}
	// 载荷为空 → 跳过基线
	if b := baselineRaw(raw, ""); b != "" {
		t.Fatal("载荷为空应返回空串")
	}
}

func TestRespSame(t *testing.T) {
	if !respSame(200, []byte("x"), 200, []byte("x")) {
		t.Fatal("相同响应应全等")
	}
	if respSame(200, []byte("x"), 500, []byte("x")) {
		t.Fatal("状态码不同不应全等")
	}
	if respSame(200, []byte("x"), 200, []byte("y")) {
		t.Fatal("响应体不同不应全等")
	}
}

func TestSBExtractPython(t *testing.T) {
	fenced := "```python\nimport requests\nprint('EXPLOIT_CONFIRMED: x')\n```"
	got := sbExtractPython(fenced)
	if !strings.HasPrefix(got, "import requests") || !strings.HasSuffix(got, "print('EXPLOIT_CONFIRMED: x')") {
		t.Fatalf("围栏剥离异常: %q", got)
	}
	plain := "import os\nprint('x')"
	if sbExtractPython(plain) != plain {
		t.Fatalf("裸代码应原样返回: %q", sbExtractPython(plain))
	}
}
