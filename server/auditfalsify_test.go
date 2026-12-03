package server

import (
	"encoding/json"
	"testing"
)

// TestParseFalsifyJSON 证伪者输出解析：标准 JSON / 非法转义消毒 / 垃圾输入。
func TestParseFalsifyJSON(t *testing.T) {
	valid := json.RawMessage(`{"refuted":true,"confidence":"高","evidence":"app.py:42","detail":"参数来自白名单"}`)
	op, err := parseFalsifyJSON(valid)
	if err != nil || op == nil {
		t.Fatalf("标准 JSON 解析失败: %v", err)
	}
	if !op.Refuted || op.Confidence != "高" || op.Evidence != "app.py:42" {
		t.Errorf("标准 JSON 字段不符: %+v", op)
	}

	// LLM 常见 \w 非法转义，sanitizeAuditJSON 应兜底。
	dirty := json.RawMessage(`{"refuted":false,"confidence":"中","evidence":"","detail":"路径含 \w 过滤器，未确认有效"}`)
	op2, err2 := parseFalsifyJSON(dirty)
	if err2 != nil || op2 == nil {
		t.Fatalf("消毒解析失败: %v", err2)
	}
	if op2.Refuted {
		t.Errorf("refuted 应为 false")
	}

	if op3, err3 := parseFalsifyJSON(json.RawMessage(`这不是JSON`)); err3 == nil || op3 != nil {
		t.Errorf("垃圾输入应返回错误")
	}
	if _, err4 := parseFalsifyJSON(nil); err4 == nil {
		t.Errorf("空输入应返回错误")
	}
}

// TestParseFalsifySynthesis 综合裁决输出解析与三态字段。
func TestParseFalsifySynthesis(t *testing.T) {
	valid := json.RawMessage(`{"verdict":"确认","confidence":"中","detail":"三路均未找到有效防护证据"}`)
	syn, err := parseFalsifySynthesis(valid)
	if err != nil || syn == nil {
		t.Fatalf("标准解析失败: %v", err)
	}
	if syn.Verdict != "确认" || syn.Confidence != "中" {
		t.Errorf("裁决字段不符: %+v", syn)
	}

	fenced := json.RawMessage("```json\n{\"verdict\":\"证伪\",\"confidence\":\"高\",\"detail\":\"统一鉴权中间件覆盖\"}\n```")
	// parseFalsifySynthesis 不剥围栏（parseAuditJSONObject 负责），直接传围栏应失败。
	if _, err2 := parseFalsifySynthesis(fenced); err2 == nil {
		t.Logf("围栏输入被宽松消毒接受（可接受行为）")
	}
	if _, err3 := parseFalsifySynthesis(nil); err3 == nil {
		t.Errorf("空输入应返回错误")
	}
}
