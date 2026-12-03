package server

import (
	"encoding/json"
	"testing"
)

// TestParsePOCJSON POC 专项输出解析：标准 JSON / 垃圾输入 / 空输入。
func TestParsePOCJSON(t *testing.T) {
	valid := json.RawMessage(`{"applicable":true,"reason":"SQL 注入可通过请求验证","poc":{"type":"SQL","method":"POST","request":{"raw":"POST /x HTTP/1.1\r\nHost: TARGET\r\n\r\nid=1' OR '1'='1"},"response":{"raw":"SQL syntax error"}}}`)
	p, ok := parsePOCJSON(valid)
	if !ok || p == nil {
		t.Fatalf("标准 JSON 解析失败")
	}
	if !p.Applicable || p.Reason == "" || len(p.POC) == 0 {
		t.Errorf("字段不符: %+v", p)
	}

	na := json.RawMessage(`{"applicable":false,"reason":"硬编码凭据为代码级问题，无法用请求验证","poc":null}`)
	p2, ok2 := parsePOCJSON(na)
	if !ok2 || p2 == nil {
		t.Fatalf("不适用 JSON 解析失败")
	}
	if p2.Applicable || p2.Reason == "" {
		t.Errorf("不适用字段不符: %+v", p2)
	}

	if _, ok3 := parsePOCJSON(json.RawMessage(`这不是JSON`)); ok3 {
		t.Errorf("垃圾输入应解析失败")
	}
	if _, ok4 := parsePOCJSON(nil); ok4 {
		t.Errorf("空输入应解析失败")
	}
}

// TestPOCQuoteJSON pocQuoteJSON 应产出合法 JSON 字符串字面量。
func TestPOCQuoteJSON(t *testing.T) {
	s := pocQuoteJSON(`含 "引号" 与 \反斜杠`)
	var out string
	if err := json.Unmarshal([]byte(s), &out); err != nil {
		t.Fatalf("编码结果非法: %v (%s)", err, s)
	}
	if out != `含 "引号" 与 \反斜杠` {
		t.Errorf("往返不一致: %q", out)
	}
}
