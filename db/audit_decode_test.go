package db

import "testing"

// TestDecodeJSONNull 归一验证：SQL NULL（nil 字节）与 JSON 文本 null 都必须
// 解成空切片而非 nil——否则 API 层会把这些字段序列化成 null，前端对
// reviewed_paths 之类直接 .join()/.length 会 TypeError 崩溃（覆盖账本报错根因）。
func TestDecodeJSONNull(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   []byte
	}{
		{"nil bytes (SQL NULL)", nil},
		{"json null text", []byte(`null`)},
		{"empty json array", []byte(`[]`)},
	} {
		if got := decodeStrings(tc.in); got == nil || len(got) != 0 {
			t.Errorf("%s: decodeStrings = %#v, want non-nil empty slice", tc.name, got)
		}
		if got := decodeObjects(tc.in); got == nil || len(got) != 0 {
			t.Errorf("%s: decodeObjects = %#v, want non-nil empty slice", tc.name, got)
		}
	}
	if got := decodeStrings([]byte(`["a","b"]`)); len(got) != 2 || got[0] != "a" {
		t.Errorf("decodeStrings valid = %#v", got)
	}
	if got := decodeObjects([]byte(`[{"k":1}]`)); len(got) != 1 || got[0]["k"] != float64(1) {
		t.Errorf("decodeObjects valid = %#v", got)
	}
	// 非法 JSON 同样归一为空切片（旧行为是吞错返回 nil）。
	if got := decodeStrings([]byte(`not-json`)); got == nil {
		t.Errorf("decodeStrings invalid json = nil, want empty slice")
	}
}
