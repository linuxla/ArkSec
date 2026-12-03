package report

import (
	"archive/zip"
	"bytes"
	"image"
	"image/png"
	"strings"
	"testing"
)

func TestDocxgenBasic(t *testing.T) {
	d := NewDocx()
	d.Para("Title", "漏洞报告 · ORDER BY 注入（时间盲注）")
	d.FieldTable([][2]string{
		{"漏洞名称", "ORDER BY 注入（时间盲注）"},
		{"严重等级", "严重 Critical"},
		{"受影响目标", "https://staging-demo:8080/api/products/search"},
	})
	d.Para("Heading1", "漏洞描述")
	d.Para("", "商品搜索接口的排序参数未做白名单校验，直接拼入 ORDER BY 子句。")
	d.Para("Heading1", "风险分析")
	d.Numbered(1, "未认证攻击者可通过时序盲注逐字提取任意数据。")
	d.Para("Heading1", "修复建议")
	d.Bullet("排序字段使用白名单映射。")
	d.Para("Heading1", "测试过程")
	d.CodeBlock("GET /api/products/search?orderBy=sleep(3) HTTP/1.1\nHost: staging-demo:8080")

	// 嵌入一张 4x3 PNG。
	img := image.NewRGBA(image.Rect(0, 0, 4, 3))
	var pngBuf bytes.Buffer
	if err := png.Encode(&pngBuf, img); err != nil {
		t.Fatal(err)
	}
	if err := d.Image(pngBuf.Bytes(), "步骤 1 截图"); err != nil {
		t.Fatalf("image embed: %v", err)
	}

	data, err := d.Build()
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if len(data) < 1200 {
		t.Fatalf("docx too small: %d bytes", len(data))
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("not a zip: %v", err)
	}
	want := map[string]bool{
		"[Content_Types].xml":         false,
		"_rels/.rels":                 false,
		"word/document.xml":           false,
		"word/_rels/document.xml.rels": false,
	}
	var docXML string
	for _, f := range zr.File {
		if _, ok := want[f.Name]; ok {
			want[f.Name] = true
		}
		if f.Name == "word/document.xml" {
			rc, _ := f.Open()
			var buf bytes.Buffer
			_, _ = buf.ReadFrom(rc)
			_ = rc.Close()
			docXML = buf.String()
		}
	}
	for name, found := range want {
		if !found {
			t.Errorf("missing %s in docx", name)
		}
	}
	for _, marker := range []string{"漏洞报告", "ORDER BY 注入", "wp:inline", "rIdImg1"} {
		if !strings.Contains(docXML, marker) {
			t.Errorf("document.xml missing marker %q", marker)
		}
	}
	// 图片落盘检查
	mediaOK := false
	for _, f := range zr.File {
		if strings.HasPrefix(f.Name, "word/media/") {
			mediaOK = true
		}
	}
	if !mediaOK {
		t.Error("missing word/media entry")
	}
}

func TestSanitizeDocxFilename(t *testing.T) {
	if got := SanitizeDocxFilename(`漏洞 报告/SQL*注入`); got != "漏洞-报告-SQL-注入.docx" {
		t.Errorf("unexpected filename %q", got)
	}
	if got := SanitizeDocxFilename("  "); got != "report.docx" {
		t.Errorf("unexpected fallback %q", got)
	}
}
