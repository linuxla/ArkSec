package server

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/text/encoding/simplifiedchinese"
)

func TestNormalizeSourceEncodingGBK(t *testing.T) {
	root := t.TempDir()
	// GBK 编码的子目录名（万达）与文本（中文注释）
	gbkDir, err := simplifiedchinese.GBK.NewEncoder().Bytes([]byte("万达"))
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, string(gbkDir))
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	gbkText, err := simplifiedchinese.GBK.NewEncoder().Bytes([]byte("// 中文注释\nclass A {}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "A.cs"), gbkText, 0o644); err != nil {
		t.Fatal(err)
	}

	stats, err := normalizeSourceEncoding(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Names != 1 || stats.Texts != 1 || stats.BOMs != 1 {
		t.Fatalf("统计不符：%+v", stats)
	}
	ents, err := os.ReadDir(root)
	if err != nil || len(ents) != 1 || ents[0].Name() != "万达" {
		t.Fatalf("目录名未归一化：%v %v", ents, err)
	}
	data, err := os.ReadFile(filepath.Join(root, "万达", "A.cs"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}) || !bytes.Contains(data, []byte("中文注释")) {
		t.Fatalf("文本编码/BOM 不符：%q", data)
	}
	// 幂等：二次执行不再修改
	again, err := normalizeSourceEncoding(root, nil)
	if err != nil || again.Names != 0 || again.Texts != 0 {
		t.Fatalf("非幂等：%+v %v", again, err)
	}
}

func TestAspNetDockerfileTemplate(t *testing.T) {
	for _, frag := range []string{aspnetTemplateMarker, "mono:latest", "mono-xsp4", "ENV LANG=C.UTF-8", "EXPOSE 8080", "xsp4", "web.config", "*.browser"} {
		if !bytes.Contains([]byte(aspnetDockerfile), []byte(frag)) {
			t.Fatalf("模板缺少 %s", frag)
		}
	}
}
