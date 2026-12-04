package server

// V-06（CSP 内联脚本 hash 白名单）的提取逻辑单测：不依赖 embed 构建，
// 用 fstest.MapFS 模拟 Next 静态导出的 html。

import (
	"crypto/sha256"
	"encoding/base64"
	"testing"
	"testing/fstest"
)

func TestExtractInlineScriptHashes(t *testing.T) {
	inlineA := `self.__next_f.push([1,"bootstrap"])`
	inlineB := `console.log("route page")`
	fsys := fstest.MapFS{
		"webui/dist/index.html": &fstest.MapFile{Data: []byte(
			`<html><head><script>` + inlineA + `</script>` +
				`<script src="/_next/static/chunk.js"></script>` +
				`<script type="application/ld+json">{"a":1}</script>` +
				`</head><body></body></html>`)},
		"webui/dist/about/index.html": &fstest.MapFile{Data: []byte(
			`<body><script>` + inlineB + `</script></body>`)},
		"webui/dist/_next/static/chunk.js": &fstest.MapFile{Data: []byte("console.log(1)")},
	}
	got := extractInlineScriptHashes(fsys, "webui/dist")
	if len(got) != 2 {
		t.Fatalf("应提取 2 个内联脚本 hash（外链与 json 跳过），实际 %d 个: %v", len(got), got)
	}
	for _, want := range []string{inlineA, inlineB} {
		sum := sha256.Sum256([]byte(want))
		expect := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
		found := false
		for _, h := range got {
			if h == expect {
				found = true
			}
		}
		if !found {
			t.Fatalf("缺少 %s 的 hash: %v", want, got)
		}
	}
}

func TestExtractInlineScriptHashesFallback(t *testing.T) {
	if got := extractInlineScriptHashes(nil, "webui/dist"); got != nil {
		t.Fatalf("nil fsys 应回退空: %v", got)
	}
	broken := fstest.MapFS{
		"webui/dist/index.html": &fstest.MapFile{Data: []byte(`<script>never closed`)},
	}
	if got := extractInlineScriptHashes(broken, "webui/dist"); got != nil {
		t.Fatalf("结构异常应整体回退（不白屏）: %v", got)
	}
	if got := extractInlineScriptHashes(fstest.MapFS{}, "webui/dist"); len(got) != 0 {
		t.Fatalf("空站应返回空: %v", got)
	}
}
