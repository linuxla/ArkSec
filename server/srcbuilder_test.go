package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSrcDockerfilePolicy(t *testing.T) {
	cases := []struct {
		name string
		data string
		want string
	}{
		{"用户手写", "FROM php:8.2-apache\nCOPY . /var/www/html\n", "user"},
		{"新标记 builtin", srcAutoMarkerLine("builtin") + "\nFROM python:3.11\n", "refresh"},
		{"新标记 nixpacks", srcAutoMarkerLine("nixpacks") + "\nFROM nixpacks/python\n", "refresh"},
		{"新标记 llm 固化", srcAutoMarkerLine("llm") + "\nFROM python:3.11\n", "keep"},
		{"旧版 aspnet 标记", "# ARTEX-AUTO-GENERATED-ASPNET\nFROM mono:latest\n", "refresh"},
		{"旧版无标记模板特征", "FROM mono:latest\nRUN find /app -mindepth 1 -maxdepth 1 -type d\n", "refresh"},
	}
	for _, c := range cases {
		if got := srcDockerfilePolicy(c.data); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}

func TestSrcPostProcessDockerfile(t *testing.T) {
	in := "FROM node:20-slim\nWORKDIR /app\nRUN npm install\n"
	out := srcPostProcessDockerfile(in, "nixpacks")
	if !strings.HasPrefix(out, srcAutoMarkerLine("nixpacks")) {
		t.Fatalf("缺少固化标记头部: %q", out[:60])
	}
	if !srcHasDirective(out, "EXPOSE") {
		t.Errorf("应补 EXPOSE")
	}
	if !strings.Contains(out, "LC_ALL=") {
		t.Errorf("应补公共 ENV")
	}
	if !strings.Contains(out, "FROM node:20-slim") {
		t.Errorf("FROM 应保留")
	}
	// 已含 EXPOSE 时不重复补。
	in2 := "FROM x\nEXPOSE 80\n"
	out2 := srcPostProcessDockerfile(in2, "builtin")
	if strings.Count(out2, "EXPOSE") != 1 {
		t.Errorf("EXPOSE 不应重复: %q", out2)
	}
	// 旧标记应被剥离不叠加。
	in3 := "# ARTEX-AUTO-GENERATED generator=builtin v=1\nFROM x\n"
	out3 := srcPostProcessDockerfile(in3, "nixpacks")
	if strings.Count(out3, srcAutoMarkerPrefix) != 1 {
		t.Errorf("旧标记应被剥离: %q", out3)
	}
}

func TestBuildHealParseDockerfile(t *testing.T) {
	valid := "FROM python:3.11-slim\nRUN pip install -i https://pypi.tuna.tsinghua.edu.cn/simple -r requirements.txt\n"
	cases := []struct {
		name string
		out  string
	}{
		{"纯 JSON", `{"dockerfile": "` + strings.ReplaceAll(valid, "\n", "\\n") + `", "explanation": "换源"}`},
		{"JSON 围栏", "```json\n" + `{"dockerfile": "` + strings.ReplaceAll(valid, "\n", "\\n") + `"}` + "\n```"},
		{"围栏裸 Dockerfile", "修正如下：\n```dockerfile\n" + valid + "```\n"},
		{"杂文本含 JSON", "好的，根因是默认源超时。" + `{"dockerfile":"` + strings.ReplaceAll(valid, "\n", "\\n") + `"}`},
	}
	for _, c := range cases {
		got, err := buildHealParseDockerfile(c.out)
		if err != nil {
			t.Errorf("%s: 解析失败: %v", c.name, err)
			continue
		}
		if !strings.Contains(strings.ToUpper(got), "FROM ") {
			t.Errorf("%s: 解析结果缺 FROM: %q", c.name, got)
		}
	}
	if _, err := buildHealParseDockerfile("完全无法解析"); err == nil {
		t.Errorf("无效输入应报错")
	}
}

func TestSrcGenerateDockerfileFallsBackToBuiltin(t *testing.T) {
	// 无 nixpacks 环境（CI/开发机通常如此）必须降级到内置模板且不报错。
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("flask\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "app.py"), []byte("print(1)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	job := srcJobCreate()
	df, err := srcGenerateDockerfile(dir, job)
	if err != nil {
		t.Fatalf("内置模板降级失败: %v", err)
	}
	if !strings.Contains(df, "python:3.11") {
		t.Errorf("应产出 Python 模板: %q", df[:120])
	}
	if !strings.HasPrefix(df, srcAutoMarkerLine("builtin")) &&
		!strings.HasPrefix(df, srcAutoMarkerLine("nixpacks")) {
		t.Errorf("产物应带固化标记")
	}
}
