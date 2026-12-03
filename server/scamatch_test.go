package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

// TestParseAuditJSONObjectTruncated 回归：LLM 输出被 token 预算截断时，
// 补齐括号后应保留已生成的 verdict/detail 等字段，而不是整条富化失败。
func TestParseAuditJSONObjectTruncated(t *testing.T) {
	out := "```json\n{\"verdict\":\"确认\",\"confidence\":\"高\",\"detail\":\"截断前内容\",\"patch\":{\"summary\":\"修复建议\""
	got := parseAuditJSONObject(out)
	if got == nil || !json.Valid(got) {
		t.Fatalf("截断 JSON 未补救成功: %s", string(got))
	}
	var m map[string]any
	if err := json.Unmarshal(got, &m); err != nil {
		t.Fatal(err)
	}
	if m["verdict"] != "确认" || m["detail"] != "截断前内容" {
		t.Errorf("截断前字段丢失: %v", m)
	}
}

// TestSanitizeAuditComponentGBK 回归：DLL VERSIONINFO / GBK 文件名产生的非法
// UTF-8 字节必须在入库前转为合法 UTF-8，否则 PG 22021 会让整份组件清单丢失。
func TestSanitizeAuditComponentGBK(t *testing.T) {
	c := db.AuditComponent{
		ArtifactID: string([]byte{0xcd, 0xf2, '-', 'u', 't', 'i', 'l'}),
		JarRelPath: string([]byte{0xcd, 0xf2, '/', 'b', 'i', 'n', '/', 'x', '.', 'd', 'l', 'l'}),
		Version:    "1.0.0.0",
	}
	sanitizeAuditComponent(&c)
	for name, s := range map[string]string{"artifact": c.ArtifactID, "relpath": c.JarRelPath} {
		if !utf8.ValidString(s) {
			t.Errorf("%s 仍含非法 UTF-8 字节: %q", name, s)
		}
	}
	if c.ArtifactID != "万-util" {
		t.Errorf("GBK 字节未按 GBK 解码: got %q", c.ArtifactID)
	}
}

// mavenCompare / mavenTokens：覆盖 OSV Maven ECOSYSTEM range 的典型判定场景。
func TestMavenCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"2.14.1", "2.15.0", -1},
		{"2.17.1", "2.15.0", 1},
		{"2.13.0", "2.13.0", 0},
		{"2.0-beta9", "2.0", -1}, // beta < final
		{"2.0-beta9", "2.0-beta10", -1},
		{"2.3.1", "2.3", 1},
		{"1.0", "1.0.0", 0}, // 空段补零
		{"1.2.1.2-jre17", "1.2.1.2", 1},
		{"1.8", "1.9.2", -1},
		{"2.12.2", "2.4", 1},
	}
	for _, tc := range cases {
		got, ok := mavenCompare(tc.a, tc.b)
		if !ok {
			t.Fatalf("mavenCompare(%s,%s) 不可比", tc.a, tc.b)
		}
		if got != tc.want {
			t.Errorf("mavenCompare(%s,%s) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
	// 未知限定词按 Maven 语义排最后（> release 与 sp）。
	if got, _ := mavenCompare("1.0-custom", "1.0"); got != 1 {
		t.Errorf("mavenCompare(1.0-custom,1.0) = %d, want 1", got)
	}
	if got, _ := mavenCompare("1.2.1.2-jre17", "1.2.1.2"); got != 1 {
		t.Errorf("mavenCompare(1.2.1.2-jre17,1.2.1.2) = %d, want 1", got)
	}
}

// versionInRange：直接使用 OSV 真实返回的 log4shell（GHSA-jfh8-c2jp-5v3q）ranges。
func TestVersionInRangeLog4Shell(t *testing.T) {
	ranges := []osvRange{
		{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "2.13.0"}, {"fixed": "2.15.0"}}},
		{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "2.0-beta9"}, {"fixed": "2.3.1"}}},
		{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "2.4"}, {"fixed": "2.12.2"}}},
		{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "0"}, {"last_affected": "1.2.1.2-jre17"}}},
	}
	// 2.14.1 命中第一条 range（[2.13.0, 2.15.0)），修复版 2.15.0。
	in, fixed, ok := versionInRange("maven", "2.14.1", ranges[0])
	if !ok || !in || fixed != "2.15.0" {
		t.Errorf("2.14.1 in [2.13.0,2.15.0): in=%v fixed=%q ok=%v", in, fixed, ok)
	}
	// 2.17.1（修复版）不得命中任何一条 range。
	for i, r := range ranges {
		if in, _, _ := versionInRange("maven", "2.17.1", r); in {
			t.Errorf("2.17.1 不应命中 range[%d]", i)
		}
	}
	// 边界：2.13.0（含下界）命中；2.15.0（不含上界）不命中。
	if in, _, _ := versionInRange("maven", "2.13.0", ranges[0]); !in {
		t.Error("2.13.0 应命中（introduced 含）")
	}
	if in, _, _ := versionInRange("maven", "2.15.0", ranges[0]); in {
		t.Error("2.15.0 不应命中（fixed 不含）")
	}
	// last_affected 含边界：1.2.1.2-jre17 命中，1.3 不命中。
	if in, _, _ := versionInRange("maven", "1.2.1.2-jre17", ranges[3]); !in {
		t.Error("1.2.1.2-jre17 应命中（last_affected 含）")
	}
	if in, _, _ := versionInRange("maven", "1.3", ranges[3]); in {
		t.Error("1.3 不应命中")
	}
}

func TestVersionInRangeOtherEvents(t *testing.T) {
	// 只有 introduced（无上界）：之后全部命中。
	if in, _, _ := versionInRange("maven", "9.9.9", osvRange{Type: "ECOSYSTEM",
		Events: []map[string]string{{"introduced": "1.0"}}}); !in {
		t.Error("introduced=1.0 无上界，9.9.9 应命中")
	}
	// 空事件 / 非 ECOSYSTEM 类型：不可判定。
	if _, _, ok := versionInRange("maven", "1.0", osvRange{Type: "ECOSYSTEM"}); ok {
		t.Error("空 events 应返回 ok=false")
	}
	if _, _, ok := versionInRange("maven", "1.0", osvRange{Type: "GIT",
		Events: []map[string]string{{"introduced": "0"}}}); ok {
		t.Error("GIT range 应返回 ok=false")
	}
}

// componentTrusted：pom 声明 / pom.properties / 仓库路径可信；文件名与空值不可信。
func TestComponentTrusted(t *testing.T) {
	trusted := []db.AuditComponent{
		{Source: "pom"},
		{Source: "jar", GAVSource: "pom.properties"},
		{Source: "jar", GAVSource: "repository-path"},
	}
	for i, c := range trusted {
		if !componentTrusted(&c) {
			t.Errorf("case %d (source=%s gav_source=%s) 应可信", i, c.Source, c.GAVSource)
		}
	}
	untrusted := []db.AuditComponent{
		{Source: "jar", GAVSource: "filename"},
		{Source: "jar"}, // 老数据未回填：诚实降级
	}
	for i, c := range untrusted {
		if componentTrusted(&c) {
			t.Errorf("case %d (source=%s gav_source=%s) 不应可信", i, c.Source, c.GAVSource)
		}
	}
}

func TestSCAModeEnv(t *testing.T) {
	for env, want := range map[string]string{
		"": "online", "online": "online", "OFF": "off", "offline": "offline", "bogus": "off",
	} {
		t.Setenv("ARTEX_SCA_MODE", env)
		if got := scaMode(); got != want {
			t.Errorf("scaMode(%q) = %q, want %q", env, got, want)
		}
	}
}

// ---- Phase 2：semver（npm/go）与 PEP 440（pypi）比较 ----

func TestSemverCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"4.17.15", "4.17.21", -1},
		{"1.2.3", "1.2.3", 0},
		{"1.10.0", "1.9.0", 1},       // 数值比较（非字典序）
		{"1.0.0-alpha", "1.0.0", -1}, // prerelease < release
		{"1.0.0-alpha.1", "1.0.0-alpha.2", -1},
		{"1.0.0-alpha", "1.0.0-alpha.1", -1}, // 缺段 < 有段
		{"1.0.0-beta", "1.0.0-alpha", 1},
		{"v1.2.3", "1.2.3", 0},                                         // go v 前缀
		{"v0.0.0-20200101000000-abc", "v0.0.0-20210101000000-abc", -1}, // go 伪版本
		{"1.2.3+build", "1.2.3", 0},                                    // metadata 忽略
	}
	for _, tc := range cases {
		got, ok := semverCompare(tc.a, tc.b)
		if !ok {
			t.Errorf("semverCompare(%s,%s) 不可比", tc.a, tc.b)
			continue
		}
		if got != tc.want {
			t.Errorf("semverCompare(%s,%s)=%d want %d", tc.a, tc.b, got, tc.want)
		}
	}
	if _, ok := semverCompare("not-semver", "1.0.0"); ok {
		t.Error("非 semver 应 ok=false")
	}
}

func TestPypiCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"2.19.0", "2.20.0", -1},
		{"2.2.0", "2.2.0", 0},
		{"1.0.dev1", "1.0", -1}, // dev < final
		{"1.0a1", "1.0b1", -1},  // a < b
		{"1.0b1", "1.0rc1", -1},
		{"1.0rc1", "1.0", -1},
		{"1.0", "1.0.post1", -1}, // post > final
		{"1.0rc1.dev1", "1.0rc1", -1},
		{"2021.4.26", "2021.4.27", -1}, // 日历版本
		{"1!1.0", "2.0", 1},            // epoch 优先
		{"1.2", "1.2.0", 0},            // PEP440：release 段补零等价
	}
	for _, tc := range cases {
		got, ok := pypiCompare(tc.a, tc.b)
		if !ok {
			t.Errorf("pypiCompare(%s,%s) 不可比", tc.a, tc.b)
			continue
		}
		if got != tc.want {
			t.Errorf("pypiCompare(%s,%s)=%d want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestEcoCompareDispatch(t *testing.T) {
	if got, _ := ecoCompare("npm", "1.2.0", "1.3.0"); got != -1 {
		t.Errorf("npm 分发: %d", got)
	}
	if got, _ := ecoCompare("go", "v0.16.0", "v0.17.0"); got != -1 {
		t.Errorf("go 分发: %d", got)
	}
	if got, _ := ecoCompare("pypi", "2.19.0", "2.20.0"); got != -1 {
		t.Errorf("pypi 分发: %d", got)
	}
	if got, _ := ecoCompare("maven", "2.14.1", "2.15.0"); got != -1 {
		t.Errorf("maven 分发: %d", got)
	}
}

func TestOsvEco(t *testing.T) {
	cases := map[string]string{"maven": "Maven", "npm": "npm", "go": "Go", "pypi": "PyPI"}
	for in, want := range cases {
		if got := osvEco(in); got != want {
			t.Errorf("osvEco(%q)=%q want %q", in, got, want)
		}
	}
	if osvEco("unknown") != "" || !ecoKnown("npm") || !ecoKnown("rubygems") || !ecoKnown("cargo") || !ecoKnown("hex") {
		t.Error("生态映射/接入判定不符")
	}
}

// TestComponentTrustedPhase2 锁定文件可信、声明清单不可信。
func TestComponentTrustedPhase2(t *testing.T) {
	cases := []struct {
		eco, source, gav string
		want             bool
	}{
		{"npm", "package-lock", "lockfile", true},
		{"npm", "package.json", "manifest", false},
		{"go", "go.mod", "manifest", false}, // MVS 下界，命中走 review
		{"pypi", "requirements.txt", "lockfile", true},
		{"pypi", "poetry.lock", "lockfile", true},
		{"maven", "pom", "", true},
		{"maven", "jar", "pom.properties", true},
		{"npm", "package-lock", "", false}, // gav_source 缺失诚实降级
	}
	for _, tc := range cases {
		c := &db.AuditComponent{Ecosystem: tc.eco, Source: tc.source, GAVSource: tc.gav}
		if got := componentTrusted(c); got != tc.want {
			t.Errorf("componentTrusted(eco=%s source=%s gav=%s)=%v want %v", tc.eco, tc.source, tc.gav, got, tc.want)
		}
	}
}

// TestScanAuditDepsTreeLockManifests 回归：scanAuditDepsTree 的外层 case 必须
// 覆盖内层 switch 实际支持的全部 lock 文件名，否则 npm/go/pypi/poetry 工程
// 会走到默认分支被整棵跳过，表现为「扫描完成但组件为空」。
func TestScanAuditDepsTreeLockManifests(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"package.json":     `{"name":"demo","dependencies":{"lodash":"4.17.21"}}`,
		"go.mod":           "module demo\n\ngo 1.22\n\nrequire github.com/gin-gonic/gin v1.9.1\n",
		"requirements.txt": "requests==2.31.0\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatalf("写入 %s 失败: %v", name, err)
		}
	}
	comps, _, _ := (&Server{}).scanAuditDepsTree(dir)
	got := map[string]int{}
	for _, c := range comps {
		got[c.Source]++
	}
	for _, source := range []string{"package.json", "go.mod", "requirements.txt"} {
		if got[source] == 0 {
			t.Errorf("scanAuditDepsTree 未识别 %s：组件来源统计=%v", source, got)
		}
	}
}
