package report

import (
	"strings"
	"testing"
	"time"
)

// TestMarkdownComponentVulns 组件漏洞章节渲染（方案 Phase 1 第 5 项）：
// matched/review 分节、数据日期、空场景省略章节（不造假）。
func TestMarkdownComponentVulns(t *testing.T) {
	base := Input{Title: "t", Goal: "g", GeneratedAt: time.Now()}

	// 无组件漏洞且无数据日期：整章省略。
	md := Markdown(base)
	if strings.Contains(md, "组件漏洞") {
		t.Fatal("无数据时不应渲染组件漏洞章节")
	}

	// 有命中：matched 与 review 分节；CVE 号优先于 GHSA id。
	in := base
	in.SCADataDate = "2026-11-26 08:00:00"
	in.ComponentVulns = []ComponentVulnView{
		{GAV: "org.apache.logging.log4j:log4j-core:2.14.1", VulnID: "GHSA-jfh8-c2jp-5v3q",
			CVEID: "CVE-2021-44228", Severity: "CRITICAL", Summary: "JNDI RCE", Fixed: "2.15.0", State: "matched"},
		{GAV: "commons-beanutils:commons-beanutils:1.7.0", VulnID: "GHSA-6xr6-w788-9wcw",
			CVEID: "", Severity: "HIGH", Summary: "属性访问绕过", Fixed: "", State: "review"},
	}
	md = Markdown(in)
	for _, want := range []string{
		"## 组件漏洞（SCA）", "2026-11-26 08:00:00",
		"自动确认（坐标可信）", "需人工复核（坐标不可信）",
		"CVE-2021-44228", "GHSA-6xr6-w788-9wcw",
		"2.15.0", "组件漏洞 ≠ 可利用漏洞",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("报告缺少 %q", want)
		}
	}
	// review 条目无 fixed：占位文本。
	if !strings.Contains(md, "范围未见 fixed") {
		t.Error("review 条目缺 fixed 应有占位说明")
	}

	// 只有数据日期无命中：章节渲染但明示未命中。
	in2 := base
	in2.SCADataDate = "2026-11-26"
	md2 := Markdown(in2)
	if !strings.Contains(md2, "未发现命中的组件漏洞") {
		t.Error("有日期无命中应明示未发现")
	}
}
