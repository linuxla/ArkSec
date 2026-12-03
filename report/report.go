// Package report renders a deliverable Markdown report from the exploration
// graph: confirmed findings (with severity/evidence) (docs §15 P5).
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Input bundles what the report needs.
type Input struct {
	Title       string
	Goal        string
	GeneratedAt time.Time
	AssetCounts map[string]int
	Findings    []*db.Node

	// ComponentVulns 是 SCA 匹配出的组件漏洞（可空：任务没有依赖或未启用数据源）。
	// 诚实化：只列坐标可信（matched）与需人工复核（review）两类，均如实标注状态。
	ComponentVulns []ComponentVulnView
	// SCADataDate 数据快照日期（空串 = 未启用或无数据）。
	SCADataDate string
}

// ComponentVulnView 一条组件×漏洞命中（报告渲染用）。
type ComponentVulnView struct {
	GAV      string // group:artifact:version[:classifier]
	VulnID   string // OSV id（GHSA-…）
	CVEID    string // 可能为空
	Severity string // CRITICAL/HIGH/MODERATE/LOW/…
	Summary  string
	Fixed    string // 首个修复版本，可能为空
	State    string // matched=坐标可信自动确认；review=需人工复核
}

type findingView struct {
	VulnClass string
	Name      string
	Severity  string
	Summary   string
	PoC       string
}

func parseFinding(n *db.Node) findingView {
	var p struct {
		VulnClass string `json:"vulnclass"`
		Name      string `json:"name"`
		Severity  string `json:"severity"`
		Summary   string `json:"summary"`
		Evidence  struct {
			PoC string `json:"poc"`
		} `json:"evidence"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return findingView{p.VulnClass, p.Name, p.Severity, p.Summary, p.Evidence.PoC}
}

var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "": 4}

// Markdown renders the report.
func Markdown(in Input) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# 渗透测试报告 — %s\n\n", nz(in.Title, "未命名任务"))
	fmt.Fprintf(&b, "- **任务目标**：%s\n", nz(in.Goal, "（未指定）"))
	fmt.Fprintf(&b, "- **生成时间**：%s\n\n", in.GeneratedAt.Format("2006-01-02 15:04:05"))

	// summary
	fmt.Fprintf(&b, "## 摘要\n\n")
	fmt.Fprintf(&b, "- 确认发现：**%d** 个\n", len(in.Findings))
	fmt.Fprintf(&b, "- 资产：")
	var types []string
	for t := range in.AssetCounts {
		types = append(types, t)
	}
	sort.Strings(types)
	for i, t := range types {
		if i > 0 {
			b.WriteString("、")
		}
		fmt.Fprintf(&b, "%s %d", t, in.AssetCounts[t])
	}
	b.WriteString("\n\n")

	// findings
	fmt.Fprintf(&b, "## 发现\n\n")
	if len(in.Findings) == 0 {
		b.WriteString("_本次未确认漏洞。_\n\n")
	} else {
		fs := make([]findingView, 0, len(in.Findings))
		for _, n := range in.Findings {
			fs = append(fs, parseFinding(n))
		}
		sort.SliceStable(fs, func(i, j int) bool { return sevRank[fs[i].Severity] < sevRank[fs[j].Severity] })
		for i, f := range fs {
			fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), nz(f.Name, nz(f.VulnClass, "未分类")))
			fmt.Fprintf(&b, "%s\n\n", nz(f.Summary, ""))
			if f.PoC != "" {
				fmt.Fprintf(&b, "**PoC / 证据：**\n\n```\n%s\n```\n\n", f.PoC)
			}
		}
	}

	// component vulns（方案 Phase 1 第 5 项：报告打通）
	if len(in.ComponentVulns) > 0 || in.SCADataDate != "" {
		fmt.Fprintf(&b, "## 组件漏洞（SCA）\n\n")
		if in.SCADataDate != "" {
			fmt.Fprintf(&b, "- 漏洞数据快照日期：%s\n", in.SCADataDate)
		}
		if len(in.ComponentVulns) == 0 {
			b.WriteString("_未发现命中的组件漏洞（或数据源未启用）。_\n\n")
		} else {
			// 诚实化分节：matched=坐标可信自动确认；review=坐标不可信需人工复核。
			matched := 0
			review := 0
			for _, v := range in.ComponentVulns {
				if v.State == "review" {
					review++
				} else {
					matched++
				}
			}
			fmt.Fprintf(&b, "- 命中条目：**%d**（自动确认 %d，需人工复核 %d）\n\n",
				len(in.ComponentVulns), matched, review)
			byState := func(state string) []ComponentVulnView {
				out := []ComponentVulnView{}
				for _, v := range in.ComponentVulns {
					if (v.State == "review") == (state == "review") {
						out = append(out, v)
					}
				}
				return out
			}
			render := func(state, title string) {
				rows := byState(state)
				if len(rows) == 0 {
					return
				}
				fmt.Fprintf(&b, "### %s\n\n", title)
				fmt.Fprintf(&b, "| 组件 | 漏洞编号 | 严重程度 | 修复版本 | 说明 |\n")
				fmt.Fprintf(&b, "|---|---|---|---|---|\n")
				for _, v := range rows {
					id := nz(v.CVEID, v.VulnID)
					fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n",
						mdCell(v.GAV), mdCell(id), mdCell(strings.ToUpper(nz(v.Severity, "UNKNOWN"))),
						mdCell(nz(v.Fixed, "（范围未见 fixed，见数据源详情）")), mdCell(v.Summary))
				}
				b.WriteString("\n")
			}
			render("matched", "自动确认（坐标可信）")
			render("review", "需人工复核（坐标不可信）")
			b.WriteString("> 说明：组件漏洞 ≠ 可利用漏洞。命中只表示版本范围匹配，是否可达需结合调用方代码判断。\n\n")
		}
	}

	return b.String()
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}
