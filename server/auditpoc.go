package server

// 代码审计 · POC 专项生成（POC Backfill Agent）：
//
// 背景：主富化一次 LLM 调用要产出复核/补丁/影响/利用/验证/POC 六大结构，
// 共享 6144 输出预算且 poc 排在 JSON 末尾——模型普遍在长输出里把末尾 poc
// 字段保守置 null（实测 project=16：83 条漏洞仅 20 条有 POC，富化本身全部
// 成功）。本文件把 POC 产出解耦成独立小型专注调用（输出预算 1024）：
//   - applicable=true  → 生成验证报文模板（与主富化同口径：TARGET 占位）；
//   - applicable=false → 落 {"applicable":false,"reason":...} 权威标记，
//     前端展示"不适用+原因"，同时让 ListVulnsMissingEnrichment 不再把该
//     漏洞当缺富化条目反复重跑。
//
// 调用点：enrichOneVuln 主富化完成后 poc 仍为空且未被证伪时触发；
// auditregen 重新生成走同一链路自动获益。失败静默返回 false，字段保持空，
// 下次扫描回填循环自动重试——不影响详情页可用性。

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// auditGeneratePOC 单漏洞 POC 专项生成：小预算专注调用，产出报文模板或
// 不适用标记并落库。返回是否成功（落库了任何 POC 数据）。
func (s *Server) auditGeneratePOC(st *db.AuditStore, prov llm.Provider, scanID int64, b *db.AuditVulnBrief, codeCtx string) bool {
	system := "你是渗透测试 POC 工程师。基于给定的漏洞与代码上下文生成验证方式，只输出一个 JSON 对象，不要围栏与解释：" +
		`{"applicable":true|false,"reason":"适用性结论（≤60字）",` +
		`"poc":{"type":"HTTP|SQL|命令|脚本|其他","method":"GET|POST","request":{"raw":"请求报文 / 命令行 / Python 验证脚本"},"response":{"raw":"预期特征响应或脚本判定输出，≤10行"}}}` +
		"规则：applicable=true 时 poc 必填。" +
		"优先产出可执行验证方式，按漏洞类型选择形态：" +
		"① Web 接口类（注入/XSS/SSRF/越权/CSRF）→ type=HTTP，request.raw 为原始 HTTP 报文；" +
		"② 命令执行/路径操作/文件读取类 → type=命令 或 HTTP，request.raw 为 curl 命令或报文；" +
		"③ 反序列化/模板注入/加密缺陷/逻辑缺陷等代码级漏洞 → type=脚本，request.raw 为可直接运行的 Python 3 验证脚本（≤40 行，演示漏洞触发路径并输出判定标记行 EXPLOIT_CONFIRMED/EXPLOIT_FAILED，如 SafeYAML.load 恶意对象、Jinja2 模板注入渲染、弱哈希碰撞演示）；" +
		"④ 仅当确实无法构造任何验证方式（纯信息陈述、代码规范建议类）才 applicable=false 且 poc=null，并在 reason 说明具体原因。" +
		"报文/脚本必须从代码上下文提取真实的接口路径、参数名、类名与调用方式，不要臆造不存在的路由与 API；" +
		"主机用 TARGET 占位，仅限授权测试用途，不包含真实破坏性载荷。"

	var user strings.Builder
	user.WriteString("漏洞：" + b.Title + "（" + b.Severity + "）\n文件：" + b.FilePath + ":" + fmt.Sprint(b.LineNo) + "\n描述：" + b.Description)
	if codeCtx != "" {
		user.WriteString("\n代码上下文（>> 为漏洞行）：\n" + codeCtx)
	} else {
		user.WriteString("\n（代码上下文不可读，仅基于描述保守判断适用性）")
	}

	ctx, cancel := context.WithTimeout(
		auditLLMTag(context.Background(), fmt.Sprintf("s%d-v%d-p", scanID, b.ID), "audit-poc"), auditLLMCallTimeout)
	out, err := streamCollectTextBudget(ctx, prov, system, user.String(), 2048)
	cancel()
	if err != nil {
		log.Printf("[audit-poc] scan=%d vuln=%d POC 生成调用失败: %v", scanID, b.ID, err)
		return false
	}
	parsed, ok := parsePOCJSON(parseAuditJSONObject(out))
	if !ok {
		// 解析失败自动重试一次：强化 JSON 指令。
		ctx2, cancel2 := context.WithTimeout(
			auditLLMTag(context.Background(), fmt.Sprintf("s%d-v%d-p", scanID, b.ID), "audit-poc"), auditLLMCallTimeout)
		out2, err2 := streamCollectTextBudget(ctx2, prov, system+"\n再次强调：直接输出完整闭合的 JSON 对象，不要解释文字；字符串中的反斜杠必须写成 \\\\ 转义。",
			user.String(), 2048)
		cancel2()
		if err2 == nil {
			parsed, ok = parsePOCJSON(parseAuditJSONObject(out2))
		}
	}
	if !ok {
		log.Printf("[audit-poc] scan=%d vuln=%d POC 输出无法解析（重试后仍失败）", scanID, b.ID)
		return false
	}

	meta := "LogicAgent POC 生成 · " + time.Now().Format("2006-01-02 15:04")
	var pocJSON string
	if parsed.Applicable && len(parsed.POC) > 0 && string(parsed.POC) != "null" {
		var pocMap map[string]any
		if json.Unmarshal(parsed.POC, &pocMap) == nil && pocMap != nil {
			pocMap["notes"] = "载荷为主机占位模板（TARGET），重放前替换为授权测试目标"
			pocMap["footer"] = "AI 生成 · 仅限授权测试环境使用"
			pocMap["meta"] = meta
			if p, merr := json.Marshal(pocMap); merr == nil {
				pocJSON = string(p)
			}
		}
	} else if !parsed.Applicable {
		// 不适用权威标记：前端展示原因，回填查询不再把它当缺富化条目。
		reason := strings.TrimSpace(parsed.Reason)
		if reason == "" {
			reason = "该漏洞类型无法用单个请求验证"
		}
		pocJSON = `{"applicable":false,"reason":` + pocQuoteJSON(reason) + `,"meta":` + pocQuoteJSON(meta) + `}`
	}
	if pocJSON == "" {
		log.Printf("[audit-poc] scan=%d vuln=%d POC 产出为空（模型未给报文）", scanID, b.ID)
		return false
	}
	if err := st.UpdateVulnPhase2(b.ID, "", pocJSON, ""); err != nil {
		log.Printf("[audit-poc] scan=%d vuln=%d POC 落库失败: %v", scanID, b.ID, err)
		return false
	}
	if parsed.Applicable {
		log.Printf("[audit-poc] scan=%d vuln=%d POC 生成完成", scanID, b.ID)
	} else {
		log.Printf("[audit-poc] scan=%d vuln=%d POC 标记不适用：%s", scanID, b.ID, parsed.Reason)
	}
	return true
}

// pocQuoteJSON 单值安全 JSON 字符串编码。
func pocQuoteJSON(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		return `""`
	}
	return string(b)
}

// parsePOCJSON 解析 POC 专项输出。
func parsePOCJSON(obj json.RawMessage) (*pocParsed, bool) {
	if len(obj) == 0 {
		return nil, false
	}
	var p pocParsed
	if err := json.Unmarshal(obj, &p); err != nil {
		return nil, false
	}
	return &p, true
}

type pocParsed struct {
	Applicable bool            `json:"applicable"`
	Reason     string          `json:"reason"`
	POC        json.RawMessage `json:"poc"`
}
