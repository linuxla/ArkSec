package server

// 多智能体证伪链（假设验证阶段）。
//
// 设计移植自两处公开成果，不引入其代码：
//   - Mandiant AVDH（Agentic Vulnerability Discovery Harness）的假设验证阶段：
//     多个验证者以较高 temperature 并行审视同一漏洞假设，刻意扩大推理多样性，
//     再由综合裁决者输出 确认/证伪/存疑 三态。
//   - google/mantis 的 /mantis-review、/mantis-critic 技能：证伪式提示词
//     （只找漏洞不成立的理由）、production_viability（样例/测试代码剔除）、
//     受保护视角一票保留。
//
// 接入点：enrichOneVuln 对 critical/high 漏洞先跑本链路，产物写入 recheck
//（复核页签展示每一路的证伪结论）并把预裁决注入富化提示词互相印证。
// 任一环节失败均静默降级回原单 LLM 富化链路，详情页不会因此变空。

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// auditFalsifyTemp 证伪者 temperature：刻意高于批扫/富化的 0.0，
// 让三路从不同角度推理，避免全员同路径得出相同答案（AVDH 关键设计）。
const auditFalsifyTemp = 0.7

// falsifyLens 一路证伪视角：focus 注入各自的 system 提示词。
type falsifyLens struct {
	Name  string // 展示名（recheck.engine 字段）
	Focus string // 该路负责证伪的安全控制假设
}

// auditFalsifyLenses 三路证伪视角（对应人工审计中对「漏洞是否真成立」的
// 三类核心反问：路径可达吗？有过滤吗？有鉴权挡着吗？）。
var auditFalsifyLenses = []falsifyLens{
	{
		Name: "FalsifyAgent 可达性",
		Focus: "可达性证伪：判断攻击者可控输入是否真能到达危险函数。" +
			"检查入口点是否真实暴露（路由/端点是否注册、参数是否外部可控）、" +
			"调用链中间是否有提前 return / 条件分支使路径不可达、相关代码是否" +
			"仅用于测试或样例（production_viability：demo/test/fixture 代码一律判不可达）。",
	},
	{
		Name: "FalsifyAgent 过滤净化",
		Focus: "过滤净化证伪：沿数据流检查 sink 之前是否存在输入过滤、转义、" +
			"参数化查询、白名单校验、ORM 封装、类型强制转换等防护。" +
			"注意区分「有效防护」与「无效防护」（如仅前端校验、可绕过的黑名单、" +
			"仅部分参数参数化）；确认存在有效防护时才允许证伪。",
	},
	{
		Name: "FalsifyAgent 鉴权边界",
		Focus: "鉴权边界证伪：检查目标接口/文件是否处于统一鉴权中间件、登录墙、" +
			"权限校验框架之后，攻击者是否只能以低权限身份触达；检查 CSRF 防护、" +
			"会话校验、内部专用端点（仅本机/内网调用）等边界控制。" +
			"鉴权是受保护视角：只有明确确认存在有效鉴权覆盖时才允许证伪，" +
			"不确定时必须保留漏洞假设。",
	},
}

// falsifyOpinion 一路证伪者的结构化结论。
type falsifyOpinion struct {
	Refuted    bool   `json:"refuted"`    // true = 该视角下漏洞不成立
	Confidence string `json:"confidence"` // 高|中|低
	Evidence   string `json:"evidence"`   // 文件:行号 级证据
	Detail     string `json:"detail"`     // ≤120 字说明
}

// falsifySynthesis 综合裁决者输出。
type falsifySynthesis struct {
	Verdict    string `json:"verdict"`    // 确认|证伪|存疑
	Confidence string `json:"confidence"` // 高|中|低
	Detail     string `json:"detail"`     // 综合裁决说明
}

// auditFalsifyChain 对一条 critical/high 漏洞假设执行三路证伪 + 综合裁决。
// 返回值：
//
//	entries — 写入 recheck 数组前部的多智能体结论条目（失败视角标注「未完成」）
//	syn     — 综合裁决（ok=false 时为 nil）
//	ok      — 整链是否成功（任一环节整体失败时 false，调用方降级回原链路）
func (s *Server) auditFalsifyChain(prov llm.Provider, scanID, projectID, vulnID int64, b *db.AuditVulnBrief, codeCtx, threatModel string) (entries []map[string]any, syn *falsifySynthesis, ok bool) {
	t0 := time.Now()
	// LLM 录制归属：三路证伪 + 综合裁决的调用统一挂到 audit-s<scan>-v<vuln>-f
	// 会话（worker=audit-falsify），录制开启时「AI 会话」页签可按扫描/漏洞检索。
	baseTagged := auditLLMTag(context.Background(), fmt.Sprintf("s%d-v%d-f", scanID, vulnID), "audit-falsify")

	// 公共上下文：漏洞工单 + 代码窗口 + 威胁模型摘要（帮助验证者理解信任边界）。
	var base strings.Builder
	base.WriteString("漏洞假设：" + b.Title + "（严重级别 " + b.Severity + "）\n")
	base.WriteString("位置：" + b.FilePath + ":" + fmt.Sprint(b.LineNo) + "\n")
	base.WriteString("描述：" + b.Description + "\n")
	if codeCtx != "" {
		base.WriteString("代码上下文（>> 为疑似漏洞行）：\n" + codeCtx + "\n")
	}
	if threatModel != "" {
		base.WriteString("项目威胁模型摘要（信任边界参考）：\n" + threatModel + "\n")
	}

	// 三路并行证伪（互不依赖，各自单行落 JSON）。
	type lensResult struct {
		lens  falsifyLens
		op    *falsifyOpinion
		fails bool
	}
	results := make([]lensResult, len(auditFalsifyLenses))
	var wg sync.WaitGroup
	for i, lens := range auditFalsifyLenses {
		wg.Add(1)
		go func(i int, lens falsifyLens) {
			defer wg.Done()
			system := "你是漏洞证伪引擎，只负责一件事：找该漏洞假设不成立的理由。" +
				"不要复述漏洞，不要给修复建议。" + lens.Focus + "\n" +
				"只有当你在代码中找到明确证据证明假设不成立时才允许 refuted=true；" +
				"找不到证据就 refuted=false 并说明缺什么证据。" +
				"只输出一个 JSON 对象，不要围栏与解释：" +
				`{"refuted":true|false,"confidence":"高|中|低","evidence":"文件:行号 级证据，无则留空","detail":"≤120字说明"}`
			ctx, cancel := context.WithTimeout(baseTagged, auditLLMCallTimeout)
			defer cancel()
			out, err := streamCollectTextTemp(ctx, prov, system, base.String(), 1024, auditFalsifyTemp)
			if err != nil {
				log.Printf("[audit-falsify] project=%d vuln=%d %s 失败: %v", projectID, vulnID, lens.Name, err)
				results[i] = lensResult{lens: lens, fails: true}
				return
			}
			op, perr := parseFalsifyJSON(parseAuditJSONObject(out))
			if perr != nil || op == nil {
				log.Printf("[audit-falsify] project=%d vuln=%d %s 输出无法解析", projectID, vulnID, lens.Name)
				results[i] = lensResult{lens: lens, fails: true}
				return
			}
			results[i] = lensResult{lens: lens, op: op}
		}(i, lens)
	}
	wg.Wait()

	// 组装 recheck 条目；全部视角失败则整链判失败（降级）。
	completed := 0
	entries = make([]map[string]any, 0, len(results)+1)
	for _, r := range results {
		if r.fails {
			entries = append(entries, map[string]any{
				"engine": r.lens.Name, "verdict": "未完成", "tone": "warn",
			})
			continue
		}
		completed++
		tone := "warn"
		verdict := "维持假设"
		if r.op.Refuted {
			verdict = "证伪"
			tone = "bad"
		}
		entries = append(entries, map[string]any{
			"engine":     r.lens.Name,
			"verdict":    verdict,
			"tone":       tone,
			"confidence": strings.TrimSpace(r.op.Confidence),
			"detail":     strings.TrimSpace(r.op.Detail),
			"evidence":   strings.TrimSpace(r.op.Evidence),
			"temp":       auditFalsifyTemp,
		})
	}
	if completed == 0 {
		return entries, nil, false
	}

	// 综合裁决：汇总三路结论给出三态判定（temperature 0，求稳不求多样）。
	synSystem := "你是漏洞裁决引擎。三路证伪引擎分别从可达性、过滤净化、鉴权边界" +
		"审查了同一个漏洞假设，请综合它们的结论给出最终判定。" +
		"规则：证伪视角必须基于代码证据；三路中存在「未完成」时按剩余有效路判定；" +
		"证据冲突时偏向保留漏洞（宁可存疑，不可错杀真漏洞）；" +
		"鉴权边界的证伪只有在明确确认覆盖时才采信。" +
		"只输出一个 JSON 对象，不要围栏与解释：" +
		`{"verdict":"确认|证伪|存疑","confidence":"高|中|低","detail":"≤150字综合说明"}`
	var opsJSON strings.Builder
	opsJSON.WriteString("[")
	for i, r := range results {
		if i > 0 {
			opsJSON.WriteString(",")
		}
		if r.fails {
			opsJSON.WriteString(`{"lens":"` + r.lens.Name + `","status":"failed"}`)
			continue
		}
		b, _ := json.Marshal(map[string]any{
			"lens": r.lens.Name, "refuted": r.op.Refuted,
			"confidence": r.op.Confidence, "evidence": r.op.Evidence, "detail": r.op.Detail,
		})
		opsJSON.Write(b)
	}
	opsJSON.WriteString("]")
	synCtx, synCancel := context.WithTimeout(baseTagged, auditLLMCallTimeout)
	defer synCancel()
	synOut, err := streamCollectText(synCtx, prov, synSystem,
		"漏洞假设："+b.Title+"\n文件："+b.FilePath+":"+fmt.Sprint(b.LineNo)+"\n三路证伪结论："+opsJSON.String())
	if err != nil {
		log.Printf("[audit-falsify] project=%d vuln=%d 综合裁决失败: %v", projectID, vulnID, err)
		return entries, nil, false
	}
	syn, perr := parseFalsifySynthesis(parseAuditJSONObject(synOut))
	if perr != nil || syn == nil {
		log.Printf("[audit-falsify] project=%d vuln=%d 综合裁决输出无法解析", projectID, vulnID)
		return entries, nil, false
	}
	log.Printf("[audit-falsify] project=%d vuln=%d 三路证伪+裁决完成（%d/%d 路有效，判定=%s，%dms）",
		projectID, vulnID, completed, len(results), syn.Verdict, time.Since(t0).Milliseconds())
	return entries, syn, true
}

// streamCollectTextTemp 同 streamCollectTextBudget，但允许指定 temperature
// （证伪者需要高温多样性；综合裁决与富化保持 0.0 求稳）。
func streamCollectTextTemp(ctx context.Context, prov llm.Provider, system, user string, maxTokens int, temp float64) (string, error) {
	t := temp
	req := llm.CompletionRequest{
		System:      []string{system},
		Messages:    []llm.Message{llm.UserText(user)},
		MaxTokens:   maxTokens,
		Temperature: &t,
		Thinking:    "disabled",
	}
	var sb strings.Builder
	for ev, err := range prov.Stream(ctx, req) {
		if err != nil {
			return "", err
		}
		if ev.Type == llm.SETextDelta {
			sb.WriteString(ev.Text)
		}
	}
	return sb.String(), nil
}

// parseFalsifyJSON 解析单路证伪输出（宽松消毒兜底）。
func parseFalsifyJSON(obj json.RawMessage) (*falsifyOpinion, error) {
	if obj == nil {
		return nil, fmt.Errorf("空输出")
	}
	var op falsifyOpinion
	if err := json.Unmarshal(obj, &op); err == nil {
		return &op, nil
	}
	if err := json.Unmarshal(json.RawMessage(sanitizeAuditJSON(string(obj))), &op); err == nil {
		return &op, nil
	}
	return nil, fmt.Errorf("无法解析证伪输出")
}

// parseFalsifySynthesis 解析综合裁决输出。
func parseFalsifySynthesis(obj json.RawMessage) (*falsifySynthesis, error) {
	if obj == nil {
		return nil, fmt.Errorf("空输出")
	}
	var syn falsifySynthesis
	if err := json.Unmarshal(obj, &syn); err == nil {
		return &syn, nil
	}
	if err := json.Unmarshal(json.RawMessage(sanitizeAuditJSON(string(obj))), &syn); err == nil {
		return &syn, nil
	}
	return nil, fmt.Errorf("无法解析裁决输出")
}
