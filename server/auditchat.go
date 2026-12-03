package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// 人工追问会话：AI 会话页签底部的输入框直接和审计 AI 对话。
// 上下文 = 威胁模型 + 漏洞清单摘要（聚焦单条漏洞时附加详情与代码片段），
// 历史取自 audit_chat_messages（最近 20 条多轮），LLM 调用打 audit-chat-p<id>
// 会话标签写入 llm_records，与批次/证伪/富化等流水线调用同页可回放。

const auditChatHistoryTurns = 20
const auditChatMaxTokens = 2048

func auditChatSessionID(projectID int64) string {
	return fmt.Sprintf("audit-chat-p%d", projectID)
}

// auditGetChat GET /api/audit/projects/{id}/chat —— 拉取追问历史（正序）。
func (s *Server) auditGetChat(w http.ResponseWriter, r *http.Request) {
	st := s.auditStore()
	if st == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid project id")
		return
	}
	msgs, err := st.ListAuditChatMessages(id, auditChatHistoryTurns*2)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if msgs == nil {
		msgs = []db.AuditChatMessage{}
	}
	writeJSON(w, 200, map[string]any{"messages": msgs, "session": auditChatSessionID(id)})
}

// auditProjectChat POST /api/audit/projects/{id}/chat —— 发送追问并返回 AI 回复。
// body: {"message":"...","vuln_id":0}
func (s *Server) auditProjectChat(w http.ResponseWriter, r *http.Request) {
	st := s.auditStore()
	if st == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid project id")
		return
	}
	var in struct {
		Message string `json:"message"`
		VulnID  int64  `json:"vuln_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		writeErr(w, 400, "invalid json body")
		return
	}
	in.Message = strings.TrimSpace(in.Message)
	if in.Message == "" {
		writeErr(w, 400, "message is required")
		return
	}
	if len([]rune(in.Message)) > 4000 {
		writeErr(w, 400, "message too long (max 4000 chars)")
		return
	}
	prov, on := s.llmProv, s.llmOn
	if !on || prov == nil {
		writeErr(w, 503, "LLM 未启用或未配置，无法进行 AI 追问")
		return
	}
	p, err := st.GetProject(id)
	if err != nil || p == nil {
		writeErr(w, 404, "project not found")
		return
	}

	// ---- 组装上下文 ---------------------------------------------------------
	var ctxParts []string
	ctxParts = append(ctxParts, "项目："+p.Name+"（"+strings.TrimSpace(p.ProjectType)+"）")
	if p.Overview != "" {
		ctxParts = append(ctxParts, "项目概览："+truncateRunes(p.Overview, 800))
	}
	if tm := strings.TrimSpace(string(p.ThreatModel)); tm != "" && tm != "null" {
		ctxParts = append(ctxParts, "威胁模型（信任边界与攻击面）：\n"+truncateRunes(tm, 2500))
	}
	// 漏洞清单摘要（最多 40 条，聚焦单条漏洞时全量给详情+代码）。
	if vulns, _, vErr := st.ListVulns(db.AuditVulnFilter{ProjectID: id, Limit: 40, Offset: 0}); vErr == nil {
		var vb strings.Builder
		for _, v := range vulns {
			fmt.Fprintf(&vb, "- #%d [%s] %s @ %s", v.ID, strings.ToUpper(v.Severity), v.Title, v.FilePath)
			if v.LineNo != nil {
				fmt.Fprintf(&vb, ":%d", *v.LineNo)
			}
			vb.WriteString("\n")
		}
		if vb.Len() > 0 {
			ctxParts = append(ctxParts, "已发现漏洞清单：\n"+vb.String())
		}
	}
	if in.VulnID > 0 {
		if v, gErr := st.GetVuln(in.VulnID); gErr == nil && v != nil && v.ProjectID == id {
			ctxParts = append(ctxParts, fmt.Sprintf("用户当前聚焦漏洞 #%d：%s（%s）@ %s:%v\n描述：%s\n成因：%s\n触发条件：%s\n污点链路：%s",
				v.ID, v.Title, strings.ToUpper(v.Severity), v.FilePath, derefInt(v.LineNo),
				truncateRunes(v.Description, 600), truncateRunes(v.Cause, 400),
				truncateRunes(v.TriggerCond, 400), truncateRunes(v.SinkChain, 600)))
			// 代码片段：漏洞行前后 40 行。
			srcRoot := filepath.Join(s.m.dir, filepath.FromSlash(p.SourceDir))
			if raw, rErr := os.ReadFile(filepath.Join(srcRoot, filepath.FromSlash(v.FilePath))); rErr == nil && v.LineNo != nil {
				code := auditCodeExcerpt(decodeUTF16(raw), *v.LineNo, 40)
				if code != "" {
					ctxParts = append(ctxParts, "相关代码片段（>> 为漏洞行）：\n"+truncateRunes(code, 4000))
				}
			}
		}
	}

	// ---- 历史多轮 -----------------------------------------------------------
	hist, hErr := st.ListAuditChatMessages(id, auditChatHistoryTurns)
	if hErr != nil {
		log.Printf("[audit-chat] project=%d 历史读取失败（忽略）: %v", id, hErr)
	}
	system := "你是代码审计助手，正在与安全工程师就上面的项目进行对话。回答要具体、基于给出的漏洞清单与代码片段；" +
		"涉及利用细节时只给验证思路与报文模板（主机用 TARGET 占位），不提供破坏性载荷；不确定时明确说不确定。用中文回答。"
	var user strings.Builder
	user.WriteString("【项目上下文】\n" + strings.Join(ctxParts, "\n\n") + "\n\n【对话历史】\n")
	for _, m := range hist {
		role := "工程师"
		if m.Role == "assistant" {
			role = "AI"
		}
		user.WriteString(role + "：" + truncateRunes(m.Content, 1200) + "\n")
	}
	user.WriteString("\n工程师本次提问：" + in.Message)

	// ---- 调用 LLM（打会话标，落入 llm_records 可回放）------------------------
	ctx, cancel := context.WithTimeout(r.Context(), auditLLMCallTimeout)
	defer cancel()
	tagged := auditLLMTag(ctx, fmt.Sprintf("chat-p%d", id), "audit-chat")
	t0 := time.Now()
	reply, err := streamCollectTextBudget(tagged, prov, system, user.String(), auditChatMaxTokens)
	if err != nil {
		log.Printf("[audit-chat] project=%d LLM 调用失败: %v", id, err)
		writeErr(w, 502, "AI 调用失败："+err.Error())
		return
	}
	reply = strings.TrimSpace(reply)
	if reply == "" {
		writeErr(w, 502, "AI 返回为空，请稍后重试")
		return
	}

	// ---- 落库并返回 ---------------------------------------------------------
	sid := auditChatSessionID(id)
	if err := st.AddAuditChatMessage(id, in.VulnID, "user", in.Message, sid); err != nil {
		log.Printf("[audit-chat] 落库(user)失败: %v", err)
	}
	if err := st.AddAuditChatMessage(id, in.VulnID, "assistant", reply, sid); err != nil {
		log.Printf("[audit-chat] 落库(assistant)失败: %v", err)
	}
	log.Printf("[audit-chat] project=%d vuln=%d 回复 %d 字（%dms）", id, in.VulnID, len([]rune(reply)), time.Since(t0).Milliseconds())
	writeJSON(w, 200, map[string]any{
		"reply":   reply,
		"session": sid,
		"latency": time.Since(t0).Milliseconds(),
	})
}

// auditCodeExcerpt 提取行号前后 range 行的代码段（>> 标记漏洞行），与富化链路口径一致。
func auditCodeExcerpt(content string, line, rng int) string {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	lo, hi := line-rng, line+rng
	if lo < 1 {
		lo = 1
	}
	if hi > len(lines) {
		hi = len(lines)
	}
	if line < 1 || line > len(lines) {
		return ""
	}
	var sb strings.Builder
	for i := lo; i <= hi; i++ {
		marker := "  "
		if i == line {
			marker = ">>"
		}
		fmt.Fprintf(&sb, "%s%d: %s\n", marker, i, lines[i-1])
	}
	return sb.String()
}

func derefInt(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}

func truncateRunes(s string, n int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// strconv 保留引用（pathID 等处可能复用）。
var _ = strconv.Atoi
