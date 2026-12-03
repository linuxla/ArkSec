package server

// 代码审计 · 漏洞富化重新生成（详情页 POC 区「重新生成」按钮的后端支撑）：
// 对单条漏洞重跑一次 LogicAgent 富化（复核 / 补丁 / 影响 / 利用 / 验证 / POC
// 全量刷新），异步执行、单漏洞单飞防并发，结果覆盖对应 JSONB 字段。
// 边界约束：
//   ① 必须已配置并激活 LLM；
//   ② 项目源码目录必须存在（富化需读取漏洞行上下文）；
//   ③ 同一漏洞同一时间只允许一个重新生成任务（sync.Map 单飞）；
//   ④ 全程留痕：成功/失败均写服务日志，前端通过轮询 auditVuln 感知完成
//      （POC meta 时间戳变化即为完成信号）。

import (
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"

	"github.com/Autumn-27/artex/db"
)

// auditRegenActive 重新生成单飞注册表（vulnID → struct{}{}）。
var auditRegenActive sync.Map

// auditRegenerateVuln POST /api/audit/vulns/{id}/regenerate
func (s *Server) auditRegenerateVuln(w http.ResponseWriter, r *http.Request) {
	st := s.auditStore()
	if st == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid vuln id")
		return
	}
	s.cfgMu.Lock()
	prov, on := s.llmProv, s.llmOn
	s.cfgMu.Unlock()
	if !on || prov == nil {
		writeErr(w, 503, "未配置 LLM：请先在「系统配置 → LLM」添加并激活模型")
		return
	}
	v, err := st.GetVuln(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if v == nil {
		writeErr(w, 404, "漏洞不存在")
		return
	}
	p, err := st.GetProject(v.ProjectID)
	if err != nil || p == nil || p.SourceDir == "" {
		writeErr(w, 400, "项目源码目录缺失，无法读取代码上下文")
		return
	}
	srcRoot := filepath.Join(s.m.dir, filepath.FromSlash(p.SourceDir))
	if st1, err := os.Stat(srcRoot); err != nil || !st1.IsDir() {
		writeErr(w, 400, "项目源码目录缺失："+srcRoot)
		return
	}
	if _, busy := auditRegenActive.LoadOrStore(id, struct{}{}); busy {
		writeErr(w, 409, "该漏洞已有重新生成任务在执行")
		return
	}
	brief := &db.AuditVulnBrief{
		ID:          v.ID,
		Title:       v.Title,
		Severity:    v.Severity,
		FilePath:    v.FilePath,
		Description: v.Description,
	}
	if v.LineNo != nil {
		brief.LineNo = *v.LineNo
	}
	scanID := int64(0)
	if v.LastScanID != nil {
		scanID = *v.LastScanID
	}
	go func() {
		defer auditRegenActive.Delete(id)
		// 重新生成走同一条多智能体富化链路：威胁模型上下文即时从项目读取。
		tmCtx := ""
		if p, perr := st.GetProject(v.ProjectID); perr == nil && p != nil && len(p.ThreatModel) > 2 {
			tmCtx = string(p.ThreatModel)
			if len(tmCtx) > 1500 {
				tmCtx = tmCtx[:1500]
			}
		}
		if !s.enrichOneVuln(st, v.ProjectID, scanID, srcRoot, brief, prov, tmCtx) {
			log.Printf("[audit-regen] vuln=%d 重新生成失败（LLM 调用或解析异常，可重试）", id)
		}
	}()
	writeJSON(w, 200, map[string]any{"running": true})
}
