package server

// 漏洞富化 API（移植自 antifox findings_enrich.go）：
//   GET  /api/findings/{id}                漏洞详情（findings 行 + enrichment）
//   POST /api/findings/{id}/enrich         启动后台 AI 富化（真实转录→交付级正文）
//   GET  /api/findings/{id}/enrich/status  轮询富化状态
//   PUT  /api/findings/{id}                人工修订富化字段/分诊状态；确认时自动补富化
// {id} 兼容 findings.id 与 finding 节点 id（先按行 id 查，miss 再按 node_id 查）；
// 富化表 finding_enrichment 恒以 node_id 为主键，与报告管线（按节点取富化）对齐。
// 差异说明：God-main 的 findings 行无结构化 reproduction 列，详情接口不返回 repro；
// 测试过程由报告管线按 PoC/转录确定性生成（report.reproToBlocks）。

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

type enrichJob struct {
	Status string `json:"status"` // pending | running | done | failed
	Error  string `json:"error,omitempty"`
}

var (
	enrichJobsMu sync.Mutex
	enrichJobs   = map[int64]*enrichJob{} // node_id → 在途/最近一次富化状态
)

// resolveFindingRow 按 id（行 id 或节点 id）定位 findings 行。
func (s *Server) resolveFindingRow(w http.ResponseWriter, id int64) *db.DBFinding {
	if id <= 0 {
		writeErr(w, 400, "invalid id")
		return nil
	}
	pg := s.m.pg
	f, err := pg.GetFinding(id)
	if err != nil {
		writeInternalErr(w, "内部错误", err)
		return nil
	}
	if f == nil {
		f, err = pg.GetFindingByNodeID(id)
		if err != nil {
			writeInternalErr(w, "内部错误", err)
			return nil
		}
	}
	if f == nil || f.NodeID == nil {
		writeErr(w, 404, "finding not found")
		return nil
	}
	return f
}

// findingEnrichmentFromReport converts a report-package enrichment into the DB shape.
func findingEnrichmentFromReport(nodeID int64, e report.Enrichment, severity string) *db.FindingEnrichment {
	fe := &db.FindingEnrichment{
		NodeID:    nodeID,
		Name:      e.Title,
		Target:    e.Target,
		Module:    e.Module,
		Severity:  severity,
		CVSSScore: e.CVSSScore, CVSSVector: e.CVSSVector,
		Source: "ai",
	}
	fe.Description = marshalBlocks(e.Description)
	fe.RiskAnalysis = marshalBlocks(e.RiskAnalysis)
	fe.Remediation = marshalBlocks(e.Remediation)
	if tp, err := json.Marshal(e.TestProcess); err == nil {
		fe.TestProcess = tp
	}
	if m, err := json.Marshal(e.CVSSMetrics); err == nil {
		fe.CVSSMetrics = m
	}
	return fe
}

func marshalBlocks(items []string) json.RawMessage {
	if items == nil {
		items = []string{}
	}
	b, _ := json.Marshal(items)
	return b
}

// enrichmentHasProse 判断富化里是否已有实质正文（description/risk/remediation 至少
// 各一条非空），决定确认漏洞时是否需要自动补一次 AI 富化。
func enrichmentHasProse(e *db.FindingEnrichment) bool {
	if e == nil {
		return false
	}
	var desc, risk, rem []string
	_ = json.Unmarshal(e.Description, &desc)
	_ = json.Unmarshal(e.RiskAnalysis, &risk)
	_ = json.Unmarshal(e.Remediation, &rem)
	for _, arr := range [][]string{desc, risk, rem} {
		n := 0
		for _, s := range arr {
			if strings.TrimSpace(s) != "" {
				n++
			}
		}
		if n == 0 {
			return false
		}
	}
	return true
}

// startFindingEnrich 启动一次后台 AI 富化（真实转录 → 交付级正文），已在本跑则跳过。
func (s *Server) startFindingEnrich(f *db.DBFinding) {
	nodeID := *f.NodeID
	enrichJobsMu.Lock()
	if j := enrichJobs[nodeID]; j != nil && (j.Status == "running" || j.Status == "pending") {
		enrichJobsMu.Unlock()
		return
	}
	job := &enrichJob{Status: "running"}
	enrichJobs[nodeID] = job
	enrichJobsMu.Unlock()

	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("[enrich] 富化 panic node=%d: %v", nodeID, rec)
				enrichJobsMu.Lock()
				job.Status, job.Error = "failed", fmt.Sprintf("AI 富化异常：%v", rec)
				enrichJobsMu.Unlock()
			}
		}()
		// 输入：findings 行的原始字段 + 发现该漏洞时的真实工作转录（activity 表，
		// intent→yields→finding 关联拼装），使 AI 叙述贴合真实现象而非扩写一句话摘要。
		in := report.FindingInput{
			NodeID:     nodeID,
			VulnClass:  strings.TrimSpace(f.Name),
			Severity:   f.Severity,
			Summary:    f.Summary,
			PoC:        f.Evidence,
			Transcript: s.m.pg.FindingSourceTranscript(nodeID, 40000),
		}
		// 已有富化则只在其基础上修订（AI 看得到上次结果，保持人工改动尽量不丢）。
		if enr, _ := s.m.pg.GetFindingEnrichment(nodeID); enr != nil && enrichmentHasProse(enr) {
			existing := dbEnrichmentFromReport(enr)
			in.Enrichment = &existing
		}
		// 注入 LLM 补全闭包（globalProvider 已含 llmpool 故障转移链与熔断统计）。
		out := report.EnrichFinding(s.ctx, s.reportComplete(), s.skillDir, "zh-CN", in, "")
		fe := findingEnrichmentFromReport(nodeID, out, f.Severity)
		// 保留人工已填的关键字段（title/target/severity）不被 AI 覆盖。
		if enr, _ := s.m.pg.GetFindingEnrichment(nodeID); enr != nil {
			if strings.TrimSpace(enr.Source) == "manual" {
				if strings.TrimSpace(enr.Name) != "" {
					fe.Name = enr.Name
				}
				if strings.TrimSpace(enr.Target) != "" {
					fe.Target = enr.Target
				}
			}
			if strings.TrimSpace(enr.Severity) != "" {
				fe.Severity = enr.Severity
			}
		}
		if err := s.m.pg.UpsertFindingEnrichment(fe); err != nil {
			log.Printf("[enrich] 写入富化失败 node=%d: %v", nodeID, err)
			enrichJobsMu.Lock()
			job.Status, job.Error = "failed", err.Error()
			enrichJobsMu.Unlock()
			return
		}
		enrichJobsMu.Lock()
		job.Status = "done"
		enrichJobsMu.Unlock()
		log.Printf("[enrich] 富化完成 node=%d name=%s", nodeID, fe.Name)
	}()
}

// dbEnrichmentFromReport converts a DB enrichment back into the report shape
// (供二次富化时作为 AI 的既有结果上下文)。
func dbEnrichmentFromReport(e *db.FindingEnrichment) report.Enrichment {
	var out report.Enrichment
	if e == nil {
		return out
	}
	out.Title, out.Target, out.Module = e.Name, e.Target, e.Module
	out.CVSSScore, out.CVSSVector = e.CVSSScore, e.CVSSVector
	_ = json.Unmarshal(e.Description, &out.Description)
	_ = json.Unmarshal(e.RiskAnalysis, &out.RiskAnalysis)
	_ = json.Unmarshal(e.Remediation, &out.Remediation)
	_ = json.Unmarshal(e.TestProcess, &out.TestProcess)
	_ = json.Unmarshal(e.CVSSMetrics, &out.CVSSMetrics)
	return out
}

// GET /api/findings/{id} — 漏洞详情 + 富化。
func (s *Server) findingDetail(w http.ResponseWriter, r *http.Request) {
	f := s.resolveFindingRow(w, parseID(r.PathValue("id")))
	if f == nil {
		return
	}
	var enr *db.FindingEnrichment
	if f.NodeID != nil {
		enr, _ = s.m.pg.GetFindingEnrichment(*f.NodeID)
	}
	// finding 视图沿用既有 dto（findingDTO 组装逻辑在 dto.go），加富化字段。
	v := s.findingViewForAPI(f)
	resp := map[string]any{"finding": v}
	if enr != nil {
		resp["enrichment"] = dtoFromEnrichment(enr)
	}
	writeJSON(w, 200, resp)
}

// findingViewForAPI 构造 findings 页已用的基础视图（避免重复维护两套字段名）。
func (s *Server) findingViewForAPI(f *db.DBFinding) map[string]any {
	name := f.Name
	if strings.TrimSpace(name) == "" {
		name = f.VulnClass
	}
	return map[string]any{
		"id": f.ID, "task_id": f.TaskID, "node_id": f.NodeID,
		"vulnclass": f.VulnClass, "name": name, "severity": f.Severity,
		"summary": f.Summary, "evidence": f.Evidence, "worker": f.Worker,
		"status": f.Status, "created_at": f.CreatedAt,
	}
}

func dtoFromEnrichment(e *db.FindingEnrichment) map[string]any {
	return map[string]any{
		"node_id": e.NodeID, "name": e.Name, "target": e.Target, "module": e.Module,
		"severity": e.Severity, "status": e.Status,
		"cvss_score": e.CVSSScore, "cvss_vector": e.CVSSVector,
		"cvss_metrics":  json.RawMessage(orJSON(e.CVSSMetrics, "{}")),
		"description":   json.RawMessage(orJSON(e.Description, "[]")),
		"test_process":  json.RawMessage(orJSON(e.TestProcess, "[]")),
		"risk_analysis": json.RawMessage(orJSON(e.RiskAnalysis, "[]")),
		"remediation":   json.RawMessage(orJSON(e.Remediation, "[]")),
		"source":        e.Source, "created_at": e.CreatedAt, "updated_at": e.UpdatedAt,
	}
}

func orJSON(raw json.RawMessage, def string) string {
	if len(raw) == 0 || string(raw) == "" {
		return def
	}
	return string(raw)
}

// POST /api/findings/{id}/enrich — 启动后台 AI 富化。
func (s *Server) findingEnrich(w http.ResponseWriter, r *http.Request) {
	f := s.resolveFindingRow(w, parseID(r.PathValue("id")))
	if f == nil {
		return
	}
	s.startFindingEnrich(f)
	writeJSON(w, 202, map[string]any{"status": "running"})
}

// GET /api/findings/{id}/enrich/status — 轮询富化状态。
func (s *Server) findingEnrichStatus(w http.ResponseWriter, r *http.Request) {
	f := s.resolveFindingRow(w, parseID(r.PathValue("id")))
	if f == nil {
		return
	}
	nodeID := *f.NodeID
	enrichJobsMu.Lock()
	job := enrichJobs[nodeID]
	var status, errMsg string
	if job != nil {
		status, errMsg = job.Status, job.Error
	}
	enrichJobsMu.Unlock()
	if status == "running" || status == "pending" {
		writeJSON(w, 200, map[string]any{"status": status, "error": errMsg})
		return
	}
	if status != "" {
		writeJSON(w, 200, map[string]any{"status": status, "error": errMsg})
		return
	}
	// 无在途任务 → 报告持久化状态（是否已有富化）。
	enr, _ := s.m.pg.GetFindingEnrichment(nodeID)
	if enr != nil {
		writeJSON(w, 200, map[string]any{"status": "done", "source": enr.Source})
		return
	}
	writeJSON(w, 200, map[string]any{"status": "idle"})
}

// PUT /api/findings/{id} — 人工修订富化字段/分诊状态。body:
// {"name","target","severity","status"}；status=confirmed 且尚无正文富化时自动补跑 AI。
func (s *Server) findingUpdate(w http.ResponseWriter, r *http.Request) {
	f := s.resolveFindingRow(w, parseID(r.PathValue("id")))
	if f == nil {
		return
	}
	nodeID := *f.NodeID
	var req struct {
		Name     string `json:"name"`
		Target   string `json:"target"`
		Severity string `json:"severity"`
		Status   string `json:"status"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	if req.Severity != "" && !db.ValidSeverity(req.Severity) {
		writeErr(w, 400, "invalid severity")
		return
	}
	if req.Status != "" && !db.ValidFindingStatus(req.Status) {
		writeErr(w, 400, "invalid status")
		return
	}
	if err := s.m.pg.UpdateFindingEnrichmentFields(nodeID, req.Name, req.Target, req.Severity, req.Status); err != nil {
		writeInternalErr(w, "内部错误", err)
		return
	}
	// 人工修订也是富化数据的一部分：severity 覆盖同步回 findings 行，保证列表/报告一致。
	if req.Severity != "" {
		if _, err := s.m.pg.SetFindingSeverity(f.ID, req.Severity); err != nil {
			log.Printf("[enrich] 同步 severity 失败 finding=%d: %v", f.ID, err)
		}
	}
	// 确认即富化：确认漏洞且尚无实质正文时，后台补一次 AI 富化。
	if req.Status == db.FindingConfirmed && !enrichmentHasProse(mustEnrichment(s.m.pg.GetFindingEnrichment(nodeID))) {
		s.startFindingEnrich(f)
	}
	enr, _ := s.m.pg.GetFindingEnrichment(nodeID)
	resp := map[string]any{"ok": true}
	if enr != nil {
		resp["enrichment"] = dtoFromEnrichment(enr)
	}
	writeJSON(w, 200, resp)
}

func mustEnrichment(e *db.FindingEnrichment, err error) *db.FindingEnrichment {
	if err != nil {
		return nil
	}
	return e
}

// parseID 解析路径里的数字 id。
func parseID(s string) int64 {
	id, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	return id
}
