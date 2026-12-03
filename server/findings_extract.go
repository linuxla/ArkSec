package server

// 漏洞补录（移植自 antifox findings_extract.go）：
// POST /api/tasks/{id}/extract-findings — 把会话转录喂给 LLM，抽取"已确认但未记录"
// 的漏洞，落为 finding 节点（kind='finding'，origin='retroactive'，挂 begin→yields 边）
// + findings 行。God-main 的 activity/exploration 模型与 antifox 一致，转录取法
// （ExplorationSynthesis）可原样复用，故本接口完整移植。
// 差异：severity 保留 critical（God-main 全量四级），不入库 Reproduction
// （findings 表无该列），复现细节由报告管线按 PoC/转录确定性生成。

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

type extractedFindingView struct {
	NodeID    int64  `json:"node_id"`
	FindingID int64  `json:"finding_id"`
	Name      string `json:"name"`
	Severity  string `json:"severity"`
}

// POST /api/tasks/{id}/extract-findings — body 可空或 {"transcript": "..."}（外部转录）。
func (s *Server) extractFindings(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	var req struct {
		Transcript string `json:"transcript"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req) // body 可空

	transcript := strings.TrimSpace(req.Transcript)
	if transcript == "" {
		// 会话内 agent 的产出型文本（主 Agent 综述 + worker 结论），供 LLM 捞漏。
		transcript = s.m.pg.ExplorationSynthesis(t.Store.ID(), 240000)
	}
	if transcript == "" {
		writeErr(w, 400, "无可分析的会话记录")
		return
	}

	// 已记录的漏洞作为排除清单（标签集合）。
	nodes, _ := t.Store.ListByKind(db.KindFinding, 300)
	existing := make([]string, 0, len(nodes))
	existNames := map[string]bool{}
	for _, n := range nodes {
		var p struct {
			Name      string `json:"name"`
			VulnClass string `json:"vulnclass"`
		}
		_ = json.Unmarshal(n.Payload, &p)
		label := p.Name
		if label == "" {
			label = p.VulnClass
		}
		if label != "" {
			existing = append(existing, label)
			existNames[strings.ToLower(label)] = true
		}
	}

	extracted, err := report.ExtractFindings(r.Context(), s.reportComplete(), transcript, existing)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	if len(extracted) == 0 {
		writeJSON(w, 200, map[string]any{"extracted": []extractedFindingView{}, "note": "未发现未记录的新漏洞"})
		return
	}

	begin := s.m.pg.ExplorationBeginNode(t.Store.ID())
	created := make([]extractedFindingView, 0, len(extracted))
	for _, ef := range extracted {
		name := strings.TrimSpace(ef.VulnClass)
		if name == "" || existNames[strings.ToLower(name)] {
			continue // 模型重复返回的已记录漏洞
		}
		sev := normalizeVulnSeverity(ef.Severity)
		payload := map[string]any{
			"vulnclass": name, "name": name, "severity": sev,
			"summary": ef.Summary, "evidence": map[string]string{"by": "补录", "poc": ef.Evidence},
		}
		nodeID, err := t.Store.AddNode(db.KindFinding, payload, 9, "confirmed", "补录", nil)
		if err != nil {
			log.Printf("[extract] 建节点失败 task=%s: %v", t.ID, err)
			continue
		}
		if begin > 0 {
			_ = t.Store.Link(begin, db.RelYields, nodeID)
		}
		var fid int64
		if t2id := taskInt64(t.ID); t2id > 0 {
			fid, _ = s.m.pg.AddFinding(t2id, nodeID, name, name, sev, ef.Summary, ef.Evidence, "补录", nil)
		}
		created = append(created, extractedFindingView{NodeID: nodeID, FindingID: fid, Name: name, Severity: sev})
	}
	log.Printf("[extract] 补录完成 task=%s 新增 %d 条", t.ID, len(created))
	writeJSON(w, 200, map[string]any{"extracted": created})
}

// taskInt64 把 manager 的任务字符串 id 转成 findings 表的 task_id。
func taskInt64(id string) int64 {
	var n int64
	for _, c := range strings.TrimSpace(id) {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int64(c-'0')
	}
	return n
}

// normalizeVulnSeverity 归一化 LLM 输出的严重级别（God-main 四级：critical/high/medium/low）。
func normalizeVulnSeverity(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "critical", "严重", "crit":
		return db.SeverityCritical
	case "high", "高", "高危":
		return db.SeverityHigh
	case "medium", "med", "中", "中危":
		return db.SeverityMedium
	case "low", "低", "低危":
		return db.SeverityLow
	default:
		return db.SeverityMedium
	}
}
