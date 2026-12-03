package server

// 报告交付（移植自 antifox 报告交付版）：异步生成 docx/md 交付报告。
// POST /api/report/generate 启动生成（写 reports 记录表，status=generating），
// GET /api/report/status?task_id= 轮询状态，GET /api/report/download?id= 下载成品。
// 与 antifox 的差异：
//   - LLM 补全经 report.CompleteFunc 注入（globalProvider 已含 llmpool 故障转移链与
//     llmHealth 熔断统计），report 包不再自持 db/LLM 解析；
//   - 报告记录持久化到 reports 表（format/status/file_path/error），重启后状态仍可查；
//   - 转录来源为 activity 表（FindingSourceTranscript），结构与 antifox 一致。

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
	"github.com/Autumn-27/norma/llm"
)

// reportJob 是一次在途生成的内存快照；持久态以 reports 表为准。
type reportJob struct {
	Status    string    `json:"status"` // generating | done | failed
	Filename  string    `json:"filename,omitempty"`
	Error     string    `json:"error,omitempty"`
	StartedAt time.Time `json:"started_at"`
	path      string    // absolute path (not serialized)
}

var (
	reportJobsMu sync.Mutex
	reportJobs   = map[string]*reportJob{} // 任务 id → 在途/最近一次生成快照
)

// reportComplete 把全局激活 LLM（已含 llmpool 失败转移与熔断统计）包成
// report.CompleteFunc，供 AI 叙述/富化/补录共用。未配置 LLM 时返回错误，
// 上层回退到骨架内容。
func (s *Server) reportComplete() report.CompleteFunc {
	return func(ctx context.Context, system, user string, maxTokens int) (string, error) {
		prov, _, ok := s.globalProvider()
		if !ok {
			return "", fmt.Errorf("未配置可用的 LLM")
		}
		cctx, cancel := context.WithTimeout(ctx, 6*time.Minute)
		defer cancel()
		req := llm.CompletionRequest{
			System:    []string{system},
			Messages:  []llm.Message{llm.UserText(user)},
			MaxTokens: maxTokens,
		}
		var sb strings.Builder
		for ev, err := range prov.Stream(cctx, req) {
			if err != nil {
				return "", err
			}
			if ev.Type == llm.SETextDelta {
				sb.WriteString(ev.Text)
			}
		}
		return sb.String(), nil
	}
}

// POST /api/report/generate?task=&format=docx|md&company=&client=&title=… — 启动异步生成。
// 同任务已有 generating 记录时直接重入（不重复起协程）。
func (s *Server) generateReport(w http.ResponseWriter, r *http.Request) {
	pg := s.m.pg
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format"))) // ""/docx | md
	if format == "markdown" {
		format = "md"
	}
	if format != "md" {
		format = "docx"
	}
	in := s.buildReportInput(t, r.URL.Query())

	// 落一条 generating 记录；同任务已在生成中则重入。
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	var rec *db.Report
	if rs, err := pg.ListReportsByTask(taskID, 20); err == nil {
		for _, x := range rs {
			if x.Status == "generating" {
				rec = x
				break
			}
		}
	}
	if rec == nil {
		if id, err := pg.AddReport(taskID, t.Description, format, in.CompanyName); err == nil {
			rec, _ = pg.GetReport(id)
		}
	}

	reportJobsMu.Lock()
	if j := reportJobs[t.ID]; j != nil && j.Status == "generating" {
		snap := *j // copy under lock; the goroutine mutates *j concurrently
		reportJobsMu.Unlock()
		writeJSON(w, 200, snap)
		return
	}
	job := &reportJob{Status: "generating", StartedAt: time.Now()}
	reportJobs[t.ID] = job
	snap := *job
	reportJobsMu.Unlock()

	go func() {
		// A panic in the builder must not leave the job stuck in "generating" forever.
		defer func() {
			if rec2 := recover(); rec2 != nil {
				log.Printf("[report] 生成 panic: %v", rec2)
				reportJobsMu.Lock()
				job.Status = "failed"
				job.Error = fmt.Sprintf("报告生成异常：%v", rec2)
				reportJobsMu.Unlock()
				if rec != nil {
					_ = pg.FailReport(rec.ID, job.Error)
				}
			}
		}()
		workDir := filepath.Join(s.m.dir, "reports")
		var outPath string
		var err error
		if format == "md" {
			outPath, err = report.GenerateMarkdownFile(s.ctx, in, workDir, t.ID)
		} else {
			outPath, err = report.GenerateDocx(s.ctx, in, workDir, t.ID)
		}
		if err != nil {
			log.Printf("[report] 生成失败 task=%s format=%s: %v", t.ID, format, err)
			reportJobsMu.Lock()
			job.Status = "failed"
			job.Error = err.Error()
			reportJobsMu.Unlock()
			if rec != nil {
				_ = pg.FailReport(rec.ID, err.Error())
			}
			return
		}
		var size int64
		if fi, e := os.Stat(outPath); e == nil {
			size = fi.Size()
		}
		reportJobsMu.Lock()
		job.Status = "done"
		job.path = outPath
		job.Filename = filepath.Base(outPath)
		reportJobsMu.Unlock()
		if rec != nil {
			_ = pg.FinishReport(rec.ID, filepath.Base(outPath), outPath, size)
		}
		log.Printf("[report] 生成完成 task=%s format=%s file=%s", t.ID, format, outPath)
	}()
	writeJSON(w, 202, snap)
}

// GET /api/report/status?task_id= — 轮询生成状态：在途快照优先，否则回 reports 表
// 最近一条（重启后仍可查历史状态），都无则 idle。
func (s *Server) reportStatus(w http.ResponseWriter, r *http.Request) {
	pg := s.m.pg
	taskKey := strings.TrimSpace(r.URL.Query().Get("task_id"))
	if taskKey == "" {
		taskKey = strings.TrimSpace(r.URL.Query().Get("task"))
	}
	t := s.m.ResolveTask(taskKey)
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	reportJobsMu.Lock()
	job := reportJobs[t.ID]
	var snap *reportJob
	if job != nil {
		c := *job
		snap = &c
	}
	reportJobsMu.Unlock()
	if snap != nil && snap.Status == "generating" {
		writeJSON(w, 200, snap)
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	if rs, err := pg.ListReportsByTask(taskID, 1); err == nil && len(rs) > 0 {
		x := rs[0]
		writeJSON(w, 200, map[string]any{
			"status": x.Status, "filename": x.Filename, "error": x.Error,
			"format": x.Format, "report_id": x.ID, "created_at": x.CreatedAt,
		})
		return
	}
	if snap != nil {
		writeJSON(w, 200, snap)
		return
	}
	writeJSON(w, 200, map[string]any{"status": "idle"})
}

// GET /api/report/download?id= — 按报告记录 id 下载成品文件。
func (s *Server) downloadReport(w http.ResponseWriter, r *http.Request) {
	pg := s.m.pg
	id, _ := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("id")), 10, 64)
	if id <= 0 {
		// 兼容旧语义：未带 id 时回退到 ?task= 的内存快照
		if t := s.m.ResolveTask(r.URL.Query().Get("task")); t != nil {
			reportJobsMu.Lock()
			job := reportJobs[t.ID]
			var status, path, filename string
			if job != nil {
				status, path, filename = job.Status, job.path, job.Filename
			}
			reportJobsMu.Unlock()
			if job != nil && status == "done" && path != "" {
				w.Header().Set("Content-Type", reportContentType(path))
				w.Header().Set("Content-Disposition", "attachment; filename=\""+sanitizeFilename(filename)+"\"; filename*=UTF-8''"+url.PathEscape(filename))
				http.ServeFile(w, r, path)
				return
			}
		}
		writeErr(w, 404, "报告不存在")
		return
	}
	rec, err := pg.GetReport(id)
	if err != nil || rec == nil {
		writeErr(w, 404, "报告不存在")
		return
	}
	path := rec.Path
	if _, err := os.Stat(path); err != nil {
		path = filepath.Join(s.m.dir, "reports", filepath.Base(rec.Filename))
	}
	if _, err := os.Stat(path); err != nil {
		writeErr(w, 404, "报告文件已不存在")
		return
	}
	w.Header().Set("Content-Type", reportContentType(path))
	w.Header().Set("Content-Disposition", "attachment; filename=\""+sanitizeFilename(rec.Filename)+"\"; filename*=UTF-8''"+url.PathEscape(rec.Filename))
	http.ServeFile(w, r, path)
}

// reportContentType 按扩展名给出报告下载的 MIME（支持 .docx / .md / .zip[MD 交付包]）。
func reportContentType(path string) string {
	switch {
	case strings.HasSuffix(strings.ToLower(path), ".zip"):
		return "application/zip"
	case strings.HasSuffix(strings.ToLower(path), ".md"):
		return "text/markdown; charset=utf-8"
	default:
		return "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
	}
}

// buildReportInput 把任务的 finding 节点（含持久富化/真实转录）展平为报告输入，
// 封面/出具方元数据支持 query > 模版 > 报告设置 > 内置默认 的优先级。
func (s *Server) buildReportInput(t *Task, q map[string][]string) *report.GenInput {
	pg := s.m.pg
	get := func(k string) string {
		if v := q[k]; len(v) > 0 {
			return strings.TrimSpace(v[0])
		}
		return ""
	}
	// Optional named template: preset cover/org metadata + default language.
	var tmpl *db.ReportTemplate
	if tid, _ := strconv.ParseInt(get("template_id"), 10, 64); tid > 0 {
		tmpl, _ = pg.GetReportTemplate(tid)
	}
	locale := get("locale") // "" | zh-CN | zh-TW | en-US
	if locale == "" && tmpl != nil {
		locale = tmpl.Locale
	}
	// Only reuse the persisted (Chinese) enrichment for zh-CN reports; for zh-TW/
	// en-US we regenerate per-finding so the whole report is in the target language.
	reuseEnrichment := locale == "" || strings.EqualFold(locale, "zh-CN")
	// Optional subset: ?finding_ids=12,15,18 selects specific findings (node IDs).
	idFilter := parseInt64Set(get("finding_ids"))

	// 可编辑的报告生成 skill（骨架 + prompt），writeIfMissing 幂等，开销可忽略。
	_ = report.SeedSkillFiles(s.skillDir)

	nodes, _ := t.Store.ListByKind(db.KindFinding, 500)
	findings := make([]report.FindingInput, 0, len(nodes))
	for _, n := range nodes {
		if idFilter != nil && !idFilter[n.ID] {
			continue
		}
		var p struct {
			VulnClass string          `json:"vulnclass"`
			Name      string          `json:"name"`
			Severity  string          `json:"severity"`
			Summary   string          `json:"summary"`
			Evidence  json.RawMessage `json:"evidence"` // string 或 {by,poc}
		}
		_ = json.Unmarshal(n.Payload, &p)
		fi := report.FindingInput{
			NodeID:    n.ID,
			VulnClass: defaultStrSrv(p.Name, p.VulnClass),
			Severity:  p.Severity, Summary: p.Summary,
			PoC: evidencePoC(p.Evidence), CreatedAt: n.CreatedAt,
		}
		// Reuse persisted enrichment (from the findings page "AI 分析") so the report
		// is consistent with what the user reviewed and skips a redundant LLM call.
		if enr, _ := pg.GetFindingEnrichment(n.ID); enr != nil {
			if reuseEnrichment {
				existing := dbEnrichmentFromReport(enr)
				fi.Enrichment = &existing
			}
			if strings.TrimSpace(enr.Severity) != "" {
				fi.Severity = enr.Severity // honor human severity override (language-agnostic)
			}
		}
		// No persisted enrichment to reuse (fresh finding, or zh-TW/en-US
		// regeneration) → ground the on-the-fly narrative in the real work
		// transcript (activity 表按 intent→yields→finding 关联拼装；God-main 与
		// antifox 的 activity/edges 模型一致，故转录取法不变；取不到时 AI 仅依据
		// summary/PoC 撰写)。
		if fi.Enrichment == nil {
			fi.Transcript = pg.FindingSourceTranscript(n.ID, 40000)
		}
		findings = append(findings, fi)
	}

	// 项目名(封面/标题)用【短任务名】，绝不用整段描述——否则用户把目标系统清单写进
	// 描述时会被灌进封面"项目名称"、撑爆封面。完整描述另经 Scope 喂 AI。
	project := defaultStrSrv(t.Name, "渗透测试项目")
	if len([]rune(project)) > 40 { // 名称异常长(误填清单)→ 回退,别撑爆封面
		project = "渗透测试项目"
	}

	// Resolve org-level cover metadata. Precedence: explicit query param >
	// selected template > singleton report settings > built-in default.
	rs, _ := pg.GetReportSettings()
	var personnel []report.PersonInput
	companyName, companyEn, cvss, logoRel := "", "", "3.1", ""
	if rs != nil {
		_ = json.Unmarshal(rs.Personnel, &personnel)
		companyName, companyEn = rs.CompanyName, rs.CompanyNameEn
		cvss = defaultStrSrv(rs.CVSSVersion, "3.1")
		logoRel = rs.LogoPath
	}
	if tmpl != nil {
		if strings.TrimSpace(tmpl.CompanyName) != "" {
			companyName = tmpl.CompanyName
		}
		if strings.TrimSpace(tmpl.CompanyNameEn) != "" {
			companyEn = tmpl.CompanyNameEn
		}
		cvss = defaultStrSrv(tmpl.CVSSVersion, cvss)
		if strings.TrimSpace(tmpl.LogoPath) != "" {
			logoRel = tmpl.LogoPath
		}
		var tp []report.PersonInput
		if json.Unmarshal(tmpl.Personnel, &tp) == nil && len(tp) > 0 {
			personnel = tp
		}
	}
	logoPath := ""
	if strings.TrimSpace(logoRel) != "" {
		// 审计修复 R-3（读取侧）：历史行可能已含穿越值，落绝对路径前必须复验
		// 目录约束；脏值静默丢弃（不 fail 生成，仅无 logo）。
		if clean := s.resolveReportAssetRel(logoRel); clean != "" {
			logoPath = filepath.Join(s.m.dir, filepath.FromSlash(clean))
		}
	}
	return &report.GenInput{
		CompanyName:   defaultStrSrv(get("company"), companyName),
		CompanyNameEn: companyEn,
		ClientName:    get("client"),
		ProjectName:   defaultStrSrv(get("project"), project),
		Scope:         strings.TrimSpace(t.Description), // 完整目标系统清单/范围→喂 AI 叙述,不上封面

		ReportTitle: get("title"), // empty → BuildDoc applies locale-aware "<project> <报告词>"
		Version:     defaultStrSrv(get("version"), "V1.0"),
		Locale:      defaultStrSrv(locale, "zh-CN"),
		CVSSVersion: cvss,
		LogoPath:    logoPath,
		Personnel:   personnel,
		Findings:    findings,
		AssetCounts: nil, // God-main 暂无按类型资产计数，报告资产统计留空
		SkillDir:    s.skillDir,
		DataDir:     s.m.dir, // 用于客户报告脱敏内部 scratch 路径
		Complete:    s.reportComplete(),
	}
}

// evidencePoC 从 finding 节点 payload 的 evidence 字段提取 PoC 文本：
// 兼容 纯字符串 与 antifox 风格的 {by,poc} 对象两种落库形态。
func evidencePoC(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var o struct {
		PoC string `json:"poc"`
		By  string `json:"by"`
	}
	if json.Unmarshal(raw, &o) == nil {
		return o.PoC
	}
	return ""
}

func defaultStrSrv(v, d string) string {
	if strings.TrimSpace(v) == "" {
		return d
	}
	return v
}

// parseInt64Set parses "12,15,18" into a set. Returns nil when empty so callers
// treat "no filter" as "all findings".
func parseInt64Set(csv string) map[int64]bool {
	csv = strings.TrimSpace(csv)
	if csv == "" {
		return nil
	}
	set := map[int64]bool{}
	for _, p := range strings.Split(csv, ",") {
		if id, err := strconv.ParseInt(strings.TrimSpace(p), 10, 64); err == nil {
			set[id] = true
		}
	}
	if len(set) == 0 {
		return nil
	}
	return set
}
