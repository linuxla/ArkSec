package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// 覆盖账本驱动的审计后处理。移植 Cloudflare security-audit-skill 的机制，
// 但不引入其运行时依赖（Node 校验器 / Bash / Task 子代理 / MCP）：
//   - coverage unit = surface × boundary × attack_class × subsystem
//   - coverage critic 发现缺口后只追加一个有界的补充 hunter 批次
//   - 每条高危候选再经一次 fresh verifier 产出 AI 三态裁决
// 所有 LLM 调用复用共享 provider 与 llm_records 录制，保持单二进制交付。

const (
	auditCoverageExtraFiles = 40
	auditFreshVerifyMax     = 20
)

var coverageSlugRE = regexp.MustCompile(`[^a-z0-9]+`)

func auditJSONBytes(v any) []byte {
	b, _ := json.Marshal(v)
	if len(b) == 0 {
		return []byte(`null`)
	}
	return b
}

func coverageSlug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = coverageSlugRE.ReplaceAllString(s, "-")
	return strings.Trim(s, "-")
}

func firstPathSegment(rel string) string {
	rel = strings.ReplaceAll(rel, "\\", "/")
	if i := strings.IndexByte(rel, '/'); i > 0 {
		return rel[:i]
	}
	return "root"
}

func auditSurfaceOf(rel string) string {
	ext := strings.ToLower(filepath.Ext(rel))
	switch ext {
	case ".php", ".jsp", ".jspx", ".asp", ".aspx", ".cshtml", ".razor", ".erb", ".twig", ".vue", ".jsx", ".tsx":
		return "web-template"
	case ".js", ".ts", ".mjs", ".cjs":
		return "web-client"
	case ".go", ".java", ".py", ".rb", ".cs", ".c", ".cpp", ".rs", ".kt", ".scala":
		return "server-source"
	case ".json", ".yaml", ".yml", ".xml", ".properties", ".toml", ".ini", ".conf", ".env", ".sql":
		return "config"
	default:
		return "source"
	}
}

func auditBoundaryOf(rel, content string) string {
	hay := strings.ToLower(rel + "\n" + content)
	rules := []struct {
		key, name string
	}{
		{"authentication", "authentication"}, {"login", "authentication"}, {"session", "authentication"},
		{"jwt", "authentication"}, {"token", "authentication"}, {"oauth", "authentication"},
		{"permission", "authorization"}, {"authorize", "authorization"}, {"rbac", "authorization"},
		{"upload", "file-handling"}, {"filepath", "file-handling"}, {"download", "file-handling"},
		{"template", "rendering"}, {"render", "rendering"}, {"view", "rendering"},
		{"database", "data-access"}, {"repository", "data-access"}, {"dao", "data-access"}, {"sql", "data-access"},
		{"webhook", "integration"}, {"callback", "integration"}, {"oauth", "integration"},
	}
	for _, r := range rules {
		if strings.Contains(hay, r.key) {
			return r.name
		}
	}
	return "general"
}

func auditAttackClassOf(content string) string {
	hay := strings.ToLower(content)
	switch {
	case strings.Contains(hay, "deserialize"), strings.Contains(hay, "runtime.exec"),
		strings.Contains(hay, "processbuilder"), strings.Contains(hay, "os.system"), strings.Contains(hay, "eval("):
		return "code-execution"
	case strings.Contains(hay, "sql"), strings.Contains(hay, "query"), strings.Contains(hay, "execute("):
		return "injection"
	case strings.Contains(hay, "redirect"), strings.Contains(hay, "urlopen"), strings.Contains(hay, "fetch("), strings.Contains(hay, "http.get"):
		return "ssrf-redirect"
	case strings.Contains(hay, "crypto"), strings.Contains(hay, "cipher"), strings.Contains(hay, "jwt"), strings.Contains(hay, "cookie"):
		return "crypto-session"
	case strings.Contains(hay, "tenant"), strings.Contains(hay, "user_id"), strings.Contains(hay, "userid"):
		return "data-isolation"
	default:
		return "core"
	}
}

// buildAuditCoverageUnits 从已采集文件生成确定性账本单元。它是 CR 式
// surface × boundary × attack_class 网格的轻量版：不额外调用 LLM。
func buildAuditCoverageUnits(files []auditSourceFile, scaCtx string) []db.AuditCoverageUnit {
	seen := make(map[string]bool)
	var out []db.AuditCoverageUnit
	add := func(surface, boundary, class, subsystem, reason string) {
		id := coverageSlug(subsystem + "-" + surface + "-" + boundary + "-" + class)
		if id == "" || seen[id] {
			return
		}
		seen[id] = true
		out = append(out, db.AuditCoverageUnit{
			CoverageID: id, Surface: surface, Boundary: boundary,
			AttackClass: class, Subsystem: subsystem, State: "planned", Reason: reason,
		})
	}
	for _, f := range files {
		sample := f.content
		if len(sample) > 8000 {
			sample = sample[:8000]
		}
		add(auditSurfaceOf(f.rel), auditBoundaryOf(f.rel, sample), auditAttackClassOf(sample), firstPathSegment(f.rel), "")
	}
	if strings.TrimSpace(scaCtx) != "" {
		add("dependencies", "supply-chain", "known-vulnerability", "sca", "seed_from_component_inventory")
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CoverageID < out[j].CoverageID })
	return out
}

// seedAuditCoverage 建账并初始化运行元数据。幂等，重扫不会覆盖已有单元进度。
func (s *Server) seedAuditCoverage(st *db.AuditStore, projectID, scanID int64, files []auditSourceFile, scaCtx string) {
	units := buildAuditCoverageUnits(files, scaCtx)
	if err := st.UpsertCoverageUnits(projectID, scanID, units); err != nil {
		log.Printf("[audit-coverage] scan=%d 账本初始化失败: %v", scanID, err)
		return
	}
	budget, _ := json.Marshal(map[string]int{
		"max_extra_batches": 1,
		"fresh_verify_max":  auditFreshVerifyMax,
	})
	meta := &db.AuditRunMetadata{
		ScanID: scanID, ProjectID: projectID, Profile: "standard", RunStatus: "running",
		Budget: budget, CoverageSummary: auditJSONBytes(BuildCoverageSummary(units)),
	}
	if err := st.UpsertAuditRunMetadata(meta); err != nil {
		log.Printf("[audit-coverage] scan=%d 运行元数据写入失败: %v", scanID, err)
	}
}

func bumpAuditAgents(st *db.AuditStore, scanID int64, n int) {
	m, err := st.GetAuditRunMetadata(scanID)
	if err != nil || m == nil {
		return
	}
	m.AgentsSpent += n
	_ = st.UpsertAuditRunMetadata(m)
}

// finishAuditRun 收口完整/不完整语义：存在 deferred/blocked/out_of_scope 时
// 不允许声明 complete，必须给出 incomplete_reason。
func finishAuditRun(st *db.AuditStore, projectID, scanID int64) {
	units, err := st.ListCoverageUnits(projectID, scanID)
	if err != nil {
		return
	}
	m, err := st.GetAuditRunMetadata(scanID)
	if err != nil || m == nil {
		return
	}
	status, reason := "complete", ""
	for _, u := range units {
		if u.State == "deferred" || u.State == "blocked" || u.State == "out_of_scope" {
			status = "incomplete"
			reason = u.CoverageID + ":" + u.Reason
			break
		}
	}
	m.RunStatus, m.IncompleteReason = status, reason
	m.CoverageSummary = auditJSONBytes(BuildCoverageSummary(units))
	_ = st.UpsertAuditRunMetadata(m)
}

type coverageCriticMissing struct {
	Surface            string   `json:"surface"`
	Boundary           string   `json:"boundary"`
	Subsystem          string   `json:"subsystem"`
	AttackClass        string   `json:"attack_class"`
	StartingPaths      []string `json:"starting_paths"`
	SelectedCompanions []string `json:"selected_companion_blocks"`
	Reason             string   `json:"reason"`
}

type coverageCriticOutput struct {
	MissingUnits       []coverageCriticMissing `json:"missing_units"`
	ReassignIDs        []string                `json:"reassign_ids"`
	ResolvedPriorLeads []string                `json:"resolved_prior_leads"`
	Stop               bool                    `json:"stop"`
}

// runAuditCoverageCritic 在 hunter wave 之后检查覆盖缺口。只追加一个补充批次，
// 防止 critic 自举导致 LLM 调用无限增长；未覆盖单元显式 deferred。
func (s *Server) runAuditCoverageCritic(ctx context.Context, st *db.AuditStore, prov llm.Provider,
	projectID, scanID int64, files []auditSourceFile, scaCtx string) {
	units, err := st.ListCoverageUnits(projectID, scanID)
	if err != nil || len(units) == 0 {
		return
	}
	var wave int
	for _, u := range units {
		if u.Wave > wave {
			wave = u.Wave
		}
	}
	brief := make([]map[string]any, 0, len(units))
	for _, u := range units {
		brief = append(brief, map[string]any{
			"coverage_id": u.CoverageID, "state": u.State, "surface": u.Surface,
			"boundary": u.Boundary, "attack_class": u.AttackClass, "subsystem": u.Subsystem,
			"reason": u.Reason, "reviewed_paths": u.ReviewedPaths,
		})
	}
	ledgerJSON, _ := json.Marshal(brief)
	var paths []string
	for _, f := range files {
		paths = append(paths, f.rel)
		if len(paths) >= 200 {
			break
		}
	}
	pathsJSON, _ := json.Marshal(paths)
	system := "你是代码审计覆盖审计 critic。只读源码与账本，不写文件、不运行目标代码。" +
		"只输出一个 JSON 对象，不要围栏与解释：" +
		`{"missing_units":[{"surface":"","boundary":"","subsystem":"","attack_class":"","starting_paths":[],"selected_companion_blocks":[],"reason":"source-backed gap"}],` +
		`"reassign_ids":[],"resolved_prior_leads":[],"stop":false}` +
		"。missing_units 只列账本未覆盖且有源码依据的缺口；没有缺口时返回空数组。"
	user := "覆盖账本：\n" + string(ledgerJSON) + "\n源码路径：\n" + string(pathsJSON)
	if scaCtx != "" {
		user += "\nSCA 组件上下文：\n" + scaCtx
	}
	criticCtx, cancel := context.WithTimeout(auditLLMTag(ctx, fmt.Sprintf("s%d-c%d", scanID, wave), "audit-critic"), auditLLMCallTimeout)
	out, err := streamCollectTextBudget(criticCtx, prov, system, user, 1024)
	cancel()
	if err != nil {
		log.Printf("[audit-coverage] scan=%d critic 调用失败（按无缺口处理）: %v", scanID, err)
		return
	}
	var parsed coverageCriticOutput
	if err := json.Unmarshal(parseAuditJSONObject(out), &parsed); err != nil {
		log.Printf("[audit-coverage] scan=%d critic 输出无法解析（按无缺口处理）: %v", scanID, err)
		return
	}
	bumpAuditAgents(st, scanID, 1)

	var added []db.AuditCoverageUnit
	for _, m := range parsed.MissingUnits {
		if strings.TrimSpace(m.Reason) == "" {
			continue
		}
		id := coverageSlug(m.Subsystem + "-" + m.Surface + "-" + m.Boundary + "-" + m.AttackClass)
		if id == "" {
			continue
		}
		if len(added) >= 20 {
			break
		}
		added = append(added, db.AuditCoverageUnit{
			CoverageID: id, Surface: m.Surface, Boundary: m.Boundary, AttackClass: m.AttackClass,
			Subsystem: m.Subsystem, State: "planned", Reason: "critic_gap:" + m.Reason, Wave: wave + 1,
			Checks: []map[string]any{{"starting_paths": m.StartingPaths, "companions": m.SelectedCompanions}},
		})
	}
	if len(added) > 0 {
		if err := st.UpsertCoverageUnits(projectID, scanID, added); err != nil {
			log.Printf("[audit-coverage] scan=%d critic 新增单元失败: %v", scanID, err)
		} else {
			s.runCoverageSupplement(st, prov, projectID, scanID, files, added, scaCtx)
		}
	}
	for _, id := range parsed.ReassignIDs {
		for _, u := range units {
			if u.CoverageID != id {
				continue
			}
			u.State, u.Reason, u.Wave = "planned", "critic_reassign", wave+1
			u.Attempts = append(u.Attempts, map[string]any{"wave": wave, "reason": "critic_reassign"})
			_ = st.UpdateCoverageUnit(projectID, scanID, u.CoverageID, u.State, u.Reason,
				u.ReviewedPaths, u.Checks, u.Fingerprints, u.Attempts, u.Wave)
			break
		}
	}
}

// runCoverageSupplement 对 critic 指出的缺口跑一个有界的补充 hunter 批次。
func (s *Server) runCoverageSupplement(st *db.AuditStore, prov llm.Provider, projectID, scanID int64,
	files []auditSourceFile, units []db.AuditCoverageUnit, scaCtx string) {
	want := make(map[string]bool)
	for _, u := range units {
		for _, c := range u.Checks {
			if raw, ok := c["starting_paths"].([]any); ok {
				for _, v := range raw {
					if p, ok := v.(string); ok {
						want[p] = true
					}
				}
			}
		}
	}
	var supplement []auditSourceFile
	for _, f := range files {
		if want[f.rel] {
			supplement = append(supplement, f)
		}
		for p := range want {
			if p == "" {
				continue
			}
			if strings.HasPrefix(f.rel, strings.TrimSuffix(p, "/")) {
				supplement = append(supplement, f)
				break
			}
		}
		if len(supplement) >= auditCoverageExtraFiles {
			break
		}
	}
	if len(supplement) == 0 {
		for _, u := range units {
			_ = st.UpdateCoverageUnit(projectID, scanID, u.CoverageID, "deferred",
				"budget_cannot_reserve_critics_and_validation", nil, u.Checks, nil, u.Attempts, u.Wave)
		}
		return
	}
	dedup := make(map[string]bool)
	kept := supplement[:0]
	for _, f := range supplement {
		if dedup[f.rel] {
			continue
		}
		dedup[f.rel] = true
		kept = append(kept, f)
	}
	findings, err := s.auditBatchLLM(auditLLMTag(context.Background(),
		fmt.Sprintf("s%d-h1", scanID), "audit-hunter"), prov, kept, scaCtx, "")
	bumpAuditAgents(st, scanID, 1)
	if err != nil {
		log.Printf("[audit-coverage] scan=%d 补充 hunter 失败: %v", scanID, err)
		return
	}
	contentOf := make(map[string]string, len(kept))
	for _, f := range kept {
		contentOf[f.rel] = f.content
	}
	for _, f := range findings {
		_ = s.persistAuditFinding(st, projectID, scanID, f, contentOf)
	}
	paths := make([]string, 0, len(kept))
	for _, f := range kept {
		paths = append(paths, f.rel)
	}
	checks := []map[string]any{{"agent_id": "audit-hunter", "reviewed_paths": paths, "method": "source"}}
	for _, u := range units {
		_ = st.UpdateCoverageUnit(projectID, scanID, u.CoverageID, "covered", "",
			paths, checks, nil, u.Attempts, u.Wave)
	}
}

type freshVerifyParsed struct {
	Decision       string   `json:"decision"`
	Fingerprint    string   `json:"fingerprint"`
	Blocker        string   `json:"blocker"`
	ValidationPlan []string `json:"validation_plan"`
	Reason         string   `json:"reason"`
	Severity       string   `json:"severity"`
}

func auditCodeWindow(srcRoot, rel string, lineNo int) string {
	if lineNo <= 0 || rel == "" {
		return ""
	}
	raw, err := os.ReadFile(filepath.Join(srcRoot, filepath.FromSlash(rel)))
	if err != nil {
		return ""
	}
	content := decodeUTF16(raw)
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	lo, hi := lineNo-40, lineNo+40
	if lo < 1 {
		lo = 1
	}
	if hi > len(lines) {
		hi = len(lines)
	}
	var sb strings.Builder
	for i := lo; i <= hi; i++ {
		marker := "  "
		if i == lineNo {
			marker = ">>"
		}
		sb.WriteString(fmt.Sprintf("%s%d: %s\n", marker, i, lines[i-1]))
	}
	return sb.String()
}

// runFreshRecordVerification 给每条高危候选安排一个全新 verifier（不是发现者），
// 产出 confirmed / needs_validation / rejected 三态。失败不覆盖既有结论。
func (s *Server) runFreshRecordVerification(ctx context.Context, st *db.AuditStore, prov llm.Provider,
	projectID, scanID int64, srcRoot string) {
	briefs, err := st.ListScanVulnBriefs(scanID)
	if err != nil || len(briefs) == 0 {
		return
	}
	n := 0
	for _, b := range briefs {
		sev := strings.ToLower(strings.TrimSpace(b.Severity))
		if sev != "critical" && sev != "high" {
			continue
		}
		if n >= auditFreshVerifyMax {
			break
		}
		n++
		fingerprint := fmt.Sprintf("audit-v%d", b.ID)
		trace := []AuditTraceStep{{Kind: "entrypoint", Path: b.FilePath}, {Kind: "sink", Path: b.FilePath}}
		evidence := []string{fmt.Sprintf("%s:%d", b.FilePath, b.LineNo)}
		system := "你是独立漏洞记录验证者，不是发现者。你的目标是证伪这条候选：逐项核对源码路径、证据、边界、影响与严重性。" +
			"只输出一个 JSON 对象，不要围栏与解释：" +
			`{"decision":"confirmed|needs_validation|rejected","fingerprint":"audit-v<id>","blocker":"","validation_plan":[],"reason":"","severity":""}` +
			"。证据不足或关键事实源码不可见时用 needs_validation 并给出精确 blocker；" +
			"被源码或可见防护反驳时用 rejected 并给出 reason；只有在证据完整且影响成立时才 confirmed。"
		user := fmt.Sprintf("漏洞：%s（%s）\n位置：%s:%d\n描述：%s\n要求保持指纹：%s\n",
			b.Title, b.Severity, b.FilePath, b.LineNo, b.Description, fingerprint)
		if code := auditCodeWindow(srcRoot, b.FilePath, b.LineNo); code != "" {
			user += "\n代码上下文（>> 为漏洞行）：\n" + code
		}
		vctx, cancel := context.WithTimeout(auditLLMTag(ctx,
			fmt.Sprintf("s%d-v%d-fr", scanID, b.ID), "audit-verifier"), auditLLMCallTimeout)
		out, err := streamCollectTextBudget(vctx, prov, system, user, 1024)
		cancel()
		if err != nil {
			log.Printf("[audit-verify] scan=%d vuln=%d fresh verifier 调用失败: %v", scanID, b.ID, err)
			continue
		}
		var parsed freshVerifyParsed
		if err := json.Unmarshal(parseAuditJSONObject(out), &parsed); err != nil {
			log.Printf("[audit-verify] scan=%d vuln=%d fresh verifier 输出无法解析: %v", scanID, b.ID, err)
			continue
		}
		record := AuditFindingRecord{
			Fingerprint: fingerprint, Title: b.Title, Verdict: parsed.Decision,
			Trace: trace, Evidence: evidence, RootCause: b.Description,
			ClaimedRootCause: b.Description, Blocker: parsed.Blocker, Reason: parsed.Reason,
			Severity: parsed.Severity, ValidationPlan: parsed.ValidationPlan,
		}
		if err := ValidateFindings([]AuditFindingRecord{record}); err != nil {
			log.Printf("[audit-verify] scan=%d vuln=%d fresh verifier 裁决不合契约，丢弃: %v", scanID, b.ID, err)
			continue
		}
		blocker, plan := parsed.Blocker, any([]string(nil))
		if parsed.Decision == AuditVerdictNeedsValidation {
			plan = parsed.ValidationPlan
		}
		if parsed.Decision == AuditVerdictRejected {
			blocker = parsed.Reason
		}
		if err := st.SetVulnAIAdjudication(b.ID, parsed.Decision, blocker, fingerprint, plan); err != nil {
			log.Printf("[audit-verify] scan=%d vuln=%d 三态裁决落库失败: %v", scanID, b.ID, err)
		}
		// fresh verifier 只确认「代码路径可达」，没有运行证据，最高给 E1；
		// 已由沙箱/动态验证抬到 E2/E3 的不会被降级。
		if parsed.Decision == AuditVerdictConfirmed {
			if fresh, ferr := st.GetVuln(b.ID); ferr == nil && fresh != nil {
				detail := NewEvidenceDetail("fresh_verifier",
					"独立复核确认代码路径可达，但尚无运行时执行证据")
				if _, eerr := PromoteVulnEvidence(st, fresh, EvidenceE1, detail); eerr != nil {
					log.Printf("[audit-verify] scan=%d vuln=%d 证据等级落库失败: %v", scanID, b.ID, eerr)
				}
			}
		}
	}
	bumpAuditAgents(st, scanID, n)
}

// auditGetCoverage GET /api/audit/projects/{id}/coverage —— 返回覆盖账本、
// 运行元数据与摘要。scan_id 省略时取最近一次扫描。
func (s *Server) auditGetCoverage(w http.ResponseWriter, r *http.Request) {
	st := s.auditStore()
	if st == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	projectID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid project id")
		return
	}
	scanID, _ := strconv.ParseInt(r.URL.Query().Get("scan_id"), 10, 64)
	if scanID <= 0 {
		scans, err := st.ListScans(projectID)
		if err != nil || len(scans) == 0 {
			writeJSON(w, 200, map[string]any{"units": []db.AuditCoverageUnit{}, "run": nil, "summary": map[string]int{}})
			return
		}
		scanID = scans[0].ID
	}
	units, err := st.ListCoverageUnits(projectID, scanID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	run, _ := st.GetAuditRunMetadata(scanID)
	if units == nil {
		units = []db.AuditCoverageUnit{}
	}
	writeJSON(w, 200, map[string]any{
		"scan_id": scanID, "units": units, "run": run, "summary": BuildCoverageSummary(units),
	})
}

// auditPostScanAsync 统一扫描后链路：威胁建模 → 覆盖 critic → 富化 →
// fresh verifier → 沙箱自动闭环 → 运行收口。两个扫描入口共用，避免分叉。
func (s *Server) auditPostScanAsync(st *db.AuditStore, prov llm.Provider, projectID, scanID int64,
	srcRoot string, files []auditSourceFile, scaCtx string) {
	ctx := context.Background()
	s.auditThreatModelAsync(st, projectID, srcRoot, files, scaCtx)
	s.runAuditCoverageCritic(ctx, st, prov, projectID, scanID, files, scaCtx)
	s.auditEnrichVulnsAsync(st, projectID, scanID, srcRoot)
	s.runFreshRecordVerification(ctx, st, prov, projectID, scanID, srcRoot)
	s.autoVerifyProjectVulns(st, projectID)
	// 收口对账：存量行默认 E0，按 verify 子对象单调抬升；只有真实靶场目标
	// 实际触发才抬 E3（闭环验证原则），harness 命中不再抬档；人工终认的
	// verify_result 不受影响。
	ReconcileProjectEvidence(st, projectID)
	finishAuditRun(st, projectID, scanID)
}
