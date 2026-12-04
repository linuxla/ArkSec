package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// AuditStore operates on the code-audit tables (audit_projects / audit_scans /
// audit_vulns / audit_events). 代码审计域：分析项目聚合最新扫描的统计视图，
// audit_scans 保留历史明细，audit_vulns 是跨项目漏洞工单池，audit_events
// 记录状态流转与人工复核留痕。
type AuditStore struct {
	db *DB
}

// Audit returns the audit store.
func (d *DB) Audit() *AuditStore { return &AuditStore{db: d} }

// ---- 数据结构 ---------------------------------------------------------------

// AuditProject 分析项目（含最新扫描的聚合统计，与列表页字段一一对应）。
type AuditProject struct {
	ID                 int64           `json:"id"`
	Name               string          `json:"name"`
	Description        string          `json:"description"`
	RepoURL            string          `json:"repo_url"`
	Branch             string          `json:"branch"`
	CommitSHA          string          `json:"commit_sha"`
	CommitMsg          string          `json:"commit_msg"`
	Languages          json.RawMessage `json:"languages"`
	ProjectType        string          `json:"project_type"`
	BuildSystem        string          `json:"build_system"`
	SourceDir          string          `json:"source_dir"`
	Overview           string          `json:"overview"`
	ThreatModel        json.RawMessage `json:"threat_model"`
	Components         json.RawMessage `json:"components"`
	SCAStats           json.RawMessage `json:"sca_stats"`
	Webhook            json.RawMessage `json:"webhook"`
	Creator            string          `json:"creator"`
	ScanStatus         string          `json:"scan_status"`
	RunningScanID      int64           `json:"running_scan_id"`
	ScanSource         string          `json:"scan_source"`
	UploadState        string          `json:"upload_state"`
	UploadError        string          `json:"upload_error"`
	// 验证靶场懒拉起内部缓存（POC 验证阶段产物）：仅服务端复用（跨漏洞/轮次
	// 复用容器、项目间镜像隔离），不再对外暴露，也无独立状态机端点。
	BuildState         string          `json:"-"`
	BuildImage         string          `json:"-"`
	BuildTarget        string          `json:"-"`
	BuildContainer     string          `json:"-"`
	BuildError         string          `json:"-"`
	BuildJobID         string          `json:"-"`
	LastScanAt         string          `json:"last_scan_at"`
	LastScanDurationMs int64           `json:"last_scan_duration_ms"`
	Engines            json.RawMessage `json:"engines"`
	VulnTotal          int             `json:"vuln_total"`
	VulnCritical       int             `json:"vuln_critical"`
	VulnHigh           int             `json:"vuln_high"`
	VulnMedium         int             `json:"vuln_medium"`
	VulnLow            int             `json:"vuln_low"`
	CreatedAt          string          `json:"created_at"`
	UpdatedAt          string          `json:"updated_at"`
}

// AuditScan 一次扫描的历史明细。
type AuditScan struct {
	ID           int64  `json:"id"`
	ProjectID    int64  `json:"project_id"`
	Mode         string `json:"mode"`
	Trigger      string `json:"trigger"`
	Status       string `json:"status"`
	CommitSHA    string `json:"commit_sha"`
	CommitMsg    string `json:"commit_msg"`
	DurationMs   int64  `json:"duration_ms"`
	Error        string `json:"error"`
	Phase        string `json:"phase"`
	IntentTotal  int    `json:"intent_total"`
	IntentDone   int    `json:"intent_done"`
	VulnCritical int    `json:"vuln_critical"`
	VulnHigh     int    `json:"vuln_high"`
	VulnMedium   int    `json:"vuln_medium"`
	VulnLow      int    `json:"vuln_low"`
	CreatedAt    string `json:"created_at"`
}

// AuditVuln 漏洞工单（ProjectName 由列表 JOIN 带出）。
type AuditVuln struct {
	ID               int64           `json:"id"`
	ProjectID        int64           `json:"project_id"`
	ProjectName      string          `json:"project_name"`
	Title            string          `json:"title"`
	Severity         string          `json:"severity"`
	Status           string          `json:"status"`
	VerifyResult     string          `json:"verify_result"`
	Category         string          `json:"category"`
	CWE              string          `json:"cwe"`
	Source           string          `json:"source"`
	FilePath         string          `json:"file_path"`
	LineNo           *int            `json:"line_no"`
	Engines          json.RawMessage `json:"engines"`
	AgentVerified    bool            `json:"agent_verified"`
	VulnNo           string          `json:"vuln_no"`
	Description      string          `json:"description"`
	Cause            string          `json:"cause"`
	TriggerCond      string          `json:"trigger_cond"`
	SinkChain        string          `json:"sink_chain"`
	Evidence         json.RawMessage `json:"evidence"`
	CodeView         json.RawMessage `json:"code_view"`
	TraceGraph       json.RawMessage `json:"trace_graph"`
	Recheck          json.RawMessage `json:"recheck"`
	Verify           json.RawMessage `json:"verify"`
	Patch            json.RawMessage `json:"patch"`
	Impact           json.RawMessage `json:"impact"`
	Exploit          json.RawMessage `json:"exploit"`
	Timeline         json.RawMessage `json:"timeline"`
	POC              json.RawMessage `json:"poc"`
	AIVerdict        string          `json:"ai_verdict"`
	AIBlocker        string          `json:"ai_blocker"`
	AIValidationPlan json.RawMessage `json:"ai_validation_plan"`
	AIFingerprint    string          `json:"ai_fingerprint"`
	EvidenceLevel    string          `json:"evidence_level"`
	EvidenceDetail   json.RawMessage `json:"evidence_detail"`
	LastScanID       *int64          `json:"last_scan_id"`
	CreatedAt        string          `json:"created_at"`
	UpdatedAt        string          `json:"updated_at"`
}

// AuditEvent 漏洞状态流转 / 复核留痕。
type AuditEvent struct {
	ID        int64     `json:"id"`
	VulnID    int64     `json:"vuln_id"`
	Action    string    `json:"action"`
	OldStatus string    `json:"old_status"`
	NewStatus string    `json:"new_status"`
	Note      string    `json:"note"`
	Actor     string    `json:"actor"`
	CreatedAt time.Time `json:"created_at"`
}

// ---- 项目 ------------------------------------------------------------------

const auditProjectCols = `id, name, description, repo_url, branch, commit_sha, commit_msg,
languages, project_type, build_system, source_dir, overview, threat_model, components,
sca_stats, webhook, creator, scan_status, scan_source, upload_state, upload_error,
build_state, build_image, build_target, build_container, build_error, build_job_id,
last_scan_at, last_scan_duration_ms,
engines, vuln_total, vuln_critical, vuln_high, vuln_medium, vuln_low, created_at, updated_at`

// scanAuditProject 扫描项目行；extra 用于调用方按需附加的列目标
// （如 ListProjects 的 running_scan_id），与 SELECT 追加列顺序一致。
func scanAuditProject(row interface{ Scan(...any) error }, extra ...any) (*AuditProject, error) {
	var p AuditProject
	var lastScanAt, createdAt, updatedAt sql.NullString
	dests := []any{&p.ID, &p.Name, &p.Description, &p.RepoURL, &p.Branch, &p.CommitSHA, &p.CommitMsg,
		&p.Languages, &p.ProjectType, &p.BuildSystem, &p.SourceDir, &p.Overview, &p.ThreatModel, &p.Components,
		&p.SCAStats, &p.Webhook, &p.Creator, &p.ScanStatus, &p.ScanSource, &p.UploadState, &p.UploadError,
		&p.BuildState, &p.BuildImage, &p.BuildTarget, &p.BuildContainer, &p.BuildError, &p.BuildJobID,
		&lastScanAt, &p.LastScanDurationMs,
		&p.Engines, &p.VulnTotal, &p.VulnCritical, &p.VulnHigh, &p.VulnMedium, &p.VulnLow, &createdAt, &updatedAt}
	err := row.Scan(append(dests, extra...)...)
	if err != nil {
		return nil, err
	}
	p.LastScanAt, p.CreatedAt, p.UpdatedAt = lastScanAt.String, createdAt.String, updatedAt.String
	return &p, nil
}

// AuditProjectFilter 项目列表筛选。
type AuditProjectFilter struct {
	Q        string // 名称 / Git 地址模糊匹配
	Status   string // 扫描状态：running/done/failed
	Severity string // 项目存在该严重度漏洞：critical/high/medium/low
	Limit    int
	Offset   int
}

// CreateProject 新建分析项目。
func (s *AuditStore) CreateProject(p *AuditProject) (int64, error) {
	var id int64
	err := s.db.QueryRow(`
INSERT INTO audit_projects (name, description, repo_url, branch, commit_sha, commit_msg,
  languages, project_type, build_system, source_dir, overview, threat_model, components,
  sca_stats, webhook, creator, scan_status, engines)
VALUES ($1,$2,$3,$4,$5,$6,COALESCE($7,'[]'::jsonb),$8,$9,$10,$11,
  COALESCE($12,'{}'::jsonb),COALESCE($13,'[]'::jsonb),COALESCE($14,'{}'::jsonb),
  COALESCE($15,'{}'::jsonb),$16,$17,COALESCE($18,'[]'::jsonb))
RETURNING id`,
		p.Name, p.Description, p.RepoURL, p.Branch, p.CommitSHA, p.CommitMsg,
		p.Languages, p.ProjectType, p.BuildSystem, p.SourceDir, p.Overview, p.ThreatModel,
		p.Components, p.SCAStats, p.Webhook, p.Creator, p.ScanStatus, p.Engines).Scan(&id)
	return id, err
}

// ListProjects 按筛选返回项目列表（offset 处 total 另算，便于分页）。
func (s *AuditStore) ListProjects(f AuditProjectFilter) ([]*AuditProject, int, error) {
	where := []string{"1=1"}
	args := []any{}
	if q := strings.TrimSpace(f.Q); q != "" {
		args = append(args, "%"+escapeLike(q)+"%")
		where = append(where, fmt.Sprintf("(name ILIKE $%d OR repo_url ILIKE $%d OR description ILIKE $%d)", len(args), len(args), len(args)))
	}
	if f.Status != "" {
		args = append(args, f.Status)
		where = append(where, fmt.Sprintf("scan_status = $%d", len(args)))
	}
	if f.Severity != "" {
		col := map[string]string{"critical": "vuln_critical", "high": "vuln_high", "medium": "vuln_medium", "low": "vuln_low"}[f.Severity]
		if col != "" {
			where = append(where, col+" > 0")
		}
	}
	w := strings.Join(where, " AND ")

	var total int
	if err := s.db.QueryRow("SELECT count(*) FROM audit_projects WHERE "+w, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	// running_scan_id：进行中/暂停中的扫描 ID（列表页「暂停/继续/停止」按钮
	// 直接消费；无活跃扫描为 0）。子查询带出，避免前端二次请求 scan-state。
	q := "SELECT " + auditProjectCols + `, COALESCE((SELECT max(s.id) FROM audit_scans s
WHERE s.project_id=audit_projects.id AND s.status IN ('running','pausing','paused','stopping')),0) AS running_scan_id
FROM audit_projects WHERE ` + w + " ORDER BY updated_at DESC"
	if f.Limit > 0 {
		args = append(args, f.Limit, f.Offset)
		q += fmt.Sprintf(" LIMIT $%d OFFSET $%d", len(args)-1, len(args))
	}
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []*AuditProject
	for rows.Next() {
		var runningScanID int64
		p, err := scanAuditProject(rows, &runningScanID)
		if err != nil {
			return nil, 0, err
		}
		p.RunningScanID = runningScanID
		out = append(out, p)
	}
	return out, total, rows.Err()
}

// GetProject 单个项目详情。
func (s *AuditStore) GetProject(id int64) (*AuditProject, error) {
	row := s.db.QueryRow("SELECT "+auditProjectCols+" FROM audit_projects WHERE id=$1", id)
	p, err := scanAuditProject(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return p, err
}

// DeleteProject 级联删除扫描/漏洞/事件。
func (s *AuditStore) DeleteProject(id int64) (bool, error) {
	res, err := s.db.Exec("DELETE FROM audit_projects WHERE id=$1", id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ResetProjectAnalysis 清空项目的分析产物（扫描记录 / 漏洞工单 / 组件清单）
// 并把项目行扫描状态复位。"重建分析任务"（analysis-reset）的前置清场：
// audit_scans / audit_vulns / audit_components 均按 project_id 直删
// （三表外键本就级联于 projects，无孤儿残留）。
func (s *AuditStore) ResetProjectAnalysis(projectID int64) error {
	for _, q := range []string{
		"DELETE FROM audit_scans WHERE project_id=$1",
		"DELETE FROM audit_vulns WHERE project_id=$1",
		"DELETE FROM audit_components WHERE project_id=$1",
		// 已审计文件登记表也必须清：否则重建扫描时采集阶段会把全部
		// 文件当"已审过"去重掉，出现 0 文件 0 批的空转扫描。
		"DELETE FROM audit_audited_files WHERE project_id=$1",
		"UPDATE audit_projects SET scan_status='idle', last_scan_duration_ms=0 WHERE id=$1",
	} {
		if _, err := s.db.Exec(q, projectID); err != nil {
			return err
		}
	}
	return nil
}

// ListProjectImages 项目的镜像视图：当前构建产物 build_image + 该项目漏洞
// 沙箱记录引用过的全部镜像（手动拉起/自动拉起/源码构建绑定）。项目任务
// 视图据此过滤——其它项目的 artex-src-* 构建镜像一律不可见。
func (s *AuditStore) ListProjectImages(id int64) (string, []string, error) {
	var buildImage string
	_ = s.db.QueryRow(`SELECT build_image FROM audit_projects WHERE id=$1`, id).Scan(&buildImage)
	rows, err := s.db.Query(`
SELECT DISTINCT verify->'sandbox'->>'range_image' FROM audit_vulns
WHERE project_id=$1 AND verify->'sandbox'->>'range_image' IS NOT NULL
  AND verify->'sandbox'->>'range_image'<>'' ORDER BY 1`, id)
	if err != nil {
		return buildImage, nil, err
	}
	defer rows.Close()
	var imgs []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return buildImage, imgs, err
		}
		imgs = append(imgs, n)
	}
	return buildImage, imgs, rows.Err()
}

// ImageRef 镜像被引用的明细（删除前引用检查的返回单元）。
type ImageRef struct {
	Kind   string `json:"kind"`   // project | vuln
	ID     int64  `json:"id"`     // 项目 id 或漏洞 id
	Name   string `json:"name"`   // 项目名或漏洞标题
	Detail string `json:"detail"` // 引用字段说明
}

// ListImageRefs 镜像引用检查：谁在用这个镜像。excludeProjectID>0 时忽略
// 该项目自身的引用（用于「删除项目同时删除镜像」路径——项目行即将删除，
// 自引用不应阻止清理）；其它项目或其它项目漏洞的引用均视为阻断。
func (s *AuditStore) ListImageRefs(image string, excludeProjectID int64) ([]ImageRef, error) {
	var refs []ImageRef
	rows, err := s.db.Query(`
SELECT id, name FROM audit_projects
WHERE build_image=$1 AND ($2<=0 OR id<>$2)`, image, excludeProjectID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var r ImageRef
		var name string
		if err := rows.Scan(&r.ID, &name); err != nil {
			rows.Close()
			return nil, err
		}
		r.Kind, r.Name, r.Detail = "project", name, "项目当前靶场镜像（build_image）"
		refs = append(refs, r)
	}
	rows.Close()
	rows2, err := s.db.Query(`
SELECT v.id, v.project_id, left(v.title,60) FROM audit_vulns v
WHERE v.verify->'sandbox'->>'range_image'=$1
  AND ($2<=0 OR v.project_id<>$2)`, image, excludeProjectID)
	if err != nil {
		return refs, err
	}
	defer rows2.Close()
	for rows2.Next() {
		var r ImageRef
		var pid int64
		var title string
		if err := rows2.Scan(&r.ID, &pid, &title); err != nil {
			return refs, err
		}
		_ = pid // 阻断口径只需漏洞 id；项目归属已含在 detail 文案语义中
		r.Kind, r.Name, r.Detail = "vuln", title, "漏洞沙箱记录引用（verify.sandbox.range_image）"
		refs = append(refs, r)
	}
	return refs, rows2.Err()
}

// ListProjectRangeContainers 删除项目前收集需销毁的 Docker 靶场容器名：
// 项目级 build_container + 该项目所有漏洞沙箱记录的 range_name（手动拉起/
// 自动拉起绑定的容器），去重、过滤空值。镜像不在此列——镜像可能被其它
// 项目或漏洞引用，删除须人工确认（见漏洞详情靶场手册）。
func (s *AuditStore) ListProjectRangeContainers(id int64) ([]string, error) {
	rows, err := s.db.Query(`
SELECT DISTINCT c FROM (
  SELECT build_container AS c FROM audit_projects WHERE id=$1 AND build_container<>''
  UNION
  SELECT verify->'sandbox'->>'range_name' AS c FROM audit_vulns
  WHERE project_id=$1 AND verify->'sandbox'->>'range_name' IS NOT NULL
     AND verify->'sandbox'->>'range_name'<>''
) t ORDER BY c`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		names = append(names, n)
	}
	return names, rows.Err()
}

// UpdateProjectWebhook 仓库配置页的 WebHook 通知设置。
func (s *AuditStore) UpdateProjectWebhook(id int64, webhook json.RawMessage) error {
	_, err := s.db.Exec("UPDATE audit_projects SET webhook=COALESCE($2,'{}'::jsonb) WHERE id=$1", id, webhook)
	return err
}

// UpdateProjectBuildState 回写验证靶场构建状态机（state + 可选原因）。
// state ∈ none/queued/building/starting/built/failed/skipped（见 schema CHECK）。
func (s *AuditStore) UpdateProjectBuildState(id int64, state, errMsg string) error {
	_, err := s.db.Exec("UPDATE audit_projects SET build_state=$2, build_error=$3 WHERE id=$1", id, state, errMsg)
	return err
}

// MarkVulnsManualReview 靶场构建失败时给未验证漏洞落「人工复核」留痕。
// 只改 verify.sandbox 状态/结论，verify_result 保持 unverified（绝不伪造已确认）。
func (s *AuditStore) MarkVulnsManualReview(projectID int64, reason string) (int64, error) {
	sb, err := json.Marshal(map[string]any{
		"status": "manual_review", "verdict": reason,
		"network": "manual", "target": "", "auto": false,
	})
	if err != nil {
		return 0, err
	}
	res, err := s.db.Exec(`UPDATE audit_vulns
SET verify=jsonb_set(COALESCE(verify,'{}'::jsonb),'{sandbox}', $2::jsonb)
WHERE project_id=$1 AND verify_result='unverified'`, projectID, string(sb))
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// UpdateProjectBuildMeta 构建成功后回写产物：镜像 / 靶场目标 / 容器名 / job id。
func (s *AuditStore) UpdateProjectBuildMeta(id int64, image, target, container, jobID string) error {
	_, err := s.db.Exec(`UPDATE audit_projects
SET build_image=$2, build_target=$3, build_container=$4, build_job_id=$5 WHERE id=$1`,
		id, image, target, container, jobID)
	return err
}

// ClearProjectBuildTarget 置空靶场产物（重建/销毁时使用，state 由调用方回写）。
func (s *AuditStore) ClearProjectBuildTarget(id int64) error {
	_, err := s.db.Exec(`UPDATE audit_projects
SET build_image='', build_target='', build_container='', build_job_id='' WHERE id=$1`, id)
	return err
}

// SweepInterruptedBuilds 启动清扫：进程中断遗留的构建进行态（queued/building/
// starting）统一落 failed，防止状态机卡死、前端永久转圈。返回受影响行数。
func (s *AuditStore) SweepInterruptedBuilds(reason string) (int64, error) {
	res, err := s.db.Exec(`UPDATE audit_projects
SET build_state='failed', build_error=$1
WHERE build_state IN ('queued','building','starting')`, reason)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// SweepRunningSandboxStatus 启动清扫：进程中断遗留的沙箱任务态——
// gen_status=running → error、dynamic.status=running → failed（六档不动，
// 漏洞保持 unverified 可重新验证）。返回受影响行数。
func (s *AuditStore) SweepRunningSandboxStatus(reason string) (int64, error) {
	var n int64
	res, err := s.db.Exec(`UPDATE audit_vulns SET verify = jsonb_set(jsonb_set(verify,
'{sandbox,gen_status}', '"error"'), '{sandbox,gen_error}', to_jsonb($1::text))
WHERE verify->'sandbox'->>'gen_status' = 'running'`, reason)
	if err != nil {
		return 0, err
	}
	if c, _ := res.RowsAffected(); c > 0 {
		n += c
	}
	res, err = s.db.Exec(`UPDATE audit_vulns SET verify = jsonb_set(verify,
'{dynamic,status}', '"failed"')
WHERE verify->'dynamic'->>'status' = 'running'`)
	if err != nil {
		return n, err
	}
	if c, _ := res.RowsAffected(); c > 0 {
		n += c
	}
	return n, nil
}

// UpdateProjectUploadMeta 上传压缩包后回写：语言构成（jsonb 文本）、解压根
// （source_dir）与最近一次登记方式描述。languages 传空串则不更新。
// 注意：files 必须以字符串传参——SQL 中 $4 参与 || 文本拼接，PG 会把参数
// 推断为 text，pgx 无法把 Go int 按 text 编码（cannot find encode plan），
// 会静默导致整条 UPDATE 失败、source_dir 丢失（2026-11-24 Kali 实测踩坑）。
func (s *AuditStore) UpdateProjectUploadMeta(id int64, languages, sourceDir string, files int) error {
	_, err := s.db.Exec(`
UPDATE audit_projects SET
  languages = CASE WHEN $2<>'' THEN $2::jsonb ELSE languages END,
  source_dir = $3,
  overview = '上传压缩包登记 · '||$4||' 个文件（解压后）'
WHERE id=$1`,
		id, languages, sourceDir, strconv.Itoa(files))
	return err
}

// UpdateUploadState 上传状态机流转：extracting → ready / failed（含原因）。
func (s *AuditStore) UpdateUploadState(id int64, state, errMsg string) error {
	_, err := s.db.Exec("UPDATE audit_projects SET upload_state=$2, upload_error=$3 WHERE id=$1",
		id, state, errMsg)
	return err
}

// UpdateScanProgress 引擎实时进度：阶段描述 + 意图完成数/总数（前端轮询消费）。
func (s *AuditStore) UpdateScanProgress(scanID int64, phase string, done, total int) error {
	_, err := s.db.Exec(`UPDATE audit_scans SET phase=$2, intent_done=$3, intent_total=$4 WHERE id=$1`,
		scanID, phase, done, total)
	return err
}

// AuditScanProgress 一次扫描的实时进度切片。
type AuditScanProgress struct {
	Status      string `json:"status"`
	Phase       string `json:"phase"`
	IntentTotal int    `json:"intent_total"`
	IntentDone  int    `json:"intent_done"`
	DurationMs  int64  `json:"duration_ms"`
	Error       string `json:"error"`
}

// GetScanProgress 供进度轮询接口读取。
func (s *AuditStore) GetScanProgress(scanID int64) (*AuditScanProgress, error) {
	var p AuditScanProgress
	err := s.db.QueryRow(`
SELECT status, phase, intent_total, intent_done,
  COALESCE(EXTRACT(EPOCH FROM (now()-created_at))*1000, 0)::bigint AS elapsed_ms, error
FROM audit_scans WHERE id=$1`, scanID).
		Scan(&p.Status, &p.Phase, &p.IntentTotal, &p.IntentDone, &p.DurationMs, &p.Error)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return &p, err
}

// CreateVuln 引擎写入一条漏洞工单：vuln_no 用返回 id 生成（AV-<项目>-<id>），
// evidence 为 jsonb 文本（文件:行号 + 代码片段等）。
func (s *AuditStore) CreateVuln(v *AuditVuln) (int64, error) {
	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var id int64
	err = tx.QueryRow(`
INSERT INTO audit_vulns (project_id, title, severity, status, category, cwe, source,
  file_path, line_no, engines, agent_verified, description, cause, trigger_cond,
  sink_chain, evidence, code_view, trace_graph, recheck, verify, patch, impact,
  exploit, poc, last_scan_id)
VALUES ($1,$2,$3,'pending',$4,$5,$6,$7,$8,COALESCE($9,'[]'::jsonb),$10,$11,$12,$13,
  $14,COALESCE($15,'[]'::jsonb),COALESCE($16,'{}'::jsonb),COALESCE($17,'{}'::jsonb),
  COALESCE($18,'{}'::jsonb),COALESCE($19,'{}'::jsonb),COALESCE($20,'{}'::jsonb),
  COALESCE($21,'{}'::jsonb),COALESCE($22,'{}'::jsonb),COALESCE($23,'{}'::jsonb),$24) RETURNING id`,
		v.ProjectID, v.Title, v.Severity, v.Category, v.CWE, v.Source,
		v.FilePath, v.LineNo, v.Engines, v.AgentVerified, v.Description,
		v.Cause, v.TriggerCond, v.SinkChain, v.Evidence, v.CodeView, v.TraceGraph,
		v.Recheck, v.Verify, v.Patch, v.Impact, v.Exploit, v.POC, v.LastScanID).Scan(&id)
	if err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`UPDATE audit_vulns SET vuln_no=$2 WHERE id=$1`, id,
		fmt.Sprintf("AV-%d-%d", v.ProjectID, id)); err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

// VulnDedupLineWindow 指纹去重的行号邻近窗口：同文件同类型且行号相差不超过
// 该值的漏洞视为同一发现（LLM 对同一 sink 的多次表述、行号轻微漂移）。
const VulnDedupLineWindow = 3

// HasVulnFingerprintDuplicate 指纹去重（借鉴 google/mantis 的 signature 思路）：
// 同项目 + 同文件 + 同有效类型（CWE 优先，缺省回退 category）+ 行号邻近窗口。
// 旧口径（project+title+file）依赖 LLM 自由文本标题，同一 sink 换个措辞就会
// 重复入库——即「同文件不同行、同类型反复出现」的根因。
// 无行号的一方视为与任意行号重复（同一文件同一类型只保留一条）。
func (s *AuditStore) HasVulnFingerprintDuplicate(projectID int64, filePath, category, cwe string, lineNo int) (bool, error) {
	effective := cwe
	if effective == "" {
		effective = category
	}
	var exists bool
	err := s.db.QueryRow(`
SELECT EXISTS(SELECT 1 FROM audit_vulns
  WHERE project_id=$1 AND file_path=$2
    AND COALESCE(NULLIF(cwe,''), category)=$3
    AND (line_no IS NULL OR $4=0 OR abs(line_no-$4) <= $5))`,
		projectID, filePath, effective, lineNo, VulnDedupLineWindow).Scan(&exists)
	return exists, err
}

// SetVulnAgentVerified 更新 AI 证实标记：漏洞落库时为假设态（false），
// 多智能体证伪链/富化复核输出「确认」后置 true（详情页「AI 证实」徽标语义）。
func (s *AuditStore) SetVulnAgentVerified(id int64, verified bool) error {
	_, err := s.db.Exec(`UPDATE audit_vulns SET agent_verified=$2 WHERE id=$1`, id, verified)
	return err
}

// ---- 扫描历史 ---------------------------------------------------------------

// CreateScan 记录一次扫描开始，并把项目置为 running。
func (s *AuditStore) CreateScan(projectID int64, mode, trigger, commitSHA, commitMsg string) (int64, error) {
	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var id int64
	err = tx.QueryRow(`
INSERT INTO audit_scans (project_id, mode, "trigger", status, commit_sha, commit_msg)
VALUES ($1,$2,$3,'running',$4,$5) RETURNING id`,
		projectID, mode, trigger, commitSHA, commitMsg).Scan(&id)
	if err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`UPDATE audit_projects SET scan_status='running' WHERE id=$1`, projectID); err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

// FinishScan 结束一次扫描：更新明细行、项目聚合统计与最近扫描视图字段。
func (s *AuditStore) FinishScan(scanID int64, status, errMsg string, durationMs int64, c, h, m, l int) error {
	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var projectID int64
	err = tx.QueryRow(`
UPDATE audit_scans SET status=$2, error=$3, duration_ms=$4,
  vuln_critical=$5, vuln_high=$6, vuln_medium=$7, vuln_low=$8
WHERE id=$1 RETURNING project_id`,
		scanID, status, errMsg, durationMs, c, h, m, l).Scan(&projectID)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`
UPDATE audit_projects SET scan_status=$2, last_scan_at=now(), last_scan_duration_ms=$3
WHERE id=$1`, projectID, status, durationMs)
	if err != nil {
		return err
	}
	return tx.Commit()
}

// SetScanStopping 用户请求停止扫描：running/pausing/paused → stopping
// （引擎随后把当前批次跑完或从暂停点醒来并落 stopped）。暂停中的扫描也
// 必须可停止——挂起点 select 同时监听恢复与取消。
func (s *AuditStore) SetScanStopping(scanID int64) (bool, error) {
	var projectID int64
	err := s.db.QueryRow(`
UPDATE audit_scans SET status='stopping' WHERE id=$1 AND status IN ('running','pausing','paused')
RETURNING project_id`, scanID).Scan(&projectID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	_, _ = s.db.Exec(`UPDATE audit_projects SET scan_status='stopping' WHERE id=$1`, projectID)
	return true, nil
}

// SetScanPausing 用户请求暂停扫描：仅 running → pausing（引擎当前批次跑完
// 后在批次边界落 paused 并挂起等待恢复）。
func (s *AuditStore) SetScanPausing(scanID int64) (bool, error) {
	var projectID int64
	err := s.db.QueryRow(`
UPDATE audit_scans SET status='pausing' WHERE id=$1 AND status='running'
RETURNING project_id`, scanID).Scan(&projectID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	_, _ = s.db.Exec(`UPDATE audit_projects SET scan_status='pausing' WHERE id=$1`, projectID)
	return true, nil
}

// SetScanPaused 引擎在批次边界确认暂停（pausing → paused）：此时当前批次
// 结论已落库，扫描协程挂起在恢复点。项目状态同步。
func (s *AuditStore) SetScanPaused(scanID int64) error {
	var projectID int64
	err := s.db.QueryRow(`
UPDATE audit_scans SET status='paused' WHERE id=$1 AND status='pausing'
RETURNING project_id`, scanID).Scan(&projectID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // 已被停止/恢复抢走状态机，静默让位
	}
	if err != nil {
		return err
	}
	_, _ = s.db.Exec(`UPDATE audit_projects SET scan_status='paused' WHERE id=$1`, projectID)
	return nil
}

// SetScanResuming 用户请求继续扫描：paused/pausing → running（引擎从挂起点
// 醒来或跳过尚未到达的暂停点继续下一批次）。返回是否成功置为 running。
func (s *AuditStore) SetScanResuming(scanID int64) (bool, error) {
	var projectID int64
	err := s.db.QueryRow(`
UPDATE audit_scans SET status='running' WHERE id=$1 AND status IN ('paused','pausing')
RETURNING project_id`, scanID).Scan(&projectID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	_, _ = s.db.Exec(`UPDATE audit_projects SET scan_status='running' WHERE id=$1`, projectID)
	return true, nil
}

// UpdateProjectThreatModel 扫描后 LLM 生成的威胁模型落库（覆盖旧值）。
func (s *AuditStore) UpdateProjectThreatModel(id int64, model string) error {
	_, err := s.db.Exec(`UPDATE audit_projects SET threat_model=$2::jsonb WHERE id=$1`, id, model)
	return err
}

// ---- 审计覆盖（文件级去重）---------------------------------------------------
// 覆盖表记录「项目 + 相对路径 + 内容哈希」：重扫时哈希一致的文件直接复用
// 既有结论、不再送 LLM；覆盖随扫描成功批次累积，超时/停止后续扫可断点续审。

// AuditedFileHashes 返回项目已审计文件的相对路径 → 内容哈希。
func (s *AuditStore) AuditedFileHashes(projectID int64) (map[string]string, error) {
	rows, err := s.db.Query(`SELECT rel, content_hash FROM audit_audited_files WHERE project_id=$1`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]string)
	for rows.Next() {
		var rel, h string
		if err := rows.Scan(&rel, &h); err != nil {
			return nil, err
		}
		out[rel] = h
	}
	return out, rows.Err()
}

// MarkAuditedFiles 批量写入/刷新审计覆盖记录（审计成功批次调用；UPSERT）。
func (s *AuditStore) MarkAuditedFiles(projectID, scanID int64, entries map[string]string) error {
	if len(entries) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for rel, h := range entries {
		if _, err := tx.Exec(`
INSERT INTO audit_audited_files (project_id, rel, content_hash, last_scan_id)
VALUES ($1,$2,$3,$4)
ON CONFLICT (project_id, rel) DO UPDATE
SET content_hash=EXCLUDED.content_hash, last_scan_id=EXCLUDED.last_scan_id, audited_at=now()`,
			projectID, rel, h, scanID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// RecoverAuditScans 服务启动时恢复孤儿扫描：进程重启会丢掉内存里的停止/
// 暂停注册表与扫描协程，遗留的 running/stopping/pausing/paused 状态永远不会
// 再被引擎收尾，统一落 stopped 并复位项目扫描状态（与 RecoverFindingRetests
// 同款模式）。暂停态也在其中：协程已死，暂停无从恢复。
func (d *DB) RecoverAuditScans() error {
	if _, err := d.Exec(`
UPDATE audit_scans SET status='stopped', error='服务重启，扫描已中断，请重新发起'
WHERE status IN ('running','stopping','pausing','paused')`); err != nil {
		return err
	}
	_, err := d.Exec(`
UPDATE audit_projects SET scan_status='stopped' WHERE scan_status IN ('running','stopping','pausing','paused')`)
	return err
}

// AuditVulnBrief 扫描后富化用的漏洞摘要（不含大 JSON 字段）。
type AuditVulnBrief struct {
	ID          int64
	Title       string
	Severity    string
	FilePath    string
	LineNo      int
	Description string
}

// ListScanVulnBriefs 列出某次扫描落库的漏洞摘要（供异步富化消费）。
func (s *AuditStore) ListScanVulnBriefs(scanID int64) ([]*AuditVulnBrief, error) {
	rows, err := s.db.Query(`
SELECT id, title, severity, COALESCE(file_path,''), COALESCE(line_no,0), description
FROM audit_vulns WHERE last_scan_id=$1 ORDER BY id`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AuditVulnBrief
	for rows.Next() {
		var b AuditVulnBrief
		if err := rows.Scan(&b.ID, &b.Title, &b.Severity, &b.FilePath, &b.LineNo, &b.Description); err != nil {
			return nil, err
		}
		out = append(out, &b)
	}
	return out, rows.Err()
}

// UpdateVulnEnrichment 扫描后 LLM 富化结果落库：复核结论 / AI 补丁 / 影响 / 利用。
// 各字段传空串则保持原值不覆盖。
func (s *AuditStore) UpdateVulnEnrichment(id int64, recheck, patch, impact, exploit string) error {
	_, err := s.db.Exec(`
UPDATE audit_vulns SET
  recheck  = CASE WHEN $2<>'' THEN $2::jsonb ELSE recheck  END,
  patch    = CASE WHEN $3<>'' THEN $3::jsonb ELSE patch    END,
  impact   = CASE WHEN $4<>'' THEN $4::jsonb ELSE impact   END,
  exploit  = CASE WHEN $5<>'' THEN $5::jsonb ELSE exploit  END
WHERE id=$1`, id, recheck, patch, impact, exploit)
	return err
}

// UpdateVulnPhase2 二期富化落库：静态/动态验证数据与 POC（verify / poc JSONB），
// 并联动 verify_result（verified=复核确认 / unverified=存疑）。传空串保持原值。
func (s *AuditStore) UpdateVulnPhase2(id int64, verify, poc, verifyResult string) error {
	_, err := s.db.Exec(`
UPDATE audit_vulns SET
  verify        = CASE WHEN $2<>'' THEN $2::jsonb ELSE verify        END,
  poc           = CASE WHEN $3<>'' THEN $3::jsonb ELSE poc           END,
  verify_result = CASE WHEN $4<>'' THEN $4          ELSE verify_result END
WHERE id=$1`, id, verify, poc, verifyResult)
	return err
}

// ListVulnsMissingEnrichment 列出项目中缺富化数据的漏洞（recheck 仍为空占位）：
// 本次扫描的漏洞优先，其余按 id 升序回填。此前解析失败的条目字段保持为空，
// 因此会在后续轮次自动重试，直到补完。
func (s *AuditStore) ListVulnsMissingEnrichment(projectID, scanID int64, limit int) ([]*AuditVulnBrief, error) {
	rows, err := s.db.Query(`
SELECT id, title, severity, COALESCE(file_path,''), COALESCE(line_no,0), description
FROM audit_vulns
WHERE project_id=$1 AND (
  recheck::text IN ('','null','[]','{}') OR
  verify::text  IN ('','null','[]','{}') OR
  patch::text   IN ('','null','[]','{}') OR
  impact::text  IN ('','null','[]','{}') OR
  exploit::text IN ('','null','[]','{}') OR
  poc::text     IN ('','null','[]','{}')
)
ORDER BY (last_scan_id = $2) DESC, id ASC
LIMIT $3`, projectID, scanID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AuditVulnBrief
	for rows.Next() {
		var b AuditVulnBrief
		var lineNo int
		if err := rows.Scan(&b.ID, &b.Title, &b.Severity, &b.FilePath, &lineNo, &b.Description); err != nil {
			return nil, err
		}
		b.LineNo = lineNo
		out = append(out, &b)
	}
	return out, rows.Err()
}

// ListVulnsUnverified 项目内尚未经过沙箱闭环验证的漏洞，按严重度
// critical>high>medium>low、同档按 id 升序，供扫描后自动闭环验证取队列。
// 口径：verify.sandbox.gen_status 为空 = 从未动态验证（含新建 unverified 与
// 富化后旧三态 verified）；六档终态均带 gen_status=done，天然排除。
func (s *AuditStore) ListVulnsUnverified(projectID int64, limit int) ([]*AuditVuln, error) {
	rows, err := s.db.Query(`
SELECT `+auditVulnCols+`
FROM audit_vulns v LEFT JOIN audit_projects p ON p.id = v.project_id
WHERE v.project_id=$1 AND COALESCE(v.verify->'sandbox'->>'gen_status','')=''
  AND `+auditScopeSQL+`
ORDER BY CASE v.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, v.id ASC
LIMIT $2`, projectID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AuditVuln
	for rows.Next() {
		v, err := scanAuditVuln(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ListScans 某项目的扫描历史（新→旧）。
func (s *AuditStore) ListScans(projectID int64) ([]*AuditScan, error) {
	rows, err := s.db.Query(`
SELECT id, project_id, mode, "trigger", status, commit_sha, commit_msg, duration_ms, error,
  phase, intent_total, intent_done,
  vuln_critical, vuln_high, vuln_medium, vuln_low, created_at
FROM audit_scans WHERE project_id=$1 ORDER BY created_at DESC`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AuditScan
	for rows.Next() {
		var v AuditScan
		var createdAt sql.NullString
		if err := rows.Scan(&v.ID, &v.ProjectID, &v.Mode, &v.Trigger, &v.Status, &v.CommitSHA, &v.CommitMsg,
			&v.DurationMs, &v.Error, &v.Phase, &v.IntentTotal, &v.IntentDone,
			&v.VulnCritical, &v.VulnHigh, &v.VulnMedium, &v.VulnLow, &createdAt); err != nil {
			return nil, err
		}
		v.CreatedAt = createdAt.String
		out = append(out, &v)
	}
	return out, rows.Err()
}

// ---- 漏洞 ------------------------------------------------------------------

// auditScopeSQL 漏洞池作用域：只收录代码审计产生的工单；渗透 Agent 的发现
// 属于「发现」功能，不进本池（列表 / 状态计数 / 分类下拉三处共用保持一致）。
const auditScopeSQL = `v.source <> '渗透 Agent'`

const auditVulnCols = `v.id, v.project_id, COALESCE(p.name,''), v.title, v.severity, v.status,
v.verify_result, v.category, v.cwe, v.source, v.file_path, v.line_no, v.engines, v.agent_verified,
v.vuln_no, v.description, v.cause, v.trigger_cond, v.sink_chain, v.evidence, v.code_view,
v.trace_graph, v.recheck, v.verify, v.patch, v.impact, v.exploit, v.timeline, v.poc,
v.ai_verdict, v.ai_blocker, v.ai_validation_plan, v.ai_fingerprint,
v.evidence_level, v.evidence_detail,
v.last_scan_id, v.created_at, v.updated_at`

func scanAuditVuln(row interface{ Scan(...any) error }) (*AuditVuln, error) {
	var v AuditVuln
	var createdAt, updatedAt sql.NullString
	err := row.Scan(&v.ID, &v.ProjectID, &v.ProjectName, &v.Title, &v.Severity, &v.Status,
		&v.VerifyResult, &v.Category, &v.CWE, &v.Source, &v.FilePath, &v.LineNo, &v.Engines, &v.AgentVerified,
		&v.VulnNo, &v.Description, &v.Cause, &v.TriggerCond, &v.SinkChain, &v.Evidence, &v.CodeView,
		&v.TraceGraph, &v.Recheck, &v.Verify, &v.Patch, &v.Impact, &v.Exploit, &v.Timeline, &v.POC,
		&v.AIVerdict, &v.AIBlocker, &v.AIValidationPlan, &v.AIFingerprint,
		&v.EvidenceLevel, &v.EvidenceDetail,
		&v.LastScanID, &createdAt, &updatedAt)
	if err != nil {
		return nil, err
	}
	v.CreatedAt, v.UpdatedAt = createdAt.String, updatedAt.String
	return &v, nil
}

// AuditVulnFilter 漏洞池筛选（全部可选，空串表示不过滤）。
type AuditVulnFilter struct {
	Q         string
	Severity  string
	Status    string
	Verify    string
	Category  string
	Source    string
	Engine    string
	ProjectID int64 // 0 = 全部项目
	Limit     int
	Offset    int
}

// ListVulns 跨项目漏洞工单池（返回当页 + 命中总数）。
func (s *AuditStore) ListVulns(f AuditVulnFilter) ([]*AuditVuln, int, error) {
	where := []string{auditScopeSQL}
	args := []any{}
	if q := strings.TrimSpace(f.Q); q != "" {
		args = append(args, "%"+escapeLike(q)+"%")
		where = append(where, fmt.Sprintf("(v.title ILIKE $%d OR v.file_path ILIKE $%d OR v.vuln_no ILIKE $%d)", len(args), len(args), len(args)))
	}
	if f.Severity != "" {
		args = append(args, f.Severity)
		where = append(where, fmt.Sprintf("v.severity=$%d", len(args)))
	}
	if f.Status != "" {
		args = append(args, f.Status)
		where = append(where, fmt.Sprintf("v.status=$%d", len(args)))
	}
	if f.Verify != "" {
		args = append(args, f.Verify)
		where = append(where, fmt.Sprintf("v.verify_result=$%d", len(args)))
	}
	if f.Category != "" {
		args = append(args, f.Category)
		where = append(where, fmt.Sprintf("v.category=$%d", len(args)))
	}
	if f.Source != "" {
		args = append(args, f.Source)
		where = append(where, fmt.Sprintf("v.source=$%d", len(args)))
	}
	if f.ProjectID > 0 {
		args = append(args, f.ProjectID)
		where = append(where, fmt.Sprintf("v.project_id=$%d", len(args)))
	}
	if f.Engine != "" {
		args = append(args, `%"`+f.Engine+`"%`)
		where = append(where, fmt.Sprintf("v.engines::text ILIKE $%d", len(args)))
	}
	w := strings.Join(where, " AND ")

	var total int
	if err := s.db.QueryRow("SELECT count(*) FROM audit_vulns v WHERE "+w, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	q := "SELECT " + auditVulnCols + " FROM audit_vulns v LEFT JOIN audit_projects p ON p.id=v.project_id WHERE " + w
	order := `
ORDER BY CASE v.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END,
  v.updated_at DESC`
	if f.Limit > 0 {
		args = append(args, f.Limit, f.Offset)
		q += order + fmt.Sprintf(" LIMIT $%d OFFSET $%d", len(args)-1, len(args))
	} else {
		q += order
	}
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []*AuditVuln
	for rows.Next() {
		v, err := scanAuditVuln(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, v)
	}
	return out, total, rows.Err()
}

// GetVuln 单条漏洞详情。
func (s *AuditStore) GetVuln(id int64) (*AuditVuln, error) {
	row := s.db.QueryRow(
		"SELECT "+auditVulnCols+" FROM audit_vulns v LEFT JOIN audit_projects p ON p.id=v.project_id WHERE v.id=$1", id)
	v, err := scanAuditVuln(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return v, err
}

// UpdateVulnStatus 状态流转：写 audit_events 留痕并把流转记录追加进 timeline。
// 非法状态由 handler 层校验。
func (s *AuditStore) UpdateVulnStatus(id int64, status, note, actor string) error {
	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var old string
	if err := tx.QueryRow("SELECT status FROM audit_vulns WHERE id=$1", id).Scan(&old); err != nil {
		return err
	}
	if _, err := tx.Exec("UPDATE audit_vulns SET status=$2 WHERE id=$1", id, status); err != nil {
		return err
	}
	// 状态映射到时间线的展示名（与截图一致）。
	tn := map[string]string{
		"pending": "待处理", "processing": "修复中", "fixed": "修复完成",
		"whitelisted": "已加白", "false_positive": "误报",
	}[status]
	state := tn
	if status == "processing" && note == "" {
		state = "修复中"
	}
	ts := time.Now().Format("01-02 15:04")
	if note == "" {
		note = "人工流转：" + tn
	}
	if _, err := tx.Exec(`
UPDATE audit_vulns SET timeline = timeline || $2::jsonb WHERE id=$1`,
		id, mustJSON(map[string]any{"state": state, "ts": ts, "actor": actor, "note": note})); err != nil {
		return err
	}
	_, err = tx.Exec(`
INSERT INTO audit_events (vuln_id, action, old_status, new_status, note, actor)
VALUES ($1,'status_change',$2,$3,$4,$5)`, id, old, status, note, actor)
	if err != nil {
		return err
	}
	return tx.Commit()
}

// ReviewVuln 提交审核（不改变状态，只留痕）。
func (s *AuditStore) ReviewVuln(id int64, status, note, actor string) error {
	_, err := s.db.Exec(`
INSERT INTO audit_events (vuln_id, action, old_status, new_status, note, actor)
VALUES ($1,'review',$2,$2,$3,$4)`, id, status, note, actor)
	return err
}

// VulnStatusCounts 漏洞管理页状态页签的计数（与列表同一作用域）。
func (s *AuditStore) VulnStatusCounts() (map[string]int, error) {
	rows, err := s.db.Query("SELECT status, count(*) FROM audit_vulns v WHERE " + auditScopeSQL + " GROUP BY status")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			return nil, err
		}
		out[st] = n
	}
	return out, rows.Err()
}

// ListVulnCategories 漏洞分类下拉（去重，与列表同一作用域）。
func (s *AuditStore) ListVulnCategories() ([]string, error) {
	rows, err := s.db.Query(
		`SELECT DISTINCT category FROM audit_vulns v WHERE v.category<>'' AND ` + auditScopeSQL + ` ORDER BY category`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// RecountProject 按漏洞池实况重算项目的严重度统计（扫描结束/数据变更后调用）。
// 统计口径与漏洞池一致，渗透来源不计入。
func (s *AuditStore) RecountProject(projectID int64) error {
	_, err := s.db.Exec(`
UPDATE audit_projects pr SET vuln_total = c.total, vuln_critical = c.critical,
  vuln_high = c.high, vuln_medium = c.medium, vuln_low = c.low
FROM (
  SELECT project_id, count(*) AS total,
    count(*) FILTER (WHERE severity='critical') AS critical,
    count(*) FILTER (WHERE severity='high') AS high,
    count(*) FILTER (WHERE severity='medium') AS medium,
    count(*) FILTER (WHERE severity='low') AS low
  FROM audit_vulns WHERE project_id=$1 AND source <> '渗透 Agent' GROUP BY project_id
) c WHERE c.project_id = pr.id`, projectID)
	return err
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "null"
	}
	return string(b)
}

// ---- SCA 组件清单（改造 C：javadeps Ingest 产出） ----------------------------

// AuditComponent 是审计项目的一个第三方依赖条目。jar 行来自 zip 中央目录
// 扫描（身份+类名索引，无反编译）；pom 行来自 pom.xml 声明（可能未随包上传）。
type AuditComponent struct {
	ID           int64  `json:"id"`
	ProjectID    int64  `json:"project_id"`
	GroupID      string `json:"group_id"`
	ArtifactID   string `json:"artifact_id"`
	Version      string `json:"version"`
	Classifier   string `json:"classifier"`
	Source       string `json:"source"`
	JarRelPath   string `json:"jar_relpath"`
	ClassCount   int    `json:"class_count"`
	PackageCount int    `json:"package_count"`
	SHA256       string `json:"sha256"`
	Scope        string `json:"scope"`
	Resolved     bool   `json:"resolved"`
	Corrupt      bool   `json:"corrupt"`
	Err          string `json:"err"`
	Materialized bool   `json:"materialized"`

	// SCA CVE 映射（OSV 数据源）：ecosystem 首批恒 maven；purl 为空表示坐标
	// 不足以参与匹配；cve_state ∈ none/matched/review（语义见 schema.sql）。
	Ecosystem    string     `json:"ecosystem"`
	Purl         string     `json:"purl"`
	GAVSource    string     `json:"gav_source"`
	CVEState     string     `json:"cve_state"`
	CVECheckedAt *time.Time `json:"cve_checked_at,omitempty"`
}

const auditComponentCols = `id, project_id, group_id, artifact_id, version, classifier,
source, jar_relpath, class_count, package_count, sha256, declared_scope,
resolved, corrupt, err, materialized,
ecosystem, purl, gav_source, cve_state, cve_checked_at`

func scanAuditComponent(row interface{ Scan(...any) error }) (*AuditComponent, error) {
	var c AuditComponent
	if err := row.Scan(&c.ID, &c.ProjectID, &c.GroupID, &c.ArtifactID, &c.Version, &c.Classifier,
		&c.Source, &c.JarRelPath, &c.ClassCount, &c.PackageCount, &c.SHA256, &c.Scope,
		&c.Resolved, &c.Corrupt, &c.Err, &c.Materialized,
		&c.Ecosystem, &c.Purl, &c.GAVSource, &c.CVEState, &c.CVECheckedAt); err != nil {
		return nil, err
	}
	return &c, nil
}

// UpsertAuditComponent 按 (project, group, artifact, version, classifier) 去重写入。
// 同一 jar 在不同目录重复出现只记一条（首见为准）。
func (s *AuditStore) UpsertAuditComponent(c *AuditComponent) (int64, bool, error) {
	var id int64
	err := s.db.QueryRow(`
INSERT INTO audit_components (project_id, group_id, artifact_id, version, classifier,
  source, jar_relpath, class_count, package_count, sha256, declared_scope,
  resolved, corrupt, err, ecosystem, purl, gav_source)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
ON CONFLICT DO NOTHING
RETURNING id`,
		c.ProjectID, c.GroupID, c.ArtifactID, c.Version, c.Classifier,
		c.Source, c.JarRelPath, c.ClassCount, c.PackageCount, c.SHA256, c.Scope,
		c.Resolved, c.Corrupt, c.Err, c.Ecosystem, c.Purl, c.GAVSource).Scan(&id)
	if err == nil {
		return id, true, nil
	}
	// ON CONFLICT DO NOTHING 时无 RETURNING 行：已存在，返回插入失败视为重复。
	if err == sql.ErrNoRows {
		return 0, false, nil
	}
	return 0, false, err
}

// ListAuditComponents 列出项目组件（GAV 排序）。
func (s *AuditStore) ListAuditComponents(projectID int64) ([]*AuditComponent, error) {
	rows, err := s.db.Query(`
SELECT `+auditComponentCols+` FROM audit_components
WHERE project_id=$1 ORDER BY group_id, artifact_id, version`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AuditComponent
	for rows.Next() {
		c, err := scanAuditComponent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// GetAuditComponent 取单个组件行（按需反编译入口用）。
func (s *AuditStore) GetAuditComponent(id int64) (*AuditComponent, error) {
	c, err := scanAuditComponent(s.db.QueryRow(
		`SELECT `+auditComponentCols+` FROM audit_components WHERE id=$1`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return c, err
}

// MarkComponentMaterialized 标记该 jar 已反编译落盘。
func (s *AuditStore) MarkComponentMaterialized(id int64) error {
	_, err := s.db.Exec(`UPDATE audit_components SET materialized=true WHERE id=$1`, id)
	return err
}

// SetProjectSCAData 回写项目行的 components/sca_stats JSON（详情页直读项目行展示）。
func (s *AuditStore) SetProjectSCAData(projectID int64, components, scaStats any) error {
	_, err := s.db.Exec(`UPDATE audit_projects SET components=$1::jsonb, sca_stats=$2::jsonb WHERE id=$3`,
		mustJSON(components), mustJSON(scaStats), projectID)
	return err
}

// ---- 人工追问会话（audit_chat_messages）-------------------------------------

// AuditChatMessage 人工与 AI 的问答留痕：project 级追问（vuln_id=0）或针对
// 单条漏洞的对话。与 llm_records 的 audit-chat-* 录制互为索引与正文。
type AuditChatMessage struct {
	ID        int64     `json:"id"`
	ProjectID int64     `json:"project_id"`
	VulnID    int64     `json:"vuln_id"`
	Role      string    `json:"role"`
	Content   string    `json:"content"`
	SessionID string    `json:"session_id"`
	CreatedAt time.Time `json:"created_at"`
}

// AddAuditChatMessage 追加一条问答消息。
func (s *AuditStore) AddAuditChatMessage(projectID, vulnID int64, role, content, sessionID string) error {
	_, err := s.db.Exec(
		`INSERT INTO audit_chat_messages (project_id, vuln_id, role, content, session_id) VALUES ($1,$2,$3,$4,$5)`,
		projectID, vulnID, role, content, sessionID)
	return err
}

// ListAuditChatMessages 按项目倒序取最近 limit 条（外层再正序展示）。
func (s *AuditStore) ListAuditChatMessages(projectID int64, limit int) ([]AuditChatMessage, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := s.db.Query(
		`SELECT id, project_id, vuln_id, role, content, session_id, created_at
		 FROM audit_chat_messages WHERE project_id=$1 ORDER BY id DESC LIMIT $2`, projectID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditChatMessage
	for rows.Next() {
		var m AuditChatMessage
		if err := rows.Scan(&m.ID, &m.ProjectID, &m.VulnID, &m.Role, &m.Content, &m.SessionID, &m.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	// 倒序取、正序返回。
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

// ---- 覆盖账本（Cloudflare coverage-led 机制移植）---------------------------

// AuditCoverageUnit 是审计覆盖的最小单位：surface × boundary × attack_class ×
// subsystem。state 与 Cloudflare skill 对齐，但数据落在 PostgreSQL 而非 json 文件。
type AuditCoverageUnit struct {
	ID            int64            `json:"id"`
	ProjectID     int64            `json:"project_id"`
	ScanID        int64            `json:"scan_id"`
	CoverageID    string           `json:"coverage_id"`
	Surface       string           `json:"surface"`
	Boundary      string           `json:"boundary"`
	AttackClass   string           `json:"attack_class"`
	Subsystem     string           `json:"subsystem"`
	State         string           `json:"state"`
	Reason        string           `json:"reason"`
	Wave          int              `json:"wave"`
	ReviewedPaths []string         `json:"reviewed_paths"`
	Checks        []map[string]any `json:"checks"`
	Fingerprints  []string         `json:"fingerprints"`
	Attempts      []map[string]any `json:"attempts"`
	CreatedAt     time.Time        `json:"created_at"`
	UpdatedAt     time.Time        `json:"updated_at"`
}

// AuditRunMetadata 一次扫描的运行元数据：profile、预算、agent 调用计数与
// complete/incomplete 语义。incomplete 时不允许把未验证候选写成 confirmed。
type AuditRunMetadata struct {
	ScanID           int64           `json:"scan_id"`
	ProjectID        int64           `json:"project_id"`
	Profile          string          `json:"profile"`
	RunStatus        string          `json:"run_status"`
	IncompleteReason string          `json:"incomplete_reason"`
	Budget           json.RawMessage `json:"budget"`
	AgentsSpent      int             `json:"agents_spent"`
	CoverageSummary  json.RawMessage `json:"coverage_summary"`
	CreatedAt        time.Time       `json:"created_at"`
	UpdatedAt        time.Time       `json:"updated_at"`
}

func jsonBytes(v any) []byte {
	b, _ := json.Marshal(v)
	if len(b) == 0 {
		return []byte(`null`)
	}
	return b
}

// decodeStrings / decodeObjects 把 jsonb 列字节解码为 Go 切片。列里存的可能是
// SQL NULL 或 JSON 文本 null（jsonBytes(nil) 的产物），两者都会让 Unmarshal
// 得到 nil——统一归一为空切片，避免 API 层把这些字段序列化成 null，前端
// 对 reviewed_paths 之类直接 .join()/.length 会 TypeError 崩溃。
func decodeStrings(b []byte) []string {
	var out []string
	if err := json.Unmarshal(b, &out); err != nil || out == nil {
		return []string{}
	}
	return out
}

func decodeObjects(b []byte) []map[string]any {
	var out []map[string]any
	if err := json.Unmarshal(b, &out); err != nil || out == nil {
		return []map[string]any{}
	}
	return out
}

// UpsertCoverageUnits 幂等写入账本单元；已存在单元不覆盖实时进度。
func (s *AuditStore) UpsertCoverageUnits(projectID, scanID int64, units []AuditCoverageUnit) error {
	if len(units) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(`
INSERT INTO audit_coverage_units
 (project_id, scan_id, coverage_id, surface, boundary, attack_class, subsystem, state, reason, wave,
  reviewed_paths, checks, fingerprints, attempts)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
ON CONFLICT (project_id, scan_id, coverage_id) DO NOTHING`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, u := range units {
		state := u.State
		if state == "" {
			state = "planned"
		}
		if _, err := stmt.Exec(projectID, scanID, u.CoverageID, u.Surface, u.Boundary,
			u.AttackClass, u.Subsystem, state, u.Reason, u.Wave,
			jsonBytes(u.ReviewedPaths), jsonBytes(u.Checks), jsonBytes(u.Fingerprints), jsonBytes(u.Attempts)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListCoverageUnits 取一次扫描的全部账本单元，按 coverage_id 稳定排序。
func (s *AuditStore) ListCoverageUnits(projectID, scanID int64) ([]AuditCoverageUnit, error) {
	rows, err := s.db.Query(`
SELECT id, project_id, scan_id, coverage_id, surface, boundary, attack_class, subsystem,
       state, reason, wave, reviewed_paths, checks, fingerprints, attempts, created_at, updated_at
FROM audit_coverage_units WHERE project_id=$1 AND scan_id=$2 ORDER BY coverage_id`, projectID, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditCoverageUnit
	for rows.Next() {
		var u AuditCoverageUnit
		var reviewed, checks, fps, attempts []byte
		if err := rows.Scan(&u.ID, &u.ProjectID, &u.ScanID, &u.CoverageID, &u.Surface, &u.Boundary,
			&u.AttackClass, &u.Subsystem, &u.State, &u.Reason, &u.Wave, &reviewed, &checks, &fps,
			&attempts, &u.CreatedAt, &u.UpdatedAt); err != nil {
			return nil, err
		}
		u.ReviewedPaths = decodeStrings(reviewed)
		u.Checks = decodeObjects(checks)
		u.Fingerprints = decodeStrings(fps)
		u.Attempts = decodeObjects(attempts)
		out = append(out, u)
	}
	return out, nil
}

// UpdateCoverageUnit 更新一个账本单元的状态与证据；attempts 用于 critic 重派。
func (s *AuditStore) UpdateCoverageUnit(projectID, scanID int64, coverageID, state, reason string,
	reviewedPaths []string, checks []map[string]any, fingerprints []string, attempts []map[string]any, wave int) error {
	_, err := s.db.Exec(`
UPDATE audit_coverage_units
SET state=$5, reason=$6, wave=$7, reviewed_paths=$8, checks=$9, fingerprints=$10, attempts=$11
WHERE project_id=$1 AND scan_id=$2 AND coverage_id=$3`,
		projectID, scanID, coverageID, state, reason, wave,
		jsonBytes(reviewedPaths), jsonBytes(checks), jsonBytes(fingerprints), jsonBytes(attempts))
	return err
}

// UpsertAuditRunMetadata 创建或刷新运行元数据（幂等）。
func (s *AuditStore) UpsertAuditRunMetadata(m *AuditRunMetadata) error {
	if m.Profile == "" {
		m.Profile = "standard"
	}
	if m.RunStatus == "" {
		m.RunStatus = "running"
	}
	_, err := s.db.Exec(`
INSERT INTO audit_run_metadata (scan_id, project_id, profile, run_status, incomplete_reason, budget, agents_spent, coverage_summary)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT (scan_id) DO UPDATE SET
  profile=EXCLUDED.profile, run_status=EXCLUDED.run_status,
  incomplete_reason=EXCLUDED.incomplete_reason, budget=EXCLUDED.budget,
  agents_spent=EXCLUDED.agents_spent, coverage_summary=EXCLUDED.coverage_summary`,
		m.ScanID, m.ProjectID, m.Profile, m.RunStatus, m.IncompleteReason,
		jsonBytes(m.Budget), m.AgentsSpent, jsonBytes(m.CoverageSummary))
	return err
}

// GetAuditRunMetadata 读取运行元数据；不存在时返回 nil。
func (s *AuditStore) GetAuditRunMetadata(scanID int64) (*AuditRunMetadata, error) {
	var m AuditRunMetadata
	var budget, summary []byte
	err := s.db.QueryRow(`
SELECT scan_id, project_id, profile, run_status, incomplete_reason, budget, agents_spent, coverage_summary, created_at, updated_at
FROM audit_run_metadata WHERE scan_id=$1`, scanID).Scan(&m.ScanID, &m.ProjectID, &m.Profile, &m.RunStatus,
		&m.IncompleteReason, &budget, &m.AgentsSpent, &summary, &m.CreatedAt, &m.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	m.Budget, m.CoverageSummary = budget, summary
	return &m, nil
}

// SetVulnAIAdjudication 写入 AI 三态裁决。verify_result 仍由沙箱/人工终认独占。
func (s *AuditStore) SetVulnAIAdjudication(id int64, verdict, blocker, fingerprint string, validationPlan any) error {
	_, err := s.db.Exec(`
UPDATE audit_vulns SET ai_verdict=$2, ai_blocker=$3, ai_fingerprint=$4, ai_validation_plan=$5 WHERE id=$1`,
		id, verdict, blocker, fingerprint, jsonBytes(validationPlan))
	return err
}

// SetVulnEvidence 写入 E0-E3 证据等级与证据明细。等级只允许单调抬升由
// server 侧 EvidenceRank 保证；DB 层不阻止人工降级（人工终审优先级最高）。
// detail 建议结构：{"source":"sandbox|dynamic|static|fresh_verifier",
// "reason":"...","signals":[],"at":"2026-..."}。
func (s *AuditStore) SetVulnEvidence(id int64, level string, detail any) error {
	_, err := s.db.Exec(`
UPDATE audit_vulns SET evidence_level=$2, evidence_detail=$3 WHERE id=$1`,
		id, level, jsonBytes(detail))
	return err
}
