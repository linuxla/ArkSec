package db

// =====================================================================
// SCA CVE 映射（OSV 数据源，见 docs/SCA能力建设实施方案.md）
//
// sca_vulns：组件 × 漏洞命中明细。每轮匹配【整体替换】项目行（先删后插），
// 天然幂等；唯一键 (component_id, vuln_id) 防并发双跑重复。cve_id 为空串
// 的条目（OSV 无 CVE 别名）也安全——唯一键用的是 vuln_id。
//
// sca_sync_state：数据源同步状态，目前全局一行（scope='global'）。
// =====================================================================

import (
	"database/sql"
	"encoding/json"
	"time"
)

// SCAVuln is one matched component×vulnerability row in sca_vulns.
type SCAVuln struct {
	ID            int64     `json:"id"`
	ProjectID     int64     `json:"project_id"`
	ComponentID   int64     `json:"component_id"`
	VulnID        string    `json:"vuln_id"` // OSV id，如 GHSA-jfh8-c2jp-5v3q
	CVEID         string    `json:"cve_id"`  // 首个 CVE 别名，可能为空
	Aliases       []string  `json:"aliases"`
	Severity      string    `json:"severity"` // OSV database_specific：CRITICAL/HIGH/...
	Summary       string    `json:"summary"`
	FixedVersions []string  `json:"fixed_versions"`
	Source        string    `json:"source"`
	DataDate      string    `json:"data_date"` // OSV modified（数据快照日期，诚实展示）
	MatchedAt     time.Time `json:"matched_at"`
}

const scaVulnCols = `id, project_id, component_id, vuln_id, cve_id, aliases,
severity, summary, fixed_versions, source, data_date, matched_at`

func scanSCAVuln(row interface{ Scan(...any) error }) (*SCAVuln, error) {
	var v SCAVuln
	var aliases, fixed []byte
	if err := row.Scan(&v.ID, &v.ProjectID, &v.ComponentID, &v.VulnID, &v.CVEID,
		&aliases, &v.Severity, &v.Summary, &fixed, &v.Source, &v.DataDate, &v.MatchedAt); err != nil {
		return nil, err
	}
	_ = json.Unmarshal(aliases, &v.Aliases)
	_ = json.Unmarshal(fixed, &v.FixedVersions)
	return &v, nil
}

// ReplaceProjectSCAVulns 整体替换一个项目的命中明细（先删后插，单事务幂等）。
func (s *AuditStore) ReplaceProjectSCAVulns(projectID int64, vulns []*SCAVuln) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`DELETE FROM sca_vulns WHERE project_id=$1`, projectID); err != nil {
		return err
	}
	for _, v := range vulns {
		if _, err := tx.Exec(`
INSERT INTO sca_vulns (project_id, component_id, vuln_id, cve_id, aliases,
  severity, summary, fixed_versions, source, data_date)
VALUES ($1,$2,$3,$4,$5::jsonb,$6,$7,$8::jsonb,$9,$10)`,
			v.ProjectID, v.ComponentID, v.VulnID, v.CVEID,
			mustJSON(v.Aliases), v.Severity, v.Summary,
			mustJSON(v.FixedVersions), v.Source, v.DataDate); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListProjectSCAVulns 列出项目全部命中（severity 排序，供 API 与前端徽标）。
func (s *AuditStore) ListProjectSCAVulns(projectID int64) ([]*SCAVuln, error) {
	rows, err := s.db.Query(`
SELECT `+scaVulnCols+` FROM sca_vulns WHERE project_id=$1
ORDER BY CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MODERATE' THEN 2
  WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END, component_id, vuln_id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*SCAVuln{}
	for rows.Next() {
		v, err := scanSCAVuln(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// SCAMatchStats 汇总一个项目的匹配面统计。
type SCAMatchStats struct {
	VulnRows       int            `json:"vuln_rows"`
	VulnComponents int            `json:"vuln_components"`
	BySeverity     map[string]int `json:"by_severity"`
}

// SummarizeProjectSCAVulns 聚合命中统计（回写 sca_stats 用）。
func (s *AuditStore) SummarizeProjectSCAVulns(projectID int64) (*SCAMatchStats, error) {
	rows, err := s.db.Query(`
SELECT component_id, severity FROM sca_vulns WHERE project_id=$1`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	st := &SCAMatchStats{BySeverity: map[string]int{}}
	comps := map[int64]bool{}
	for rows.Next() {
		var comp int64
		var sev string
		if err := rows.Scan(&comp, &sev); err != nil {
			return nil, err
		}
		st.VulnRows++
		comps[comp] = true
		st.BySeverity[sev]++
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	st.VulnComponents = len(comps)
	return st, nil
}

// SetComponentCVEState 写单个组件的 cve_state 与检查时间。
func (s *AuditStore) SetComponentCVEState(id int64, state string, at time.Time) error {
	_, err := s.db.Exec(`UPDATE audit_components
SET cve_state=$2, cve_checked_at=$3 WHERE id=$1`, id, state, at)
	return err
}

// SCAVulnCountByComponent 每组件命中条数（前端徽标与 stats 重建用）。
func (s *AuditStore) SCAVulnCountByComponent(projectID int64) (map[int64]int, error) {
	rows, err := s.db.Query(`
SELECT component_id, count(*) FROM sca_vulns WHERE project_id=$1
GROUP BY component_id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int{}
	for rows.Next() {
		var id int64
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		out[id] = n
	}
	return out, rows.Err()
}

// UpdateComponentPurl 回填单个组件的 purl（存量行迁移用；ecosystem 语义不变）。
func (s *AuditStore) UpdateComponentPurl(id int64, purl string) error {
	_, err := s.db.Exec(`UPDATE audit_components SET purl=$2 WHERE id=$1`, id, purl)
	return err
}

// UpsertSCASyncState 记录最近一次匹配的模式与时间（数据日期诚实展示）。
func (s *AuditStore) UpsertSCASyncState(scope, mode, note string) error {
	_, err := s.db.Exec(`
INSERT INTO sca_sync_state (scope, mode, last_sync, note) VALUES ($1,$2,now(),$3)
ON CONFLICT (scope) DO UPDATE SET mode=EXCLUDED.mode, last_sync=now(), note=EXCLUDED.note`,
		scope, mode, note)
	return err
}

// GetSCASyncState 读取同步状态；无行返回 nil。
func (s *AuditStore) GetSCASyncState(scope string) (mode, note string, lastSync *time.Time, err error) {
	var m, n string
	var ls sql.NullTime
	err = s.db.QueryRow(
		`SELECT mode, note, last_sync FROM sca_sync_state WHERE scope=$1`, scope).
		Scan(&m, &n, &ls)
	if err == sql.ErrNoRows {
		return "", "", nil, nil
	}
	if err != nil {
		return "", "", nil, err
	}
	if ls.Valid {
		t := ls.Time
		lastSync = &t
	}
	return m, n, lastSync, nil
}

// =====================================================================
// 渗透域 SCA（task_dependencies × task_sca_vulns）
//
// 与审计域同构：整体替换幂等、唯一键 (dependency_id, vuln_id)、severity 排序。
// 区别仅在于归属（task_id/dependency_id）与 trusted 口径（direct 列参与判定，
// 见 server/scamatch.go dependencyTrusted）。
// =====================================================================

// TaskSCAVuln is one matched dependency×vulnerability row in task_sca_vulns.
type TaskSCAVuln struct {
	ID            int64     `json:"id"`
	TaskID        int64     `json:"task_id"`
	DependencyID  int64     `json:"dependency_id"`
	VulnID        string    `json:"vuln_id"`
	CVEID         string    `json:"cve_id"`
	Aliases       []string  `json:"aliases"`
	Severity      string    `json:"severity"`
	Summary       string    `json:"summary"`
	FixedVersions []string  `json:"fixed_versions"`
	Source        string    `json:"source"`
	DataDate      string    `json:"data_date"`
	MatchedAt     time.Time `json:"matched_at"`
}

// DependencySCAVuln 把命中行与依赖坐标拼成报告/前端视图（坐标冗余存储换取免 join）。
type DependencySCAVuln struct {
	TaskSCAVuln
	GroupID    string `json:"group_id"`
	ArtifactID string `json:"artifact_id"`
	Version    string `json:"version"`
	Classifier string `json:"classifier,omitempty"`
	GAV        string `json:"gav"`
	CVEState   string `json:"cve_state"`
	Direct     bool   `json:"direct"`
	GAVSource  string `json:"gav_source"`
}

const taskScaVulnCols = `v.id, v.task_id, v.dependency_id, v.vuln_id, v.cve_id, v.aliases,
v.severity, v.summary, v.fixed_versions, v.source, v.data_date, v.matched_at`

func scanTaskSCAVuln(row interface{ Scan(...any) error }) (*TaskSCAVuln, error) {
	var v TaskSCAVuln
	var aliases, fixed []byte
	if err := row.Scan(&v.ID, &v.TaskID, &v.DependencyID, &v.VulnID, &v.CVEID,
		&aliases, &v.Severity, &v.Summary, &fixed, &v.Source, &v.DataDate, &v.MatchedAt); err != nil {
		return nil, err
	}
	_ = json.Unmarshal(aliases, &v.Aliases)
	_ = json.Unmarshal(fixed, &v.FixedVersions)
	return &v, nil
}

const taskScaSeverityOrder = `CASE v.severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1
  WHEN 'MODERATE' THEN 2 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END`

// ReplaceTaskSCAVulns 整体替换一个任务的命中明细（先删后插，单事务幂等）。
func (s *DependencyStore) ReplaceTaskSCAVulns(taskID int64, vulns []*TaskSCAVuln) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`DELETE FROM task_sca_vulns WHERE task_id=$1`, taskID); err != nil {
		return err
	}
	for _, v := range vulns {
		if _, err := tx.Exec(`
INSERT INTO task_sca_vulns (task_id, dependency_id, vuln_id, cve_id, aliases,
  severity, summary, fixed_versions, source, data_date)
VALUES ($1,$2,$3,$4,$5::jsonb,$6,$7,$8::jsonb,$9,$10)`,
			v.TaskID, v.DependencyID, v.VulnID, v.CVEID,
			mustJSON(v.Aliases), v.Severity, v.Summary,
			mustJSON(v.FixedVersions), v.Source, v.DataDate); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListTaskSCAVulns 列出任务全部命中（含依赖坐标，severity 排序）。
func (s *DependencyStore) ListTaskSCAVulns(taskID int64) ([]*DependencySCAVuln, error) {
	rows, err := s.db.Query(`
SELECT `+taskScaVulnCols+`, d.group_id, d.artifact_id, d.version, d.classifier,
d.gav_source, d.direct, d.cve_state
FROM task_sca_vulns v JOIN task_dependencies d ON d.id = v.dependency_id
WHERE v.task_id=$1
ORDER BY `+taskScaSeverityOrder+`, v.dependency_id, v.vuln_id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*DependencySCAVuln{}
	for rows.Next() {
		var core TaskSCAVuln
		var d DependencySCAVuln
		var aliases, fixed []byte
		if err := rows.Scan(&core.ID, &core.TaskID, &core.DependencyID, &core.VulnID, &core.CVEID,
			&aliases, &core.Severity, &core.Summary, &fixed, &core.Source, &core.DataDate, &core.MatchedAt,
			&d.GroupID, &d.ArtifactID, &d.Version, &d.Classifier,
			&d.GAVSource, &d.Direct, &d.CVEState); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(aliases, &core.Aliases)
		_ = json.Unmarshal(fixed, &core.FixedVersions)
		d.TaskSCAVuln = core
		d.GAV = dependencyGAV(d.GroupID, d.ArtifactID, d.Version, d.Classifier)
		out = append(out, &d)
	}
	return out, rows.Err()
}

// TaskSCAVulnCountByDependency 每依赖命中条数（前端徽标用）。
func (s *DependencyStore) TaskSCAVulnCountByDependency(taskID int64) (map[int64]int, error) {
	rows, err := s.db.Query(`
SELECT dependency_id, count(*) FROM task_sca_vulns WHERE task_id=$1
GROUP BY dependency_id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int{}
	for rows.Next() {
		var id int64
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		out[id] = n
	}
	return out, rows.Err()
}

// SetDependencyCVEState 写单个依赖的 cve_state 与检查时间。
func (s *DependencyStore) SetDependencyCVEState(id int64, state string, at time.Time) error {
	_, err := s.db.Exec(`UPDATE task_dependencies
SET cve_state=$2, cve_checked_at=$3 WHERE id=$1`, id, state, at)
	return err
}

// UpdateDependencyPurl 回填单个依赖的 purl。
func (s *DependencyStore) UpdateDependencyPurl(id int64, purl string) error {
	_, err := s.db.Exec(`UPDATE task_dependencies SET purl=$2 WHERE id=$1`, id, purl)
	return err
}
