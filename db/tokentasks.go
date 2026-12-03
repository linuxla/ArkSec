package db

// TaskTokenStat is one pentest task's all-time LLM token spend, for the
// dashboard's per-task Top-N card. Sourced from the always-on llm_usage ledger
// (task_id → tasks), so it is accurate across pool rotation and interrupted runs.
type TaskTokenStat struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	Detail           string `json:"detail"`
	Calls            int    `json:"calls"`
	InputTokens      int    `json:"input_tokens"`
	OutputTokens     int    `json:"output_tokens"`
	CacheReadTokens  int    `json:"cache_read_tokens"`
	CacheWriteTokens int    `json:"cache_write_tokens"`
}

// UsageTopTasks returns the top `limit` tasks ranked by total token spend
// (input + output), each with the input/output/cache breakdown. Tasks whose
// registry row was deleted fall back to a synthesized name.
func (d *DB) UsageTopTasks(limit int) ([]TaskTokenStat, error) {
	if limit <= 0 {
		limit = 5
	}
	rows, err := d.Query(`
SELECT u.task_id,
       COALESCE(NULLIF(t.name,''), '任务 #' || u.task_id),
       COALESCE(t.goal,''),
       COUNT(*) AS calls,
       COALESCE(SUM(u.input_tokens),0), COALESCE(SUM(u.output_tokens),0),
       COALESCE(SUM(u.cache_read),0),  COALESCE(SUM(u.cache_write),0)
FROM llm_usage u
LEFT JOIN tasks t ON t.id::text = u.task_id
WHERE COALESCE(u.task_id,'') <> ''
GROUP BY u.task_id, t.name, t.goal
ORDER BY SUM(u.input_tokens) + SUM(u.output_tokens) DESC, u.task_id
LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskTokenStat{}
	for rows.Next() {
		var t TaskTokenStat
		if err := rows.Scan(&t.ID, &t.Name, &t.Detail, &t.Calls,
			&t.InputTokens, &t.OutputTokens, &t.CacheReadTokens, &t.CacheWriteTokens); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// AuditScanTokenStat is one audit scan's all-time LLM token spend, aggregated
// from llm_records by the audit-s{scan}- session prefix. scan → project → name.
type AuditScanTokenStat struct {
	ScanID           int64  `json:"scan_id"`
	ProjectID        int64  `json:"project_id"`
	Name             string `json:"name"`
	CreatedAt        string `json:"created_at"`
	Calls            int    `json:"calls"`
	InputTokens      int    `json:"input_tokens"`
	OutputTokens     int    `json:"output_tokens"`
	CacheReadTokens  int    `json:"cache_read_tokens"`
	CacheWriteTokens int    `json:"cache_write_tokens"`
}

// AuditTopScans returns the top `limit` audit scans ranked by total token spend,
// each labeled with its project name. Session-less audit calls (project-level
// threat modeling audit-p{id}-tm, chat chat-p{id}, build-heal build-*) are
// excluded — they have no scan to attribute to.
func (d *DB) AuditTopScans(limit int) ([]AuditScanTokenStat, error) {
	if limit <= 0 {
		limit = 5
	}
	rows, err := d.Query(`
WITH per_scan AS (
    SELECT (regexp_match(session_id, '^audit-s([0-9]+)-'))[1]::bigint AS scan_id,
           COUNT(*) AS calls,
           COALESCE(SUM(input_tokens),0) AS inp,
           COALESCE(SUM(output_tokens),0) AS outp,
           COALESCE(SUM(cache_read),0) AS cre,
           COALESCE(SUM(cache_write),0) AS cw
    FROM llm_records
    WHERE session_id ~ '^audit-s[0-9]+-'
    GROUP BY 1
)
SELECT ps.scan_id, sc.project_id,
       COALESCE(NULLIF(ap.name,''), '项目 #' || sc.project_id),
       to_char(sc.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI'),
       ps.calls, ps.inp, ps.outp, ps.cre, ps.cw
FROM per_scan ps
JOIN audit_scans sc ON sc.id = ps.scan_id
LEFT JOIN audit_projects ap ON ap.id = sc.project_id
ORDER BY ps.inp + ps.outp DESC, ps.scan_id DESC
LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditScanTokenStat{}
	for rows.Next() {
		var a AuditScanTokenStat
		if err := rows.Scan(&a.ScanID, &a.ProjectID, &a.Name, &a.CreatedAt, &a.Calls,
			&a.InputTokens, &a.OutputTokens, &a.CacheReadTokens, &a.CacheWriteTokens); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
