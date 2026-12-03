package server

// =====================================================================
// 渗透域 SCA 匹配（task_dependencies → OSV，方案 Phase 1 第 6 项）
//
// 复用审计域同一套引擎件：scaosv 客户端、versionInRange、scaMode 三态开关。
// 差异点：
//   - trusted 口径：pom.properties / repository-path 坐标来源，或 pom 声明
//     （direct=true，由 import 路线的 declaredByPath 写入）→ matched；
//     文件名推断（filename）与空 gav_source → 命中后标 review；
//   - 命中明细落 task_sca_vulns（整体替换幂等），依赖行 cve_state 回写；
//   - 触发点：recordScannedJars（upload/rescan/import 三路共用）之后异步跑。
// =====================================================================

import (
	"context"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/javadeps"
	"github.com/Autumn-27/artex/report"
)

// scaSyncNote 同步状态兜底写（失败只记日志，不打断匹配；sca_sync_state 为
// 全局单行，渗透域与审计域共用同一数据日期口径）。
func (s *Server) scaSyncNote(mode, note string) {
	if st := s.auditStore(); st != nil {
		_ = st.UpsertSCASyncState("global", mode, note)
	}
}

// dependencyTrusted 与 componentTrusted 同语义：pom 声明（direct）与
// pom.properties / repository-path 可信；文件名推断与空来源降级 review。
// gav_source 为空的老数据按不可信处理（诚实降级），与审计域一致。
func dependencyTrusted(d *db.Dependency) bool {
	if d.Direct {
		return true
	}
	return d.GAVSource == string(javadeps.GAVSrcPom) ||
		d.GAVSource == string(javadeps.GAVSrcRepoPath)
}

// runTaskSCAMatch 对一个渗透任务执行完整 CVE 匹配。ctx 控制总预算。
func (s *Server) runTaskSCAMatch(ctx context.Context, store *db.DependencyStore, taskID int64) (*scaMatchResult, error) {
	started := time.Now()
	mode := scaMode()
	res := &scaMatchResult{Mode: mode}

	if mode == "off" || mode == "offline" {
		s.scaSyncNote(mode, "ARTEX_SCA_MODE="+mode+"，数据源未启用")
		return res, nil
	}

	deps, err := store.ListDependencies(taskID)
	if err != nil {
		return nil, err
	}

	// 1) 存量行 purl 回填（老数据/导入路线）+ 构造查询。
	var els []*taskEligible
	var queries []osvQuery
	backfill := func(d *db.Dependency) {
		if d.Purl != "" || d.Ecosystem != "maven" {
			return
		}
		p := javadeps.GAV{Group: d.GroupID, Artifact: d.Artifact, Version: d.Version,
			Classifier: d.Classifier}.PURL()
		if p == "" {
			return
		}
		if err := store.UpdateDependencyPurl(d.ID, p); err != nil {
			log.Printf("[sca-task] backfill purl dep=%d: %v", d.ID, err)
			return
		}
		d.Purl = p
	}
	for _, d := range deps {
		backfill(d)
		eco := strings.ToLower(d.Ecosystem)
		if d.Corrupt || d.IsSources || d.Purl == "" || !ecoKnown(eco) || d.Version == "" {
			continue
		}
		coord := ""
		switch eco {
		case "maven":
			coord = javadeps.GAV{Group: d.GroupID, Artifact: d.Artifact}.MavenCoordinate()
		case "npm", "go", "pypi":
			coord = d.Artifact
		}
		if coord == "" {
			continue
		}
		els = append(els, &taskEligible{d: d, coord: coord, eco: eco})
		q := osvQuery{Version: d.Version}
		q.Package.Name = coord
		q.Package.Ecosystem = osvEco(eco)
		queries = append(queries, q)
	}
	res.Checked = len(queries)
	if len(queries) == 0 {
		// 无可匹配依赖：清空旧命中（依赖集可能已变）。
		if err := store.ReplaceTaskSCAVulns(taskID, nil); err != nil {
			return nil, err
		}
		s.scaSyncNote(mode, "无可匹配依赖（purl 为空或全部损坏）")
		return res, nil
	}

	ctx, cancel := context.WithTimeout(ctx, osvMatchTotal)
	defer cancel()

	cli := newOSVClient()
	hits, err := cli.queryBatch(ctx, queries)
	if err != nil {
		s.scaSyncNote(mode, "querybatch 失败："+err.Error())
		return res, err
	}

	// 2) 汇总去重漏洞 id → 并发详情。
	idSet := map[string]bool{}
	for _, ids := range hits {
		for _, id := range ids {
			idSet[id] = true
		}
	}
	ids := make([]string, 0, len(idSet))
	for id := range idSet {
		ids = append(ids, id)
	}
	details, err := cli.getVulns(ctx, ids)
	if err != nil {
		s.scaSyncNote(mode, "详情拉取失败："+err.Error())
		return res, err
	}

	// 3) 逐依赖判定 → 组装明细行（引擎 A：OSV API 直连 + 本系统范围判定）。
	var apiMerged []*mergedVuln
	stateByDep := map[int64]string{}
	maxModified := ""
	for i, el := range els {
		hitIDs := hits[i]
		if len(hitIDs) == 0 {
			stateByDep[el.d.ID] = "none"
			continue
		}
		depRows := 0
		for _, id := range hitIDs {
			v := details[id]
			if v == nil {
				continue // 部分详情失败：跳过（Partial 语义）
			}
			fixed := ""
			matched := false
			for _, aff := range v.Affected {
				if !strings.EqualFold(aff.Package.Ecosystem, osvEco(el.eco)) ||
					aff.Package.Name != el.coord {
					continue
				}
				for _, r := range aff.Ranges {
					in, fx, ok := versionInRange(el.eco, el.d.Version, r)
					if !ok {
						stateByDep[el.d.ID] = "review"
						continue
					}
					if in {
						matched = true
						if fx != "" && fixed == "" {
							fixed = fx
						}
					}
				}
			}
			if !matched {
				continue
			}
			if stateByDep[el.d.ID] == "" {
				if dependencyTrusted(el.d) {
					stateByDep[el.d.ID] = "matched"
				} else {
					stateByDep[el.d.ID] = "review"
				}
			}
			fixedList := []string{}
			if fixed != "" {
				fixedList = append(fixedList, fixed)
			}
			aliases := v.Aliases
			if aliases == nil {
				aliases = []string{}
			}
			apiMerged = append(apiMerged, &mergedVuln{
				ComponentID:   el.d.ID,
				VulnID:        v.ID,
				CVEID:         v.firstCVE(),
				Aliases:       aliases,
				Severity:      v.DatabaseSpecific.Severity,
				Summary:       v.Summary,
				FixedVersions: fixedList,
				Source:        "osv",
				DataDate:      v.Modified,
			})
			if v.Modified > maxModified {
				maxModified = v.Modified
			}
			depRows++
		}
		if depRows == 0 && stateByDep[el.d.ID] == "" {
			stateByDep[el.d.ID] = "none"
		}
	}

	// 3b) 双引擎：osv-scanner 第二数据源，与引擎 A 并集合并（失败自动降级）。
	trustedByID := func(id int64) bool {
		for _, el := range els {
			if el.d.ID == id {
				return dependencyTrusted(el.d)
			}
		}
		return false
	}
	scannerCands := make([]*scannerCandidate, 0, len(els))
	for _, el := range els {
		scannerCands = append(scannerCands, &scannerCandidate{
			ComponentID: el.d.ID,
			Coord:       el.coord,
			Version:     el.d.Version,
			Eco:         el.eco,
			Purl:        el.d.Purl,
			Group:       el.d.GroupID,
		})
	}
	scannerHits := s.runScannerEngine(ctx, scannerCands)
	mergedRows, scannerOnly := mergeEngineRows(apiMerged, scannerHits, trustedByID)
	for cid := range scannerOnly {
		if stateByDep[cid] == "" || stateByDep[cid] == "none" {
			stateByDep[cid] = "review"
		}
	}
	var rows []*db.TaskSCAVuln = mergedToTaskRows(taskID, mergedRows)
	for _, r := range mergedRows {
		if r.DataDate > maxModified {
			maxModified = r.DataDate
		}
	}

	// 4) 落库：整体替换 + 依赖状态回写。
	if err := store.ReplaceTaskSCAVulns(taskID, rows); err != nil {
		return res, err
	}
	now := time.Now()
	for _, d := range deps {
		state := stateByDep[d.ID]
		if state == "" {
			continue // 本轮未参与匹配：保留原状态
		}
		_ = store.SetDependencyCVEState(d.ID, state, now)
	}

	// 5) 统计：命中条目数、涉及依赖数（≥1 条命中的去重依赖）、严重级别分布。
	compSet := map[int64]bool{}
	for _, r := range rows {
		compSet[r.DependencyID] = true
		switch r.Severity {
		case "CRITICAL":
			res.Critical++
		case "HIGH":
			res.High++
		}
	}
	res.VulnRows = len(rows)
	res.Matched = len(compSet)
	res.DataDate = maxModified
	res.MatchDuration = time.Since(started).Milliseconds()

	s.scaSyncNote(mode, "最近匹配完成 "+started.Format("2006-01-02 15:04:05"))
	return res, nil
}

// taskEligible 一个参与匹配的依赖行。
type taskEligible struct {
	d     *db.Dependency
	coord string
	eco   string
}

// runTaskSCAMatchAsync 异步执行（recordScannedJars 后与手动重匹配共用）。
func (s *Server) runTaskSCAMatchAsync(taskIDStr string, taskID int64) {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[sca-task] match panic task=%s: %v", taskIDStr, r)
			}
		}()
		store := s.m.PG().Dependencies()
		if store == nil {
			return
		}
		res, err := s.runTaskSCAMatch(context.Background(), store, taskID)
		if err != nil {
			log.Printf("[sca-task] match task=%s 失败: %v", taskIDStr, err)
			return
		}
		log.Printf("[sca-task] task=%s 匹配完成: mode=%s checked=%d 条目=%d critical=%d high=%d (%dms)",
			taskIDStr, res.Mode, res.Checked, res.VulnRows, res.Critical, res.High, res.MatchDuration)
	}()
}

// taskComponentVulnViews 渗透报告「组件漏洞」章节的数据源：
// task_sca_vulns × task_dependencies 拼视图。off/offline 或无数据返回 nil
// （报告自动省略章节，不造假）。
func (s *Server) taskComponentVulnViews(taskIDStr string) []report.ComponentVulnView {
	mode := scaMode()
	if mode == "off" || mode == "offline" {
		return nil
	}
	taskID, err := strconv.ParseInt(taskIDStr, 10, 64)
	if err != nil {
		return nil
	}
	store := s.m.PG().Dependencies()
	if store == nil {
		return nil
	}
	rows, err := store.ListTaskSCAVulns(taskID)
	if err != nil || len(rows) == 0 {
		return nil
	}
	out := make([]report.ComponentVulnView, 0, len(rows))
	for _, r := range rows {
		fixed := ""
		if len(r.FixedVersions) > 0 {
			fixed = r.FixedVersions[0]
		}
		out = append(out, report.ComponentVulnView{
			GAV:      r.GAV,
			VulnID:   r.VulnID,
			CVEID:    r.CVEID,
			Severity: r.Severity,
			Summary:  r.Summary,
			Fixed:    fixed,
			State:    r.CVEState,
		})
	}
	return out
}

// scaDataDate 全局数据快照日期（报告头部展示；off/offline 返回空串）。
func (s *Server) scaDataDate() string {
	mode := scaMode()
	if mode == "off" || mode == "offline" {
		return ""
	}
	if st := s.auditStore(); st != nil {
		if _, _, lastSync, err := st.GetSCASyncState("global"); err == nil && lastSync != nil {
			return lastSync.Format("2006-01-02 15:04:05")
		}
	}
	return ""
}

// ---- HTTP 接口 ---------------------------------------------------------------

// taskListDepVulns GET /api/tasks/{id}/deps/vulns
// 响应 {vulns, total, mode, data_date}；mode off/offline 时带诚实提示。
func (s *Server) taskListDepVulns(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		writeErr(w, 400, "bad task id")
		return
	}
	store := s.m.PG().Dependencies()
	vulns, err := store.ListTaskSCAVulns(taskID)
	if err != nil {
		writeInternalErr(w, "内部错误", err)
		return
	}
	mode := scaMode()
	resp := map[string]any{
		"vulns": vulns,
		"total": len(vulns),
		"mode":  mode,
	}
	if mode == "off" || mode == "offline" {
		resp["note"] = "SCA 数据源未启用（ARTEX_SCA_MODE=" + mode + "）"
	}
	writeJSON(w, 200, resp)
}

// taskRerunDepMatch POST /api/tasks/{id}/deps/match — 手动重匹配（异步幂等）。
func (s *Server) taskRerunDepMatch(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		writeErr(w, 400, "bad task id")
		return
	}
	s.runTaskSCAMatchAsync(t.ID, taskID)
	writeJSON(w, 200, map[string]any{"state": "started", "mode": scaMode()})
}
