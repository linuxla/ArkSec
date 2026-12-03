package server

// =====================================================================
// 双引擎结果合并（OSV API + osv-scanner）
//
// 两路命中按 (component_id, vuln_id) 并集去重：
//   - 双引擎都命中：source 记 osv+osv-scanner（交叉验证，最高置信）；
//   - 仅 OSV API 命中：source 记 osv；
//   - 仅 osv-scanner 命中：source 记 osv-scanner，且组件 cve_state 不静默
//     升级为 matched——按「引擎分歧」诚实降为 review，交人工复核。
//
// 合并只影响 sca_vulns 明细行与 cve_state，不改 trusted 判定本身。
// =====================================================================

import "github.com/Autumn-27/artex/db"

// mergedVuln 是合并后的中间行，字段与落库行同构（来源独立记录）。
type mergedVuln struct {
	ComponentID   int64
	VulnID        string
	CVEID         string
	Aliases       []string
	Severity      string
	Summary       string
	FixedVersions []string
	Source        string
	DataDate      string
}

// mergeEngineRows 合并两引擎结果。
// apiRows 为本系统 versionInRange 判定后的明细（source=osv）；
// scannerHits 为 osv-scanner 命中（已用其自身范围判定）。
// 返回去重后的明细行，以及「仅 scanner 命中」的组件集合（用于 review 降级）。
func mergeEngineRows(apiRows []*mergedVuln, scannerHits []*scannerHit, trusted func(componentID int64) bool) ([]*mergedVuln, map[int64]bool) {
	type key struct {
		comp int64
		vuln string
	}
	byKey := map[key]*mergedVuln{}
	order := make([]key, 0, len(apiRows)+len(scannerHits))

	// 引擎 A 优先写入（保留 range 判定的 aliases/severity/摘要）。
	for _, r := range apiRows {
		if r == nil || r.VulnID == "" {
			continue
		}
		k := key{r.ComponentID, r.VulnID}
		if _, exists := byKey[k]; exists {
			continue
		}
		copyRow := *r
		if copyRow.Source == "" {
			copyRow.Source = "osv"
		}
		byKey[k] = &copyRow
		order = append(order, k)
	}

	scannerOnlyComp := map[int64]bool{}
	for _, h := range scannerHits {
		if h == nil || h.VulnID == "" {
			continue
		}
		k := key{h.ComponentID, h.VulnID}
		if existing, ok := byKey[k]; ok {
			// 双命中：交叉验证，标注双来源；修复版本取并集。
			existing.Source = "osv+osv-scanner"
			existing.FixedVersions = unionStrings(existing.FixedVersions, h.FixedVersions)
			if existing.CVEID == "" {
				existing.CVEID = h.CVEID
			}
			if len(existing.Aliases) == 0 && len(h.Aliases) > 0 {
				existing.Aliases = h.Aliases
			}
			if existing.Severity == "" {
				existing.Severity = h.Severity
			}
			if existing.DataDate < h.DataDate {
				existing.DataDate = h.DataDate
			}
			continue
		}
		// 仅 scanner 命中：落明细，来源标注；组件状态在调用方按分歧降级 review。
		row := &mergedVuln{
			ComponentID:   h.ComponentID,
			VulnID:        h.VulnID,
			CVEID:         h.CVEID,
			Aliases:       h.Aliases,
			Severity:      h.Severity,
			Summary:       h.Summary,
			FixedVersions: h.FixedVersions,
			Source:        "osv-scanner",
			DataDate:      h.DataDate,
		}
		byKey[k] = row
		order = append(order, k)
		if trusted == nil || !trusted(h.ComponentID) {
			scannerOnlyComp[h.ComponentID] = true
		}
	}

	out := make([]*mergedVuln, 0, len(order))
	for _, k := range order {
		out = append(out, byKey[k])
	}
	return out, scannerOnlyComp
}

// unionStrings 字符串切片并集（保序去重）。
func unionStrings(a, b []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(a)+len(b))
	for _, s := range append(append([]string{}, a...), b...) {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// mergedToAuditRows 转换为审计域落库行。
func mergedToAuditRows(projectID int64, rows []*mergedVuln) []*db.SCAVuln {
	out := make([]*db.SCAVuln, 0, len(rows))
	for _, r := range rows {
		aliases := r.Aliases
		if aliases == nil {
			aliases = []string{}
		}
		out = append(out, &db.SCAVuln{
			ProjectID:     projectID,
			ComponentID:   r.ComponentID,
			VulnID:        r.VulnID,
			CVEID:         r.CVEID,
			Aliases:       aliases,
			Severity:      r.Severity,
			Summary:       r.Summary,
			FixedVersions: r.FixedVersions,
			Source:        r.Source,
			DataDate:      r.DataDate,
		})
	}
	return out
}

// mergedToTaskRows 转换为渗透域落库行。
func mergedToTaskRows(taskID int64, rows []*mergedVuln) []*db.TaskSCAVuln {
	out := make([]*db.TaskSCAVuln, 0, len(rows))
	for _, r := range rows {
		aliases := r.Aliases
		if aliases == nil {
			aliases = []string{}
		}
		out = append(out, &db.TaskSCAVuln{
			TaskID:        taskID,
			DependencyID:  r.ComponentID,
			VulnID:        r.VulnID,
			CVEID:         r.CVEID,
			Aliases:       aliases,
			Severity:      r.Severity,
			Summary:       r.Summary,
			FixedVersions: r.FixedVersions,
			Source:        r.Source,
			DataDate:      r.DataDate,
		})
	}
	return out
}
