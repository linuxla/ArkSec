package db

// SCA CVE 映射存储层集成测试（OSV 数据源，见 docs/SCA能力建设实施方案.md）。
// 覆盖：schema 迁移列存在性、组件 upsert 新列回读、purl 回填更新、
// sca_vulns 整体替换幂等、聚合统计、cve_state 回写、同步状态读写。
// 需要 PG（testDSN），无库自动跳过。

import (
	"testing"
	"time"
)

func scaTestProject(t *testing.T, st *AuditStore, name string) int64 {
	t.Helper()
	id, err := st.CreateProject(&AuditProject{Name: name, Creator: "sca-test", ScanStatus: "idle"})
	if err != nil {
		t.Fatalf("create project: %v", err)
	}
	return id
}

func TestSCAComponentMigrationColumns(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	st := d.Audit()
	pid := scaTestProject(t, st, "sca-迁移列测试")
	defer func() { _, _ = st.DeleteProject(pid) }()

	c := &AuditComponent{
		ProjectID:  pid,
		GroupID:    "org.apache.logging.log4j",
		ArtifactID: "log4j-core",
		Version:    "2.14.1",
		Source:     "jar",
		Ecosystem:  "maven",
		Purl:       "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
		GAVSource:  "pom.properties",
	}
	id, ok, err := st.UpsertAuditComponent(c)
	if err != nil || !ok || id <= 0 {
		t.Fatalf("upsert: id=%d ok=%v err=%v", id, ok, err)
	}
	// 幂等：同坐标再插为重复。
	if _, ok2, _ := st.UpsertAuditComponent(c); ok2 {
		t.Fatal("重复插入应返回 ok=false")
	}

	got, err := st.GetAuditComponent(id)
	if err != nil || got == nil {
		t.Fatalf("get: %v", err)
	}
	if got.Ecosystem != "maven" || got.Purl != c.Purl || got.GAVSource != "pom.properties" {
		t.Fatalf("新列回读不符: eco=%q purl=%q gavsrc=%q", got.Ecosystem, got.Purl, got.GAVSource)
	}
	if got.CVEState != "none" {
		t.Fatalf("cve_state 默认应为 none，得 %q", got.CVEState)
	}

	// purl 回填更新。
	if err := st.UpdateComponentPurl(id, "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1-updated"); err != nil {
		t.Fatalf("update purl: %v", err)
	}
	if g, _ := st.GetAuditComponent(id); g == nil || g.Purl != "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1-updated" {
		t.Fatal("purl 回填未生效")
	}
}

func TestSCAVulnReplaceAndStats(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	st := d.Audit()
	pid := scaTestProject(t, st, "sca-漏洞替换测试")
	defer func() { _, _ = st.DeleteProject(pid) }()

	c1, _, err := st.UpsertAuditComponent(&AuditComponent{
		ProjectID: pid, GroupID: "g1", ArtifactID: "a1", Version: "1.0", Source: "pom", Ecosystem: "maven",
	})
	if err != nil {
		t.Fatal(err)
	}
	c2, _, err := st.UpsertAuditComponent(&AuditComponent{
		ProjectID: pid, GroupID: "g2", ArtifactID: "a2", Version: "2.0", Source: "jar", Ecosystem: "maven",
	})
	if err != nil {
		t.Fatal(err)
	}

	mk := func(comp int64, vid, cve, sev string) *SCAVuln {
		return &SCAVuln{
			ProjectID: pid, ComponentID: comp, VulnID: vid, CVEID: cve,
			Aliases: []string{cve, "GHSA-x"}, Severity: sev,
			Summary: "test", FixedVersions: []string{"9.9.9"}, Source: "osv", DataDate: "2026-01-01T00:00:00Z",
		}
	}
	// 第一轮：2 条命中。
	if err := st.ReplaceProjectSCAVulns(pid, []*SCAVuln{mk(c1, "GHSA-1", "CVE-2021-44228", "CRITICAL"), mk(c2, "GHSA-2", "CVE-2022-42889", "HIGH")}); err != nil {
		t.Fatalf("replace1: %v", err)
	}
	list, err := st.ListProjectSCAVulns(pid)
	if err != nil || len(list) != 2 {
		t.Fatalf("list: n=%d err=%v", len(list), err)
	}
	if list[0].Severity != "CRITICAL" || list[0].CVEID != "CVE-2021-44228" {
		t.Fatalf("排序/字段不符: %+v", list[0])
	}
	sum, err := st.SummarizeProjectSCAVulns(pid)
	if err != nil || sum.VulnComponents != 2 || sum.VulnRows != 2 || sum.BySeverity["CRITICAL"] != 1 || sum.BySeverity["HIGH"] != 1 {
		t.Fatalf("summarize: %+v err=%v", sum, err)
	}
	counts, err := st.SCAVulnCountByComponent(pid)
	if err != nil || counts[c1] != 1 || counts[c2] != 1 {
		t.Fatalf("counts: %v err=%v", counts, err)
	}

	// 第二轮（幂等性核心）：整体替换为 1 条，旧条目必须消失且无重复行。
	if err := st.ReplaceProjectSCAVulns(pid, []*SCAVuln{mk(c1, "GHSA-1", "CVE-2021-44228", "CRITICAL")}); err != nil {
		t.Fatalf("replace2: %v", err)
	}
	if err := st.ReplaceProjectSCAVulns(pid, []*SCAVuln{mk(c1, "GHSA-1", "CVE-2021-44228", "CRITICAL")}); err != nil {
		t.Fatalf("replace3（重复执行）: %v", err)
	}
	list2, err := st.ListProjectSCAVulns(pid)
	if err != nil || len(list2) != 1 || list2[0].ComponentID != c1 {
		t.Fatalf("替换后应为仅 c1 一条: n=%d err=%v", len(list2), err)
	}

	// cve_state 回写与同步状态。
	now := time.Now()
	if err := st.SetComponentCVEState(c1, "matched", now); err != nil {
		t.Fatalf("set state: %v", err)
	}
	if g, _ := st.GetAuditComponent(c1); g == nil || g.CVEState != "matched" {
		t.Fatal("cve_state 未落库")
	}
	if err := st.UpsertSCASyncState("global", "online", "测试"); err != nil {
		t.Fatalf("upsert sync: %v", err)
	}
	if err := st.UpsertSCASyncState("global", "offline", "测试2"); err != nil {
		t.Fatalf("upsert sync2: %v", err)
	}
	mode, note, lastSync, err := st.GetSCASyncState("global")
	if err != nil || mode != "offline" || note != "测试2" || lastSync == nil {
		t.Fatalf("sync state: mode=%q note=%q last=%v err=%v", mode, note, lastSync, err)
	}

	// 组件删除级联清理 sca_vulns（FK ON DELETE CASCADE）。
	if _, err := d.Exec(`DELETE FROM audit_components WHERE id=$1`, c2); err != nil {
		t.Fatal(err)
	}
	if list3, _ := st.ListProjectSCAVulns(pid); len(list3) != 1 {
		t.Fatalf("级联删除后应剩 1 条，得 %d", len(list3))
	}
}

// TestSCATaskDomain 渗透域 SCA（task_dependencies 增列 + task_sca_vulns）：
// 迁移列回读、purl 回填、整体替换幂等、cve_state 回写、级联删除。
func TestSCATaskDomain(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	st := d.Dependencies()
	task, err := d.CreateTask("sca-task-域测试", "测试目标", nil, 0, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	defer func() { _ = d.DeleteTask(task.ID) }()

	dep := &Dependency{
		TaskID:    task.ID,
		GroupID:   "org.apache.logging.log4j",
		Artifact:  "log4j-core",
		Version:   "2.14.1",
		GAVSource: "pom.properties",
		Ecosystem: "maven",
		Purl:      "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
	}
	if _, err := st.UpsertDependency(dep); err != nil {
		t.Fatalf("upsert dep: %v", err)
	}
	rows, err := st.ListDependencies(task.ID)
	if err != nil || len(rows) != 1 {
		t.Fatalf("list deps: n=%d err=%v", len(rows), err)
	}
	if rows[0].CVEState != "none" || rows[0].Purl != dep.Purl || rows[0].Ecosystem != "maven" {
		t.Fatalf("新列回读不符: state=%q purl=%q eco=%q", rows[0].CVEState, rows[0].Purl, rows[0].Ecosystem)
	}

	// 命中明细：整体替换幂等。
	v1 := &TaskSCAVuln{TaskID: task.ID, DependencyID: rows[0].ID, VulnID: "GHSA-jfh8-c2jp-5v3q",
		CVEID: "CVE-2021-44228", Aliases: []string{"CVE-2021-44228"}, Severity: "CRITICAL",
		Summary: "log4j JNDI RCE", FixedVersions: []string{"2.15.0"}, Source: "osv", DataDate: "2026-01-01"}
	v2 := &TaskSCAVuln{TaskID: task.ID, DependencyID: rows[0].ID, VulnID: "GHSA-xxxx-yyyy-zzzz",
		CVEID: "CVE-2020-9488", Aliases: []string{"CVE-2020-9488"}, Severity: "LOW",
		Summary: "SMTP host 混淆", FixedVersions: []string{"2.13.2"}, Source: "osv", DataDate: "2026-01-01"}
	if err := st.ReplaceTaskSCAVulns(task.ID, []*TaskSCAVuln{v1, v2}); err != nil {
		t.Fatalf("replace: %v", err)
	}
	if err := st.ReplaceTaskSCAVulns(task.ID, []*TaskSCAVuln{v1}); err != nil {
		t.Fatalf("replace2: %v", err)
	}
	got, err := st.ListTaskSCAVulns(task.ID)
	if err != nil || len(got) != 1 {
		t.Fatalf("整体替换后应 1 条，得 %d err=%v", len(got), err)
	}
	if got[0].GAV != "org.apache.logging.log4j:log4j-core:2.14.1" || got[0].CVEState != "none" {
		t.Fatalf("join 坐标/状态不符: gav=%q state=%q", got[0].GAV, got[0].CVEState)
	}

	// 计数与状态回写。
	counts, err := st.TaskSCAVulnCountByDependency(task.ID)
	if err != nil || counts[rows[0].ID] != 1 {
		t.Fatalf("counts: %v %+v", err, counts)
	}
	now := time.Now()
	if err := st.SetDependencyCVEState(rows[0].ID, "matched", now); err != nil {
		t.Fatalf("set state: %v", err)
	}
	rows2, _ := st.ListDependencies(task.ID)
	if rows2[0].CVEState != "matched" || rows2[0].CVECheckedAt == nil {
		t.Fatalf("状态回写不符: state=%q at=%v", rows2[0].CVEState, rows2[0].CVECheckedAt)
	}

	// 依赖删除级联清理 task_sca_vulns。
	if _, err := d.Exec(`DELETE FROM task_dependencies WHERE id=$1`, rows[0].ID); err != nil {
		t.Fatal(err)
	}
	if list2, _ := st.ListTaskSCAVulns(task.ID); len(list2) != 0 {
		t.Fatalf("级联删除后应 0 条，得 %d", len(list2))
	}
}
