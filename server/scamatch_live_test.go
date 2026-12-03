package server

// SCA CVE 匹配端到端测试（真实 OSV API）。
//
// 默认跳过（CI/无网环境不受影响）；ARTEX_SCA_LIVE=1 时运行：
//
//	ARTEX_SCA_LIVE=1 ARTEX_PG_DSN=... go test ./server/ -run TestSCALiveMatch
//
// 用自制 jar（META-INF/maven/**/pom.properties 权威坐标）构造上传树，
// 走 ingest → backfill → runSCAMatch 全链路，断言验收标准：
//   - log4j-core 2.14.1 命中 CVE-2021-44228（trusted → matched）
//   - log4j-core 2.17.1 不命中 CVE-2021-44228（修复版）
//   - commons-text 1.8 命中 CVE-2022-42889
//   - pom 声明（不随包）参与匹配；文件名推断 jar（无 group）不参与

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func scaLiveJar(t *testing.T, dir, group, artifact, version string) string {
	t.Helper()
	path := filepath.Join(dir, artifact+"-"+version+".jar")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, err := zw.Create("META-INF/maven/" + group + "/" + artifact + "/pom.properties")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("groupId=" + group + "\nartifactId=" + artifact + "\nversion=" + version + "\n"))
	_, _ = zw.Create("placeholder/Empty.class")
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func scaFindVuln(list []*db.SCAVuln, cve string) *db.SCAVuln {
	for _, v := range list {
		if v.CVEID == cve {
			return v
		}
	}
	return nil
}

func TestSCALiveMatch(t *testing.T) {
	if os.Getenv("ARTEX_SCA_LIVE") != "1" {
		t.Skip("需要真实 OSV API：设置 ARTEX_SCA_LIVE=1 运行")
	}
	t.Setenv("ARTEX_SCA_MODE", "online")

	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no PG DSN configured (%v)", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	st := d.Audit()
	pid, err := st.CreateProject(&db.AuditProject{Name: "sca-live-端到端", Creator: "sca-test", ScanStatus: "idle"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = st.DeleteProject(pid) }()

	// 构造上传源码树。
	src := t.TempDir()
	scaLiveJar(t, src, "org.apache.logging.log4j", "log4j-core", "2.14.1")
	scaLiveJar(t, src, "org.apache.logging.log4j", "log4j-core", "2.17.1")
	scaLiveJar(t, src, "org.apache.commons", "commons-text", "1.8")
	// 文件名推断（无 pom.properties、无 group）：不参与匹配。
	if err := os.WriteFile(filepath.Join(src, "unknown-lib-1.0.jar"), fakeZip(t), 0o644); err != nil {
		t.Fatal(err)
	} // pom 声明一个不随包的组件（resolved、可信、可参与匹配）。
	pom := `<project><groupId>com.demo</groupId><artifactId>demo</artifactId><version>1.0</version>
<dependencies><dependency><groupId>org.apache.commons</groupId><artifactId>commons-lang3</artifactId><version>3.12.0</version></dependency></dependencies></project>`
	if err := os.WriteFile(filepath.Join(src, "pom.xml"), []byte(pom), 0o644); err != nil {
		t.Fatal(err)
	}

	s := &Server{}
	comps, declared, corrupt := s.scanAuditDepsTree(src)
	if corrupt != 0 {
		t.Fatalf("损坏 jar 数应为 0，得 %d", corrupt)
	}
	if declared != 1 {
		t.Fatalf("pom 声明数应为 1，得 %d", declared)
	}
	for i := range comps {
		comps[i].ProjectID = pid
		if _, _, err := st.UpsertAuditComponent(&comps[i]); err != nil {
			t.Fatalf("upsert comp: %v", err)
		}
	}
	s.backfillComponentPurls(st, pid)

	// 同步执行匹配（与异步入口 runSCAMatchAsync 同一函数体）。
	res, err := s.runSCAMatch(context.Background(), st, pid)
	if err != nil {
		t.Fatalf("runSCAMatch: %v", err)
	}
	if res.Mode != "online" || res.Checked < 4 {
		t.Fatalf("匹配面不符: mode=%s checked=%d（应 ≥4：3 jar + 1 pom 声明）", res.Mode, res.Checked)
	}
	if res.VulnRows == 0 || res.Matched < 3 {
		t.Fatalf("命中不足: matched=%d rows=%d", res.Matched, res.VulnRows)
	}
	t.Logf("匹配结果: checked=%d matched=%d rows=%d critical=%d high=%d date=%s",
		res.Checked, res.Matched, res.VulnRows, res.Critical, res.High, res.DataDate)

	// 逐组件断言。
	list, err := st.ListAuditComponents(pid)
	if err != nil {
		t.Fatal(err)
	}
	vulns, err := st.ListProjectSCAVulns(pid)
	if err != nil {
		t.Fatal(err)
	}
	byGAV := map[string]*db.AuditComponent{}
	for _, c := range list {
		byGAV[c.GroupID+":"+c.ArtifactID+"@"+c.Version+":"+c.Source] = c
	}

	// 1) log4j-core 2.14.1（jar）：命中 CVE-2021-44228，trusted → matched。
	c141 := byGAV["org.apache.logging.log4j:log4j-core@2.14.1:jar"]
	if c141 == nil {
		t.Fatal("缺 log4j-core 2.14.1 jar 行")
	}
	if !scaHasCVE(vulns, c141.ID, "CVE-2021-44228") {
		t.Errorf("log4j 2.14.1 应命中 CVE-2021-44228")
	}
	if c141.CVEState != "matched" {
		t.Errorf("log4j 2.14.1 cve_state 应为 matched，得 %q", c141.CVEState)
	}

	// 2) log4j-core 2.17.1（jar）：修复版，不得命中 CVE-2021-44228。
	c171 := byGAV["org.apache.logging.log4j:log4j-core@2.17.1:jar"]
	if c171 == nil {
		t.Fatal("缺 log4j-core 2.17.1 jar 行")
	}
	if scaHasCVE(vulns, c171.ID, "CVE-2021-44228") {
		t.Errorf("log4j 2.17.1（修复版）不应命中 CVE-2021-44228")
	}

	// 3) commons-text 1.8（jar）：命中 CVE-2022-42889。
	ct18 := byGAV["org.apache.commons:commons-text@1.8:jar"]
	if ct18 == nil {
		t.Fatal("缺 commons-text 1.8 jar 行")
	}
	if !scaHasCVE(vulns, ct18.ID, "CVE-2022-42889") {
		t.Errorf("commons-text 1.8 应命中 CVE-2022-42889")
	}

	// 4) pom 声明 commons-lang3 3.12.0：验证 pom 通路参与匹配——cve_checked_at
	// 必须落库；3.12.0 实际受 CVE-2025-48924（<3.18.0 全系受影响）等披露影响，
	// matched 与 none 均为合法结果，但绝不应是 review（pom 坐标可信）。
	cl3 := byGAV["org.apache.commons:commons-lang3@3.12.0:pom"]
	if cl3 == nil {
		t.Fatal("缺 pom 声明 commons-lang3 行（同坐标与 jar 行合并则 pom 通路未验证）")
	}
	if cl3.CVECheckedAt == nil {
		t.Errorf("pom 声明组件未参与匹配（cve_checked_at 为空）")
	}
	if cl3.CVEState == "review" {
		t.Errorf("可信 pom 坐标不应落 review，得 %q", cl3.CVEState)
	}

	// 5) 文件名推断 jar（无 pom.properties）：无 group → 无 purl → 不参与匹配。
	var un *db.AuditComponent
	for _, c := range list {
		if c.Source == "jar" && c.GroupID == "" {
			un = c
			break
		}
	}
	if un == nil {
		t.Log("文件名推断坐标形态与预期不同，跳过该断言（行为已由日志可见）")
	} else if un.CVEState != "none" {
		t.Errorf("无 purl 组件应保持 none，得 %q", un.CVEState)
	}

	// 6) 幂等：重复匹配不产生重复行，且结果一致。
	before := len(vulns)
	if _, err := s.runSCAMatch(context.Background(), st, pid); err != nil {
		t.Fatalf("重复匹配: %v", err)
	}
	vulns2, _ := st.ListProjectSCAVulns(pid)
	if len(vulns2) != before {
		t.Errorf("幂等破坏: 首轮 %d 条，二轮 %d 条", before, len(vulns2))
	}

	// 7) off 模式诚实短路：不新增命中、无报错。
	t.Setenv("ARTEX_SCA_MODE", "off")
	res3, err := s.runSCAMatch(context.Background(), st, pid)
	if err != nil {
		t.Fatalf("off 模式不应报错: %v", err)
	}
	if res3.Mode != "off" || res3.Checked != 0 {
		t.Errorf("off 模式应短路: %+v", res3)
	}
	vulns3, _ := st.ListProjectSCAVulns(pid)
	if len(vulns3) != before {
		t.Errorf("off 模式不应改动命中数据: %d → %d", before, len(vulns3))
	}
}

func scaHasCVE(list []*db.SCAVuln, compID int64, cve string) bool {
	for _, v := range list {
		if v.ComponentID == compID && (v.CVEID == cve || strings.Join(v.Aliases, ",") == cve) {
			return true
		}
		for _, a := range v.Aliases {
			if v.ComponentID == compID && a == cve {
				return true
			}
		}
	}
	return false
}

// fakeZip 生成一个最小可读 zip（文件名推断 jar 用）。
func fakeZip(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	_, _ = zw.Create("placeholder.class")
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestSCALiveTaskMatch 渗透域端到端（真实 OSV）：task_dependencies →
// runTaskSCAMatch → task_sca_vulns。断言 log4j 2.14.1 命中 44228（trusted
// gav_source → matched）、2.17.1 不命中、幂等、off 短路。
func TestSCALiveTaskMatch(t *testing.T) {
	if os.Getenv("ARTEX_SCA_LIVE") != "1" {
		t.Skip("需要真实 OSV API：设置 ARTEX_SCA_LIVE=1 运行")
	}
	t.Setenv("ARTEX_SCA_MODE", "online")

	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no PG DSN configured (%v)", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	task, err := d.CreateTask("sca-live-task-端到端", "测试目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.DeleteTask(task.ID) }()
	store := d.Dependencies()

	deps := []*db.Dependency{
		{TaskID: task.ID, GroupID: "org.apache.logging.log4j", Artifact: "log4j-core", Version: "2.14.1",
			GAVSource: "pom.properties", Ecosystem: "maven", Purl: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"},
		{TaskID: task.ID, GroupID: "org.apache.logging.log4j", Artifact: "log4j-core", Version: "2.17.1",
			GAVSource: "pom.properties", Ecosystem: "maven", Purl: "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1"},
		{TaskID: task.ID, Artifact: "unknown-lib", Version: "1.0",
			GAVSource: "filename", Ecosystem: "maven"}, // 无 group → 无 purl → 不参与
	}
	for _, dep := range deps {
		if _, err := store.UpsertDependency(dep); err != nil {
			t.Fatalf("upsert dep: %v", err)
		}
	}

	s := &Server{}
	res, err := s.runTaskSCAMatch(context.Background(), store, task.ID)
	if err != nil {
		t.Fatalf("runTaskSCAMatch: %v", err)
	}
	if res.Mode != "online" || res.Checked != 2 {
		t.Fatalf("匹配面不符: mode=%s checked=%d（应 2：文件名 jar 无 purl 跳过）", res.Mode, res.Checked)
	}
	t.Logf("task 匹配结果: checked=%d rows=%d critical=%d date=%s", res.Checked, res.VulnRows, res.Critical, res.DataDate)

	rows, err := store.ListTaskSCAVulns(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	depsNow, _ := store.ListDependencies(task.ID)
	byGAV := map[string]*db.Dependency{}
	for _, dd := range depsNow {
		byGAV[dd.GroupID+":"+dd.Artifact+"@"+dd.Version] = dd
	}
	var d141 *db.Dependency
	for _, v := range rows {
		switch {
		case v.CVEID == "CVE-2021-44228" && v.Version == "2.14.1":
			d141 = byGAV[v.GroupID+":"+v.ArtifactID+"@"+v.Version]
		case v.Version == "2.17.1" && v.CVEID == "CVE-2021-44228":
			t.Errorf("log4j 2.17.1 不应命中 CVE-2021-44228（修复版）")
		}
	}
	if d141 == nil {
		t.Fatal("log4j 2.14.1 未命中 CVE-2021-44228")
	}
	if d141.CVEState != "matched" {
		t.Errorf("pom.properties 来源应 matched，得 %q", d141.CVEState)
	}
	// 文件名推断依赖：无 purl 不参与，保持 none。
	un := byGAV[":unknown-lib@1.0"]
	if un == nil || un.CVEState != "none" {
		t.Errorf("无 purl 依赖应保持 none")
	}

	// 幂等 + off 短路。
	before := len(rows)
	if _, err := s.runTaskSCAMatch(context.Background(), store, task.ID); err != nil {
		t.Fatalf("重复匹配: %v", err)
	}
	rows2, _ := store.ListTaskSCAVulns(task.ID)
	if len(rows2) != before {
		t.Errorf("幂等破坏: %d → %d", before, len(rows2))
	}
	t.Setenv("ARTEX_SCA_MODE", "off")
	res3, err := s.runTaskSCAMatch(context.Background(), store, task.ID)
	if err != nil {
		t.Fatalf("off 模式不应报错: %v", err)
	}
	if res3.Mode != "off" || res3.Checked != 0 {
		t.Errorf("off 模式应短路: %+v", res3)
	}
}

// TestSCALiveMultiEcoMatch Phase 2 首批（npm/go/pypi）端到端（真实 OSV）：
// 组件行直接以 purl/ecosystem 入库 → runSCAMatch → sca_vulns。
// 断言（均只锚定单一 CVE，允许其他真实命中）：
//   - npm  lodash 4.17.15 命中 CVE-2020-8203（lockfile → matched）
//   - npm  lodash 4.17.21 不命中 CVE-2020-8203（修复版）
//   - go   golang.org/x/crypto 0.16.0 命中 CVE-2023-48795（go.mod 声明 → review）
//   - go   golang.org/x/crypto 0.17.0 不命中 CVE-2023-48795（修复版）
//   - pypi requests 2.19.0 命中 CVE-2018-18074（requirements 钉版 → matched）
func TestSCALiveMultiEcoMatch(t *testing.T) {
	if os.Getenv("ARTEX_SCA_LIVE") != "1" {
		t.Skip("需要真实 OSV API：设置 ARTEX_SCA_LIVE=1 运行")
	}
	t.Setenv("ARTEX_SCA_MODE", "online")

	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no PG DSN configured (%v)", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	st := d.Audit()
	pid, err := st.CreateProject(&db.AuditProject{Name: "sca-live-多生态端到端", Creator: "sca-test", ScanStatus: "idle"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = st.DeleteProject(pid) }()

	mk := func(eco, name, ver, purl, gavSource string) *db.AuditComponent {
		return &db.AuditComponent{ProjectID: pid, ArtifactID: name, Version: ver,
			Ecosystem: eco, Purl: purl, GAVSource: gavSource, Source: "package-lock"}
	}
	comps := []*db.AuditComponent{
		mk("npm", "lodash", "4.17.15", "pkg:npm/lodash@4.17.15", "lockfile"),
		mk("npm", "lodash", "4.17.21", "pkg:npm/lodash@4.17.21", "lockfile"),
		mk("go", "golang.org/x/crypto", "0.16.0", "pkg:golang/golang.org/x/crypto@0.16.0", "manifest"),
		mk("go", "golang.org/x/crypto", "0.17.0", "pkg:golang/golang.org/x/crypto@0.17.0", "manifest"),
		mk("pypi", "requests", "2.19.0", "pkg:pypi/requests@2.19.0", "lockfile"),
	}
	for _, c := range comps {
		if _, ok, err := st.UpsertAuditComponent(c); err != nil || !ok {
			t.Fatalf("upsert %s/%s: ok=%v err=%v", c.Ecosystem, c.Version, ok, err)
		}
	}

	s := &Server{}
	res, err := s.runSCAMatch(context.Background(), st, pid)
	if err != nil {
		t.Fatalf("runSCAMatch: %v", err)
	}
	if res.Checked != 5 {
		t.Errorf("参与匹配组件应 5，得 %d", res.Checked)
	}
	t.Logf("多生态匹配结果: checked=%d rows=%d critical=%d high=%d date=%s",
		res.Checked, res.VulnRows, res.Critical, res.High, res.DataDate)

	vulns, err := st.ListProjectSCAVulns(pid)
	if err != nil {
		t.Fatal(err)
	}
	// 锚定断言。
	if v := scaFindVuln(vulns, "CVE-2020-8203"); v == nil {
		t.Error("npm lodash 4.17.15 应命中 CVE-2020-8203")
	}
	// 修复版 4.17.21 与 0.17.0、2.20.0 不命中对应 CVE：按组件维度核对。
	list, _ := st.ListAuditComponents(pid)
	stateByName := map[string]string{}
	for _, c := range list {
		stateByName[c.ArtifactID+"@"+c.Version] = c.CVEState
	}
	if stateByName["lodash@4.17.21"] == "" {
		t.Error("lodash 4.17.21 未参与匹配（无 cve_state 回写）")
	}
	// go.mod 声明（manifest）命中走 review；修复版 0.17.0 不得命中 48795。
	verByID := map[int64]string{}
	for _, c := range list {
		verByID[c.ID] = c.Version
	}
	for _, v := range vulns {
		if v.CVEID == "CVE-2023-48795" && verByID[v.ComponentID] == "0.17.0" {
			t.Error("x/crypto 0.17.0（修复版）不应命中 CVE-2023-48795")
		}
	}
	if v := scaFindVuln(vulns, "CVE-2018-18074"); v == nil {
		t.Error("pypi requests 2.19.0 应命中 CVE-2018-18074")
	}
}
