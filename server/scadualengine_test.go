package server

import (
	"encoding/json"
	"testing"
)

func TestBuildCycloneDXSBOM(t *testing.T) {
	cands := []*scannerCandidate{
		{ComponentID: 1, Coord: "org.apache.logging.log4j:log4j-core", Version: "2.14.1", Eco: "maven", Purl: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", Group: "org.apache.logging.log4j"},
		{ComponentID: 2, Coord: "lodash", Version: "4.17.15", Eco: "npm", Purl: "pkg:npm/lodash@4.17.15"},
		{ComponentID: 3, Coord: "", Version: "1.0.0", Eco: "npm", Purl: ""}, // 无 purl 应跳过
	}
	bom, err := buildCycloneDXSBOM(cands)
	if err != nil {
		t.Fatal(err)
	}
	if bom.BOMFormat != "CycloneDX" || bom.SpecVersion != "1.5" {
		t.Fatalf("错误 bom 头: %+v", bom)
	}
	if len(bom.Components) != 2 {
		t.Fatalf("want 2 components, got %d: %+v", len(bom.Components), bom.Components)
	}
	if bom.Components[0].Group != "org.apache.logging.log4j" {
		t.Fatalf("maven group 丢失: %+v", bom.Components[0])
	}
	if _, err := json.Marshal(bom); err != nil {
		t.Fatalf("SBOM 不可序列化: %v", err)
	}
	// 全部无 purl 应报错
	if _, err := buildCycloneDXSBOM([]*scannerCandidate{{Coord: "x", Version: "1"}}); err == nil {
		t.Fatal("空 SBOM 应报错")
	}
}

func TestNormalizeScannerHits(t *testing.T) {
	raw := `{
		"results":[{
			"source":{"path":"sbom.json","type":"sbom"},
			"packages":[{
				"package":{"name":"lodash","version":"4.17.15","ecosystem":"npm"},
				"vulnerabilities":[{
					"id":"GHSA-p6mc-m468-83gw",
					"aliases":["CVE-2021-23337"],
					"summary":"lodash prototype pollution",
					"modified":"2024-01-01T00:00:00Z",
					"database_specific":{"severity":"HIGH"},
					"affected":[{"ranges":[{"events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]
				}]
			}]
		}]
	}`
	var parsed scannerJSON
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		t.Fatal(err)
	}
	cands := []*scannerCandidate{{ComponentID: 42, Coord: "lodash", Version: "4.17.15", Eco: "npm", Purl: "pkg:npm/lodash@4.17.15"}}
	hits := normalizeScannerHits(parsed, cands)
	if len(hits) != 1 {
		t.Fatalf("want 1 hit, got %d", len(hits))
	}
	h := hits[0]
	if h.ComponentID != 42 || h.VulnID != "GHSA-p6mc-m468-83gw" {
		t.Fatalf("映射错误: %+v", h)
	}
	if h.CVEID != "CVE-2021-23337" || h.Severity != "HIGH" {
		t.Fatalf("字段错误: %+v", h)
	}
	if len(h.FixedVersions) != 1 || h.FixedVersions[0] != "4.17.21" {
		t.Fatalf("修复版本错误: %+v", h.FixedVersions)
	}
}

func TestMapScannedPackage(t *testing.T) {
	cands := []*scannerCandidate{
		{ComponentID: 1, Coord: "lodash", Version: "4.17.15"},
		{ComponentID: 2, Coord: "lodash", Version: "4.17.20"},
	}
	// 同版本多个候选、name 精确匹配应命中 ID=1
	if got := mapScannedPackage(cands, "lodash", "4.17.15"); got == nil || got.ComponentID != 1 {
		t.Fatalf("name+version 匹配失败: %+v", got)
	}
	// scanner 未输出 name 且版本唯一时兜底匹配
	solo := []*scannerCandidate{{ComponentID: 9, Coord: "other-name", Version: "1.2.3"}}
	if got := mapScannedPackage(solo, "", "1.2.3"); got == nil || got.ComponentID != 9 {
		t.Fatalf("version 兜底匹配失败: %+v", got)
	}
	// name 非空但不匹配 → 拒绝（绝不靠版本猜测误配）
	if got := mapScannedPackage(solo, "different", "1.2.3"); got != nil {
		t.Fatalf("name 不匹配应拒绝，got %+v", got)
	}
	// 同版本多候选且 name 不匹配 → 拒绝
	if got := mapScannedPackage(cands, "unknown", "4.17.15"); got != nil {
		t.Fatalf("应拒绝歧义匹配，got %+v", got)
	}
}

func TestMergeEngineRows(t *testing.T) {
	trusted := func(id int64) bool { return id == 1 } // 仅组件 1 可信
	api := []*mergedVuln{
		{ComponentID: 1, VulnID: "CVE-A", CVEID: "CVE-A", Source: "osv", Severity: "HIGH"},
	}
	scanner := []*scannerHit{
		{ComponentID: 1, VulnID: "CVE-A", CVEID: "CVE-A", Severity: "HIGH", FixedVersions: []string{"1.2.3"}}, // 双命中
		{ComponentID: 2, VulnID: "CVE-B", CVEID: "CVE-B", Severity: "CRITICAL"},                               // 仅 scanner
	}
	rows, scannerOnly := mergeEngineRows(api, scanner, trusted)
	if len(rows) != 2 {
		t.Fatalf("want 2 merged rows, got %d: %+v", len(rows), rows)
	}
	var a, b *mergedVuln
	for _, r := range rows {
		if r.VulnID == "CVE-A" {
			a = r
		}
		if r.VulnID == "CVE-B" {
			b = r
		}
	}
	if a == nil || a.Source != "osv+osv-scanner" {
		t.Fatalf("双命中 source 错误: %+v", a)
	}
	if len(a.FixedVersions) != 1 || a.FixedVersions[0] != "1.2.3" {
		t.Fatalf("双命中修复版本并集错误: %+v", a.FixedVersions)
	}
	if b == nil || b.Source != "osv-scanner" {
		t.Fatalf("仅 scanner 命中 source 错误: %+v", b)
	}
	if !scannerOnly[2] {
		t.Fatal("不可信组件的仅 scanner 命中应标 review 降级")
	}
	if scannerOnly[1] {
		t.Fatal("可信组件的仅 scanner 命中不应强制 review")
	}
}

func TestFindOSVScannerBin(t *testing.T) {
	// 显式路径优先；不存在时返回空（降级）
	t.Setenv("ARTEX_OSV_SCANNER_BIN", "/nonexistent/osv-scanner")
	if got := findOSVScannerBin(); got != "" {
		t.Fatalf("不存在的显式路径应返回空，got %q", got)
	}
	t.Setenv("ARTEX_OSV_SCANNER_BIN", "")
}
