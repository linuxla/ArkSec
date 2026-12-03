package server

// =====================================================================
// osv-scanner 第二数据源（双引擎 CVE 匹配）
//
// 与 scaosv.go 的 OSV API 直连组成「双引擎」：
//   引擎 A（osv）：组件坐标 → api.osv.dev querybatch → 详情 → 本系统 versionInRange 判定；
//   引擎 B（osv-scanner）：组件清单 → CycloneDX SBOM → osv-scanner 二进制 → JSON 命中。
//
// 两者结果按 (组件, vuln_id) 并集去重：双命中=交叉验证（source=osv+osv-scanner），
// 单命中保留来源；引擎分歧（仅 scanner 命中）不静默升级为 matched，标 review 诚实降级。
//
// 设计红线：
//   - osv-scanner 二进制缺失/调用失败/超时 → 静默降级为仅引擎 A，绝不阻塞匹配主链；
//   - 二进制不由本仓库提交，由部署脚本（install.sh/build.sh）经 Go 模块代理安装到 bin/；
//   - 仅匹配阶段出网，ARTEX_SCA_MODE=off/offline 时本模块完全不调用。
// =====================================================================

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	// scannerTimeout 单次 osv-scanner 调用预算（含 OSV 查询）。超时降级为引擎 A 单独结果。
	scannerTimeout = 3 * time.Minute
)

// scannerCandidate 是参与匹配的组件在 osv-scanner 视角下的最小描述。
// key 用于把 osv-scanner 输出的 package 映射回组件；coord 与 runSCAMatch 一致。
type scannerCandidate struct {
	ComponentID int64
	Coord       string // maven: group:artifact；其他生态: 包名 / module path
	Version     string
	Eco         string // 库内小写生态名
	Purl        string
	Group       string // maven group（帮助 osv-scanner 还原坐标）
}

// scannerHit 是 osv-scanner JSON 输出中一条命中，已归一到本系统字段。
type scannerHit struct {
	ComponentID   int64
	VulnID        string
	CVEID         string
	Aliases       []string
	Severity      string
	Summary       string
	FixedVersions []string
	DataDate      string
}

// osvScannerClient 封装二进制定位与调用。
type osvScannerClient struct {
	binPath string
	workDir string
	timeout time.Duration
}

// findOSVScannerBin 按优先级定位 osv-scanner 二进制：
//  1. ARTEX_OSV_SCANNER_BIN 显式路径；
//  2. 可执行文件同目录 bin/osv-scanner；
//  3. 当前工作目录 bin/osv-scanner、osv-scanner；
//  4. PATH 中的 osv-scanner。
//
// 找不到返回空串（调用方据此降级）。
func findOSVScannerBin() string {
	if p := strings.TrimSpace(os.Getenv("ARTEX_OSV_SCANNER_BIN")); p != "" {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
		return ""
	}
	exe, err := os.Executable()
	if err == nil {
		cand := filepath.Join(filepath.Dir(exe), "bin", "osv-scanner")
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand
		}
	}
	for _, cand := range []string{filepath.Join("bin", "osv-scanner"), "osv-scanner"} {
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			abs, _ := filepath.Abs(cand)
			return abs
		}
	}
	if p, err := exec.LookPath("osv-scanner"); err == nil {
		return p
	}
	return ""
}

func newOSVScannerClient() *osvScannerClient {
	bin := findOSVScannerBin()
	workDir := os.TempDir()
	if d := strings.TrimSpace(os.Getenv("ARTEX_OSV_SCANNER_WORKDIR")); d != "" {
		workDir = d
	}
	return &osvScannerClient{binPath: bin, workDir: workDir, timeout: scannerTimeout}
}

// available 是否可调用（二进制存在且可执行）。
func (c *osvScannerClient) available() bool {
	if c == nil || c.binPath == "" {
		return false
	}
	st, err := os.Stat(c.binPath)
	return err == nil && !st.IsDir()
}

// ---- CycloneDX SBOM 生成 ---------------------------------------------------

type cdxBOM struct {
	BOMFormat    string    `json:"bomFormat"`
	SpecVersion  string    `json:"specVersion"`
	SerialNumber string    `json:"serialNumber,omitempty"`
	Version      int       `json:"version"`
	Components   []cdxComp `json:"components"`
}

type cdxComp struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
	Purl    string `json:"purl"`
	// group 仅 Maven 组件填写，帮助 osv-scanner 还原坐标。
	Group string `json:"group,omitempty"`
}

// buildCycloneDXSBOM 由候选组件生成 CycloneDX 1.5 SBOM。
// 只输出参与匹配的组件（purl 非空、版本非空），避免噪音。
func buildCycloneDXSBOM(cands []*scannerCandidate) (*cdxBOM, error) {
	bom := &cdxBOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.5",
		Version:     1,
		Components:  make([]cdxComp, 0, len(cands)),
	}
	for _, c := range cands {
		if c == nil || c.Purl == "" || c.Version == "" {
			continue
		}
		comp := cdxComp{Type: "library", Name: c.Coord, Version: c.Version, Purl: c.Purl}
		if c.Eco == "maven" && c.Group != "" {
			comp.Group = c.Group
		}
		bom.Components = append(bom.Components, comp)
	}
	if len(bom.Components) == 0 {
		return nil, fmt.Errorf("无可用组件构造 SBOM")
	}
	return bom, nil
}

// ---- osv-scanner JSON 输出解析 ---------------------------------------------

type scannerAffected struct {
	Ranges []struct {
		Events []map[string]string `json:"events"`
	} `json:"ranges"`
}

type scannerVuln struct {
	ID               string   `json:"id"`
	Aliases          []string `json:"aliases"`
	Summary          string   `json:"summary"`
	Modified         string   `json:"modified"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected []scannerAffected `json:"affected"`
}

type scannerJSON struct {
	Results []struct {
		Source struct {
			Path string `json:"path"`
			Type string `json:"type"`
		} `json:"source"`
		Packages []struct {
			Package struct {
				Name      string `json:"name"`
				Version   string `json:"version"`
				Ecosystem string `json:"ecosystem"`
			} `json:"package"`
			Vulnerabilities []scannerVuln `json:"vulnerabilities"`
		} `json:"packages"`
	} `json:"results"`
}

func firstCVEFromAliases(aliases []string) string {
	for _, a := range aliases {
		if strings.HasPrefix(a, "CVE-") {
			return a
		}
	}
	return ""
}

// scannerFixedVersions 从 affected[].ranges[].events[].fixed 提取修复版本（去重）。
func scannerFixedVersions(aff []scannerAffected) []string {
	seen := map[string]bool{}
	var out []string
	for _, a := range aff {
		for _, r := range a.Ranges {
			for _, ev := range r.Events {
				if fx := ev["fixed"]; fx != "" && !seen[fx] {
					seen[fx] = true
					out = append(out, fx)
				}
			}
		}
	}
	return out
}

// mapScannedPackage 把 osv-scanner 输出的 package 映射回候选组件。
// 优先 name+version 精确匹配（coord 即我们写入 SBOM 的 name）；
// 仅当 scanner 未输出 name（空）时才按 version 唯一匹配兜底。
// name 非空但不匹配时一律拒绝——绝不靠版本猜测造成误配。
func mapScannedPackage(cands []*scannerCandidate, name, version string) *scannerCandidate {
	var byNameVersion, byVersionOnly *scannerCandidate
	nVersionMatches := 0
	for _, c := range cands {
		if c.Version != version {
			continue
		}
		nVersionMatches++
		byVersionOnly = c
		if c.Coord == name {
			byNameVersion = c
		}
	}
	if byNameVersion != nil {
		return byNameVersion
	}
	if name == "" && nVersionMatches == 1 {
		return byVersionOnly
	}
	return nil
}

// scan 执行一次 osv-scanner 调用，返回归一化的命中列表。
// 任何失败都返回 error，调用方降级为仅引擎 A，不阻塞主链。
func (c *osvScannerClient) scan(ctx context.Context, cands []*scannerCandidate) ([]*scannerHit, error) {
	if !c.available() {
		return nil, fmt.Errorf("osv-scanner 二进制不可用")
	}
	bom, err := buildCycloneDXSBOM(cands)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(c.workDir, 0o755); err != nil {
		return nil, err
	}
	// osv-scanner 按文件名识别 SBOM 类型：CycloneDX JSON 文件名须含 "bom" 且以 .json 结尾
	// （实测 artex-sbom-xxx.json 报 Invalid SBOM filename，bom.json 可解析）。
	// 每次调用建独立子目录，避免并发匹配互相覆盖同名 bom.json。
	scanDir, err := os.MkdirTemp(c.workDir, "artex-scan-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(scanDir)
	sbomPath := filepath.Join(scanDir, "bom.json")
	tmp, err := os.Create(sbomPath)
	if err != nil {
		return nil, err
	}
	if err := json.NewEncoder(tmp).Encode(bom); err != nil {
		tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}

	callCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	// v2：scan source -S <sbom> --format json（-S/--sbom 识别 CycloneDX；
	// -L 是 lockfile 参数，不认 SBOM）。命中时退出码非 0 但 stdout 仍是合法 JSON。
	cmd := exec.CommandContext(callCtx, c.binPath, "scan", "source", "-S", sbomPath, "--format", "json")
	cmd.Dir = c.workDir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		// osv-scanner 命中漏洞时退出码非 0（v2 默认 2），但 stdout 仍是合法 JSON。
		// 先尝试解析；解析失败才视为真错误。
		var parsed scannerJSON
		if jerr := json.Unmarshal(stdout.Bytes(), &parsed); jerr != nil {
			return nil, fmt.Errorf("osv-scanner 执行失败: %v (stderr=%s)", err, strings.TrimSpace(stderr.String()))
		}
		return normalizeScannerHits(parsed, cands), nil
	}
	var parsed scannerJSON
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		return nil, fmt.Errorf("解析 osv-scanner 输出失败: %v", err)
	}
	return normalizeScannerHits(parsed, cands), nil
}

func normalizeScannerHits(parsed scannerJSON, cands []*scannerCandidate) []*scannerHit {
	var hits []*scannerHit
	for _, res := range parsed.Results {
		for _, pkg := range res.Packages {
			comp := mapScannedPackage(cands, pkg.Package.Name, pkg.Package.Version)
			if comp == nil {
				continue
			}
			for _, v := range pkg.Vulnerabilities {
				if v.ID == "" {
					continue
				}
				aliases := v.Aliases
				if aliases == nil {
					aliases = []string{}
				}
				sev := v.DatabaseSpecific.Severity
				hits = append(hits, &scannerHit{
					ComponentID:   comp.ComponentID,
					VulnID:        v.ID,
					CVEID:         firstCVEFromAliases(aliases),
					Aliases:       aliases,
					Severity:      sev,
					Summary:       v.Summary,
					FixedVersions: scannerFixedVersions(v.Affected),
					DataDate:      v.Modified,
				})
			}
		}
	}
	return hits
}

// runScannerEngine 双引擎中的引擎 B：失败只记日志，返回 nil 让主链继续。
func (s *Server) runScannerEngine(ctx context.Context, cands []*scannerCandidate) []*scannerHit {
	cli := newOSVScannerClient()
	if !cli.available() {
		log.Printf("[sca-scanner] osv-scanner 二进制未找到，跳过第二引擎（仅 OSV API 匹配）")
		return nil
	}
	hits, err := cli.scan(ctx, cands)
	if err != nil {
		log.Printf("[sca-scanner] 调用失败，降级为仅 OSV API 匹配: %v", err)
		return nil
	}
	log.Printf("[sca-scanner] 第二引擎命中 %d 条", len(hits))
	return hits
}
