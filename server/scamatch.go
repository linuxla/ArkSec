package server

// =====================================================================
// SCA 匹配引擎（OSV 数据源，见 docs/SCA能力建设实施方案.md Phase 1）
//
// 流程：组件清单（purl 非空且可解析）→ OSV querybatch → 命中 id 详情 →
// 按 affected[].package（ecosystem+name）定位条目 → ECOSYSTEM/SEMVER range
// 判定 → 命中落 sca_vulns（整体替换，幂等）→ 组件 cve_state 回写 →
// 项目 sca_stats 重算（含 vuln_components/critical/high + 数据日期）。
//
// 诚实化边界（与方案一致）：
//   - 只有 Trusted 坐标（pom 声明 / pom.properties / 仓库路径）自动 matched；
//     文件名推断的坐标命中后标 review，需人工复核；
//   - purl 为空（版本未解析等）不参与匹配，cve_state 恒 none；
//   - Maven 版本比较失败（罕见的奇异版本）→ 标 review 而非硬猜。
// =====================================================================

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// ---- Maven 版本比较（OSV ECOSYSTEM range 判定用） -----------------------------

var mavenQualifierRank = map[string]int{
	"alpha": 1, "a": 1, "beta": 2, "b": 2, "milestone": 3, "m": 3,
	"rc": 4, "cr": 4, "snapshot": 5, "": 6, "final": 6, "ga": 6, "release": 6, "sp": 7,
}

// mavenReleaseRank：release（final/ga/无后缀）的隐式序位；未知限定词（jre17、
// custom 等发行后缀）按 Maven ComparableVersion 语义排在一切已知限定词之后。
const (
	mavenReleaseRank = 6
	mavenUnknownRank = 8
)

// mavenToken 一个可比对段：数字段（isQual=false）或限定词段（rank 存 v）。
type mavenToken struct {
	v      int
	isQual bool
}

// mavenTokens 把版本拆成可比对段：按 . - _ 切分，数字段转数值，其余为限定词
// （可带尾缀数字，如 beta9）。无法拆出任何段时 ok=false。
func mavenTokens(v string) ([]mavenToken, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil, false
	}
	parts := strings.FieldsFunc(v, func(r rune) bool {
		return r == '.' || r == '-' || r == '_'
	})
	if len(parts) == 0 {
		return nil, false
	}
	toks := make([]mavenToken, 0, len(parts))
	for _, p := range parts {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		if n, err := strconv.Atoi(p); err == nil {
			toks = append(toks, mavenToken{v: n})
			continue
		}
		// 限定词可带尾缀数字（如 beta9、rc1）：拆出词干与数字。
		stem, num := p, -1
		for i := len(p) - 1; i > 0; i-- {
			if n, err := strconv.Atoi(p[i:]); err == nil {
				stem, num = p[:i], n
				break
			}
		}
		rank, known := mavenQualifierRank[stem]
		if !known {
			rank = mavenUnknownRank // Maven 语义：未知限定词排最后
		}
		toks = append(toks, mavenToken{v: rank, isQual: true})
		if num >= 0 {
			toks = append(toks, mavenToken{v: num})
		}
	}
	return toks, true
}

// mavenCompare 返回 -1/0/1；不可比时 ok=false。
// 对齐 Maven ComparableVersion 的两条规则：
//   - 数字段 > 限定词段（1.2 > 1.2-alpha）；
//   - 一侧耗尽时，另一侧的限定词段与隐式 release（rank 6）比较
//     （2.0-beta9 < 2.0；1.0-jre17 > 1.0；1.0 > 1.0.0 走数字补零）。
func mavenCompare(a, b string) (int, bool) {
	ta, oka := mavenTokens(a)
	tb, okb := mavenTokens(b)
	if !oka || !okb {
		return 0, false
	}
	n := max(len(ta), len(tb))
	for i := 0; i < n; i++ {
		aTok, aOK := tokenAt(ta, i)
		bTok, bOK := tokenAt(tb, i)
		if !aOK && !bOK {
			break
		}
		// 耗尽侧隐式补位：对方是限定词 → release(6)；对方是数字 → 0。
		aEff, bEff := aTok, bTok
		if !aOK {
			aEff = implicitToken(bTok)
		}
		if !bOK {
			bEff = implicitToken(aTok)
		}
		switch {
		case !aEff.isQual && !bEff.isQual:
			if aEff.v != bEff.v {
				return sign(aEff.v - bEff.v), true
			}
		case !aEff.isQual && bEff.isQual: // Maven 规则：数字段 > 限定词段
			return 1, true
		case aEff.isQual && !bEff.isQual:
			return -1, true
		default:
			if aEff.v != bEff.v {
				return sign(aEff.v - bEff.v), true
			}
		}
	}
	return 0, true
}

// tokenAt 越界返回 ok=false（由调用方做隐式补位）。
func tokenAt(toks []mavenToken, i int) (mavenToken, bool) {
	if i >= len(toks) {
		return mavenToken{}, false
	}
	return toks[i], true
}

func implicitToken(other mavenToken) mavenToken {
	if other.isQual {
		return mavenToken{v: mavenReleaseRank, isQual: true}
	}
	return mavenToken{v: 0}
}

func sign(n int) int {
	switch {
	case n > 0:
		return 1
	case n < 0:
		return -1
	default:
		return 0
	}
}

// componentTrusted 坐标可信判定：
//   - maven：pom 声明 / pom.properties / 仓库路径；
//   - 其他生态（npm/go/pypi 等）：锁定清单（package-lock / poetry.lock /
//     requirements.txt == 钉版）可信；声明文件（package.json / go.mod，
//     GAVSource=manifest）不可信——声明≠安装（go.mod 还是 MVS 下界），
//     命中标 review 人工复核。
//
// gav_source 为空（老数据未回填）按不可信处理——诚实降级为 review。
func componentTrusted(c *db.AuditComponent) bool {
	if c.Ecosystem == "" || c.Ecosystem == "maven" {
		if c.Source == "pom" {
			return true
		}
		return c.GAVSource == "pom.properties" || c.GAVSource == "repository-path"
	}
	return c.GAVSource == "lockfile"
}

// ---- 生态泛化（Phase 2：npm / go / pypi 接入） -------------------------------

// osvEco 库内小写生态名 → OSV querybatch/affected 的生态名。
func osvEco(eco string) string {
	switch strings.ToLower(eco) {
	case "maven":
		return "Maven"
	case "npm":
		return "npm"
	case "go":
		return "Go"
	case "pypi":
		return "PyPI"
	case "nuget":
		return "NuGet"
	case "packagist":
		return "Packagist"
	case "rubygems":
		return "RubyGems"
	case "cargo":
		return "crates.io"
	case "pub":
		return "Pub"
	case "hex":
		return "Hex"
		// maven 已在上方映射到 Maven；perl / cfml：OSV 官方暂无生态库，
		// 返回空 → ecoKnown=false → 组件仍入库展示但不参与 CVE 匹配。
	}
	return ""
}

// ecoKnown 生态是否已接入匹配引擎。
func ecoKnown(eco string) bool {
	return osvEco(eco) != ""
}

// ecoCompare 按生态分发版本比较。不可比返回 ok=false（调用方标 review）。
// nuget/packagist/rubygems 版本与 semver 兼容度高，近似走 semverCompare；
// 不可比时诚实降级 review，绝不猜。
func ecoCompare(eco, a, b string) (int, bool) {
	switch eco {
	case "npm", "go", "nuget", "packagist", "rubygems", "cargo", "pub", "hex":
		return semverCompare(a, b)
	case "pypi":
		return pypiCompare(a, b)
	default:
		return mavenCompare(a, b)
	}
}

// ---- Semver 比较（npm / go 共用） --------------------------------------------
//
// 最小实现：v 前缀剥离、build metadata（+ 后）忽略、首个 - 后为 prerelease。
// prerelease 排序：无 prerelease > 有 prerelease；同为 prerelease 按
// semver 规则逐段比较（数字段数值比较且 < 字符串段）。
// Go 伪版本（v0.0.0-20200101000000-abcdef）按 prerelease 段的
// 数字+字符串混排可正确比较。

type semverToken struct {
	num   int
	str   string
	isNum bool
}

// semverTokens 拆 core 与 prerelease 段；core 必须全数字。
func semverTokens(v string) (core, pre []semverToken, hasPre bool, ok bool) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i] // build metadata 不参与比较
	}
	if i := strings.IndexByte(v, '-'); i >= 0 {
		pre, hasPre = splitSemverPre(v[i+1:])
		v = v[:i]
	}
	for _, p := range strings.Split(v, ".") {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, nil, false, false
		}
		core = append(core, semverToken{num: n, isNum: true})
	}
	return core, pre, hasPre, len(core) > 0
}

func splitSemverPre(s string) ([]semverToken, bool) {
	var toks []semverToken
	for _, p := range strings.Split(s, ".") {
		if n, err := strconv.Atoi(p); err == nil {
			toks = append(toks, semverToken{num: n, isNum: true})
		} else {
			toks = append(toks, semverToken{str: p})
		}
	}
	return toks, true
}

// compareSemverNums core 段比较：缺段补零（1.2 == 1.2.0）。
func compareSemverNums(a, b []semverToken) int {
	n := max(len(a), len(b))
	for i := 0; i < n; i++ {
		va, vb := 0, 0
		if i < len(a) {
			va = a[i].num
		}
		if i < len(b) {
			vb = b[i].num
		}
		if va != vb {
			return sign(va - vb)
		}
	}
	return 0
}

// compareSemverPre prerelease 段比较（semver 规则）：
// 数字段数值比较且 < 字母段；字母段字典序；缺段一侧更小（alpha < alpha.1）。
func compareSemverPre(a, b []semverToken) int {
	n := max(len(a), len(b))
	for i := 0; i < n; i++ {
		if i >= len(a) {
			return -1
		}
		if i >= len(b) {
			return 1
		}
		ta, tb := a[i], b[i]
		switch {
		case ta.isNum && tb.isNum:
			if ta.num != tb.num {
				return sign(ta.num - tb.num)
			}
		case ta.isNum:
			return -1
		case tb.isNum:
			return 1
		default:
			if ta.str != tb.str {
				if ta.str < tb.str {
					return -1
				}
				return 1
			}
		}
	}
	return 0
}

// semverCompare 返回 -1/0/1；core 非全数字（非 semver 版本）时 ok=false。
func semverCompare(a, b string) (int, bool) {
	ca, pa, hasPreA, oka := semverTokens(a)
	cb, pb, hasPreB, okb := semverTokens(b)
	if !oka || !okb {
		return 0, false
	}
	if c := compareSemverNums(ca, cb); c != 0 {
		return c, true
	}
	// core 相等：无 prerelease > 有 prerelease；都有则逐段比较。
	switch {
	case !hasPreA && !hasPreB:
		return 0, true
	case hasPreA && !hasPreB:
		return -1, true
	case !hasPreA && hasPreB:
		return 1, true
	default:
		return compareSemverPre(pa, pb), true
	}
}

// ---- PEP 440 简化比较（pypi） -------------------------------------------------
//
// 覆盖 PyPI 生态绝大多数锁定版本形态：N[N](.N)*、aN/bN/rcN/cN、.postN、
// .devN、epoch N!。完整 PEP 440（本地版本、任意比较器）超出 SCA 判定所需，
// 解析失败 ok=false → 组件走 review，不硬猜。

type pyVersionKey struct {
	epoch   int
	release []int
	preRank int // 0=a 1=b 2=rc 3=final
	preNum  int
	postNum int // -1 = 无 post
	devNum  int // 大数 = 无 dev（dev 排在同版本最前）
}

const pyNoDev = 1 << 30

// pyParse 解析失败 ok=false。
func pyParse(v string) (pyVersionKey, bool) {
	k := pyVersionKey{preRank: 3, postNum: -1, devNum: pyNoDev}
	v = strings.ToLower(strings.TrimSpace(v))
	v = strings.TrimPrefix(v, "v")
	if i := strings.IndexByte(v, '!'); i >= 0 { // epoch
		n, err := strconv.Atoi(v[:i])
		if err != nil {
			return k, false
		}
		k.epoch = n
		v = v[i+1:]
	}
	if i := strings.Index(v, "+"); i >= 0 { // 本地版本段忽略
		v = v[:i]
	}
	// 数字/字母边界插入分隔点，再按 ._- 切词。
	var b strings.Builder
	for i, r := range v {
		if i > 0 {
			prev := rune(v[i-1])
			if prev >= '0' && prev <= '9' && r >= 'a' && r <= 'z' {
				b.WriteByte('.')
			}
			if prev >= 'a' && prev <= 'z' && r >= '0' && r <= '9' {
				b.WriteByte('.')
			}
		}
		b.WriteRune(r)
	}
	toks := strings.FieldsFunc(b.String(), func(r rune) bool {
		return r == '.' || r == '-' || r == '_'
	})
	releaseDone := false
	for _, p := range toks {
		if p == "" {
			continue
		}
		if n, err := strconv.Atoi(p); err == nil {
			if !releaseDone {
				k.release = append(k.release, n)
			} else if k.postNum < 0 && k.devNum == pyNoDev {
				k.postNum = n // "1.0.post1" 拆出 post 后的数字
			}
			continue
		}
		switch {
		case p == "dev":
			k.devNum = 0
			releaseDone = true // dev 段后的数字属于 dev，不属于 release
		case p == "post":
			if k.postNum < 0 {
				k.postNum = 0
			}
			releaseDone = true
		case p == "a" || p == "alpha":
			k.preRank, releaseDone = 0, true
		case p == "b" || p == "beta":
			k.preRank, releaseDone = 1, true
		case p == "c" || p == "rc" || p == "pre":
			k.preRank, releaseDone = 2, true
		default:
			// pre/post/dev 后缀数字（rc1、post2、dev3）已由通用数字分支处理
			// ——这里出现的是无法识别的词：诚实放弃。
			return k, false
		}
	}
	// dev/pre 后缀数字：重扫一遍赋值（简化实现：按出现顺序关联）。
	applyNum := func() {
		lastTag := ""
		for _, p := range toks {
			if n, err := strconv.Atoi(p); err == nil {
				switch lastTag {
				case "dev":
					k.devNum = n
				case "post":
					k.postNum = n
				default:
					if k.preRank < 3 && k.preNum == 0 {
						k.preNum = n
					}
				}
				continue
			}
			switch p {
			case "dev", "post":
				lastTag = p
			case "a", "alpha", "b", "beta", "c", "rc", "pre":
				lastTag = "pre"
			default:
				lastTag = ""
			}
		}
	}
	applyNum()
	return k, len(k.release) > 0
}

func comparePyRelease(a, b []int) int {
	n := max(len(a), len(b))
	for i := 0; i < n; i++ {
		va, vb := 0, 0
		if i < len(a) {
			va = a[i]
		}
		if i < len(b) {
			vb = b[i]
		}
		if va != vb {
			return sign(va - vb)
		}
	}
	return 0
}

func pypiCompare(a, b string) (int, bool) {
	ka, oka := pyParse(a)
	kb, okb := pyParse(b)
	if !oka || !okb {
		return 0, false
	}
	if ka.epoch != kb.epoch {
		return sign(ka.epoch - kb.epoch), true
	}
	if c := comparePyRelease(ka.release, kb.release); c != 0 {
		return c, true
	}
	for _, pair := range [][2]int{
		{ka.preRank, kb.preRank}, {ka.preNum, kb.preNum},
		{ka.postNum, kb.postNum}, {ka.devNum, kb.devNum},
	} {
		if pair[0] != pair[1] {
			return sign(pair[0] - pair[1]), true
		}
	}
	return 0, true
}

// versionInRange 判定 version 是否落在一个 range 内（按生态比较）。
// 返回 (inRange, fixedVersion, ok)；ok=false 表示无法判定（调用方标 review）。
// 支持事件：introduced（含，"0" 视为无下界）、fixed（不含）、last_affected（含）。
func versionInRange(eco, version string, r osvRange) (bool, string, bool) {
	if len(r.Events) == 0 {
		return false, "", false
	}
	if r.Type != "ECOSYSTEM" && r.Type != "SEMVER" && r.Type != "FREEFORM" {
		return false, "", false
	}
	var introduced, fixed, lastAffected string
	for _, ev := range r.Events {
		switch {
		case ev["introduced"] != "":
			introduced = ev["introduced"]
		case ev["fixed"] != "":
			fixed = ev["fixed"]
		case ev["last_affected"] != "":
			lastAffected = ev["last_affected"]
		}
	}
	if introduced == "" && fixed == "" && lastAffected == "" {
		return false, "", false
	}

	cmpOK := true
	ge := func(a, b string) bool {
		c, ok := ecoCompare(eco, a, b)
		if !ok {
			cmpOK = false
			return false
		}
		return c >= 0
	}
	lt := func(a, b string) bool {
		c, ok := ecoCompare(eco, a, b)
		if !ok {
			cmpOK = false
			return false
		}
		return c < 0
	}

	// go 生态：比较侧同样去 v 前缀（OSV Go range 事件版本无 v 前缀）。
	if eco == "go" {
		version = strings.TrimPrefix(version, "v")
		introduced = strings.TrimPrefix(introduced, "v")
		fixed = strings.TrimPrefix(fixed, "v")
		lastAffected = strings.TrimPrefix(lastAffected, "v")
	}

	if introduced != "" && introduced != "0" && !ge(version, introduced) {
		return false, "", cmpOK
	}
	if fixed != "" {
		in := lt(version, fixed)
		return in, fixed, cmpOK
	}
	if lastAffected != "" {
		c, ok := ecoCompare(eco, version, lastAffected)
		return ok && c <= 0, lastAffected, ok
	}
	// 只有 introduced（无上界）：introduced 之后全部命中。
	return true, "", cmpOK
}

// ---- 匹配主流程 ---------------------------------------------------------------

// scaMatchResult 一次匹配的产出（日志与 API 用）。
type scaMatchResult struct {
	Mode          string `json:"mode"`
	Checked       int    `json:"checked"`
	Matched       int    `json:"matched_components"`
	VulnRows      int    `json:"vuln_rows"`
	Critical      int    `json:"critical"`
	High          int    `json:"high"`
	DataDate      string `json:"data_date"`
	Partial       bool   `json:"partial"` // 预算超时/部分查询失败降级
	MatchDuration int64  `json:"match_duration_ms"`
}

// runSCAMatch 对一个项目执行完整匹配。ctx 用于总预算控制。
func (s *Server) runSCAMatch(ctx context.Context, st *db.AuditStore, projectID int64) (*scaMatchResult, error) {
	started := time.Now()
	mode := scaMode()
	res := &scaMatchResult{Mode: mode}

	if mode == "off" || mode == "offline" {
		note := "ARTEX_SCA_MODE=" + mode + "，数据源未启用"
		_ = st.UpsertSCASyncState("global", mode, note)
		return res, nil
	}

	comps, err := st.ListAuditComponents(projectID)
	if err != nil {
		return nil, err
	}

	// 1) 构造查询：purl 非空、非损坏、非 sources jar、生态已接入。
	type eligible struct {
		c     *db.AuditComponent
		coord string // maven: group:artifact；其他生态：包名/module path
		eco   string // 库内小写生态名
	}
	var els []*eligible
	var queries []osvQuery
	for _, c := range comps {
		eco := strings.ToLower(c.Ecosystem)
		if c.Corrupt || c.Source == "sources_jar" || c.Purl == "" ||
			!ecoKnown(eco) || c.Version == "" {
			continue
		}
		coord := ""
		switch eco {
		case "maven":
			// jar/pom 组件 GroupID 非空；Gradle/sbt 声明组件也带 GroupID。
			if c.GroupID != "" {
				coord = c.GroupID + ":" + c.ArtifactID
			} else {
				coord = c.ArtifactID
			}
		case "npm", "go", "pypi", "nuget", "packagist", "rubygems", "cargo", "pub", "hex":
			coord = c.ArtifactID // 完整包名（npm 含 scope）/ module path / PEP503 规范名 / crate
		}
		if coord == "" {
			continue
		}
		els = append(els, &eligible{c: c, coord: coord, eco: eco})
		q := osvQuery{Version: c.Version}
		q.Package.Name = coord
		q.Package.Ecosystem = osvEco(eco)
		queries = append(queries, q)
	}
	res.Checked = len(queries)
	if len(queries) == 0 {
		// 无可匹配组件：清空旧命中（组件集可能已变），状态归零。
		if err := st.ReplaceProjectSCAVulns(projectID, nil); err != nil {
			return nil, err
		}
		_ = st.UpsertSCASyncState("global", mode, "无可匹配组件（purl 为空或全部损坏）")
		s.refreshSCAProjectData(st, projectID)
		return res, nil
	}

	ctx, cancel := context.WithTimeout(ctx, osvMatchTotal)
	defer cancel()

	cli := newOSVClient()
	hits, err := cli.queryBatch(ctx, queries)
	if err != nil {
		_ = st.UpsertSCASyncState("global", mode, "querybatch 失败："+err.Error())
		return res, err
	}

	// 2) 汇总去重的漏洞 id，并发拉详情。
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
		_ = st.UpsertSCASyncState("global", mode, "详情拉取失败："+err.Error())
		return res, err
	}

	// 3) 逐组件判定 → 组装明细行（引擎 A：OSV API 直连 + 本系统范围判定）。
	var rows []*db.SCAVuln
	var apiMerged []*mergedVuln
	stateByComp := map[int64]string{}
	maxModified := ""
	for i, el := range els {
		hitIDs := hits[i]
		if len(hitIDs) == 0 {
			stateByComp[el.c.ID] = "none"
			continue
		}
		compRows := 0
		for _, id := range hitIDs {
			v := details[id]
			if v == nil {
				continue // 部分详情失败：跳过该条（Partial 语义）
			}
			fixed := ""
			matched := false
			for _, aff := range v.Affected {
				if !strings.EqualFold(aff.Package.Ecosystem, osvEco(el.eco)) ||
					aff.Package.Name != el.coord {
					continue
				}
				for _, r := range aff.Ranges {
					in, fx, ok := versionInRange(el.eco, el.c.Version, r)
					if !ok {
						// 版本比较失败：该条无法判定 → 组件走 review。
						stateByComp[el.c.ID] = "review"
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
			if stateByComp[el.c.ID] == "" {
				if componentTrusted(el.c) {
					stateByComp[el.c.ID] = "matched"
				} else {
					stateByComp[el.c.ID] = "review"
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
				ComponentID:   el.c.ID,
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
			compRows++
		}
		if compRows == 0 && stateByComp[el.c.ID] == "" {
			stateByComp[el.c.ID] = "none"
		}
	}

	// 3b) 双引擎：osv-scanner 作为第二数据源，与引擎 A 结果并集合并。
	// 失败/未装二进制自动降级为仅引擎 A，不阻塞主链。
	trustedByID := func(id int64) bool {
		for _, el := range els {
			if el.c.ID == id {
				return componentTrusted(el.c)
			}
		}
		return false
	}
	scannerCands := make([]*scannerCandidate, 0, len(els))
	for _, el := range els {
		scannerCands = append(scannerCands, &scannerCandidate{
			ComponentID: el.c.ID,
			Coord:       el.coord,
			Version:     el.c.Version,
			Eco:         el.eco,
			Purl:        el.c.Purl,
			Group:       el.c.GroupID,
		})
	}
	scannerHits := s.runScannerEngine(ctx, scannerCands)
	mergedRows, scannerOnly := mergeEngineRows(apiMerged, scannerHits, trustedByID)
	// 引擎分歧（仅 scanner 命中）诚实降级 review；已 matched 的组件保持 matched。
	for cid := range scannerOnly {
		if stateByComp[cid] == "" || stateByComp[cid] == "none" {
			stateByComp[cid] = "review"
		}
	}
	rows = mergedToAuditRows(projectID, mergedRows)
	for _, r := range mergedRows {
		if r.DataDate > maxModified {
			maxModified = r.DataDate
		}
	}

	// 4) 落库：整体替换 + 组件状态回写。
	if err := st.ReplaceProjectSCAVulns(projectID, rows); err != nil {
		return res, err
	}
	now := time.Now()
	for _, c := range comps {
		state := stateByComp[c.ID]
		if state == "" {
			continue // 本轮未参与匹配（不可解析/损坏）：保留原状态
		}
		_ = st.SetComponentCVEState(c.ID, state, now)
	}

	// 5) 统计与项目行重算。
	sum, err := st.SummarizeProjectSCAVulns(projectID)
	if err != nil {
		return res, err
	}
	res.Matched = sum.VulnComponents
	res.VulnRows = sum.VulnRows
	res.Critical = sum.BySeverity["CRITICAL"]
	res.High = sum.BySeverity["HIGH"]
	res.DataDate = maxModified
	res.MatchDuration = time.Since(started).Milliseconds()

	_ = st.UpsertSCASyncState("global", mode, "最近匹配完成 "+started.Format("2006-01-02 15:04:05"))
	s.refreshSCAProjectData(st, projectID)
	return res, nil
}

// runSCAMatchAsync 异步执行匹配（上传 ingest 后与手动重匹配共用），panic 只记日志。
func (s *Server) runSCAMatchAsync(projectID int64) {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[sca] match panic project=%d: %v", projectID, r)
			}
		}()
		st := s.auditStore()
		if st == nil {
			return
		}
		ctx := context.Background()
		res, err := s.runSCAMatch(ctx, st, projectID)
		if err != nil {
			log.Printf("[sca] match project=%d 失败: %v", projectID, err)
			return
		}
		log.Printf("[sca] project=%d 匹配完成: mode=%s checked=%d 命中组件=%d 条目=%d critical=%d high=%d (%dms)",
			projectID, res.Mode, res.Checked, res.Matched, res.VulnRows, res.Critical, res.High, res.MatchDuration)
	}()
}

// refreshSCAProjectData 重算并回写项目行 components JSON + sca_stats
// （ingest 与匹配完成后共用；CVE 计数以 sca_vulns 实表为准，不造假数）。
func (s *Server) refreshSCAProjectData(st *db.AuditStore, projectID int64) {
	list, err := st.ListAuditComponents(projectID)
	if err != nil {
		log.Printf("[sca] refresh list project=%d: %v", projectID, err)
		return
	}
	counts, _ := st.SCAVulnCountByComponent(projectID)
	direct := 0
	for _, c := range list {
		if c.Source == "pom" {
			direct++
		}
	}
	compJSON := make([]map[string]any, 0, min(len(list), auditMaxComponents))
	for i, c := range list {
		if i >= auditMaxComponents {
			break
		}
		view := auditComponentView(c)
		view["cve_state"] = c.CVEState
		view["cve_count"] = counts[c.ID]
		compJSON = append(compJSON, view)
	}
	stats := map[string]any{
		"total":           len(list),
		"direct":          direct,
		"transitive":      len(list) - direct,
		"declared_pom":    direct,
		"class_indexed":   classIndexed(list),
		"vuln_components": 0,
		"critical":        0,
		"high":            0,
		"cve_mode":        scaMode(),
		"cve_data_date":   "",
	}
	if sum, err := st.SummarizeProjectSCAVulns(projectID); err == nil {
		stats["vuln_components"] = sum.VulnComponents
		stats["critical"] = sum.BySeverity["CRITICAL"]
		stats["high"] = sum.BySeverity["HIGH"]
	}
	if _, _, lastSync, err := st.GetSCASyncState("global"); err == nil && lastSync != nil {
		stats["cve_data_date"] = lastSync.Format("2006-01-02 15:04:05")
	}
	if err := st.SetProjectSCAData(projectID, compJSON, stats); err != nil {
		log.Printf("[sca] refresh set project=%d: %v", projectID, err)
	}
}

// ---- HTTP 接口 ---------------------------------------------------------------

// auditListSCAVulns GET /api/audit/projects/{id}/components/vulns
// 响应 {vulns, total, mode, data_date}；mode off/offline 时 vulns 为空并带提示。
func (s *Server) auditListSCAVulns(w http.ResponseWriter, r *http.Request) {
	st := s.auditStore()
	if st == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	vulns, err := st.ListProjectSCAVulns(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	mode := scaMode()
	_, note, lastSync, _ := st.GetSCASyncState("global")
	dataDate := ""
	if lastSync != nil {
		dataDate = lastSync.Format("2006-01-02 15:04:05")
	}
	resp := map[string]any{
		"vulns":     vulns,
		"total":     len(vulns),
		"mode":      mode,
		"data_date": dataDate,
	}
	if mode == "off" || mode == "offline" {
		resp["note"] = "SCA 数据源未启用（ARTEX_SCA_MODE=" + mode + "）"
	} else if note != "" {
		resp["note"] = note
	}
	writeJSON(w, 200, resp)
}

// auditRerunSCAMatch POST /api/audit/projects/{id}/components/match
// 手动重匹配：异步执行，立即返回 started（幂等：整表替换，重复调用安全）。
func (s *Server) auditRerunSCAMatch(w http.ResponseWriter, r *http.Request) {
	st := s.auditStore()
	if st == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	if _, err := st.GetProject(id); err != nil || id <= 0 {
		writeErr(w, 404, "项目不存在")
		return
	}
	s.runSCAMatchAsync(id)
	writeJSON(w, 200, map[string]any{"state": "started", "mode": scaMode()})
}

// sortSCAVulnsBySeverity 供需要稳定输出的调用方使用（API 已在 SQL 排序）。
func sortSCAVulnsBySeverity(vs []*db.SCAVuln) {
	rank := func(s string) int {
		switch strings.ToUpper(s) {
		case "CRITICAL":
			return 0
		case "HIGH":
			return 1
		case "MODERATE", "MEDIUM":
			return 2
		case "LOW":
			return 3
		}
		return 4
	}
	sort.SliceStable(vs, func(i, j int) bool { return rank(vs[i].Severity) < rank(vs[j].Severity) })
}

// auditSCAVulnReport GET /api/audit/projects/{id}/components/vulns/report
// 组件漏洞 Markdown 报告下载（方案 Phase 1 第 5 项）：matched / review 分节 +
// 数据日期；off/offline 也照常输出并如实标注「数据源未启用」。
func (s *Server) auditSCAVulnReport(w http.ResponseWriter, r *http.Request) {
	st := s.auditStore()
	if st == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	proj, err := st.GetProject(id)
	if err != nil || proj == nil {
		writeErr(w, 404, "项目不存在")
		return
	}
	vulns, err := st.ListProjectSCAVulns(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// 坐标视图：component_id → GAV 字符串（诚实化：来源与状态如实标注）。
	comps, _ := st.ListAuditComponents(id)
	gavOf := map[int64]string{}
	for _, c := range comps {
		g := c.GroupID + ":" + c.ArtifactID + ":" + c.Version
		if c.Classifier != "" {
			g += ":" + c.Classifier
		}
		gavOf[c.ID] = g
	}
	mode := scaMode()
	_, _, lastSync, _ := st.GetSCASyncState("global")
	dataDate := ""
	if lastSync != nil {
		dataDate = lastSync.Format("2006-01-02 15:04:05")
	}

	var b strings.Builder
	fmt.Fprintf(&b, "# 组件漏洞报告 — %s\n\n", nzS(proj.Name, "未命名项目"))
	fmt.Fprintf(&b, "- **生成时间**：%s\n", time.Now().Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "- **数据源**：OSV.dev（%s 模式）\n", mode)
	if dataDate != "" {
		fmt.Fprintf(&b, "- **数据快照日期**：%s\n", dataDate)
	}
	fmt.Fprintf(&b, "- **命中条目**：%d\n\n", len(vulns))
	if mode == "off" || mode == "offline" {
		b.WriteString("> ⚠️ SCA 数据源未启用（ARTEX_SCA_MODE=" + mode + "），本报告仅含历史匹配结果。\n\n")
	}
	if len(vulns) == 0 {
		b.WriteString("_未发现命中的组件漏洞。_\n")
	} else {
		matched, review := 0, 0
		for _, v := range vulns {
			if c := s.componentStateOf(comps, v.ComponentID); c == "review" {
				review++
			} else if c == "matched" {
				matched++
			}
		}
		fmt.Fprintf(&b, "自动确认 %d 条，需人工复核 %d 条。\n\n", matched, review)
		fmt.Fprintf(&b, "| 组件 | 漏洞编号 | 严重程度 | 修复版本 | 说明 |\n")
		fmt.Fprintf(&b, "|---|---|---|---|---|\n")
		for _, v := range vulns {
			idText := nzS(v.CVEID, v.VulnID)
			fixed := ""
			if len(v.FixedVersions) > 0 {
				fixed = v.FixedVersions[0]
			}
			comp := nzS(gavOf[v.ComponentID], "未知组件")
			if s.componentStateOf(comps, v.ComponentID) == "review" {
				comp += "（需复核）"
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n",
				csvCell(comp), csvCell(idText), csvCell(strings.ToUpper(nzS(v.Severity, "UNKNOWN"))),
				csvCell(nzS(fixed, "（未见 fixed）")), csvCell(v.Summary))
		}
		b.WriteString("\n> 说明：组件漏洞 ≠ 可利用漏洞。命中只表示版本范围匹配，是否可达需结合调用方代码判断。\n")
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename=component-vulns-report.md")
	_, _ = w.Write([]byte(b.String()))
}

// componentStateOf 从组件列表里取指定组件的 cve_state（找不到返回空串）。
func (s *Server) componentStateOf(comps []*db.AuditComponent, id int64) string {
	for _, c := range comps {
		if c.ID == id {
			return c.CVEState
		}
	}
	return ""
}

// nzS 空串兜底（audit.go 侧已有 csvCell；此处独立命名避免冲突）。
func nzS(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}
