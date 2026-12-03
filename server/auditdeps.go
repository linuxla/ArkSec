package server

// =====================================================================
// 审计域 SCA 组件清单（改造 C）：把 javadeps 的廉价 Ingest 接进审计项目，
// 为详情页"依赖组件"卡与 LLM 审计提示词提供真实数据源。
//
// 成本模型与渗透任务域一致（见 javadeps/service.go 头注）：
//   - Ingest（本文件）：只扫 zip 中央目录 + 解析 pom.xml，绝不反编译，
//     上千 jar 也只是秒级。上传解压完成后自动执行一次。
//   - Materialize（POST .../components/materialize）：只对被点名的那一个
//     jar 反编译，结果落项目目录 deps/<gav>/ 并进内容寻址缓存；无可用
//     反编译器时显式报错降级。
//
// 安全红线：全程无网络。jar 来自用户上传的解压树（src/ 内），反编译仅执行
// 固定的 `java -jar <反编译器> <该 jar>`；组件清单注入 LLM 提示词只含
// GAV 文本，不含类名全量。
// =====================================================================

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/javadeps"
	"github.com/Autumn-27/artex/lockdeps"
)

const (
	auditMaxJars        = 2000 // 单项目 jar 入库上限（超出截断并计数）
	auditMaxComponents  = 300  // 回写项目行 components JSON 的条数上限（详情页展示）
	auditSCAPromptLimit = 60   // 注入 LLM 提示词的组件条数上限
)

// ingestAuditComponents 上传解压完成后调用：扫 src 树下 *.jar（GAV+类索引）
// 与 pom.xml（声明依赖），落 audit_components，并回写项目行 components/
// sca_stats JSON。失败只记日志，不阻塞上传就绪与扫描触发。
func (s *Server) ingestAuditComponents(st *db.AuditStore, projectID int64, src string) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[audit-sca] ingest panic project=%d: %v", projectID, r)
		}
	}()

	components, declared, corrupt := s.scanAuditDepsTree(src)
	inserted := 0
	failed := 0
	for i := range components {
		// scanAuditDepsTree 不感知项目（纯文件遍历），入库前补项目 ID；
		// 缺此行会以 project_id=0 违反外键，整个清单静默入库失败。
		components[i].ProjectID = projectID
		// DLL 的 PE VERSIONINFO / GBK 文件名可能带非法 UTF-8 字节，PG 会直接
		// 拒绝整批入库（22021）。这里逐字段按 GBK→UTF-8 归一化后再写。
		sanitizeAuditComponent(&components[i])
		_, ok, err := st.UpsertAuditComponent(&components[i])
		if err != nil {
			// 单行失败不能拖垮整份清单：记日志后继续其余组件。
			log.Printf("[audit-sca] upsert project=%d: %v", projectID, err)
			failed++
			continue
		} else if ok {
			inserted++
		}
	}
	if failed > 0 {
		log.Printf("[audit-sca] project=%d: %d 个组件因编码/数据问题未能入库", projectID, failed)
	}
	if corrupt > 0 {
		log.Printf("[audit-sca] project=%d: %d 个损坏 jar 已跳过", projectID, corrupt)
	}

	// 旧数据回填：schema 增列前入库的组件行缺 purl/gav_source，这里按坐标补
	// （gav_source 无法回溯，保持空串 → 匹配时诚实降级 review）。
	s.backfillComponentPurls(st, projectID)

	// 回写项目行 components JSON + sca_stats（CVE 计数以 sca_vulns 实表为准）。
	s.refreshSCAProjectData(st, projectID)
	log.Printf("[audit-sca] project=%d: 入库 %d（新增 %d），pom 声明 %d", projectID, len(components), inserted, declared)

	// CVE 匹配（OSV）：异步执行，不阻塞上传就绪；模式 off 时内部短路。
	s.runSCAMatchAsync(projectID)
}

// sanitizeAuditComponent 归一化组件字段中的非法 UTF-8 字节（Windows GBK 源码
// 的 DLL VERSIONINFO / 文件名常见），避免 PostgreSQL 22021 让整份清单入库失败。
func sanitizeAuditComponent(c *db.AuditComponent) {
	c.GroupID = decodeSourceName(c.GroupID)
	c.ArtifactID = decodeSourceName(c.ArtifactID)
	c.Version = decodeSourceName(c.Version)
	c.Classifier = decodeSourceName(c.Classifier)
	c.JarRelPath = decodeSourceName(c.JarRelPath)
	c.Purl = decodeSourceName(c.Purl)
	c.Err = decodeSourceName(c.Err)
}

// backfillComponentPurls 为 purl 为空的存量组件行补 purl（javadeps GAV 推导）。
func (s *Server) backfillComponentPurls(st *db.AuditStore, projectID int64) {
	list, err := st.ListAuditComponents(projectID)
	if err != nil {
		return
	}
	for _, c := range list {
		if c.Purl != "" {
			continue
		}
		gav := javadeps.GAV{Group: c.GroupID, Artifact: c.ArtifactID, Version: c.Version, Classifier: c.Classifier}
		if p := gav.PURL(); p != "" {
			if err := st.UpdateComponentPurl(c.ID, p); err != nil {
				log.Printf("[audit-sca] backfill purl comp=%d: %v", c.ID, err)
			}
		}
	}
}

// scanAuditDepsTree 遍历解压树：jar → ScanJar（zip 中央目录），pom.xml → 声明解析。
// 返回（组件行列表, pom 声明条数, 损坏 jar 数）。
func (s *Server) scanAuditDepsTree(src string) (comps []db.AuditComponent, declared, corrupt int) {
	comps = make([]db.AuditComponent, 0, 64)
	seenPom := map[string]bool{}
	jars := 0
	dlls := 0
	lower := func(s string) string { return strings.ToLower(s) }
	err := filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // 单个不可读路径不中断整体
		}
		if d.IsDir() {
			name := d.Name()
			if name == "node_modules" || name == ".git" || name == "target" ||
				name == "build" || name == "dist" || name == ".gradle" {
				return fs.SkipDir
			}
			return nil
		}
		switch {
		case strings.HasSuffix(lower(path), ".jar"):
			jars++
			if jars > auditMaxJars {
				return fs.SkipDir
			}
			rel, _ := filepath.Rel(src, path)
			ji, jerr := javadeps.ScanJar(path, filepath.ToSlash(rel))
			gav := ji.GAV
			c := db.AuditComponent{
				GroupID:      gav.Group,
				ArtifactID:   gav.Artifact,
				Version:      gav.Version,
				Classifier:   gav.Classifier,
				Source:       "jar",
				JarRelPath:   filepath.ToSlash(rel),
				ClassCount:   ji.ClassCount,
				PackageCount: ji.PackageCount,
				SHA256:       ji.SHA256,
				Ecosystem:    "maven",
				GAVSource:    string(ji.GAVSource),
			}
			if p := gav.PURL(); p != "" {
				c.Purl = p
			}
			if ji.IsSources {
				c.Source = "sources_jar"
			}
			if jerr != nil || ji.Corrupt {
				c.Corrupt = true
				c.Err = ji.Err
				if jerr != nil {
					c.Err = jerr.Error()
				}
				corrupt++
				// 损坏 jar 也入库一行（UI 可见），GAV 退化为文件名。
				if c.ArtifactID == "" {
					c.ArtifactID = strings.TrimSuffix(filepath.Base(path), ".jar")
				}
			}
			if c.GroupID == "" && c.ArtifactID == "" {
				c.ArtifactID = strings.TrimSuffix(filepath.Base(path), ".jar")
			}
			comps = append(comps, c)
		case strings.HasSuffix(lower(path), "pom.xml"):
			if seenPom[path] {
				return nil
			}
			seenPom[path] = true
			data, rerr := os.ReadFile(path)
			if rerr != nil {
				return nil
			}
			rel, _ := filepath.Rel(src, path)
			deps, perr := javadeps.ParsePomDependencies(data, filepath.ToSlash(rel))
			if perr != nil {
				return nil
			}
			declared += len(deps)
			for _, dep := range deps {
				pc := db.AuditComponent{
					GroupID:    dep.Group,
					ArtifactID: dep.Artifact,
					Version:    dep.Version,
					Classifier: dep.Classifier,
					Source:     "pom",
					Scope:      dep.Scope,
					Resolved:   dep.Resolved,
					Ecosystem:  "maven",
				}
				// pom 声明的坐标可信（用户工程明文），但版本未解析时 purl 为空、
				// 不参与 CVE 匹配（诚实化：不猜版本）。
				gav := javadeps.GAV{Group: dep.Group, Artifact: dep.Artifact, Version: dep.Version, Classifier: dep.Classifier}
				if p := gav.PURL(); p != "" {
					pc.Purl = p
				}
				comps = append(comps, pc)
			}
		case strings.HasSuffix(lower(path), ".dll"):
			// SCA 多语言增量：.NET 程序集（bin/ 下常见，不反编译，
			// PE VERSIONINFO 读版本）。解析不出版本时诚实留空。
			dlls++
			if dlls > auditMaxJars {
				return fs.SkipDir
			}
			rel, _ := filepath.Rel(src, path)
			name, ver := scanDotNetDLL(path)
			c := db.AuditComponent{
				ArtifactID: name,
				Version:    ver,
				Source:     "dll",
				JarRelPath: filepath.ToSlash(rel),
				SHA256:     "",
				Ecosystem:  lockdeps.EcoNuGet,
				GAVSource:  "manifest", // DLL 名 ≠ NuGet 包名，命中标 review
			}
			if ver != "" {
				c.Purl = "pkg:nuget/" + name + "@" + ver
			}
			comps = append(comps, c)
		case strings.HasSuffix(lower(path), ".csproj"):
			// SCA 多语言增量：SDK 风格工程声明（PackageReference）。
			data, rerr := os.ReadFile(path)
			if rerr != nil {
				return nil
			}
			rel, _ := filepath.Rel(src, path)
			ldeps, perr := lockdeps.ParseCSProj(data, filepath.ToSlash(rel))
			if perr != nil {
				log.Printf("[audit-sca] %s 解析失败: %v", rel, perr)
				return nil
			}
			declared += len(ldeps)
			for _, ld := range ldeps {
				comps = append(comps, lockDepComponent(ld))
			}
		case strings.HasSuffix(lower(path), "packages.config"):
			// SCA 多语言增量：NuGet 经典钉版清单。
			data, rerr := os.ReadFile(path)
			if rerr != nil {
				return nil
			}
			rel, _ := filepath.Rel(src, path)
			ldeps, perr := lockdeps.ParsePackagesConfig(data, filepath.ToSlash(rel))
			if perr != nil {
				log.Printf("[audit-sca] %s 解析失败: %v", rel, perr)
				return nil
			}
			declared += len(ldeps)
			for _, ld := range ldeps {
				comps = append(comps, lockDepComponent(ld))
			}
		case strings.HasSuffix(lower(path), "package-lock.json") ||
			strings.HasSuffix(lower(path), "package.json") ||
			strings.HasSuffix(lower(path), "go.mod") ||
			strings.HasSuffix(lower(path), "requirements.txt") ||
			strings.HasSuffix(lower(path), "poetry.lock") ||
			strings.HasSuffix(lower(path), "composer.lock") ||
			strings.HasSuffix(lower(path), "composer.json") ||
			strings.HasSuffix(lower(path), "gemfile.lock") ||
			// 补齐生态：Rust / Dart / Elixir / JVM(Gradle,sbt) / Perl / CFML。
			strings.HasSuffix(lower(path), "cargo.lock") ||
			strings.HasSuffix(lower(path), "pubspec.lock") ||
			strings.HasSuffix(lower(path), "mix.lock") ||
			strings.HasSuffix(lower(path), "build.gradle") ||
			strings.HasSuffix(lower(path), "build.gradle.kts") ||
			strings.HasSuffix(lower(path), "build.sbt") ||
			strings.HasSuffix(lower(path), "cpanfile") ||
			strings.HasSuffix(lower(path), "box.json"):
			// SCA Phase 2：npm/go/pypi 锁定文件与声明清单（node_modules
			// 目录已在上方整体跳过，读到的都是工程自己的清单）。
			data, rerr := os.ReadFile(path)
			if rerr != nil {
				return nil
			}
			rel, _ := filepath.Rel(src, path)
			var ldeps []*lockdeps.Dep
			var lerr error
			switch strings.ToLower(d.Name()) {
			case "package-lock.json":
				ldeps, lerr = lockdeps.ParseNpmLock(data, filepath.ToSlash(rel))
			case "package.json":
				ldeps, lerr = lockdeps.ParseNpmPackageJSON(data, filepath.ToSlash(rel))
			case "go.mod":
				ldeps, lerr = lockdeps.ParseGoMod(data, filepath.ToSlash(rel))
			case "requirements.txt":
				ldeps, lerr = lockdeps.ParseRequirementsTxt(data, filepath.ToSlash(rel))
			case "poetry.lock":
				ldeps, lerr = lockdeps.ParsePoetryLock(data, filepath.ToSlash(rel))
			case "composer.lock":
				ldeps, lerr = lockdeps.ParseComposerLock(data, filepath.ToSlash(rel))
			case "composer.json":
				ldeps, lerr = lockdeps.ParseComposerJSON(data, filepath.ToSlash(rel))
			case "gemfile.lock":
				ldeps, lerr = lockdeps.ParseGemfileLock(data, filepath.ToSlash(rel))
			case "cargo.lock":
				ldeps, lerr = lockdeps.ParseCargoLock(data, filepath.ToSlash(rel))
			case "pubspec.lock":
				ldeps, lerr = lockdeps.ParsePubspecLock(data, filepath.ToSlash(rel))
			case "mix.lock":
				ldeps, lerr = lockdeps.ParseMixLock(data, filepath.ToSlash(rel))
			case "build.gradle", "build.gradle.kts", "build.sbt":
				ldeps, lerr = lockdeps.ParseGradle(data, filepath.ToSlash(rel))
			case "cpanfile":
				ldeps, lerr = lockdeps.ParseCpanfile(data, filepath.ToSlash(rel))
			case "box.json":
				ldeps, lerr = lockdeps.ParseBoxJSON(data, filepath.ToSlash(rel))
			}
			if lerr != nil {
				log.Printf("[audit-sca] %s 解析失败: %v", rel, lerr)
				return nil
			}
			declared += len(ldeps)
			for _, ld := range ldeps {
				comps = append(comps, lockDepComponent(ld))
			}
		}
		return nil
	})
	if err != nil {
		log.Printf("[audit-sca] walk %s: %v", src, err)
	}
	// 稳定排序：GAV 序，保证重复 ingest 与提示词截断确定性。
	sort.Slice(comps, func(i, j int) bool {
		a, b := comps[i], comps[j]
		if a.GroupID != b.GroupID {
			return a.GroupID < b.GroupID
		}
		if a.ArtifactID != b.ArtifactID {
			return a.ArtifactID < b.ArtifactID
		}
		return a.Version < b.Version
	})
	return comps, declared, corrupt
}

// isLockManifest 是否为 SCA 接入的锁定文件/声明清单（按文件名精确匹配）。
func isLockManifest(name string) bool {
	switch strings.ToLower(name) {
	case "package-lock.json", "package.json", "go.mod", "requirements.txt",
		"poetry.lock", "composer.lock", "composer.json", "gemfile.lock",
		"cargo.lock", "pubspec.lock", "mix.lock", "build.gradle",
		"build.gradle.kts", "build.sbt", "cpanfile", "box.json":
		return true
	}
	return false
}

// lockDepComponent 把 lockdeps.Dep 统一转成组件行（Trusted → GAVSource
// lockfile/manifest，与 jar/pom 的诚实化语义对齐）。
func lockDepComponent(ld *lockdeps.Dep) db.AuditComponent {
	locked := "manifest"
	if ld.Trusted {
		locked = "lockfile"
	}
	return db.AuditComponent{
		GroupID:    ld.Group, // Gradle/sbt 的 Maven groupId；其余生态留空
		ArtifactID: ld.Name,
		Version:    ld.Version,
		Source:     ld.Source,
		Scope:      map[bool]string{true: "dev", false: ""}[ld.Dev],
		Resolved:   ld.Resolved,
		Ecosystem:  ld.Ecosystem,
		Purl:       ld.PURL(),
		GAVSource:  locked,
	}
}

// auditComponentView 把组件行转成详情页 AuditComponent 视图形状
// （name/desc/version/fixed/ecosystem/counts）。
func auditComponentView(c *db.AuditComponent) map[string]any {
	name := c.GroupID + ":" + c.ArtifactID
	if c.GroupID == "" {
		name = c.ArtifactID
	}
	desc := map[string]string{}
	switch {
	case c.Source == "pom":
		desc["来源"] = "pom.xml 声明" + scopeSuffix(c.Scope, c.Resolved)
	case c.Source == "sources_jar":
		desc["来源"] = "sources jar"
	case c.Source == "dll":
		desc["来源"] = "bin 程序集（DLL 名≠包名，命中待复核）"
	case c.Source == "packages.config":
		desc["来源"] = "packages.config 钉版" + scopeSuffix(c.Scope, c.Resolved)
	case c.Source == "csproj":
		desc["来源"] = "csproj PackageReference 声明" + scopeSuffix(c.Scope, c.Resolved)
	case c.Source == "composer.lock":
		desc["来源"] = "composer.lock 锁定"
	case c.Source == "composer.json":
		desc["来源"] = "composer.json 声明"
	case c.Source == "Gemfile.lock":
		desc["来源"] = "Gemfile.lock 锁定"
	case c.Source == "package-lock":
		desc["来源"] = "package-lock 锁定"
	case c.Source == "package.json":
		desc["来源"] = "package.json 声明"
	case c.Source == "go.mod":
		desc["来源"] = "go.mod 声明（MVS 下界）"
	case c.Source == "requirements.txt":
		desc["来源"] = "requirements.txt 钉版"
	case c.Source == "poetry.lock":
		desc["来源"] = "poetry.lock 锁定"
	case c.Source == "Cargo.lock":
		desc["来源"] = "Cargo.lock 锁定"
	case c.Source == "pubspec.lock":
		desc["来源"] = "pubspec.lock 锁定"
	case c.Source == "mix.lock":
		desc["来源"] = "mix.lock 锁定"
	case c.Source == "build.gradle" || c.Source == "build.gradle.kts" || c.Source == "build.sbt":
		desc["来源"] = c.Source + " 声明（版本可能被解析改写）" + scopeSuffix(c.Scope, c.Resolved)
	case c.Source == "cpanfile":
		desc["来源"] = "cpanfile 声明（无 OSV 库，仅识别）"
	case c.Source == "box.json":
		desc["来源"] = "box.json 声明（无 OSV 库，仅识别）"
	default:
		desc["来源"] = "jar 索引"
	}
	if c.ClassCount > 0 {
		desc["类"] = fmt.Sprintf("%d 类 / %d 包", c.ClassCount, c.PackageCount)
	}
	if c.Corrupt {
		desc["状态"] = "损坏：" + c.Err
	}
	if c.Materialized {
		desc["源码"] = "已反编译落盘"
	}
	ds, _ := json.Marshal(desc)
	eco := c.Ecosystem
	if eco == "" {
		eco = "maven" // 旧数据回填前的兜底展示
	}
	return map[string]any{
		"name":      name,
		"desc":      string(ds), // 前端原样显示；紧凑 JSON 文本
		"version":   c.Version,
		"fixed":     "",
		"ecosystem": eco,
		"counts":    []int{0, 0, 0, 0},
	}
}

func scopeSuffix(scope string, resolved bool) string {
	parts := []string{}
	if scope != "" && scope != "compile" {
		parts = append(parts, "，scope="+scope)
	}
	if !resolved {
		parts = append(parts, "，版本未解析")
	}
	return strings.Join(parts, "")
}

func classIndexed(list []*db.AuditComponent) int {
	n := 0
	for _, c := range list {
		n += c.ClassCount
	}
	return n
}

// ---- HTTP 接口 ---------------------------------------------------------------

// auditListComponents GET /api/audit/projects/{id}/components
func (s *Server) auditListComponents(w http.ResponseWriter, r *http.Request) {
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
	list, err := st.ListAuditComponents(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if list == nil {
		list = []*db.AuditComponent{}
	}
	writeJSON(w, 200, map[string]any{"components": list, "total": len(list)})
}

// auditMaterializeComponent POST /api/audit/projects/{id}/components/materialize
// body {id: 组件行 id}。只反编译被点名的一个 jar，结果落 deps/<gav>/。
func (s *Server) auditMaterializeComponent(w http.ResponseWriter, r *http.Request) {
	st := s.auditStore()
	if st == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	projectID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	var body struct {
		ID int64 `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.ID <= 0 {
		writeErr(w, 400, "缺少组件 id")
		return
	}
	c, err := st.GetAuditComponent(body.ID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if c == nil || c.ProjectID != projectID {
		writeErr(w, 404, "组件不存在")
		return
	}
	if c.Corrupt {
		writeErr(w, 400, "该 jar 已损坏，无法反编译："+c.Err)
		return
	}
	if c.JarRelPath == "" {
		writeErr(w, 400, "该条目来自 pom 声明，未随包上传 jar，无法反编译")
		return
	}
	p, err := st.GetProject(projectID)
	if err != nil || p == nil {
		writeErr(w, 404, "项目不存在")
		return
	}
	jarAbs := filepath.Join(s.m.dir, "audit-code", fmt.Sprint(projectID), "src",
		filepath.FromSlash(c.JarRelPath))
	if _, err := os.Stat(jarAbs); err != nil {
		writeErr(w, 400, "jar 文件已不存在（项目可能已重传）")
		return
	}

	svc := s.depsService()
	if svc == nil {
		writeErr(w, 503, "依赖服务不可用")
		return
	}
	eng := svc.Decompiler.PickEngine()
	if eng == javadeps.EngineNone {
		writeErr(w, 400, "未找到可用反编译器（需 java + Vineflower/CFR，放入 data/tools/ 或配置 java 路径）")
		return
	}
	// 输出目录：audit-code/<pid>/deps/<group>.<artifact>-<version>/，
	// 落在项目自己的树里，后续批扫/对话都能用本地文件工具读到。
	gavName := strings.NewReplacer("/", "_", ".", "_").
		Replace(c.GroupID) + "-" + c.ArtifactID + "-" + c.Version
	dest := filepath.Join(s.m.dir, "audit-code", fmt.Sprint(projectID), "deps", gavName)
	if files, _, ok := countJavaFiles(dest); ok && files > 0 {
		// 已反编译过（或缓存命中落盘过）：直接复用。
		_ = st.MarkComponentMaterialized(c.ID)
		writeJSON(w, 200, map[string]any{"state": "cached", "files": files, "path": dest})
		return
	}
	res, err := svc.Decompiler.Decompile(r.Context(), jarAbs, dest)
	if err != nil {
		writeErr(w, 500, "反编译失败："+err.Error())
		return
	}
	_ = st.MarkComponentMaterialized(c.ID)
	writeJSON(w, 200, map[string]any{
		"state": "decompiled", "files": res.Files, "bytes": res.Bytes,
		"decompiler": string(res.Engine), "path": dest,
	})
}

// auditSCAContext 供审计引擎构建提示词：组件清单的紧凑 GAV 文本（截断到
// auditSCAPromptLimit 条），让 LLM 能结合已知组件版本识别组件相关漏洞模式。
func (s *Server) auditSCAContext(st *db.AuditStore, projectID int64) string {
	list, err := st.ListAuditComponents(projectID)
	if err != nil || len(list) == 0 {
		return ""
	}
	parts := make([]string, 0, min(len(list), auditSCAPromptLimit))
	for i, c := range list {
		if i >= auditSCAPromptLimit {
			break
		}
		if c.Corrupt || c.Source == "sources_jar" {
			continue
		}
		gav := c.GroupID + ":" + c.ArtifactID
		if c.Version != "" {
			gav += ":" + c.Version
		}
		parts = append(parts, gav)
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, "\n")
}

// countJavaFiles 统计目录下 .java 文件数与总字节（已反编译复用判断用）。
// 与 javadeps 内部的 countJavaAt 语义一致（该函数未导出，审计域本地实现）。
func countJavaFiles(dir string) (int, int64, bool) {
	var files int
	var bytes int64
	err := filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if strings.HasSuffix(d.Name(), ".java") {
			files++
			if info, ierr := d.Info(); ierr == nil {
				bytes += info.Size()
			}
		}
		return nil
	})
	if err != nil || files == 0 {
		return 0, 0, false
	}
	return files, bytes, true
}
