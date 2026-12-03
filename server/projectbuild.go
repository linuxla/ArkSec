package server

// POC 验证阶段懒拉起靶场（闭环验证原则）：
//
//	任务流程不再预构建/预启动 WEB 源码镜像——上传即扫描，扫描收尾进入漏洞
//	闭环验证时才按需「构建镜像 → 拉起靶标 → 真实触发 POC → 留存证据」。
//
//	ensureProjectTarget    靶场目标懒拉起（POC 验证阶段唯一拉起入口）
//	autoVerifyProjectVulns 扫描收尾后的自动闭环验证（懒拉起后逐漏洞验证）
//
// audit_projects.build_* 字段退化为内部缓存：记录懒拉起产物供跨漏洞/跨轮次
// 复用与项目间镜像隔离（filterProjectImages），不再对外暴露（JSON 已隐藏），
// 不再有独立状态机与手动构建端点。进程中断遗留的拉起进行态仍由启动清扫
// 统一落 failed，防止缓存卡死。
//
// 关键约束：
//   - ARTEX_VERIFY_MODE=off → 懒拉起直接报错（动态验证整体关闭）；
//   - Docker 不可用 / 内网网络未配置 → 返回明确错误，漏洞保持 unverified 供人工；
//   - 构建上下文 = 项目源码目录（单一顶层目录时取该目录），自带 Dockerfile
//     原样使用，否则复用指纹检测生成（构建产物只增不删，均不在审计扩展名
//     白名单内，不影响任务分析）；
//   - 拉起复用 rangeStartContainer（artex-sandbox 内网 / 资源限额 / 健康等待，
//     安全边界与手动拉起零漂移）；
//   - 单飞：同项目同时只允许一次懒拉起（auditProjBuild）。

import (
	"context"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

// auditProjBuild 项目级懒拉起单飞锁（按 projectID）。
var auditProjBuild sync.Map

// containerRunning 判断容器是否处于运行态（docker inspect，5s 超时）。
func containerRunning(name string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", "inspect", "-f", "{{.State.Running}}", name).Output()
	return err == nil && strings.TrimSpace(string(out)) == "true"
}

// ensureProjectTarget 靶场目标懒拉起（POC 验证阶段唯一入口）：
//   - 已有靶标且容器仍在运行 → 直接复用（跨漏洞/跨轮次不重复构建）；
//   - 否则清理旧容器/旧产物缓存，走「构建上下文 → Dockerfile → 构建镜像 →
//     artex-sandbox 内网拉起 → 健康等待」全流程，产物回写项目缓存。
//
// 失败一律返回带原因的 error（调用方多为后台 goroutine，靠日志与人工复核
// 材料留痕）；ASP.NET 项目失败/环境不兼容时自动落 replay/人工复核材料。
func (s *Server) ensureProjectTarget(st *db.AuditStore, p *db.AuditProject, logf func(string, ...any)) (string, error) {
	if verifyMode() == "off" {
		return "", fmt.Errorf("动态验证已关闭（ARTEX_VERIFY_MODE=off），无法拉起验证靶场")
	}
	// 单飞：同项目同时只允许一次懒拉起；占用中直接拒绝（自动批与手动闭环
	// 并发触发时后到者明确报错，不排队烧资源）。
	if _, busy := auditProjBuild.LoadOrStore(p.ID, struct{}{}); busy {
		return "", fmt.Errorf("该项目靶场正在拉起中，请稍后重试")
	}
	defer auditProjBuild.Delete(p.ID)

	// 1) 已有靶标且容器仍在运行 → 直接复用。
	if p.BuildTarget != "" && p.BuildContainer != "" && containerRunning(p.BuildContainer) {
		logf("复用运行中的靶场容器 %s → %s", p.BuildContainer, p.BuildTarget)
		return p.BuildTarget, nil
	}
	// 2) 宿主 Docker 环境（服务启动期机器高负载可能令 5s 探测超时误判，
	//    报错前带一次 10s 退避重试）。
	if !sbDockerAvailable() {
		time.Sleep(10 * time.Second)
		if !sbDockerAvailable() {
			return "", fmt.Errorf("宿主 Docker 守护进程不可用，无法拉起验证靶场")
		}
	}
	// 3) 旧容器残留清理（镜像保留：固定指纹 tag，重建仅重打 tag）。
	if p.BuildContainer != "" {
		_ = exec.Command("docker", "rm", "-f", p.BuildContainer).Run()
	}
	_ = st.ClearProjectBuildTarget(p.ID)
	p.BuildContainer, p.BuildTarget, p.BuildImage = "", "", ""

	// 4) 源码目录。
	srcRoot := filepath.Join(s.m.dir, filepath.FromSlash(p.SourceDir))
	if st1, err := os.Stat(srcRoot); err != nil || !st1.IsDir() {
		return "", fmt.Errorf("项目源码目录缺失：%s", srcRoot)
	}
	aspnet := srcHasAspNet(srcRoot) // 失败时自动转人工复核的判定依据（归一化前取）

	job := srcJobCreate()
	_ = st.UpdateProjectBuildMeta(p.ID, "", "", "", job.id)
	_ = st.UpdateProjectBuildState(p.ID, "queued", "")
	logs := func(f string, a ...any) {
		job.logf(f, a...)
		logf(f, a...)
	}
	logs("靶场目标懒拉起开始（POC 验证阶段，job=%s）", job.id)

	// 5) 构建上下文：源码目录根下有指纹/Dockerfile 直接用；否则若只有一个
	//    顶层目录（GitHub Download ZIP / Windows 打包布局）取该目录。ASP.NET
	//    项目通常无工程指纹，仅 .aspx/.cs，单目录也要下沉为上下文。
	//    不搬动源码根目录本身（任务分析路径锚点不动），编码归一化仅改字节。
	ctxRoot := srcRoot
	if !srcHasBuildFingerprint(srcRoot) {
		if single := srcSingleTopDir(srcRoot); single != "" &&
			(srcHasBuildFingerprint(single) || srcHasAspNet(single)) {
			ctxRoot = single
		}
	}
	logs("构建上下文：%s", ctxRoot)

	// 5b) ASP.NET 源码常见 GBK 文件名/内容：构建前就地归一化（幂等）。
	//     不归一化 BuildKit 会因非 UTF-8 路径直接拒绝构建上下文。
	if srcHasAspNet(ctxRoot) || srcHasAspNet(srcRoot) {
		if _, err := normalizeSourceEncoding(ctxRoot, logs); err != nil {
			logs("源码编码归一化警告：%v", err)
		}
	}

	// 6) Dockerfile：自带优先原样使用；否则生成器按指纹生成（ASP.NET 自动生成
	//    mono/xsp4 模板）。
	dockerfile := filepath.Join(ctxRoot, "Dockerfile")
	regen := true
	if data, err := os.ReadFile(dockerfile); err == nil {
		switch srcDockerfilePolicy(string(data)) {
		case "user":
			regen = false
			logs("检测到项目自带 Dockerfile，原样使用")
		case "keep":
			regen = false
			logs("检测到已固化的自愈 Dockerfile（generator=llm），直接复用")
		default: // refresh：引擎幂等生成物，按最新模板刷新（错误生成不再永久固化）
			logs("检测到引擎生成的 Dockerfile，刷新为最新模板")
		}
	}
	if regen {
		job.setStage("generating")
		df, err := srcGenerateDockerfile(ctxRoot, job)
		if err != nil {
			return "", s.pocRangeFail(st, p.ID, srcRoot, aspnet, err.Error(), logs)
		}
		if err := os.WriteFile(dockerfile, []byte(df), 0o644); err != nil {
			return "", s.pocRangeFail(st, p.ID, srcRoot, aspnet, "写入生成 Dockerfile 失败："+err.Error(), logs)
		}
	}

	// 7) 构建镜像（15 分钟超时 + LLM 自愈；日志流式进 job 环形缓冲）。
	image := srcImgPrefix + fmt.Sprintf("proj%d", p.ID) + ":" + job.id
	job.setStage("building")
	logs("开始构建镜像 %s（超时 %s）", image, srcBuildTimeout)
	if err := s.srcBuildWithHeal(image, ctxRoot, job); err != nil {
		return "", s.pocRangeFail(st, p.ID, srcRoot, aspnet, "镜像构建失败："+err.Error(), logs)
	}
	job.mu.Lock()
	job.image = image
	job.mu.Unlock()
	logs("镜像构建完成：%s", image)

	// 8) 拉起靶标（与手动拉起同一安全通道；vulnID=0 不做单漏洞回填）。
	job.setStage("starting")
	if !sbNetworkReady() {
		return "", s.pocRangeFail(st, p.ID, srcRoot, aspnet,
			"专用内网网络 artex-sandbox 未配置（运行 /opt/artex-sandbox/net-setup.sh），镜像已构建："+image, logs)
	}
	name, target, usedPort, err := s.rangeStartContainer(image, 0, nil, 0)
	if err != nil {
		return "", s.pocRangeFail(st, p.ID, srcRoot, aspnet, "靶场拉起失败："+err.Error(), logs)
	}

	// 9) 终态：产物回写内部缓存（供后续漏洞/轮次复用）。
	if err := st.UpdateProjectBuildMeta(p.ID, image, target, name, job.id); err != nil {
		log.Printf("[poc-range] project=%d 拉起产物回写失败: %v", p.ID, err)
	}
	_ = st.UpdateProjectBuildState(p.ID, "built", "")
	job.mu.Lock()
	job.target = target
	job.state = "done"
	job.mu.Unlock()

	// 9b) ASP.NET 环境兼容性兜底：容器起来了但动态页 500（典型：外部 SQL Server
	//     不可达）时自动落人工复核材料并标记漏洞，沙箱自动验证跳过（靶场保留
	//     供静态端点/人工重放使用）。避免只给一句「拉起成功」却验证空转。
	if aspnet {
		if ok, detail := aspnetRangeHealthy(target); !ok {
			reason := "靶场已运行但动态页面不可用（" + detail + "），环境依赖不兼容"
			msg := "已自动切换 replay/人工复核模式：" + reason
			if material := writeManualReviewPackage(p.ID, srcRoot, reason); material != "" {
				msg += "；复核材料：" + material
			}
			_ = st.UpdateProjectBuildState(p.ID, "built", msg)
			if n, merr := st.MarkVulnsManualReview(p.ID, msg); merr != nil || n > 0 {
				log.Printf("[poc-range] project=%d 人工复核标记 vulns=%d err=%v", p.ID, n, merr)
			}
			logs("%s", msg)
			return "", fmt.Errorf("%s", msg)
		}
	}
	logs("靶场就绪：%s → %s（端口 %d），POC 将对该目标在隔离内网中真实触发", name, target, usedPort)
	log.Printf("[poc-range] project=%d 靶场就绪 %s（%s → %s）", p.ID, name, image, target)
	return target, nil
}

// pocRangeFail 懒拉起统一失败出口：ASP.NET 项目构建/拉起失败时直接落 replay/
// 人工复核通道（生成材料包 + 漏洞复核标记），无需用户重传源码或手动切模式；
// 其余项目落 failed 原因，漏洞保持 unverified 供人工。
func (s *Server) pocRangeFail(st *db.AuditStore, projectID int64, srcRoot string, aspnet bool, reason string, logf func(string, ...any)) error {
	if !aspnet {
		_ = st.UpdateProjectBuildState(projectID, "failed", reason)
		logf("靶场懒拉起失败：%s", reason)
		return fmt.Errorf("%s", reason)
	}
	material := writeManualReviewPackage(projectID, srcRoot, reason)
	msg := "POC 验证阶段靶场拉起失败，已自动切换 replay/人工复核模式：" + reason + "；复核材料：" + material
	_ = st.UpdateProjectBuildState(projectID, "failed", msg)
	if n, merr := st.MarkVulnsManualReview(projectID, msg); merr != nil || n > 0 {
		log.Printf("[poc-range] project=%d 人工复核标记 vulns=%d err=%v", projectID, n, merr)
	}
	logf("%s", msg)
	return fmt.Errorf("%s", msg)
}

// sweepInterruptedBuildState 服务启动清扫（异步）：上次进程中断遗留的懒拉起
// 进行态与沙箱 running 态统一落失败终态，防止内部缓存卡死。
// DB 就绪前最多等待 30s（New 阶段 pg 可能尚未连接）。
func (s *Server) sweepInterruptedBuildState() {
	var st *db.AuditStore
	for i := 0; i < 30; i++ {
		if st = s.auditStore(); st != nil {
			break
		}
		time.Sleep(time.Second)
	}
	if st == nil {
		return
	}
	const reason = "服务重启中断，请在漏洞验证时重新拉起靶场"
	if n, err := st.SweepInterruptedBuilds(reason); err != nil {
		log.Printf("[poc-range] 启动清扫懒拉起态失败: %v", err)
	} else if n > 0 {
		log.Printf("[poc-range] 启动清扫：%d 个项目的懒拉起中断态已落 failed", n)
	}
	if n, err := st.SweepRunningSandboxStatus("服务重启中断，请重新验证"); err != nil {
		log.Printf("[poc-range] 启动清扫沙箱任务态失败: %v", err)
	} else if n > 0 {
		log.Printf("[poc-range] 启动清扫：%d 个漏洞的中断沙箱任务态已落失败", n)
	}
}

// writeManualReviewPackage 生成人工复核材料包（页面端点清单 + 原因 + 复核步骤）。
func writeManualReviewPackage(projectID int64, srcRoot, reason string) string {
	endpoints := listAspNetEndpoints(srcRoot, 30)
	var b strings.Builder
	b.WriteString("# 代码审计靶场人工复核材料包\n\n")
	fmt.Fprintf(&b, "- 项目 ID：%d\n- 原因：%s\n- 源码路径：%s\n- 复核模式：replay / 人工复核\n\n", projectID, reason, srcRoot)
	b.WriteString("## 候选验证入口（源码 .aspx 页面，供人工构造 HTTP 请求）\n")
	if len(endpoints) == 0 {
		b.WriteString("- （未在浅层目录发现 .aspx，请检查深层页面或 Web.config 路由规则）\n")
	}
	for _, p := range endpoints {
		fmt.Fprintf(&b, "- %s\n", p)
	}
	b.WriteString("\n## 复核步骤\n")
	b.WriteString("1. 对照漏洞详情页的源码位置与参数，从以上入口选取可达页面。\n")
	b.WriteString("2. 使用 Burp / curl 等工具按 PoC 思路人工重放请求，记录响应与证据。\n")
	b.WriteString("3. 将结论回填漏洞详情页（六档终认：confirmed/partial/reachable/code_smell/false_positive/not_reproduced）。\n")
	material := filepath.Join(filepath.Dir(srcRoot), "manual-review.md")
	if err := os.WriteFile(material, []byte(b.String()), 0o644); err != nil {
		log.Printf("[poc-range] project=%d 人工复核材料写入失败: %v", projectID, err)
		return "（材料写入失败：" + err.Error() + "）"
	}
	return material
}

// aspnetRangeHealthy 靶场健康探测：动态页可返回 <500 视为可验证；
// 全部 500/超时说明外部依赖（如 SQL Server）不可达，需人工复核。
func aspnetRangeHealthy(target string) (bool, string) {
	client := &http.Client{Timeout: 15 * time.Second}
	base := strings.TrimRight(target, "/")
	last := "无响应"
	// xsp4 首次请求要动态编译，给两次机会（间隔 6 秒）。
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			time.Sleep(6 * time.Second)
		}
		for _, p := range []string{"/", "/index.aspx"} {
			resp, err := client.Get(base + p)
			if err != nil {
				last = p + " → " + err.Error()
				continue
			}
			resp.Body.Close()
			code := resp.StatusCode
			last = fmt.Sprintf("%s → HTTP %d", p, code)
			// 404 不是健康（页面不存在）；仅 2xx/3xx/401/403 视为可验证。
			if (code >= 200 && code < 400) || code == 401 || code == 403 {
				return true, last
			}
		}
	}
	return false, last
}

// listAspNetEndpoints 浅层扫描 .aspx 页面，返回相对源码根的路径（最多 limit 个）。
func listAspNetEndpoints(root string, limit int) []string {
	var out []string
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || len(out) >= limit {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if name == "bin" || name == "obj" || name == "App_Data" || strings.HasPrefix(name, ".") {
				return fs.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(strings.ToLower(d.Name()), ".aspx") {
			rel, rerr := filepath.Rel(root, path)
			if rerr == nil {
				out = append(out, filepath.ToSlash(rel))
			}
		}
		return nil
	})
	return out
}

// srcHasBuildFingerprint 根目录是否具备构建指纹（Dockerfile 或五类工程清单）。
func srcHasBuildFingerprint(root string) bool {
	for _, name := range []string{"Dockerfile", "requirements.txt", "package.json",
		"go.mod", "pom.xml", "composer.json", "index.php", "build.gradle", "build.gradle.kts"} {
		if st, err := os.Stat(filepath.Join(root, name)); err == nil && !st.IsDir() {
			return true
		}
	}
	return false
}

// srcSingleTopDir 根目录下只有一个子目录且无散落文件时返回该目录路径，否则空串。
func srcSingleTopDir(root string) string {
	ents, err := os.ReadDir(root)
	if err != nil {
		return ""
	}
	var dirs int
	var only string
	for _, e := range ents {
		if e.IsDir() {
			dirs++
			only = e.Name()
		} else {
			return "" // 顶层有散落文件，以根为准
		}
	}
	if dirs == 1 {
		return filepath.Join(root, only)
	}
	return ""
}

// ---------- 扫描完成后的自动闭环验证 ----------

// autoVerifyMax 自动验证漏洞数上限（环境变量 ARTEX_AUTOVERIFY_MAX 覆盖，默认 5）。
func autoVerifyMax() int {
	if n, err := strconv.Atoi(strings.TrimSpace(os.Getenv("ARTEX_AUTOVERIFY_MAX"))); err == nil && n > 0 {
		return n
	}
	return 5
}

// autoVerifyProjectVulns 扫描收尾后自动闭环验证：条件全部满足才启动——
// ARTEX_VERIFY_MODE=sandbox、LLM 已激活、项目有源码目录。靶场目标在验证阶段
// 懒拉起（ensureProjectTarget：已有容器直接复用，否则构建镜像并拉起），随后
// 队列取未验证漏洞（verify_result='unverified'）按严重度升序，上限
// autoVerifyMax()；逐个串行复用 runAutoVerify（结果照常落 verify.sandbox
// 六档 + 人工复核/手动重验入口不受影响）。
func (s *Server) autoVerifyProjectVulns(st *db.AuditStore, projectID int64) {
	if verifyMode() != "sandbox" {
		return
	}
	s.cfgMu.Lock()
	prov, on := s.llmProv, s.llmOn
	s.cfgMu.Unlock()
	if !on || prov == nil {
		log.Printf("[auto-verify] project=%d LLM 未激活，跳过自动验证", projectID)
		return
	}
	p, err := st.GetProject(projectID)
	if err != nil || p == nil || p.SourceDir == "" {
		return
	}
	srcRoot := filepath.Join(s.m.dir, filepath.FromSlash(p.SourceDir))
	if st1, err := os.Stat(srcRoot); err != nil || !st1.IsDir() {
		return
	}
	plog := func(f string, a ...any) {
		log.Printf("[auto-verify] project=%d "+f, append([]any{projectID}, a...)...)
	}
	// 靶场目标懒拉起（POC 验证阶段）：失败即跳过本轮，漏洞保持 unverified
	// 供人工复核/手动重验；ASP.NET 环境不兼容已自动落人工复核材料。
	target, terr := s.ensureProjectTarget(st, p, plog)
	if terr != nil {
		if strings.Contains(terr.Error(), "已自动切换 replay/人工复核") {
			log.Printf("[auto-verify] project=%d 已自动切换人工复核，跳过沙箱自动验证", projectID)
			return
		}
		log.Printf("[auto-verify] project=%d 靶场懒拉起失败，本轮跳过自动验证: %v", projectID, terr)
		return
	}
	vulns, err := st.ListVulnsUnverified(projectID, autoVerifyMax())
	if err != nil {
		log.Printf("[auto-verify] project=%d 未验证漏洞查询失败: %v", projectID, err)
		return
	}
	if len(vulns) == 0 {
		log.Printf("[auto-verify] project=%d 无待验证漏洞", projectID)
		return
	}
	log.Printf("[auto-verify] project=%d 自动闭环验证 %d 个漏洞（靶场 %s）", projectID, len(vulns), target)
	for _, v := range vulns {
		// 单飞锁与手动 auto-verify 端点共用：同漏洞并发触发直接跳过。
		if _, busy := auditSBActive.LoadOrStore(v.ID, struct{}{}); busy {
			continue
		}
		if _, busy := auditGenActive.LoadOrStore(v.ID, struct{}{}); busy {
			auditSBActive.Delete(v.ID)
			continue
		}
		_ = sbUpdateSandboxFields(st, v.ID, map[string]any{
			"status": "running", "auto": true, "network": "intranet", "target": target,
			"verdict": "", "evidence": "", "rounds_done": 0, "rounds_max": sbAutoMaxRounds,
			"attempts": []any{}, "gen_status": "running", "auto_started_at": sbNow(),
		})
		s.runAutoVerify(st, v, srcRoot, prov, "intranet", target)
		auditSBActive.Delete(v.ID)
		auditGenActive.Delete(v.ID)
	}
	log.Printf("[auto-verify] project=%d 自动闭环验证批次结束", projectID)
}
