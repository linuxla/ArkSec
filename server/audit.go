package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// 代码审计域 API：分析项目（列表/详情/创建/删除/WebHook）、扫描触发、
// 跨项目漏洞工单池（筛选/详情/状态流转/审核留痕/CSV 导出）。
// 真实扫描引擎见 auditengine.go（批扫式 LLM 流水线）；startAuditScan 为统一
// 调度入口，上传自动触发与手动触发共用。

func (s *Server) auditStore() *db.AuditStore {
	if s.m == nil || s.m.pg == nil {
		return nil
	}
	return s.m.pg.Audit()
}

// ---- 项目 ------------------------------------------------------------------

func (s *Server) auditListProjects(w http.ResponseWriter, r *http.Request) {
	st := s.auditStore()
	if st == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	q := r.URL.Query()
	f := db.AuditProjectFilter{
		Q:        q.Get("q"),
		Status:   q.Get("status"),
		Severity: q.Get("severity"),
		Limit:    atoiDefault(q.Get("limit"), 50),
		Offset:   atoiDefault(q.Get("offset"), 0),
	}
	projects, total, err := st.ListProjects(f)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"projects": projects, "total": total})
}

func (s *Server) auditCreateProject(w http.ResponseWriter, r *http.Request) {
	st := s.auditStore()
	if st == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var in struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		RepoURL     string `json:"repo_url"`
		Branch      string `json:"branch"`
		Creator     string `json:"creator"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		writeErr(w, 400, "invalid json body")
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		writeErr(w, 400, "项目名称不能为空")
		return
	}
	if in.Branch == "" {
		in.Branch = "main"
	}
	p := &db.AuditProject{
		Name: in.Name, Description: strings.TrimSpace(in.Description),
		RepoURL: strings.TrimSpace(in.RepoURL), Branch: in.Branch,
		Creator: in.Creator, ScanStatus: "idle",
		Languages: json.RawMessage("[]"), Engines: json.RawMessage(`["LogicAgent"]`),
		ThreatModel: json.RawMessage("{}"), Components: json.RawMessage("[]"),
		SCAStats: json.RawMessage("{}"), Webhook: json.RawMessage("{}"),
	}
	id, err := st.CreateProject(p)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	proj, _ := st.GetProject(id)
	writeJSON(w, 200, map[string]any{"project": proj})
}

func (s *Server) auditGetProject(w http.ResponseWriter, r *http.Request) {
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
	p, err := st.GetProject(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if p == nil {
		writeErr(w, 404, "项目不存在")
		return
	}
	scans, _ := st.ListScans(id)
	writeJSON(w, 200, map[string]any{"project": p, "scans": scans})
}

func (s *Server) auditDeleteProject(w http.ResponseWriter, r *http.Request) {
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
	// 可选 ?with_images=1：容器级联销毁后，对该项目关联镜像执行引用检查
	// （排除本项目自身引用——项目行即将删除），无外部引用才 docker rmi。
	// 被其它项目/漏洞引用的镜像跳过并在响应中说明原因，绝不强制删除。
	withImages := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("with_images")), "1")
	// Docker 侧清理：销毁该项目关联的全部靶场容器（项目级 build_container +
	// 漏洞级 sandbox.range_name），防止删除后容器变孤儿持续占用端口/内存。
	names, _ := st.ListProjectRangeContainers(id)
	removedContainers := make([]string, 0, len(names))
	for _, n := range names {
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		if err := exec.CommandContext(ctx, "docker", "rm", "-f", n).Run(); err == nil {
			removedContainers = append(removedContainers, n)
		}
		cancel()
	}
	removedImages, skippedImages := []string{}, []map[string]any{}
	if withImages {
		buildImage, vulnImgs, _ := st.ListProjectImages(id)
		seen := map[string]bool{}
		for _, img := range append([]string{buildImage}, vulnImgs...) {
			img = strings.TrimSpace(img)
			if img == "" || seen[img] || strings.HasPrefix(img, "artex-sandbox") {
				continue // 沙箱执行镜像与空值跳过
			}
			seen[img] = true
			refs, _ := st.ListImageRefs(img, id) // 排除本项目自引用
			if len(refs) > 0 {
				skippedImages = append(skippedImages, map[string]any{
					"image": img, "refs": refs,
					"reason": "仍被其他项目/漏洞验证记录引用，已保留",
				})
				continue
			}
			// 容器已在上一步销毁；防御性再查一次残留容器。
			if out, e := exec.Command("docker", "ps", "-a", "--filter", "ancestor="+img,
				"--format", "{{.Names}}").Output(); e == nil && strings.TrimSpace(string(out)) != "" {
				skippedImages = append(skippedImages, map[string]any{
					"image": img, "reason": "仍有容器引用（含停止态）： " + strings.TrimSpace(string(out)),
				})
				continue
			}
			ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
			if err := exec.CommandContext(ctx, "docker", "rmi", img).Run(); err == nil {
				removedImages = append(removedImages, img)
			} else {
				cancel()
				skippedImages = append(skippedImages, map[string]any{
					"image": img, "reason": "docker rmi 执行失败（可能镜像层被共享）",
				})
				continue
			}
			cancel()
		}
	}
	ok, err := st.DeleteProject(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !ok {
		writeErr(w, 404, "项目不存在")
		return
	}
	// 任务目录一致性清理：任务记录删除后同步移除 data/audit-code/<id>
	// （src 解压根 / deps 依赖反编译 / archive 原始包），避免目录残留成孤儿。
	// 此前删除只清 DB+容器，目录长期累积（实测 audit-code 达 GB 级）。
	// 删除失败不回滚 DB（任务记录为准），通过 dir_error 上报前端并留日志。
	dirRemoved, dirBytes, dirErr := s.auditRemoveProjectDir(id)
	if len(removedContainers) > 0 || len(removedImages) > 0 || len(skippedImages) > 0 || dirErr != "" {
		log.Printf("[audit] project=%d 删除完成：容器 %v，镜像 %v，跳过镜像 %d，目录清理=%v(%s)",
			id, removedContainers, removedImages, len(skippedImages), dirRemoved, dirErr)
	}
	writeJSON(w, 200, map[string]any{
		"ok": true, "removed_containers": removedContainers,
		"removed_images": removedImages, "skipped_images": skippedImages,
		"dir_removed": dirRemoved, "dir_bytes": dirBytes, "dir_error": dirErr,
	})
}

// auditCodeDir 计算任务目录 data/audit-code/<id> 并做防误删校验：
// id 必须为正整数（URL 解析产物，路径段为纯数字），且结果目录必须恰好位于
// audit-code 根下一层（Clean 后父目录比对，杜绝任何形式的路径逃逸）。
func auditCodeDir(dataDir string, id int64) (string, error) {
	if id <= 0 {
		return "", fmt.Errorf("非法项目 id: %d", id)
	}
	root := filepath.Clean(filepath.Join(dataDir, "audit-code"))
	dir := filepath.Clean(filepath.Join(root, fmt.Sprint(id)))
	if filepath.Dir(dir) != root {
		return "", fmt.Errorf("路径守卫拦截: %s 不在 %s 下一层", dir, root)
	}
	return dir, nil
}

// auditRemoveProjectDir 删除并校验任务目录。目录不存在视为已一致（幂等）；
// RemoveAll 失败或删除后复查仍存在时返回 errText（不阻塞响应——DB 已删，
// 目录成孤儿，日志留痕待人工/回收处理）。
func (s *Server) auditRemoveProjectDir(id int64) (removed bool, freed int64, errText string) {
	dir, err := auditCodeDir(s.m.dir, id)
	if err != nil {
		return false, 0, err.Error()
	}
	if _, statErr := os.Stat(dir); statErr != nil {
		if os.IsNotExist(statErr) {
			log.Printf("[audit] project=%d 目录不存在，跳过清理: %s", id, dir)
			return true, 0, ""
		}
		return false, 0, fmt.Sprintf("目录状态检查失败: %v", statErr)
	}
	freed = auditDirSize(dir)
	if rmErr := os.RemoveAll(dir); rmErr != nil {
		return false, freed, fmt.Sprintf("目录删除失败: %v", rmErr)
	}
	if _, statErr := os.Stat(dir); statErr == nil {
		return false, freed, "目录删除后复查仍存在（可能被进程占用），请人工检查"
	}
	log.Printf("[audit] project=%d 磁盘目录已清理: %s（释放 %d 字节）", id, dir, freed)
	return true, freed, ""
}

// auditDirSize 统计目录体积（删除前调用，用于日志与前端提示；出错不阻塞删除）。
func auditDirSize(dir string) int64 {
	var total int64
	_ = filepath.WalkDir(dir, func(_ string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if info, infoErr := d.Info(); infoErr == nil {
			total += info.Size()
		}
		return nil
	})
	return total
}

func (s *Server) auditPatchProject(w http.ResponseWriter, r *http.Request) {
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
	var in struct {
		Webhook json.RawMessage `json:"webhook"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		writeErr(w, 400, "invalid json body")
		return
	}
	if len(in.Webhook) == 0 {
		writeErr(w, 400, "webhook 字段不能为空")
		return
	}
	if err := st.UpdateProjectWebhook(id, in.Webhook); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	p, _ := st.GetProject(id)
	writeJSON(w, 200, map[string]any{"project": p})
}

// auditTriggerScan 触发扫描。占位执行器见文件头注释。
func (s *Server) auditTriggerScan(w http.ResponseWriter, r *http.Request) {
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
	p, err := st.GetProject(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if p == nil {
		writeErr(w, 404, "项目不存在")
		return
	}
	if p.ScanStatus == "running" {
		writeErr(w, 409, "已有扫描进行中")
		return
	}
	var in struct {
		Mode    string `json:"mode"`
		Trigger string `json:"trigger"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in)
	}
	if in.Mode == "" {
		in.Mode = "标准"
	}
	if in.Trigger == "" {
		in.Trigger = "手动"
	}
	scanID, err := st.CreateScan(id, in.Mode, in.Trigger, p.CommitSHA, p.CommitMsg)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	log.Printf("[audit] project=%d（%s）启动扫描 scan=%d mode=%s trigger=%s", id, p.Name, scanID, in.Mode, in.Trigger)
	// 引擎调度入口：A/B 改造后由 startAuditScan 统一分发（上传与手动触发共用）。
	s.startAuditScan(st, scanID, id)
	writeJSON(w, 200, map[string]any{"scan_id": scanID, "status": "running"})
}

// startAuditScan 扫描调度入口：所有触发方式（上传自动 / 手动按钮）统一经过
// 这里。真实引擎见 auditengine.go（批扫式 LLM 流水线，替换原占位执行器）。
func (s *Server) startAuditScan(st *db.AuditStore, scanID, projectID int64) {
	go s.runAuditScan(st, scanID, projectID)
}

// auditResetAnalysis POST /api/audit/projects/{id}/analysis-reset
// "删除旧分析任务并重建"：清空该项目的扫描记录、漏洞工单、组件清单并复位
// 扫描状态 → 用现有源码树重新扫描组件（SCA 多语言识别）→ 立即启动一次新
// 扫描。与逐项手动操作等价但原子，用于源码补传/SCA 能力升级后的整体重跑。
func (s *Server) auditResetAnalysis(w http.ResponseWriter, r *http.Request) {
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
	p, err := st.GetProject(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if p == nil {
		writeErr(w, 404, "项目不存在")
		return
	}
	if p.ScanStatus == "running" {
		writeErr(w, 409, "已有扫描进行中，请先停止后再重建分析任务")
		return
	}
	var in struct {
		Mode string `json:"mode"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in)
	}
	if in.Mode == "" {
		in.Mode = "标准"
	}

	// 1) 清场：扫描记录 + 漏洞工单 + 组件清单，复位项目行扫描状态。
	if err := st.ResetProjectAnalysis(id); err != nil {
		writeErr(w, 500, "清空旧分析任务失败："+err.Error())
		return
	}
	log.Printf("[audit] project=%d（%s）旧分析任务已清空（扫描/漏洞/组件），开始重建", id, p.Name)

	// 2) 组件重扫：现有 src 树重新识别（多语言：jar/pom/dll/packages.config/
	//    csproj/npm/go/pypi/composer/Gemfile）。
	src := filepath.Join(s.m.dir, "audit-code", fmt.Sprint(id), "src")
	if fi, serr := os.Stat(src); serr == nil && fi.IsDir() {
		s.ingestAuditComponents(st, id, src)
	} else {
		log.Printf("[audit] project=%d 组件重扫跳过：src 目录不存在", id)
	}

	// 3) 新扫描（与手动触发同一通道）。
	scanID, err := st.CreateScan(id, in.Mode, "重建", p.CommitSHA, p.CommitMsg)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.startAuditScan(st, scanID, id)
	writeJSON(w, 200, map[string]any{"scan_id": scanID, "status": "running"})
}

// auditStopScan 停止进行中的扫描：POST /api/audit/scans/{id}/stop。
// 先把 scan 置为 stopping（引擎随后把当前批次跑完落 stopped），再通过
// auditScanCancels 注册表向引擎 goroutine 发取消信号。
func (s *Server) auditStopScan(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "无效的扫描 ID")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	ok, err := pg.Audit().SetScanStopping(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !ok {
		writeErr(w, 409, "扫描不在进行中，无法停止")
		return
	}
	if cf, loaded := auditScanCancels.Load(id); loaded {
		if cancel, okc := cf.(context.CancelFunc); okc {
			cancel()
		}
	}
	log.Printf("[audit] scan=%d 收到停止请求，等待当前批次完成", id)
	writeJSON(w, 200, map[string]any{"ok": true, "status": "stopping"})
}

// auditPauseScan 暂停进行中的扫描：POST /api/audit/scans/{id}/pause。
// 先把 scan 置为 pausing（running → pausing），再向 auditScanPauses 注册表
// 存入信号通道——引擎在**当前批次跑完后**的批次边界挂起（不打断进行中的
// LLM 调用），暂停期间已落库的结论全部保留。
func (s *Server) auditPauseScan(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "无效的扫描 ID")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	ok, err := pg.Audit().SetScanPausing(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !ok {
		writeErr(w, 409, "扫描不在进行中，无法暂停")
		return
	}
	// 已存在未消费的暂停信号则复用（重复点暂停幂等）。
	if _, loaded := auditScanPauses.LoadOrStore(id, make(chan struct{})); !loaded {
		log.Printf("[audit] scan=%d 收到暂停请求，当前批次完成后挂起", id)
	}
	writeJSON(w, 200, map[string]any{"ok": true, "status": "pausing"})
}

// auditResumeScan 继续已暂停的扫描：POST /api/audit/scans/{id}/resume。
// paused → running 并 close 信号通道唤醒挂起中的引擎；若引擎尚未到达暂停点
// （仍 pausing），移除信号让引擎跳过挂起直接继续。恢复时引擎按暂停耗时
// 折算剩余预算（暂停不消耗墙钟预算）。
func (s *Server) auditResumeScan(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "无效的扫描 ID")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	ok, err := pg.Audit().SetScanResuming(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !ok {
		writeErr(w, 409, "扫描不在暂停状态，无法继续")
		return
	}
	if ch, loaded := auditScanPauses.LoadAndDelete(id); loaded {
		if c, okc := ch.(chan struct{}); okc {
			close(c)
		}
	}
	log.Printf("[audit] scan=%d 收到继续请求", id)
	writeJSON(w, 200, map[string]any{"ok": true, "status": "running"})
}

// auditScanState 扫描进度轮询：GET /api/audit/projects/{id}/scan-state。
// 返回该项目最近一次扫描的 {scan_id, status, phase, intent_done, intent_total,
// elapsed_ms, error}；无扫描时 scan_id=null。
func (s *Server) auditScanState(w http.ResponseWriter, r *http.Request) {
	st := s.auditStore()
	if st == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid id")
		return
	}
	scans, err := st.ListScans(id)
	if err != nil {
		writeErr(w, 500, "查询扫描失败："+err.Error())
		return
	}
	if len(scans) == 0 {
		writeJSON(w, 200, map[string]any{"scan_id": nil, "status": "idle"})
		return
	}
	latest := scans[0]
	prog, err := st.GetScanProgress(latest.ID)
	if err != nil || prog == nil {
		writeErr(w, 500, "查询进度失败："+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"scan_id": latest.ID, "status": prog.Status, "phase": prog.Phase,
		"intent_done": prog.IntentDone, "intent_total": prog.IntentTotal,
		"elapsed_ms": prog.DurationMs, "error": prog.Error,
	})
}

// ---- 漏洞工单池 --------------------------------------------------------------

func (s *Server) auditListVulns(w http.ResponseWriter, r *http.Request) {
	st := s.auditStore()
	if st == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	q := r.URL.Query()
	pid, _ := strconv.ParseInt(q.Get("project_id"), 10, 64)
	f := db.AuditVulnFilter{
		Q:         q.Get("q"),
		Severity:  q.Get("severity"),
		Status:    q.Get("status"),
		Verify:    q.Get("verify"),
		Category:  q.Get("category"),
		Source:    q.Get("source"),
		Engine:    q.Get("engine"),
		ProjectID: pid,
		Limit:     atoiDefault(q.Get("limit"), 50),
		Offset:    atoiDefault(q.Get("offset"), 0),
	}
	vulns, total, err := st.ListVulns(f)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	counts, _ := st.VulnStatusCounts()
	cats, _ := st.ListVulnCategories()
	writeJSON(w, 200, map[string]any{"vulns": vulns, "total": total, "counts": counts, "categories": cats})
}

// auditExportVulns CSV 导出（不带分页，按当前筛选导全量）。
func (s *Server) auditExportVulns(w http.ResponseWriter, r *http.Request) {
	st := s.auditStore()
	if st == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	q := r.URL.Query()
	f := db.AuditVulnFilter{
		Q: q.Get("q"), Severity: q.Get("severity"), Status: q.Get("status"),
		Verify: q.Get("verify"), Category: q.Get("category"),
		Source: q.Get("source"), Engine: q.Get("engine"),
	}
	// project_id 可选：项目详情页「下载报告」按单项目导出。
	if pid, perr := strconv.ParseInt(q.Get("project_id"), 10, 64); perr == nil && pid > 0 {
		f.ProjectID = pid
	}
	vulns, _, err := st.ListVulns(f)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var b strings.Builder
	b.WriteString("漏洞编号,标题,严重程度,状态,复核结果,分类,CWE,来源,所属项目,发现文件,扫描引擎\n")
	for _, v := range vulns {
		line := fmt.Sprintf("%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n",
			csvCell(v.VulnNo), csvCell(v.Title), csvCell(v.Severity), csvCell(v.Status),
			csvCell(v.VerifyResult), csvCell(v.Category), csvCell(v.CWE), csvCell(v.Source),
			csvCell(v.ProjectName), csvCell(v.FilePath), csvCell(string(v.Engines)))
		b.WriteString(line)
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename=audit-vulns.csv")
	_, _ = w.Write([]byte("\xEF\xBB\xBF" + b.String()))
}

func csvCell(s string) string {
	s = strings.ReplaceAll(s, "\"", "\"\"")
	return "\"" + s + "\""
}

// isEmptyAuditRaw JSONB 空值判定：NULL / null / {} / [] 都算「详情页无内容」。
func isEmptyAuditRaw(b json.RawMessage) bool {
	switch strings.TrimSpace(string(b)) {
	case "", "null", "{}", "[]":
		return true
	}
	return false
}

// applyAuditBaselineFallback 为存量漏洞（富化从未跑/跑失败/LLM 未激活）在响应侧
// 补齐详情六字段的静态基线。不回写数据库：真实 AI 富化仍是唯一权威数据源，
// 这里只保证用户点开详情页时不会看到十个空页签。
func applyAuditBaselineFallback(v *db.AuditVuln) {
	line := 0
	if v.LineNo != nil {
		line = *v.LineNo
	}
	base := buildAuditBaseline(auditBaselineInput{
		Severity: v.Severity, CWE: v.CWE, FilePath: v.FilePath, LineNo: line,
		Description: v.Description, Cause: v.Cause, TriggerCond: v.TriggerCond,
		SinkChain: v.SinkChain, Evidence: auditEvidenceNote(v.Evidence),
	})
	if isEmptyAuditRaw(v.Recheck) {
		v.Recheck = base["recheck"]
	}
	if isEmptyAuditRaw(v.Verify) {
		v.Verify = base["verify"]
	}
	if isEmptyAuditRaw(v.Patch) {
		v.Patch = base["patch"]
	}
	if isEmptyAuditRaw(v.Impact) {
		v.Impact = base["impact"]
	}
	if isEmptyAuditRaw(v.Exploit) {
		v.Exploit = base["exploit"]
	}
}

func (s *Server) auditGetVuln(w http.ResponseWriter, r *http.Request) {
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
	v, err := st.GetVuln(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if v == nil {
		writeErr(w, 404, "漏洞不存在")
		return
	}
	// 存量/富化失败漏洞的详情六字段静态兜底（不回写库，AI 富化仍优先）。
	applyAuditBaselineFallback(v)
	// 读取时兜底：存量漏洞 trace_graph 为空（NULL / null / 空对象 {}）但
	// sink_chain 非空时，用同一确定性算法在响应侧补全链路图（不回写库，
	// 数据含义与业务流程不变），使链路图展示条件收敛为「漏洞含污点调用链即可见」。
	tgStr := string(v.TraceGraph)
	if len(v.TraceGraph) == 0 || tgStr == "null" || tgStr == "{}" {
		if tg := traceGraphForVuln(v); tg != nil {
			v.TraceGraph = tg
		}
	}
	writeJSON(w, 200, map[string]any{"vuln": v})
}

var auditVulnStatuses = map[string]bool{
	"pending": true, "processing": true, "fixed": true, "whitelisted": true, "false_positive": true,
}

// auditUpdateVulnStatus 状态流转（含审核说明，写 audit_events 留痕）。
func (s *Server) auditUpdateVulnStatus(w http.ResponseWriter, r *http.Request) {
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
	var in struct {
		Status string `json:"status"`
		Note   string `json:"note"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		writeErr(w, 400, "invalid json body")
		return
	}
	if !auditVulnStatuses[in.Status] {
		writeErr(w, 400, "非法状态: "+in.Status)
		return
	}
	if err := st.UpdateVulnStatus(id, in.Status, strings.TrimSpace(in.Note), "user"); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	v, _ := st.GetVuln(id)
	writeJSON(w, 200, map[string]any{"vuln": v})
}

// auditReviewVuln 提交审核（不改状态，仅留痕）。
func (s *Server) auditReviewVuln(w http.ResponseWriter, r *http.Request) {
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
	var in struct {
		Status string `json:"status"`
		Note   string `json:"note"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		writeErr(w, 400, "invalid json body")
		return
	}
	if err := st.ReviewVuln(id, in.Status, strings.TrimSpace(in.Note), "user"); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
