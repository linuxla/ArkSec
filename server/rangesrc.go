package server

// 自动靶场 · 源码接入 → 自动构建镜像 → 服务拉起（Phase C 第 2 步增量）。
//
//	POST /api/audit/range/source-build        multipart 上传源码包（tar/tar.gz/tgz/zip）
//	GET  /api/audit/range/source-build/status 查询构建 job 状态（?id= 轮询）
//
// 流程：保存上传包 → stdlib 解压（tar/gzip/zip，防 Zip-Slip 与炸弹）→ 剥离单一
// 顶层目录 → 根目录指纹检测（源码自带 Dockerfile 优先原样使用；否则按
// requirements.txt / package.json / go.mod / pom.xml / composer.json|index.php
// 生成基础 Dockerfile）→ docker build（异步 job：pip/npm/maven 耗时分钟级，
// 日志流式进环形缓冲）→ 复用 rangeStartContainer 拉起 → 健康等待 → 回填 vuln
// 验证目标 → 前端轮询感知。
//
// 边界：
//   ① 上传包 ≤ 200MB；解压条目 ≤ 2 万、总量 ≤ 1GB（zip 炸弹防线）；
//   ② 解压拒绝 ".." 相对路径与符号链接条目（Zip-Slip / 链接逃逸）；
//   ③ 镜像 tag 固定 artex-src- 前缀并净化（小写字母数字._-，≤32 字符），
//      构建上下文独立临时目录，构建命令 exec.Command 直调 docker 不经 shell；
//   ④ 构建成功后删除源码临时目录（镜像已成型，ARTEX_SRC_KEEP=1 调试期保留）；
//      job 保留最近 srcJobKeep 个供状态查询；
//   ⑤ 拉起与手动 range/up 走完全同一通道（artex-sandbox 内网 + 资源限额 +
//      no-new-privileges + 健康等待 + 失败清理），安全边界零漂移。

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	srcUploadMax    = 220 << 20        // 上传包上限 220MB（含 multipart 开销余量）
	srcExtractMax   = 1 << 30          // 解压后总量上限 1GB（防炸弹）
	srcExtractFiles = 20000            // 解压条目数上限
	srcBuildTimeout = 15 * time.Minute // docker build 超时（npm/maven 冷启动较慢）
	srcJobKeep      = 10               // 状态查询保留的最近 job 数
	srcImgPrefix    = "artex-src-"     // 源码构建镜像固定前缀
	srcLogCap       = 500              // job 环形日志上限（行）
	srcLogTail      = 60               // 状态接口返回的日志尾部行数
)

var srcTagSan = regexp.MustCompile(`[^a-z0-9._-]+`)

// ---------- 构建 job（内存态，环形日志） ----------

type srcBuildJob struct {
	mu     sync.Mutex
	id     string
	state  string // accepted|extracting|generating|building|starting|done|failed
	logs   []string
	image  string
	target string
	errStr string
	start  time.Time
}

var (
	srcJobsMu  sync.Mutex
	srcJobs    = map[string]*srcBuildJob{}
	srcJobList []string
)

func srcJobCreate() *srcBuildJob {
	j := &srcBuildJob{
		id:    "src-" + strconv.FormatInt(time.Now().UnixNano()%1_000_000, 10),
		state: "accepted",
		start: time.Now(),
	}
	srcJobsMu.Lock()
	defer srcJobsMu.Unlock()
	srcJobs[j.id] = j
	srcJobList = append(srcJobList, j.id)
	for len(srcJobList) > srcJobKeep {
		old := srcJobList[0]
		srcJobList = srcJobList[1:]
		delete(srcJobs, old)
	}
	return j
}

func (j *srcBuildJob) snapshot() map[string]any {
	j.mu.Lock()
	defer j.mu.Unlock()
	tail := j.logs
	if len(tail) > srcLogTail {
		tail = tail[len(tail)-srcLogTail:]
	}
	logs := make([]string, len(tail))
	copy(logs, tail)
	return map[string]any{
		"id":      j.id,
		"state":   j.state,
		"log":     logs,
		"image":   j.image,
		"target":  j.target,
		"error":   j.errStr,
		"elapsed": int(time.Since(j.start).Seconds()),
	}
}

func (j *srcBuildJob) setStage(st string) {
	j.mu.Lock()
	j.state = st
	j.mu.Unlock()
}

func (j *srcBuildJob) logf(f string, a ...any) {
	line := time.Now().Format("15:04:05 ") + fmt.Sprintf(f, a...)
	j.mu.Lock()
	j.logs = append(j.logs, line)
	if len(j.logs) > srcLogCap {
		j.logs = j.logs[len(j.logs)-srcLogCap:]
	}
	j.mu.Unlock()
}

func (j *srcBuildJob) fail(msg string) {
	j.mu.Lock()
	j.state = "failed"
	j.errStr = msg
	j.mu.Unlock()
	log.Printf("[range] 源码构建失败 %s：%s", j.id, msg)
}

// ---------- 端点 ----------

// rangeSourceBuild POST /api/audit/range/source-build（multipart）
// 字段：file（源码包）、vuln_id（回填目标，可省）、tag（镜像名净化后使用，可省）、
// port（容器服务端口，可省走 EXPOSE 自动识别）、auto_up（"0"=只构建不拉起）。
func (s *Server) rangeSourceBuild(w http.ResponseWriter, r *http.Request) {
	if verifyMode() == "off" {
		writeErr(w, 403, "动态验证已关闭（ARTEX_VERIFY_MODE=off），无需构建靶场")
		return
	}
	if !sbDockerAvailable() {
		writeErr(w, 503, "宿主 Docker 守护进程不可用")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, srcUploadMax)
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		writeErr(w, 400, "上传解析失败（源码包须为 tar/tar.gz/tgz/zip，≤200MB）："+err.Error())
		return
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		writeErr(w, 400, "缺少 file 字段（源码包 tar/tar.gz/tgz/zip）")
		return
	}
	defer file.Close()
	name := strings.ToLower(hdr.Filename)
	if !strings.HasSuffix(name, ".tar") && !strings.HasSuffix(name, ".tar.gz") &&
		!strings.HasSuffix(name, ".tgz") && !strings.HasSuffix(name, ".zip") {
		writeErr(w, 400, "仅支持 tar / tar.gz / tgz / zip 源码包："+hdr.Filename)
		return
	}
	vulnID, _ := strconv.ParseInt(strings.TrimSpace(r.FormValue("vuln_id")), 10, 64)
	port, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("port")))
	tag := sanitizeSrcTag(r.FormValue("tag"))
	autoUp := r.FormValue("auto_up") != "0"

	// 上传包先同步落盘（goroutine 内不再持有 multipart 句柄），工作目录优先
	// /opt/artex-sandbox/sources，创建失败退回系统临时目录。
	base := "/opt/artex-sandbox/sources"
	if os.MkdirAll(base, 0o755) != nil {
		base = ""
	}
	dir, err := os.MkdirTemp(base, "job-")
	if err != nil {
		writeErr(w, 500, "创建构建工作目录失败："+err.Error())
		return
	}
	pkg := filepath.Join(dir, "source.pkg")
	f, err := os.OpenFile(pkg, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		_ = os.RemoveAll(dir)
		writeErr(w, 500, "保存源码包失败："+err.Error())
		return
	}
	n, err := io.Copy(f, file)
	f.Close()
	if err != nil || n == 0 {
		_ = os.RemoveAll(dir)
		writeErr(w, 400, "源码包保存失败或为空")
		return
	}

	job := srcJobCreate()
	job.logf("收到源码包 %s（%.1f MB）", hdr.Filename, float64(n)/(1024*1024))
	writeJSON(w, 200, map[string]any{"id": job.id, "state": job.state})
	go s.srcBuildRun(job, dir, pkg, tag, port, vulnID, autoUp)
}

// rangeSourceStatus GET /api/audit/range/source-build/status?id=
func (s *Server) rangeSourceStatus(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	srcJobsMu.Lock()
	j := srcJobs[id]
	srcJobsMu.Unlock()
	if j == nil {
		writeErr(w, 404, "构建任务不存在或已过期："+id)
		return
	}
	writeJSON(w, 200, j.snapshot())
}

// ---------- 构建流水线（goroutine） ----------

func (s *Server) srcBuildRun(job *srcBuildJob, dir, pkg, tag string, port int, vulnID int64, autoUp bool) {
	defer func() {
		if os.Getenv("ARTEX_SRC_KEEP") != "1" {
			_ = os.RemoveAll(dir)
		}
	}()
	ctxRoot := filepath.Join(dir, "root")
	job.setStage("extracting")
	if err := srcExtract(pkg, ctxRoot); err != nil {
		job.fail("源码解压失败：" + err.Error())
		return
	}
	job.logf("解压完成，剥离公共顶层目录（如有）")
	if err := srcStripTopDir(ctxRoot); err != nil {
		job.fail("源码目录规整失败：" + err.Error())
		return
	}
	// ASP.NET 源码 GBK 文件名/内容归一化：BuildKit 与 mono 编译器的前置条件。
	if srcHasAspNet(ctxRoot) {
		if _, err := normalizeSourceEncoding(ctxRoot, job.logf); err != nil {
			job.logf("源码编码归一化警告：%v", err)
		}
	}

	dockerfile := filepath.Join(ctxRoot, "Dockerfile")
	regen := true
	if data, err := os.ReadFile(dockerfile); err == nil {
		switch srcDockerfilePolicy(string(data)) {
		case "user":
			regen = false
			job.logf("检测到源码自带 Dockerfile，原样使用")
		case "keep":
			regen = false
			job.logf("检测到已固化的自愈 Dockerfile（generator=llm），直接复用")
		default: // refresh：引擎幂等生成物，刷新为最新模板（错误生成不再永久固化）
			job.logf("检测到引擎生成的 Dockerfile，刷新为最新模板")
		}
	}
	if regen {
		job.setStage("generating")
		df, err := srcGenerateDockerfile(ctxRoot, job)
		if err != nil {
			job.fail(err.Error())
			return
		}
		if err := os.WriteFile(dockerfile, []byte(df), 0o644); err != nil {
			job.fail("写入生成 Dockerfile 失败：" + err.Error())
			return
		}
	}

	image := srcImgPrefix + tag + ":" + job.id
	job.setStage("building")
	job.logf("开始构建镜像 %s（超时 %s）", image, srcBuildTimeout)
	if err := s.srcBuildWithHeal(image, ctxRoot, job); err != nil {
		job.fail("镜像构建失败：" + err.Error())
		return
	}
	job.mu.Lock()
	job.image = image
	job.mu.Unlock()
	job.logf("镜像构建完成：%s", image)

	if !autoUp {
		job.mu.Lock()
		job.state = "done"
		job.mu.Unlock()
		job.logf("仅构建模式（auto_up=0），未拉起靶场")
		return
	}

	// 拉起：与手动 range/up 完全同一通道（内网网络 / 资源限额 / 健康等待）。
	job.setStage("starting")
	if !sbNetworkReady() {
		job.fail("专用内网网络 artex-sandbox 未配置（运行 /opt/artex-sandbox/net-setup.sh），镜像已构建：" + image)
		return
	}
	name, target, usedPort, err := s.rangeStartContainer(image, port, nil, vulnID)
	if err != nil {
		job.fail("靶场拉起失败：" + err.Error())
		return
	}
	job.mu.Lock()
	job.target = target
	job.state = "done"
	job.mu.Unlock()
	job.logf("靶场就绪：%s → %s（端口 %d），验证目标已回填", name, target, usedPort)
	log.Printf("[range] 源码构建靶场就绪 %s（%s → %s）", name, image, target)
}

// rangeBuildNetwork 返回靶场镜像构建期（RUN 指令）的网络模式（V-03 加固）：
// ARTEX_RANGE_BUILD_NETWORK=none|bridge|host|artex-sandbox，留空保持 docker 默认。
// 默认不禁网：靶场构建需要拉取 pip/npm/maven 依赖（换国内源同理）；需要收紧
// 构建期出网的部署显式选择 none 或 artex-sandbox（RFC1918，需 net-setup.sh）。
func rangeBuildNetwork() string {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_RANGE_BUILD_NETWORK")))
	switch v {
	case "", "default":
		return ""
	case "none", "bridge", "host", sbNetwork:
		return v
	default:
		log.Printf("[range] 未知 ARTEX_RANGE_BUILD_NETWORK=%q，忽略（docker 默认网络）", v)
		return ""
	}
}

// srcDockerBuild 执行 docker build，输出流式写入 job 日志。
// 构建期网络边界由 ARTEX_RANGE_BUILD_NETWORK 决定（见 rangeBuildNetwork），
// 实际生效值写进 job 日志，让每次构建的网络策略可见可审计。
func srcDockerBuild(image, ctxDir string, job *srcBuildJob) error {
	ctx, cancel := context.WithTimeout(context.Background(), srcBuildTimeout)
	defer cancel()
	args := []string{"build"}
	policy := "docker 默认（RUN 可出网，满足依赖拉取）"
	if buildNet := rangeBuildNetwork(); buildNet != "" {
		args = append(args, "--network", buildNet)
		policy = buildNet
	}
	args = append(args, "-t", image, ctxDir)
	job.logf("构建网络策略: %s", policy)
	cmd := exec.CommandContext(ctx, "docker", args...)
	lw := &srcLogWriter{job: job}
	cmd.Stdout = lw
	cmd.Stderr = lw
	err := cmd.Run()
	if err != nil && ctx.Err() == context.DeadlineExceeded {
		return fmt.Errorf("构建超时（%s），可在源码根目录附带优化后的 Dockerfile（如换国内 pip/npm 源）后重试", srcBuildTimeout)
	}
	return err
}

// srcLogWriter 把构建输出按行拆进 job 环形日志（docker build 输出带 \r 刷新行，
// 统一 TrimRight 处理）。
type srcLogWriter struct {
	job *srcBuildJob
	buf []byte
}

func (w *srcLogWriter) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	for {
		i := bytes.IndexByte(w.buf, '\n')
		if i < 0 {
			break
		}
		line := strings.TrimRight(string(w.buf[:i]), "\r")
		w.buf = w.buf[i+1:]
		if line != "" {
			w.job.logf("%s", line)
		}
	}
	if len(w.buf) > 4096 { // 防超长无换行输出撑爆缓冲
		w.buf = nil
	}
	return len(p), nil
}

// ---------- 解压（安全边界） ----------

func srcExtract(pkg, dest string) error {
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return err
	}
	switch srcPkgKind(pkg) {
	case "zip":
		return srcExtractZip(pkg, dest)
	case "targz":
		return srcExtractTarGz(pkg, dest)
	default:
		return srcExtractTarFile(pkg, dest)
	}
}

// srcPkgKind 按魔数判包类型（不信任扩展名）。
func srcPkgKind(pkg string) string {
	f, err := os.Open(pkg)
	if err != nil {
		return ""
	}
	defer f.Close()
	head := make([]byte, 4)
	n, _ := io.ReadFull(f, head)
	switch {
	case n >= 2 && head[0] == 0x1f && head[1] == 0x8b:
		return "targz"
	case n >= 4 && bytes.Equal(head[:4], []byte("PK\x03\x04")):
		return "zip"
	default:
		return "tar"
	}
}

// srcGuardPath 解压路径守卫：拒绝 ".." 相对路径；绝对路径被 Clean("/"+name)
// 归一为 dest 下相对路径；再复核前缀防越界（Zip-Slip）。
func srcGuardPath(dest, name string) (string, error) {
	if strings.Contains(name, "..") {
		return "", fmt.Errorf("压缩包含不安全相对路径：%s", name)
	}
	t := filepath.Join(dest, filepath.Clean("/"+name))
	if t != dest && !strings.HasPrefix(t, dest+string(filepath.Separator)) {
		return "", fmt.Errorf("压缩包路径越界：%s", name)
	}
	return t, nil
}

func srcExtractTarFile(pkg, dest string) error {
	f, err := os.Open(pkg)
	if err != nil {
		return err
	}
	defer f.Close()
	return srcExtractTar(tar.NewReader(f), dest)
}

func srcExtractTarGz(pkg, dest string) error {
	f, err := os.Open(pkg)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	return srcExtractTar(tar.NewReader(gz), dest)
}

func srcExtractTar(tr *tar.Reader, dest string) error {
	total, files := int64(0), 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		switch hdr.Typeflag {
		case tar.TypeXGlobalHeader, tar.TypeXHeader:
			continue // pax 元数据头
		case tar.TypeSymlink, tar.TypeLink:
			continue // 丢弃链接条目（防符号链接逃逸）
		}
		files++
		if files > srcExtractFiles {
			return fmt.Errorf("解压条目数超过上限 %d", srcExtractFiles)
		}
		total += hdr.Size
		if total > srcExtractMax {
			return fmt.Errorf("解压总量超过上限 %dMB", srcExtractMax>>20)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			t, gerr := srcGuardPath(dest, hdr.Name)
			if gerr != nil {
				return gerr
			}
			if err := os.MkdirAll(t, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			t, gerr := srcGuardPath(dest, hdr.Name)
			if gerr != nil {
				return gerr
			}
			if err := os.MkdirAll(filepath.Dir(t), 0o755); err != nil {
				return err
			}
			f, err := os.OpenFile(t, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
			if err != nil {
				return err
			}
			n, err := io.Copy(f, io.LimitReader(tr, hdr.Size+1))
			f.Close()
			if err != nil {
				return err
			}
			if n > hdr.Size {
				return fmt.Errorf("条目尺寸异常：%s", hdr.Name)
			}
		default:
			// char/block/fifo 等特殊条目跳过
		}
	}
}

func srcExtractZip(pkg, dest string) error {
	zr, err := zip.OpenReader(pkg)
	if err != nil {
		return err
	}
	defer zr.Close()
	total, files := int64(0), 0
	for _, zf := range zr.File {
		if zf.FileInfo().IsDir() {
			t, gerr := srcGuardPath(dest, zf.Name)
			if gerr != nil {
				return gerr
			}
			if err := os.MkdirAll(t, 0o755); err != nil {
				return err
			}
			continue
		}
		files++
		if files > srcExtractFiles {
			return fmt.Errorf("解压条目数超过上限 %d", srcExtractFiles)
		}
		total += int64(zf.UncompressedSize64)
		if total > srcExtractMax {
			return fmt.Errorf("解压总量超过上限 %dMB", srcExtractMax>>20)
		}
		src, err := zf.Open()
		if err != nil {
			return err
		}
		t, gerr := srcGuardPath(dest, zf.Name)
		if gerr != nil {
			src.Close()
			return gerr
		}
		if err := os.MkdirAll(filepath.Dir(t), 0o755); err != nil {
			src.Close()
			return err
		}
		f, err := os.OpenFile(t, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
		if err != nil {
			src.Close()
			return err
		}
		_, err = io.Copy(f, src)
		f.Close()
		src.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// srcStripTopDir 若根下只有单一目录（GitHub「Download ZIP」常见布局），
// 把其内容上移一层，使 Dockerfile 指纹检测与构建上下文落在根上。
func srcStripTopDir(root string) error {
	ents, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	var dirs []string
	for _, e := range ents {
		if e.IsDir() {
			dirs = append(dirs, e.Name())
		} else {
			return nil // 顶层已有文件，无需剥离
		}
	}
	if len(dirs) != 1 {
		return nil
	}
	inner := filepath.Join(root, dirs[0])
	sub, err := os.ReadDir(inner)
	if err != nil {
		return err
	}
	for _, e := range sub {
		if err := os.Rename(filepath.Join(inner, e.Name()), filepath.Join(root, e.Name())); err != nil {
			return err
		}
	}
	return os.Remove(inner)
}

// ---------- 语言检测与 Dockerfile 生成 ----------

// aspnetTemplateMarker 标记由本系统自动生成的 ASP.NET Dockerfile；发现旧版
// 自动生成文件时可用最新模板刷新，不误伤真正用户自带的 Dockerfile。
const aspnetTemplateMarker = "# ARTEX-AUTO-GENERATED-ASPNET"

// aspnetDockerfile 内置 ASP.NET/WebForms 靶场 Dockerfile（项目 11 实测通过）。
// 关键点：① archive.debian.org（mono 基础镜像基于已 EOL 的 buster）；
// ② LANG=C.UTF-8 + BOM（mono CodeDom 读 UTF-8 源码）；③ StateServer→InProc
// （xsp4 无状态服务）；④ customErrors Off（验证阶段可看到真实异常）；
// ⑤ 站点根按 Web.config 定位——上下文可能是站点根本身，也可能是外层包目录。
const aspnetDockerfile = `# ARTEX-AUTO-GENERATED-ASPNET
FROM mono:latest

ENV LANG=C.UTF-8 LC_ALL=C.UTF-8

RUN sed -i 's|http://deb.debian.org/debian-security|http://archive.debian.org/debian-security|g; s|http://deb.debian.org/debian|http://archive.debian.org/debian|g' /etc/apt/sources.list \
    && apt-get update -o Acquire::Check-Valid-Until=false \
    && apt-get install -y --no-install-recommends mono-xsp4 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY . .

RUN CFG="$(find /app -maxdepth 2 -iname 'web.config' -print -quit)" \
    && SITE="$(dirname "${CFG:-/app/Web.config}")" \
    && ln -sfn "$SITE" /site \
    && if [ -n "$CFG" ]; then sed -i -e 's/mode="StateServer"/mode="InProc"/g' -e 's/mode="RemoteOnly"/mode="Off"/' "$CFG"; fi \
    && find /app -type f -iname '*.browser' -delete

WORKDIR /site
EXPOSE 8080
CMD ["xsp4", "--nonstop", "--address", "0.0.0.0", "--port", "8080", "--root", "/site"]
`

// srcGenDockerfile 按根目录指纹生成基础 Dockerfile。原则：只做「能跑起来」的
// 最小可用配置（EXPOSE 8080 / 80），复杂项目请自带 Dockerfile 原样使用。
func srcGenDockerfile(root string, job *srcBuildJob) (string, error) {
	has := func(name string) bool {
		st, err := os.Stat(filepath.Join(root, name))
		return err == nil && !st.IsDir()
	}
	switch {
	case has("requirements.txt"):
		return srcDockerfilePython(root, job), nil
	case has("package.json"):
		return srcDockerfileNode(root, job)
	case has("go.mod"):
		return srcDockerfileGo(root, job), nil
	case has("pom.xml"):
		job.logf("检测到 Maven 项目（pom.xml），两段式构建")
		return srcDockerfileJava(), nil
	case has("build.gradle") || has("build.gradle.kts"):
		return "", fmt.Errorf("暂不自动支持 Gradle 项目：请在源码根目录附带 Dockerfile 后重新上传")
	case has("composer.json") || has("index.php"):
		job.logf("检测到 PHP 项目，php:8.2-apache 直跑")
		return srcDockerfilePHP(), nil
	default:
		// ASP.NET/WebForms 自动生成 mono/xsp4 Dockerfile（无需用户重新上传）。
		// 自带 Dockerfile 优先级更高：调用方在 srcGenDockerfile 之前已检查。
		if srcHasAspNet(root) {
			job.logf("检测到 ASP.NET/WebForms：自动生成 mono/xsp4 Dockerfile（无需重新上传源码）")
			return aspnetDockerfile, nil
		}
		return "", fmt.Errorf("无法识别项目类型（支持 requirements.txt / package.json / go.mod / pom.xml / composer.json|index.php）：或在源码根目录附带 Dockerfile 后重新上传")
	}
}

// srcHasAspNet 粗检 ASP.NET/WebForms 特征文件（.aspx/.csproj/web.config），
// 顶层目录 + 一层子目录浅查。
func srcHasAspNet(root string) bool {
	entries, err := os.ReadDir(root)
	if err != nil {
		return false
	}
	n := 0
	for _, e := range entries {
		name := strings.ToLower(e.Name())
		switch {
		case strings.HasSuffix(name, ".aspx"), strings.HasSuffix(name, ".csproj"),
			strings.HasSuffix(name, ".ashx"), name == "web.config":
			return true
		}
		if e.IsDir() && n < 16 { // 顶层子目录浅查一层
			sub, err := os.ReadDir(filepath.Join(root, e.Name()))
			if err != nil {
				continue
			}
			for _, se := range sub {
				s := strings.ToLower(se.Name())
				if strings.HasSuffix(s, ".aspx") || s == "web.config" {
					return true
				}
			}
			n++
		}
	}
	return false
}

func srcCmdJSON(cmd []string) string {
	q := make([]string, len(cmd))
	for i, c := range cmd {
		q[i] = "\"" + c + "\""
	}
	return strings.Join(q, ", ")
}

func srcDockerfilePython(root string, job *srcBuildJob) string {
	has := func(name string) bool {
		st, err := os.Stat(filepath.Join(root, name))
		return err == nil && !st.IsDir()
	}
	var cmd []string
	var needGunicorn bool
	switch {
	case has("wsgi.py"):
		cmd = []string{"gunicorn", "--bind", "0.0.0.0:8080", "wsgi:app"}
		if b, err := os.ReadFile(filepath.Join(root, "requirements.txt")); err == nil &&
			!strings.Contains(strings.ToLower(string(b)), "gunicorn") {
			needGunicorn = true
		}
	case has("manage.py"):
		cmd = []string{"python", "manage.py", "runserver", "0.0.0.0:8080"}
	case has("app.py"):
		cmd = []string{"python", "app.py"}
	case has("main.py"):
		cmd = []string{"python", "main.py"}
	case has("server.py"):
		cmd = []string{"python", "server.py"}
	case has("run.py"):
		cmd = []string{"python", "run.py"}
	default:
		cmd = []string{"python", "app.py"}
	}
	job.logf("Python 项目：入口 %s", strings.Join(cmd, " "))
	gunicornLine := ""
	if needGunicorn {
		gunicornLine = "\nRUN pip install --no-cache-dir gunicorn"
	}
	return fmt.Sprintf(`FROM python:3.11-slim
WORKDIR /app
COPY . .
RUN pip install --no-cache-dir -r requirements.txt%s
EXPOSE 8080
CMD [%s]`, gunicornLine, srcCmdJSON(cmd))
}

func srcDockerfileNode(root string, job *srcBuildJob) (string, error) {
	var pkg struct {
		Scripts map[string]string `json:"scripts"`
		Main    string            `json:"main"`
	}
	has := func(name string) bool {
		st, err := os.Stat(filepath.Join(root, name))
		return err == nil && !st.IsDir()
	}
	cmd := []string{"npm", "start"}
	if b, err := os.ReadFile(filepath.Join(root, "package.json")); err == nil {
		if json.Unmarshal(b, &pkg) == nil {
			switch {
			case pkg.Scripts["start"] != "":
				cmd = []string{"npm", "start"}
			case pkg.Main != "":
				cmd = []string{"node", pkg.Main}
			case has("index.js"):
				cmd = []string{"node", "index.js"}
			case has("server.js"):
				cmd = []string{"node", "server.js"}
			case has("app.js"):
				cmd = []string{"node", "app.js"}
			}
		}
	} else {
		return "", fmt.Errorf("package.json 解析失败：%s", err.Error())
	}
	job.logf("Node.js 项目：入口 %s", strings.Join(cmd, " "))
	return fmt.Sprintf(`FROM node:20-slim
WORKDIR /app
COPY package*.json ./
RUN npm install --omit=dev
COPY . .
EXPOSE 8080
CMD [%s]`, srcCmdJSON(cmd)), nil
}

func srcDockerfileGo(root string, job *srcBuildJob) string {
	target := "./..."
	if st, err := os.Stat(filepath.Join(root, "main.go")); err == nil && !st.IsDir() {
		target = "."
	}
	job.logf("Go 项目：go build %s", target)
	return fmt.Sprintf(`FROM golang:1.22 AS build
WORKDIR /src
COPY . .
RUN go build -o /out/server %s

FROM debian:bookworm-slim
COPY --from=build /out/server /app/server
EXPOSE 8080
CMD ["/app/server"]`, target)
}

func srcDockerfileJava() string {
	return `FROM maven:3.9-eclipse-temurin-17 AS build
WORKDIR /src
COPY . .
RUN mvn -q -DskipTests package && mkdir -p /out && cp target/*.jar /out/app.jar

FROM eclipse-temurin:17-jre
WORKDIR /app
COPY --from=build /out/app.jar app.jar
EXPOSE 8080
CMD ["java", "-jar", "app.jar"]`
}

func srcDockerfilePHP() string {
	return `FROM php:8.2-apache
COPY . /var/www/html/
EXPOSE 80`
}

// ---------- 工具 ----------

// sanitizeSrcTag 净化用户提供的镜像名：小写、仅 [a-z0-9._-]、≤32 字符；
// 固定 artex-src- 前缀在调用方拼接，这里剥掉重复前缀。
func sanitizeSrcTag(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, srcImgPrefix)
	// 允许携带自定义 tag（name:tag 形式），取 name 部分作为 tag 语义名
	if i := strings.Index(s, ":"); i > 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "/"); i >= 0 {
		s = s[i+1:]
	}
	s = srcTagSan.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-._")
	if len(s) > 32 {
		s = s[:32]
	}
	if s == "" {
		s = "app"
	}
	return s
}
