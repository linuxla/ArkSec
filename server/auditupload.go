package server

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

// 代码审计 · 上传代码压缩包创建分析项目。
// POST /api/audit/projects/upload  (multipart: name, description?, file)
// 流程：校验名称/类型/大小 → 建项目行 → 建 data/audit-code/<id>/src/ →
// 安全解压（Zip Slip / 条目数 / 解压总大小防护；符号链接与 tar 硬链接安全
// 放行——解析后仍在解压根内才创建，越界条目跳过，收尾全量复核防链式逃逸）
// → 统计语言构成回写
// 项目 → 异步触发审计（占位执行器，真实引擎接入点同 audit.go）。
// 任一步失败：删除已建项目行与目录，向前端返回明确错误。

const (
	// 压缩包文件大小上限 1 GiB（用户可见上限，不得超过）。
	maxAuditFile = 1 << 30
	// multipart 请求体上限 = 文件上限 + 表单字段/边界开销余量。
	maxAuditUpload = maxAuditFile + 1<<20
	// 解压防护：条目数 / 解压后总量 / 单文件大小。
	// 上传上限放宽到 1 GiB 后，解压总量按典型压缩比同步放宽到 4 GiB，
	// 单文件上限放宽到 256 MiB，否则合法的 1 GiB 包必然在解压层被拒。
	maxAuditEntries  = 20000
	maxAuditExtract  = 4 << 30
	maxAuditFileSize = 256 << 20
)

// 解压失败登记表：解压失败的项目立即回滚删除（不留"待扫描"幽灵项目），
// 但前端轮询 upload-state 仍需拿到真实失败原因——项目行已删，错误信息暂存
// 内存，轮询接口对已删项目回查此表；10 分钟后过期（前端轮询早已结束）。
var (
	uploadFailureMu   sync.Mutex
	uploadFailureMem  = map[int64]uploadFailureEntry{}
	uploadFailureTTL  = 10 * time.Minute
	uploadFailureKeep = 1000 // 容量上限，防异常刷爆内存
)

type uploadFailureEntry struct {
	err string
	at  time.Time
}

// rememberUploadFailure 记录一次已回滚项目的解压失败原因。
func rememberUploadFailure(id int64, msg string) {
	uploadFailureMu.Lock()
	defer uploadFailureMu.Unlock()
	now := time.Now()
	// 顺带清理过期项与超量项。
	for k, v := range uploadFailureMem {
		if now.Sub(v.at) > uploadFailureTTL {
			delete(uploadFailureMem, k)
		}
	}
	if len(uploadFailureMem) >= uploadFailureKeep {
		// 删最早的一条腾位（异常场景兜底，正常流量远达不到）。
		var oldestKey int64
		var oldest time.Time
		first := true
		for k, v := range uploadFailureMem {
			if first || v.at.Before(oldest) {
				oldestKey, oldest, first = k, v.at, false
			}
		}
		delete(uploadFailureMem, oldestKey)
	}
	uploadFailureMem[id] = uploadFailureEntry{err: msg, at: now}
}

// peekUploadFailure 查询登记表（不删除，前端轮询可能多次到达）。
func peekUploadFailure(id int64) (string, bool) {
	uploadFailureMu.Lock()
	defer uploadFailureMu.Unlock()
	v, ok := uploadFailureMem[id]
	if !ok {
		return "", false
	}
	if time.Since(v.at) > uploadFailureTTL {
		delete(uploadFailureMem, id)
		return "", false
	}
	return v.err, true
}

func (s *Server) auditUploadProject(w http.ResponseWriter, r *http.Request) {
	st := s.auditStore()
	if st == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAuditUpload)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		var mbErr *http.MaxBytesError
		if errors.As(err, &mbErr) {
			writeErr(w, http.StatusRequestEntityTooLarge, "压缩包过大：上限 1 GiB")
			return
		}
		writeErr(w, 400, "无效的表单提交")
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		writeErr(w, 400, "项目名称不能为空")
		return
	}
	if len(name) > 100 {
		writeErr(w, 400, "项目名称过长（≤100 字符）")
		return
	}
	desc := strings.TrimSpace(r.FormValue("description"))
	file, hdr, err := r.FormFile("file")
	if err != nil {
		writeErr(w, 400, "请选择代码压缩包（.zip / .tar.gz）")
		return
	}
	defer file.Close()
	orig := filepath.Base(hdr.Filename)
	if !isAllowedArchive(orig) {
		writeErr(w, 400, "仅支持 .zip / .tar.gz / .tgz 压缩包")
		return
	}
	// 显式文件大小上限（body 上限含 multipart 开销，这里按文件本体精确限制 1 GiB）。
	if hdr.Size > maxAuditFile {
		writeErr(w, http.StatusRequestEntityTooLarge, "压缩包过大：上限 1 GiB")
		return
	}

	// 1) 建项目行（upload_state=extracting：解压已转异步，前端轮询状态接口）。
	id, err := st.CreateProject(&db.AuditProject{
		Name: name, Description: desc, ScanStatus: "idle",
		Languages:   json.RawMessage("[]"),
		Engines:     json.RawMessage(`["LogicAgent"]`),
		ThreatModel: json.RawMessage("{}"), Components: json.RawMessage("[]"),
		SCAStats: json.RawMessage("{}"), Webhook: json.RawMessage("{}"),
	})
	if err != nil {
		writeErr(w, 500, "创建项目失败："+err.Error())
		return
	}
	_ = st.UpdateUploadState(id, "extracting", "")

	// 2) 项目目录：data/audit-code/<id>/（src 为解压根，archive 保留原始包）。
	root := filepath.Join(s.m.dir, "audit-code", fmt.Sprint(id))
	src := filepath.Join(root, "src")
	archive := filepath.Join(root, "archive_"+orig)
	if err := os.MkdirAll(src, 0o755); err != nil {
		s.auditUploadRollback(st, id, root)
		writeErr(w, 500, "创建项目目录失败："+err.Error())
		return
	}
	// 3) 保存原始压缩包（审计溯源）——同步完成：XHR 已把上传进度报完，此处
	//    只是把收到的字节落盘，通常远快于网络传输。
	if err := saveArchive(file, archive); err != nil {
		log.Printf("[audit-upload] project=%d 压缩包 %s 落盘失败: %v", id, orig, err)
		s.auditUploadRollback(st, id, root)
		writeErr(w, http.StatusRequestEntityTooLarge, err.Error())
		return
	}
	log.Printf("[audit-upload] project=%d 收到压缩包 %s（%.1f MiB），落盘 %s，后台解压中",
		id, orig, float64(hdr.Size)/(1<<20), archive)

	// 4) 立即应答：解压转后台，前端轮询 upload-state（extracting → ready/failed）。
	writeJSON(w, 200, map[string]any{"project_id": id, "upload_state": "extracting"})
	go s.finalizeAuditUpload(st, id, root, src, archive, orig)
}

// finalizeAuditUpload 后台完成解压 → 语言统计 → 就绪 → 自动触发扫描。
// 解压失败：立即回滚（删项目行 + 删目录，不留"待扫描"幽灵项目），失败原因
// 暂存内存登记表，前端轮询 upload-state 仍能拿到真实原因后终止等待。
func (s *Server) finalizeAuditUpload(st *db.AuditStore, id int64, root, src, archive, orig string) {
	files, _, err := extractArchive(archive, src)
	if err != nil {
		log.Printf("[audit-upload] project=%d 解压失败（%s）: %v（项目已回滚删除）", id, orig, err)
		rememberUploadFailure(id, "解压失败："+err.Error())
		s.auditUploadRollback(st, id, root)
		return
	}
	log.Printf("[audit-upload] project=%d 解压完成: %d 个文件（%s）", id, files, src)
	// 4b) 编码归一化（幂等）：Windows 包的 GBK 文件名/文本在解压后立即修好，
	//     避免扫描路径乱码，也避免后续 docker build 因非 UTF-8 路径失败。
	if stats, nerr := normalizeSourceEncoding(src, nil); nerr != nil {
		log.Printf("[audit-upload] project=%d 源码编码归一化警告: %v", id, nerr)
	} else if stats.Names > 0 || stats.Texts > 0 {
		log.Printf("[audit-upload] project=%d 编码归一化：文件名 %d、文本 %d（BOM %d）", id, stats.Names, stats.Texts, stats.BOMs)
	}
	// 5) 统计语言构成并回写项目元数据。
	s.markAuditUploadProject(st, id, src, files)
	// 5b) SCA 组件清单：javadeps 廉价 Ingest（jar 中央目录 + pom 声明）。
	//     失败只记日志不阻塞：组件缺失仅影响详情页展示与提示词增强。
	s.ingestAuditComponents(st, id, src)
	// 6) 就绪：状态回 ready，随后自动触发审计扫描。
	if err := st.UpdateUploadState(id, "ready", ""); err != nil {
		log.Printf("[audit-upload] project=%d 就绪状态回写失败: %v", id, err)
		return
	}
	scanID, err := st.CreateScan(id, "标准", "上传", "", "上传压缩包 "+orig)
	if err != nil {
		// 项目与代码已就绪，建扫描单失败不回滚，提示手动触发。
		log.Printf("[audit-upload] project=%d 上传自动建扫描单失败（可手动触发）: %v", id, err)
		return
	}
	log.Printf("[audit-upload] project=%d 上传就绪，自动触发扫描 scan=%d", id, scanID)
	s.startAuditScan(st, scanID, id)
	// 7) 不再在任务流程预构建/预启动 WEB 源码镜像：验证靶场在 POC 验证阶段
	//    懒拉起（扫描收尾的自动闭环验证或手动一键闭环触发 ensureProjectTarget）。
}

// auditUploadState 上传状态轮询：GET /api/audit/projects/{id}/upload-state。
// 响应 {state, error}：state ∈ extracting / ready / failed。
func (s *Server) auditUploadState(w http.ResponseWriter, r *http.Request) {
	st := s.auditStore()
	if st == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "无效的项目 ID")
		return
	}
	p, err := st.GetProject(id)
	if err != nil {
		writeErr(w, 500, "查询项目失败："+err.Error())
		return
	}
	if p == nil {
		// 项目不存在：优先回查解压失败登记表——解压失败的项目已被回滚删除，
		// 前端轮询靠这里拿到真实失败原因（而非误导性的"项目不存在"）。
		if msg, ok := peekUploadFailure(id); ok {
			writeJSON(w, 200, map[string]any{"state": "failed", "error": msg})
			return
		}
		writeErr(w, 404, "项目不存在")
		return
	}
	// 历史遗留的 failed 项目（旧版策略保留在库里的幽灵行）：轮询命中时顺带
	// 自动清理，并把失败原因交给前端；此后列表不再出现这些"待扫描"空项目。
	if p.UploadState == "failed" {
		msg := p.UploadError
		if msg == "" {
			msg = "解压失败"
		}
		rememberUploadFailure(id, msg)
		s.auditUploadRollback(st, id, filepath.Join(s.m.dir, "audit-code", fmt.Sprint(id)))
		writeJSON(w, 200, map[string]any{"state": "failed", "error": msg})
		return
	}
	writeJSON(w, 200, map[string]any{"state": p.UploadState, "error": p.UploadError})
}

// auditUploadRollback 解压/统计失败时清理：删项目行 + 删项目目录。
func (s *Server) auditUploadRollback(st *db.AuditStore, id int64, root string) {
	_, _ = st.DeleteProject(id)
	_ = os.RemoveAll(root)
}

// saveArchive 把上传流写盘（handler 已用 MaxBytesReader 限流）。
func saveArchive(src io.Reader, dst string) error {
	f, err := os.Create(dst)
	if err != nil {
		return fmt.Errorf("保存压缩包失败: %w", err)
	}
	defer f.Close()
	n, err := io.Copy(f, src)
	if err != nil {
		var mbErr *http.MaxBytesError
		if errors.As(err, &mbErr) {
			return errors.New("压缩包过大：上限 1 GiB")
		}
		return fmt.Errorf("保存压缩包失败: %w", err)
	}
	if n == 0 {
		return errors.New("压缩包内容为空")
	}
	return nil
}

// isAllowedArchive 扩展名白名单：.zip / .tar.gz / .tgz（主名不能为空，如 ".zip"）。
func isAllowedArchive(name string) bool {
	lo := strings.ToLower(name)
	for _, ext := range []string{".zip", ".tar.gz", ".tgz"} {
		if len(lo) > len(ext) && strings.HasSuffix(lo, ext) {
			return true
		}
	}
	return false
}

// safeEntryPath 校验压缩包内条目相对路径：拒绝绝对路径、盘符、反斜杠归一后
// 逃逸与 ".." 穿越；返回仍在 root 内的目标绝对路径。
func safeEntryPath(root, entry string) (string, error) {
	if entry == "" || strings.Contains(entry, "\x00") {
		return "", fmt.Errorf("非法条目路径 %q", entry)
	}
	norm := filepath.ToSlash(entry)
	if strings.HasPrefix(norm, "/") {
		return "", fmt.Errorf("拒绝绝对路径条目 %q", entry)
	}
	if len(norm) >= 2 && norm[1] == ':' { // Windows 盘符 C:/...
		return "", fmt.Errorf("拒绝绝对路径条目 %q", entry)
	}
	clean := path.Clean(norm)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", fmt.Errorf("拒绝路径穿越条目 %q", entry)
	}
	dst := filepath.Join(root, filepath.FromSlash(clean))
	if !strings.HasPrefix(dst, filepath.Clean(root)+string(os.PathSeparator)) {
		return "", fmt.Errorf("拒绝路径穿越条目 %q", entry)
	}
	return dst, nil
}

// extractArchive 按扩展名分发 zip / tar.gz 安全解压，返回文件数与解压总字节数。
func extractArchive(archive, root string) (int, int64, error) {
	if strings.HasSuffix(strings.ToLower(archive), ".zip") {
		return extractZip(archive, root)
	}
	return extractTarGz(archive, root)
}

// symlinkChainInRoot 从 dst 所在目录出发，按路径分量逐段解析 target（相对链接
// 相对链接所在目录），途中遇到符号链接继续跟进，最多 40 跳防环。
// 返回最终落点；任何绝对目标跳转、解析错误（环/越权读失败）返回 ""（视为逃逸）。
func symlinkChainInRoot(root, dst, target string) string {
	if target == "" || strings.Contains(target, "\x00") {
		return ""
	}
	// 归一为 slash：Windows 的 os.Readlink 返回反斜杠形式（..\_data\theme），
	// 不归一会把合法根内目标误判成逃逸。UNC（\\host\share）归一后以 "/" 开头，
	// 与 Unix 绝对路径一样被判逃逸；盘符 C:/x 在 Windows 下被 IsAbs 判逃逸。
	target = strings.ReplaceAll(target, "\\", "/")
	if strings.HasPrefix(target, "/") || filepath.IsAbs(target) {
		return ""
	}
	cur := filepath.Dir(dst)
	parts := strings.Split(filepath.ToSlash(target), "/")
	for _, p := range parts {
		if p == "" || p == "." {
			continue
		}
		if p == ".." {
			cur = filepath.Dir(cur)
			continue
		}
		next := filepath.Join(cur, p)
		for hops := 0; ; hops++ {
			if hops > 40 {
				return "" // 符号链接环
			}
			fi, err := os.Lstat(next)
			if err != nil {
				cur = next // 悬空段：后续分量按普通路径拼接（最终做根内校验）
				break
			}
			if fi.Mode()&os.ModeSymlink == 0 {
				cur = next
				break
			}
			t, rerr := os.Readlink(next)
			if rerr != nil {
				return ""
			}
			t = strings.ReplaceAll(t, "\\", "/")
			if filepath.IsAbs(t) || strings.HasPrefix(t, "/") {
				return "" // 绝对目标 = 逃逸
			}
			next = filepath.Join(filepath.Dir(next), t)
		}
	}
	return filepath.Clean(cur)
}

// symlinkTargetInRoot 校验 dst（链接落点）+ target（原始目标串）解析后仍位于
// 解压根内。悬空链接按字符串落点校验（后续条目可能写入该路径）。
func symlinkTargetInRoot(root, dst, target string) bool {
	final := symlinkChainInRoot(root, dst, target)
	if final == "" {
		return false
	}
	r := filepath.Clean(root)
	return final == r || strings.HasPrefix(final, r+string(os.PathSeparator))
}

// verifyLinksInRoot 解压收尾防线：全量复核解压根内所有符号链接的最终落点，
// 防止「先建根内链接、后被后续条目改写目标」的链式逃逸（Zip-Slip 变体）。
// 任何逃逸立即判整体失败（调用方回滚删除整个解压根）。
func verifyLinksInRoot(root string) error {
	r := filepath.Clean(root)
	return filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			return nil
		}
		fi, lerr := d.Info()
		if lerr != nil || fi.Mode()&os.ModeSymlink == 0 {
			return nil
		}
		t, rerr := os.Readlink(p)
		if rerr != nil {
			return fmt.Errorf("符号链接不可读 %q", p)
		}
		if filepath.IsAbs(t) || !symlinkTargetInRoot(r, p, t) {
			return fmt.Errorf("符号链接逃逸 %q -> %q", p, t)
		}
		return nil
	})
}

// extractSymlinkEntry 放行单条符号链接：zip 的目标串存于条目内容，tar 的在
// Linkname。目标解析后必须仍在解压根内（含链式跟进）；越界/绝对目标/创建失败
// 一律跳过该条目（记日志），绝不因符号链接中止整个解压。
// 返回 created 表示链接是否真实创建（用于文件数统计口径）。
func extractSymlinkEntry(root, dst, target string) (bool, error) {
	if len(target) > 4096 {
		log.Printf("[audit-upload] 跳过符号链接条目（目标串过长）%q", dst)
		return false, nil
	}
	if !symlinkTargetInRoot(root, dst, target) {
		log.Printf("[audit-upload] 跳过越界符号链接条目 %q -> %q", dst, target)
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return false, nil
	}
	_ = os.Remove(dst)
	if err := os.Symlink(target, dst); err != nil {
		// Windows 无特权环境创建失败：跳过不中止（生产为 Linux）。
		log.Printf("[audit-upload] 跳过符号链接条目（创建失败）%q: %v", dst, err)
		return false, nil
	}
	return true, nil
}

// extractHardlinkEntry 放行 tar 硬链接条目。注意 tar 的 Linkname 是**归档根
// 相对**（不是链接所在目录相对），用 safeEntryPath 解析并防穿越；链接源必须
// 是解压根内已存在的普通文件，否则跳过。
func extractHardlinkEntry(root, dst, linkname string) (bool, error) {
	src, err := safeEntryPath(root, linkname)
	if err != nil {
		log.Printf("[audit-upload] 跳过硬链接条目（源不可解析）%q -> %q: %v", dst, linkname, err)
		return false, nil
	}
	fi, lerr := os.Lstat(src)
	if lerr != nil || fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		log.Printf("[audit-upload] 跳过硬链接条目（源不存在或非普通文件）%q -> %q", dst, linkname)
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return false, nil
	}
	_ = os.Remove(dst)
	if err := os.Link(src, dst); err != nil {
		log.Printf("[audit-upload] 跳过硬链接条目（创建失败）%q: %v", dst, err)
		return false, nil
	}
	return true, nil
}

func extractZip(archive, root string) (int, int64, error) {
	zr, err := zip.OpenReader(archive)
	if err != nil {
		return 0, 0, fmt.Errorf("无法读取 zip: %w", err)
	}
	defer zr.Close()
	if len(zr.File) > maxAuditEntries {
		return 0, 0, fmt.Errorf("压缩包条目过多（%d > %d）", len(zr.File), maxAuditEntries)
	}
	var total int64
	files := 0
	for _, f := range zr.File {
		dst, err := safeEntryPath(root, f.Name)
		if err != nil {
			return files, total, err
		}
		if f.Mode()&os.ModeSymlink != 0 {
			// 符号链接不再整体拒绝（jekyll 等 gem 的 test fixtures 含合法链接）：
			// 目标串存于条目内容，解析后仍在根内才创建，越界条目跳过。
			rc, err := f.Open()
			if err != nil {
				return files, total, err
			}
			target, rerr := io.ReadAll(io.LimitReader(rc, 4097))
			rc.Close()
			if rerr != nil {
				return files, total, rerr
			}
			created, err := extractSymlinkEntry(root, dst, strings.TrimSpace(string(target)))
			if err != nil {
				return files, total, err
			}
			if created {
				files++
			}
			continue
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(dst, 0o755); err != nil {
				return files, total, err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return files, total, err
		}
		rc, err := f.Open()
		if err != nil {
			return files, total, err
		}
		n, cerr := copyLimited(rc, dst)
		rc.Close()
		if cerr != nil || n < 0 {
			return files, total, extractLimitError(cerr, n)
		}
		total += n
		files++
		if total > maxAuditExtract {
			return files, total, fmt.Errorf("解压后总大小超过 %d GiB 上限，已中止", maxAuditExtract>>30)
		}
	}
	// 收尾防线：复核全部符号链接无链式逃逸（逃逸则整体失败并回滚）。
	if err := verifyLinksInRoot(root); err != nil {
		return files, total, err
	}
	return files, total, nil
}

func extractTarGz(archive, root string) (int, int64, error) {
	f, err := os.Open(archive)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return 0, 0, fmt.Errorf("无法读取 gzip: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var total int64
	files := 0
	entries := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return files, total, fmt.Errorf("tar 读取失败: %w", err)
		}
		entries++
		if entries > maxAuditEntries {
			return files, total, fmt.Errorf("压缩包条目过多（> %d）", maxAuditEntries)
		}
		dst, err := safeEntryPath(root, hdr.Name)
		if err != nil {
			return files, total, err
		}
		switch hdr.Typeflag {
		case tar.TypeSymlink:
			// 符号链接安全放行：解析后仍在根内才创建，越界条目跳过（不中止）。
			created, err := extractSymlinkEntry(root, dst, hdr.Linkname)
			if err != nil {
				return files, total, err
			}
			if created {
				files++
			}
			continue
		case tar.TypeLink:
			// 硬链接：链接源必须是根内已存在普通文件，否则跳过。
			created, err := extractHardlinkEntry(root, dst, hdr.Linkname)
			if err != nil {
				return files, total, err
			}
			if created {
				files++
			}
			continue
		}
		if hdr.Typeflag == tar.TypeDir {
			if err := os.MkdirAll(dst, 0o755); err != nil {
				return files, total, err
			}
			continue
		}
		// 兼容不含目录条目的 tar：常规/链接条目先补齐父目录。
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return files, total, err
		}
		n, cerr := copyLimited(tr, dst)
		if cerr != nil || n < 0 {
			return files, total, extractLimitError(cerr, n)
		}
		total += n
		files++
		if total > maxAuditExtract {
			return files, total, fmt.Errorf("解压后总大小超过 %d GiB 上限，已中止", maxAuditExtract>>30)
		}
	}
	// 收尾防线：复核全部符号链接无链式逃逸（逃逸则整体失败并回滚）。
	if err := verifyLinksInRoot(root); err != nil {
		return files, total, err
	}
	return files, total, nil
}

// copyLimited 写出单个条目：单文件超 maxAuditFileSize 时返回 n=-1。
func copyLimited(src io.Reader, dst string) (int64, error) {
	lr := io.LimitReader(src, maxAuditFileSize+1)
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return 0, err
	}
	n, copyErr := io.Copy(out, lr)
	_ = out.Close()
	if copyErr != nil {
		_ = os.Remove(dst)
		return 0, copyErr
	}
	if n > maxAuditFileSize {
		_ = os.Remove(dst)
		return -1, nil
	}
	return n, nil
}

func extractLimitError(err error, n int64) error {
	if n < 0 {
		return fmt.Errorf("单文件超过 %d MiB 上限，已中止解压", maxAuditFileSize>>20)
	}
	if err != nil {
		return err
	}
	return errors.New("解压失败")
}

// markAuditUploadProject 解压成功后回写项目：source_dir 指向解压根、languages
// 按文件后缀统计 Top5。
func (s *Server) markAuditUploadProject(st *db.AuditStore, id int64, src string, files int) {
	counts := map[string]int{}
	_ = filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		// 与扫描采集共用同一后缀判定：CMS 模板/配置（.aspx/.jsp/.phtml/
		// .ejs/.inc 等）此前只在语言统计里缺席，现统一由 isAuditCodeFile 管。
		if isAuditCodeFile(p) {
			counts[strings.ToLower(filepath.Ext(p))]++
		}
		return nil
	})
	type langCount struct {
		Name string `json:"name"`
		Pct  int    `json:"pct"`
	}
	list := make([]langCount, 0, len(counts))
	for k, v := range counts {
		list = append(list, langCount{k, v})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Pct > list[j].Pct })
	if len(list) > 5 {
		list = list[:5]
	}
	b, _ := json.Marshal(list)
	if err := st.UpdateProjectUploadMeta(id, string(b), path.Join("audit-code", fmt.Sprint(id), "src"), files); err != nil {
		// 回写失败意味着 source_dir 为空、扫描将无法启动——必须留痕。
		log.Printf("[audit-upload] project=%d 元数据回写失败（source_dir 未写入，扫描将失败）: %v", id, err)
	}
}
