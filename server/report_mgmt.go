package server

// 报告交付·管理端（移植自 antifox report_mgmt.go）：
//   - GET/PUT /api/report/settings        报告设置单例（出具方/人员/CVSS 版本）
//   - POST /api/report-assets/logo        上传组织 Logo（multipart，存 dataDir/report-assets）
//   - GET  /api/report-assets/{file}      读取 Logo
//   - GET/POST /api/report-templates      封面/出具方预设模板 CRUD
//   - PUT/DELETE /api/report-templates/{id}
//   - GET  /api/reports                   生成记录列表
//   - GET  /api/reports/{id}/download     按记录 id 下载
//   - DELETE /api/reports/{id}            删除记录并清理文件

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

func (s *Server) getReportSettings(w http.ResponseWriter, r *http.Request) {
	rs, err := s.m.pg.GetReportSettings()
	if err != nil {
		writeInternalErr(w, "内部错误", err)
		return
	}
	writeJSON(w, 200, rs)
}

func (s *Server) putReportSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CompanyName   string            `json:"company_name"`
		CompanyNameEn string            `json:"company_name_en"`
		LogoPath      string            `json:"logo_path"`
		Personnel     []json.RawMessage `json:"personnel"`
		CVSSVersion   string            `json:"cvss_version"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	rs, err := s.m.pg.GetReportSettings()
	if err != nil {
		writeInternalErr(w, "内部错误", err)
		return
	}
	if strings.TrimSpace(req.CompanyName) != "" || req.CompanyName != "" {
		rs.CompanyName = req.CompanyName
	}
	rs.CompanyNameEn = req.CompanyNameEn
	cv := strings.TrimSpace(req.CVSSVersion)
	if cv == "2.0" || cv == "3.0" || cv == "3.1" || cv == "4.0" {
		rs.CVSSVersion = cv
	}
	if req.Personnel != nil {
		pj, _ := json.Marshal(req.Personnel)
		rs.Personnel = pj
	}
	if strings.TrimSpace(req.LogoPath) != "" {
		// 审计修复 R-3：入库前校验 logo_path 必须落在 report-assets 内，越界拒绝。
		clean := s.resolveReportAssetRel(req.LogoPath)
		if clean == "" {
			writeErr(w, 400, "logo_path 必须指向 report-assets 目录内的图片文件")
			return
		}
		rs.LogoPath = clean
	}
	if err := s.m.pg.SaveReportSettings(rs); err != nil {
		writeInternalErr(w, "内部错误", err)
		return
	}
	writeJSON(w, 200, rs)
}

const maxReportLogoBytes = 2 << 20 // 2MB

// reportAssetExts 是 Logo/报告资产的上传与服务白名单（审计修复 R-2）：只允许静态
// 位图，杜绝 .html/.svg 等可承载活动内容（脚本）的格式被嗅探为 text/html 回显。
var reportAssetExts = map[string]string{
	".png":  "image/png",
	".jpg":  "image/jpeg",
	".jpeg": "image/jpeg",
	".webp": "image/webp",
	".gif":  "image/gif",
	".ico":  "image/x-icon",
}

// reportAssetDir 返回 report-assets 绝对目录。
func (s *Server) reportAssetDir() string { return filepath.Join(s.m.dir, "report-assets") }

// resolveReportAssetRel 校验一个相对引用（settings/template 的 logo_path、上传落盘名）
// 是否安全落在 report-assets 目录内，返回规整后的相对路径；越界/含上跳段直接拒绝返回
// ""（审计修复 R-3）。拒绝而非改写：`../x` 若经 sanitizeFilename 会变成 `..x` 这类畸形
// 名，虽已无法穿越，但入库脏值难以排查。接受 "xxx.png" 或 "report-assets/xxx.png"。
func (s *Server) resolveReportAssetRel(rel string) string {
	rel = strings.TrimSpace(strings.ReplaceAll(rel, "\\", "/"))
	rel = strings.TrimPrefix(rel, "report-assets/")
	if rel == "" || strings.ContainsAny(rel, "\x00\"") || strings.HasPrefix(rel, "/") {
		return ""
	}
	// 段级校验：空段/./.. 一律拒绝（../ 上跳在此被堵，不走改写路径）。
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return ""
		}
	}
	joined := filepath.Join(s.reportAssetDir(), filepath.FromSlash(rel))
	cleanRoot := filepath.Clean(s.reportAssetDir()) + string(filepath.Separator)
	if !strings.HasPrefix(joined+string(filepath.Separator), cleanRoot) {
		return ""
	}
	// 只做路径约束，不要求文件此刻存在（允许先配模板后传图）。
	return "report-assets/" + rel
}

// POST /api/report-assets/logo — multipart 字段 file；保存到 dataDir/report-assets。
func (s *Server) uploadReportLogo(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseMultipartForm(maxReportLogoBytes); err != nil {
		writeErr(w, 400, "invalid upload")
		return
	}
	f, hdr, err := r.FormFile("file")
	if err != nil {
		writeErr(w, 400, "missing file")
		return
	}
	defer f.Close()
	name := sanitizeFilename(filepath.Base(hdr.Filename))
	if name == "" || name == "." || name == "/" {
		writeErr(w, 400, "invalid filename")
		return
	}
	// 审计修复 R-2：扩展名白名单，拒绝可承载活动内容的格式。
	if ct := reportAssetExts[strings.ToLower(filepath.Ext(name))]; ct == "" {
		writeErr(w, 400, "仅支持图片格式：png/jpg/jpeg/webp/gif/ico")
		return
	}
	if hdr.Size > maxReportLogoBytes {
		writeErr(w, 413, "logo 太大（上限 2MB）")
		return
	}
	dir := s.reportAssetDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		writeInternalErr(w, "内部错误", err)
		return
	}
	dst := filepath.Join(dir, name)
	// 审计修复 R-1 深防：落盘路径必须仍在 assets 目录内。
	if !strings.HasPrefix(dst+string(filepath.Separator), filepath.Clean(dir)+string(filepath.Separator)) {
		writeErr(w, 400, "invalid filename")
		return
	}
	if err := saveMultipartFile(f, dst); err != nil {
		writeInternalErr(w, "内部错误", err)
		return
	}
	rel, _ := filepath.Rel(s.m.dir, dst) // 存相对路径，迁移数据目录不失效
	if err := s.m.pg.SetReportLogo(rel); err != nil {
		writeInternalErr(w, "内部错误", err)
		return
	}
	writeJSON(w, 200, map[string]string{"path": rel})
}

// GET /api/report-assets/{file} — 读取已上传的 Logo 等资产。
func (s *Server) serveReportAsset(w http.ResponseWriter, r *http.Request) {
	name := sanitizeFilename(r.PathValue("file"))
	if name == "" || name == "." || name == "/" {
		writeErr(w, 400, "invalid name")
		return
	}
	// 审计修复 R-2：白名单扩展名 + 显式 Content-Type，压缩嗅探面。
	ct := reportAssetExts[strings.ToLower(filepath.Ext(name))]
	if ct == "" {
		writeErr(w, 404, "not found")
		return
	}
	// 审计修复 R-1 深防：Join 后校验未逃出 assets 目录（即使未来调用方式变化）。
	joined := filepath.Join(s.reportAssetDir(), name)
	cleanRoot := filepath.Clean(s.reportAssetDir()) + string(filepath.Separator)
	if !strings.HasPrefix(joined+string(filepath.Separator), cleanRoot) {
		writeErr(w, 400, "invalid name")
		return
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'")
	http.ServeFile(w, r, joined)
}

func (s *Server) listReportTemplates(w http.ResponseWriter, r *http.Request) {
	ts, err := s.m.pg.ListReportTemplates()
	if err != nil {
		writeInternalErr(w, "内部错误", err)
		return
	}
	if ts == nil {
		ts = []*db.ReportTemplate{}
	}
	writeJSON(w, 200, ts)
}

func (s *Server) createReportTemplate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name          string            `json:"name"`
		CompanyName   string            `json:"company_name"`
		CompanyNameEn string            `json:"company_name_en"`
		LogoPath      string            `json:"logo_path"`
		Personnel     []json.RawMessage `json:"personnel"`
		CVSSVersion   string            `json:"cvss_version"`
		Locale        string            `json:"locale"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	rt := &db.ReportTemplate{Name: req.Name, CompanyName: req.CompanyName, CompanyNameEn: req.CompanyNameEn,
		CVSSVersion: req.CVSSVersion, Locale: req.Locale}
	if strings.TrimSpace(req.LogoPath) != "" {
		// 审计修复 R-3：同 settings，模板 logo_path 入库前做目录约束校验。
		clean := s.resolveReportAssetRel(req.LogoPath)
		if clean == "" {
			writeErr(w, 400, "logo_path 必须指向 report-assets 目录内的图片文件")
			return
		}
		rt.LogoPath = clean
	}
	if req.Personnel != nil {
		pj, _ := json.Marshal(req.Personnel)
		rt.Personnel = pj
	}
	id, err := s.m.pg.AddReportTemplate(rt)
	if err != nil {
		writeInternalErr(w, "内部错误", err)
		return
	}
	rt.ID = id
	writeJSON(w, 200, rt)
}

func (s *Server) updateReportTemplate(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if id <= 0 {
		writeErr(w, 400, "invalid id")
		return
	}
	var req struct {
		Name          string            `json:"name"`
		CompanyName   string            `json:"company_name"`
		CompanyNameEn string            `json:"company_name_en"`
		LogoPath      string            `json:"logo_path"`
		Personnel     []json.RawMessage `json:"personnel"`
		CVSSVersion   string            `json:"cvss_version"`
		Locale        string            `json:"locale"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	rt := &db.ReportTemplate{ID: id, Name: req.Name, CompanyName: req.CompanyName, CompanyNameEn: req.CompanyNameEn,
		CVSSVersion: req.CVSSVersion, Locale: req.Locale}
	if strings.TrimSpace(req.LogoPath) != "" {
		// 审计修复 R-3：同 settings，模板 logo_path 入库前做目录约束校验。
		clean := s.resolveReportAssetRel(req.LogoPath)
		if clean == "" {
			writeErr(w, 400, "logo_path 必须指向 report-assets 目录内的图片文件")
			return
		}
		rt.LogoPath = clean
	}
	if req.Personnel != nil {
		pj, _ := json.Marshal(req.Personnel)
		rt.Personnel = pj
	}
	if err := s.m.pg.UpdateReportTemplate(rt); err != nil {
		writeInternalErr(w, "内部错误", err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) deleteReportTemplate(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if id <= 0 {
		writeErr(w, 400, "invalid id")
		return
	}
	if err := s.m.pg.DeleteReportTemplate(id); err != nil {
		writeInternalErr(w, "内部错误", err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// GET /api/reports?task= — 生成记录列表（不限任务则全量，最新在前）。
func (s *Server) listReports(w http.ResponseWriter, r *http.Request) {
	var rs []*db.Report
	var err error
	if tid, e := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("task")), 10, 64); e == nil && tid > 0 {
		rs, err = s.m.pg.ListReportsByTask(tid, 50)
	} else {
		rs, err = s.m.pg.ListReports(200)
	}
	if err != nil {
		writeInternalErr(w, "内部错误", err)
		return
	}
	if rs == nil {
		rs = []*db.Report{}
	}
	writeJSON(w, 200, rs)
}

// GET /api/reports/{id}/download — 按记录 id 下载（与 /api/report/download?id= 同源）。
func (s *Server) downloadReportByID(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if id <= 0 {
		writeErr(w, 400, "invalid id")
		return
	}
	rec, err := s.m.pg.GetReport(id)
	if err != nil || rec == nil {
		writeErr(w, 404, "报告不存在")
		return
	}
	path := rec.Path
	if _, err := os.Stat(path); err != nil {
		path = filepath.Join(s.m.dir, "reports", filepath.Base(rec.Filename))
	}
	if _, err := os.Stat(path); err != nil {
		writeErr(w, 404, "报告文件已不存在")
		return
	}
	w.Header().Set("Content-Type", reportContentType(path))
	w.Header().Set("Content-Disposition", "attachment; filename=\""+sanitizeFilename(rec.Filename)+"\"; filename*=UTF-8''"+url.PathEscape(rec.Filename))
	http.ServeFile(w, r, path)
}

// DELETE /api/reports/{id} — 删除记录并尽力清理磁盘文件。
func (s *Server) deleteReportByID(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if id <= 0 {
		writeErr(w, 400, "invalid id")
		return
	}
	rec, err := s.m.pg.GetReport(id)
	if err != nil || rec == nil {
		writeErr(w, 404, "报告不存在")
		return
	}
	if rec.Path != "" {
		if err := os.Remove(rec.Path); err != nil && !os.IsNotExist(err) {
			log.Printf("[report] 删除报告文件失败 id=%d path=%s: %v", id, rec.Path, err)
		}
	}
	if err := s.m.pg.DeleteReport(id); err != nil {
		writeInternalErr(w, "内部错误", err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// saveMultipartFile streams an uploaded file to dst.
func saveMultipartFile(f io.Reader, dst string) error {
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, f)
	return err
}
