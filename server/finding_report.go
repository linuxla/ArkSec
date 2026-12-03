package server

// 漏洞完整报告支持：复现步骤截图（上传/粘贴）、流量证据自动绑定、docx 报告导出。
//   POST   /api/findings/{id}/images            multipart(file, step) 上传截图
//   GET    /api/findings/{id}/images            截图清单（按 step+position 排序）
//   DELETE /api/findings/{id}/images/{img_id}   删除截图
//   PATCH  /api/findings/{id}/images/{img_id}   调整排序 {position}
//   GET    /api/finding-images/{id}/{img_id}    读取图片字节（img_id 为截图元数据 ID）
//   POST   /api/findings/{id}/traffic/auto      从代理历史自动绑定相关流量
//   GET    /api/findings/{id}/report/docx       导出完整漏洞报告 docx
// {id} 沿用 resolveFindingRow：兼容 findings.id 与 node id。

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
	"github.com/Autumn-27/artex/traffic"
)

const (
	findingImageMaxBytes = 10 << 20 // 单张截图上限 10 MiB
	findingImageMaxCount = 50       // 每漏洞截图总数上限
	autoBindMaxRefs      = 8        // 自动绑定最多条数
)

// findingImageDir dataDir/finding-images/<finding_id>/。
func (s *Server) findingImageDir(findingID int64) string {
	return filepath.Join(s.m.dir, "finding-images", strconv.FormatInt(findingID, 10))
}

func (s *Server) registerFindingReport(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/findings/{id}/images", s.listFindingImages)
	mux.HandleFunc("POST /api/findings/{id}/images", s.uploadFindingImage)
	mux.HandleFunc("DELETE /api/findings/{id}/images/{img_id}", s.deleteFindingImage)
	mux.HandleFunc("PATCH /api/findings/{id}/images/{img_id}", s.moveFindingImage)
	mux.HandleFunc("GET /api/finding-images/{id}/{img_id}", s.serveFindingImage)
	mux.HandleFunc("POST /api/findings/{id}/traffic/auto", s.autoBindFindingTraffic)
	mux.HandleFunc("GET /api/findings/{id}/report/docx", s.exportFindingDocx)
}

// ---------------------------------------------------------------- 截图 ----

var allowedImageExt = map[string]string{
	".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
	".gif": "image/gif", ".webp": "image/webp", ".bmp": "image/bmp",
}

func (s *Server) uploadFindingImage(w http.ResponseWriter, r *http.Request) {
	f := s.resolveFindingRow(w, parseID(r.PathValue("id")))
	if f == nil {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, findingImageMaxBytes+(1<<20))
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		writeErr(w, 413, "截图过大：单张上限 10 MiB")
		return
	}
	step, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("step")))
	file, hdr, err := r.FormFile("file")
	if err != nil {
		writeErr(w, 400, "请选择截图文件")
		return
	}
	defer file.Close()
	ext := strings.ToLower(filepath.Ext(hdr.Filename))
	mime, ok := allowedImageExt[ext]
	if !ok {
		writeErr(w, 400, "仅支持 png / jpg / gif / webp / bmp 截图")
		return
	}
	existing, err := s.m.pg.ListFindingImages(r.Context(), f.ID)
	if err != nil {
		writeInternalErr(w, "内部错误", err)
		return
	}
	if len(existing) >= findingImageMaxCount {
		writeErr(w, 400, fmt.Sprintf("截图数量已达上限（%d 张）", findingImageMaxCount))
		return
	}
	data, err := io.ReadAll(file)
	if err != nil {
		writeErr(w, 400, "读取截图失败："+err.Error())
		return
	}
	if len(data) == 0 {
		writeErr(w, 400, "截图内容为空")
		return
	}
	if len(data) > findingImageMaxBytes {
		writeErr(w, 413, "截图过大：单张上限 10 MiB")
		return
	}
	// 内容寻址命名：防同名覆盖、便于去重。
	var sum [16]byte
	_, _ = rand.Read(sum[:])
	name := hex.EncodeToString(sum[:]) + ext
	dir := s.findingImageDir(f.ID)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		writeInternalErr(w, "内部错误", err)
		return
	}
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
		writeInternalErr(w, "内部错误", err)
		return
	}
	img, err := s.m.pg.AddFindingImage(r.Context(), &db.FindingImage{
		FindingID: f.ID, Step: step, Position: len(existing) + 1,
		File: name, Mime: mime, Size: int64(len(data)),
		Caption: strings.TrimSpace(r.FormValue("caption")),
	})
	if err != nil {
		_ = os.Remove(filepath.Join(dir, name))
		writeInternalErr(w, "内部错误", err)
		return
	}
	img.URL = fmt.Sprintf("/api/finding-images/%d/%d", f.ID, img.ID)
	writeJSON(w, 200, map[string]any{"ok": true, "image": img})
}

func (s *Server) listFindingImages(w http.ResponseWriter, r *http.Request) {
	f := s.resolveFindingRow(w, parseID(r.PathValue("id")))
	if f == nil {
		return
	}
	imgs, err := s.m.pg.ListFindingImages(r.Context(), f.ID)
	if err != nil {
		writeInternalErr(w, "内部错误", err)
		return
	}
	for _, img := range imgs {
		img.URL = fmt.Sprintf("/api/finding-images/%d/%d", f.ID, img.ID)
	}
	// 无截图时返回 [] 而非 null：nil 切片序列化成 null，前端 images.filter 会
	// 在 null 上崩溃（整页 "This page couldn't load"，2026-12-01 发现详情页事故）。
	if imgs == nil {
		imgs = []*db.FindingImage{}
	}
	writeJSON(w, 200, map[string]any{"images": imgs})
}

func (s *Server) deleteFindingImage(w http.ResponseWriter, r *http.Request) {
	f := s.resolveFindingRow(w, parseID(r.PathValue("id")))
	if f == nil {
		return
	}
	imgID := parseID(r.PathValue("img_id"))
	file, err := s.m.pg.DeleteFindingImage(r.Context(), f.ID, imgID)
	if err != nil {
		writeInternalErr(w, "内部错误", err)
		return
	}
	if file != "" {
		_ = os.Remove(filepath.Join(s.findingImageDir(f.ID), file))
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) moveFindingImage(w http.ResponseWriter, r *http.Request) {
	f := s.resolveFindingRow(w, parseID(r.PathValue("id")))
	if f == nil {
		return
	}
	imgID := parseID(r.PathValue("img_id"))
	var body struct {
		Position int `json:"position"`
	}
	if err := jsonDecodeLimit(r, 1<<20, &body); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	if err := s.m.pg.MoveFindingImage(r.Context(), f.ID, imgID, body.Position); err != nil {
		writeInternalErr(w, "内部错误", err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) serveFindingImage(w http.ResponseWriter, r *http.Request) {
	f := s.resolveFindingRow(w, parseID(r.PathValue("id")))
	if f == nil {
		return
	}
	img, err := s.m.pg.GetFindingImage(r.Context(), f.ID, parseID(r.PathValue("img_id")))
	if err != nil {
		writeInternalErr(w, "内部错误", err)
		return
	}
	if img == nil {
		writeErr(w, 404, "截图不存在")
		return
	}
	path := filepath.Join(s.findingImageDir(f.ID), img.File)
	if filepath.Base(path) != img.File { // 防路径穿越
		writeErr(w, 400, "invalid file")
		return
	}
	w.Header().Set("Content-Type", img.Mime)
	w.Header().Set("Cache-Control", "private, max-age=3600")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeFile(w, r, path)
}

// ------------------------------------------------------ 流量自动绑定 ----

var urlPattern = regexp.MustCompile(`https?://[^\s"'<>()]+|(?:/[A-Za-z0-9_\-./%]{3,})`)

// findingTrafficTokens 从漏洞的 target/evidence/summary 提取候选 URL/host/path 片段。
func findingTrafficTokens(f *db.DBFinding, target string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(tok string) {
		tok = strings.TrimSpace(tok)
		if len(tok) < 4 || seen[tok] {
			return
		}
		seen[tok] = true
		out = append(out, tok)
	}
	if target != "" {
		add(target)
	}
	for _, src := range []string{f.Evidence, f.Summary} {
		for _, m := range urlPattern.FindAllString(src, 8) {
			add(m)
		}
	}
	// host 片段（http://x.y:port/... → x.y）
	hosts := map[string]bool{}
	for _, tok := range out {
		if strings.HasPrefix(tok, "http://") || strings.HasPrefix(tok, "https://") {
			rest := tok[strings.Index(tok, "://")+3:]
			if i := strings.IndexAny(rest, "/:?"); i > 0 {
				hosts[rest[:i]] = true
			}
		}
	}
	for h := range hosts {
		add(h)
	}
	if len(out) > 6 {
		out = out[:6]
	}
	return out
}

// POST /api/findings/{id}/traffic/auto — 从代理历史里找与当前漏洞相关的请求并绑定。
// 相关性：URL/host/path 片段在流量元数据里的命中数；已绑定的快照不重复绑定。
func (s *Server) autoBindFindingTraffic(w http.ResponseWriter, r *http.Request) {
	f := s.resolveFindingRow(w, parseID(r.PathValue("id")))
	if f == nil {
		return
	}
	tr := s.m.Traffic()
	if tr == nil || !s.m.TrafficEnabled() {
		writeErr(w, 409, "流量采集未启用，无法自动绑定")
		return
	}
	var target string
	if f.NodeID != nil {
		if enr, _ := s.m.pg.GetFindingEnrichment(*f.NodeID); enr != nil {
			target = enr.Target
		}
	}
	tokens := findingTrafficTokens(f, target)
	if len(tokens) == 0 {
		writeErr(w, 409, "未能从漏洞描述/证据中提取 URL 或主机特征，请手动绑定")
		return
	}

	// 已绑定的源流量 ID（避免重复绑定）。
	bound := map[string]bool{}
	if cur, err := s.m.pg.GetFindingTraffic(r.Context(), f.ID); err == nil {
		for _, b := range cur.Bindings {
			bound[b.Snapshot.SourceTrafficID] = true
		}
	}

	// 逐 token 检索流量元数据并打分：Query 匹配 host/url/path 文本。
	type scored struct {
		ex    traffic.ExchangeMeta
		score int
	}
	candidates := map[string]*scored{}
	for _, tok := range tokens {
		rows, _, err := tr.Page(traffic.PageQuery{Query: tok, Sort: "ts", Order: "desc"}, 0, 100)
		if err != nil {
			continue
		}
		low := strings.ToLower(tok)
		for _, ex := range rows {
			if bound[ex.ID] {
				continue
			}
			hay := strings.ToLower(ex.Host + " " + ex.URL + " " + ex.URLTemplate + " " + ex.Path)
			n := strings.Count(hay, low)
			if n == 0 {
				continue
			}
			if cur, ok := candidates[ex.ID]; ok {
				cur.score += n
			} else {
				candidates[ex.ID] = &scored{ex: ex, score: n}
			}
		}
	}
	if len(candidates) == 0 {
		writeErr(w, 409, "代理历史中没有匹配的请求，请手动绑定")
		return
	}
	list := make([]*scored, 0, len(candidates))
	for _, c := range candidates {
		list = append(list, c)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].score > list[j].score })
	if len(list) > autoBindMaxRefs {
		list = list[:autoBindMaxRefs]
	}
	refs := make([]db.TrafficRef, 0, len(list))
	for _, c := range list {
		role := "supporting"
		if c.ex.Status >= 400 {
			role = "proof" // 异常响应更适合作为漏洞证明
		}
		refs = append(refs, db.TrafficRef{
			TrafficID: c.ex.ID, Role: role,
			Note: "自动绑定：" + time.Unix(c.ex.TS, 0).Format("01-06 15:04:05"),
		})
	}
	out, err := s.evidenceStore().Bind(r.Context(), f.ID, refs)
	if err != nil {
		evidenceError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "bound": len(refs), "traffic": trafficSummary(out)})
}

// -------------------------------------------------------- docx 导出 ----

// GET /api/findings/{id}/report/docx — 完整漏洞报告（字段/描述/风险/修复/CVSS/
// 测试过程+步骤截图/绑定流量证据/附录 PoC 原文），图片与证据一并嵌入。
func (s *Server) exportFindingDocx(w http.ResponseWriter, r *http.Request) {
	f := s.resolveFindingRow(w, parseID(r.PathValue("id")))
	if f == nil {
		return
	}
	var enr *db.FindingEnrichment
	if f.NodeID != nil {
		enr, _ = s.m.pg.GetFindingEnrichment(*f.NodeID)
	}
	imgs, _ := s.m.pg.ListFindingImages(r.Context(), f.ID)
	trafficData, _ := s.m.pg.GetFindingTraffic(r.Context(), f.ID)

	name := f.Name
	if strings.TrimSpace(name) == "" {
		name = f.VulnClass
	}
	doc := report.NewDocx()
	doc.Para("Title", "漏洞报告 · "+name)

	severity := f.Severity
	target, module := "", ""
	if enr != nil {
		if strings.TrimSpace(enr.Target) != "" {
			target = enr.Target
		}
		if strings.TrimSpace(enr.Module) != "" {
			module = enr.Module
		}
		if strings.TrimSpace(enr.Severity) != "" {
			severity = enr.Severity
		}
	}
	doc.FieldTable([][2]string{
		{"漏洞名称", name},
		{"漏洞 ID", "#" + strconv.FormatInt(f.ID, 10)},
		{"严重等级", severityLabel(severity)},
		{"类别", nz2(f.VulnClass)},
		{"受影响目标", nz2(target)},
		{"功能模块", nz2(module)},
		{"发现时间", f.CreatedAt.Format("2006-01-02 15:04:05")},
		{"修复状态", findingStatusLabel(f.Status)},
	})
	if enr != nil && enr.CVSSScore > 0 {
		doc.Para("Heading1", "CVSS 3.1 评分")
		vec := enr.CVSSVector
		metrics := map[string]string{}
		_ = jsonUnmarshalInto(enr.CVSSMetrics, &metrics)
		if len(metrics) > 0 {
			var keys []string
			for k := range metrics {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			var cells []string
			for _, k := range keys {
				cells = append(cells, k+"："+metrics[k])
			}
			doc.Para("", "得分 "+strconv.FormatFloat(enr.CVSSScore, 'f', 1, 64)+"（"+vec+"）")
			doc.Bullet(strings.Join(cells, "；"))
		} else {
			doc.Para("", strconv.FormatFloat(enr.CVSSScore, 'f', 1, 64)+"（"+vec+"）")
		}
	}

	// 漏洞描述 / 摘要
	doc.Para("Heading1", "漏洞描述")
	var desc []string
	if enr != nil {
		_ = jsonUnmarshalInto(enr.Description, &desc)
	}
	if len(desc) > 0 {
		for _, p := range desc {
			doc.Para("", p)
		}
	} else {
		doc.Para("", nz2(f.Summary))
	}

	// 风险分析
	var risks []string
	if enr != nil {
		_ = jsonUnmarshalInto(enr.RiskAnalysis, &risks)
	}
	doc.Para("Heading1", "风险分析")
	if len(risks) > 0 {
		for i, p := range risks {
			doc.Numbered(i+1, p)
		}
	} else {
		doc.Para("", "（未生成风险分析，可在详情页运行 AI 富化）")
	}

	// 修复建议
	var fixes []string
	if enr != nil {
		_ = jsonUnmarshalInto(enr.Remediation, &fixes)
	}
	doc.Para("Heading1", "修复建议")
	if len(fixes) > 0 {
		for i, p := range fixes {
			doc.Numbered(i+1, p)
		}
	} else {
		doc.Para("", "（未生成修复建议，可在详情页运行 AI 富化）")
	}

	// 测试过程（结构化复现）：富化的文本/代码块序列；用户截图按步骤在下方统一穿插。
	doc.Para("Heading1", "测试过程（结构化复现）")
	var blocks []findingProcBlock
	if enr != nil && len(enr.TestProcess) > 0 {
		_ = jsonUnmarshalInto(enr.TestProcess, &blocks)
	}
	if len(blocks) == 0 {
		if strings.TrimSpace(f.Evidence) != "" {
			doc.CodeBlock(f.Evidence)
		} else {
			doc.Para("", "（无结构化复现过程）")
		}
	} else {
		for _, blk := range blocks {
			switch blk.Type {
			case "code":
				doc.CodeBlock(blk.Content)
			case "image":
				if data := s.readFindingImageBytes(f.ID, imgs, blk.Path); data != nil {
					_ = doc.Image(data, blk.Caption)
				}
			default:
				doc.Para("", blk.Content)
			}
		}
	}
	// 步骤截图：按 step 分组，逐组追加（挂在对应"步骤 N"小节末尾）。
	byStep := map[int][]*db.FindingImage{}
	var maxStep int
	for _, img := range imgs {
		byStep[img.Step] = append(byStep[img.Step], img)
		if img.Step > maxStep {
			maxStep = img.Step
		}
	}
	if maxStep > 0 {
		doc.Para("Heading2", "步骤证据截图")
		for st := 1; st <= maxStep; st++ {
			group := byStep[st]
			if len(group) == 0 {
				continue
			}
			doc.Para("Heading3", "步骤 "+strconv.Itoa(st))
			for _, img := range group {
				if data := s.readFindingImageFile(f.ID, img); data != nil {
					caption := img.Caption
					if caption == "" {
						caption = fmt.Sprintf("步骤 %d 截图 %d", st, img.Position)
					}
					_ = doc.Image(data, caption)
				}
			}
		}
		if ov := byStep[0]; len(ov) > 0 {
			doc.Para("Heading3", "概览截图")
			for _, img := range ov {
				if data := s.readFindingImageFile(f.ID, img); data != nil {
					_ = doc.Image(data, img.Caption)
				}
			}
		}
	}

	// 绑定流量证据
	doc.Para("Heading1", "绑定流量证据")
	if trafficData != nil && len(trafficData.Bindings) > 0 {
		header := []string{"#", "角色", "方法", "URL", "状态码", "备注"}
		var rows [][]string
		for i, b := range trafficData.Bindings {
			rows = append(rows, []string{
				strconv.Itoa(i + 1), trafficRoleLabel(b.Role), b.Snapshot.Method,
				b.Snapshot.URL, strconv.Itoa(b.Snapshot.Status), nz2(b.Note),
			})
		}
		doc.GridTable(header, rows)
		// 附录：每条证据的请求/响应原文（截断）。
		store := s.evidenceStore()
		for i, b := range trafficData.Bindings {
			doc.Para("Heading2", fmt.Sprintf("证据 %d 原文（%s %s）", i+1, b.Snapshot.Method, b.Snapshot.URL))
			store.WithBinding(r.Context(), f.ID, b.ID, func(bb db.FindingTrafficBinding) error {
				if req, err := readEvidencePreview(store, bb.Snapshot, "request", 0, 4096); err == nil && req.Content != "" {
					doc.CodeBlock(req.Content)
				}
				if resp, err := readEvidencePreview(store, bb.Snapshot, "response", 0, 4096); err == nil && resp.Content != "" {
					doc.Para("", "响应：")
					doc.CodeBlock(resp.Content)
				}
				return nil
			})
		}
	} else {
		doc.Para("", "（无绑定流量证据）")
	}

	// 附录：PoC 原文
	if strings.TrimSpace(f.Evidence) != "" {
		doc.Para("Heading1", "附录：PoC / 证据原文")
		doc.CodeBlock(f.Evidence)
	}

	data, err := doc.Build()
	if err != nil {
		writeInternalErr(w, "生成 docx 失败", err)
		return
	}
	filename := report.SanitizeDocxFilename("漏洞报告-" + name)
	w.Header().Set("Content-Type",
		"application/vnd.openxmlformats-officedocument.wordprocessingml.document")
	w.Header().Set("Content-Disposition",
		fmt.Sprintf("attachment; filename*=UTF-8''%s", escapeURLComponent(filename)))
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	_, _ = w.Write(data)
}

func (s *Server) readFindingImageFile(findingID int64, img *db.FindingImage) []byte {
	if img == nil || img.File == "" {
		return nil
	}
	data, err := os.ReadFile(filepath.Join(s.findingImageDir(findingID), img.File))
	if err != nil {
		return nil
	}
	return data
}

func (s *Server) readFindingImageBytes(findingID int64, imgs []*db.FindingImage, file string) []byte {
	for _, img := range imgs {
		if img.File == file {
			return s.readFindingImageFile(findingID, img)
		}
	}
	return nil
}

func severityLabel(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return "严重 Critical"
	case "high":
		return "高危 High"
	case "medium":
		return "中危 Medium"
	case "low":
		return "低危 Low"
	case "info":
		return "信息 Info"
	}
	return sev
}

func findingStatusLabel(st string) string {
	switch strings.TrimSpace(st) {
	case "pending":
		return "待处理"
	case "in_progress":
		return "处理中"
	case "confirmed":
		return "已确认"
	case "resolved", "fixed":
		return "已修复"
	case "false_positive":
		return "误报"
	case "ignored":
		return "已忽略"
	case "duplicate":
		return "重复"
	case "risk_accepted":
		return "风险接受"
	}
	return st
}

func trafficRoleLabel(role string) string {
	switch role {
	case "baseline":
		return "正常对照"
	case "proof":
		return "漏洞证明"
	case "verification":
		return "补充验证"
	case "supporting":
		return "辅助证据"
	}
	return role
}

func nz2(s string) string {
	if strings.TrimSpace(s) == "" {
		return "—"
	}
	return s
}

// findingProcBlock 富化 test_process 的块（对应 report.procBlock）。
type findingProcBlock struct {
	Type    string `json:"type"`
	Content string `json:"content,omitempty"`
	Path    string `json:"path,omitempty"`
	Caption string `json:"caption,omitempty"`
}

func jsonUnmarshalInto(raw []byte, dst any) error {
	if len(raw) == 0 {
		return nil
	}
	return json.Unmarshal(raw, dst)
}

// jsonDecodeLimit 带上限的 JSON 请求体解码。
func jsonDecodeLimit(r *http.Request, limit int64, dst any) error {
	return json.NewDecoder(http.MaxBytesReader(nil, r.Body, limit)).Decode(dst)
}

func escapeURLComponent(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}
