package report

// MinimalDocx：确定性、零第三方依赖的 OOXML(.docx) 生成器。
// 只覆盖漏洞报告需要的元素：标题/多级段落标题、正文段（可含加粗片段）、
// 编号列表、等宽代码块、两列字段表、通用表格与图片（PNG/JPEG）。
// 产物用 archive/zip 直接组装，全部样式内联（无 styles.xml 依赖），
// LibreOffice / Word / WPS 均可打开。

import (
	"archive/zip"
	"bytes"
	"fmt"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// docxEMU 每像素对应 9525 EMU（96dpi）。
const docxEMU = 9525

// DocxMaxImageWidthPx 图片在页面内的最大宽度（约 15.9cm，A4 去边距）。
const DocxMaxImageWidthPx = 600

type docxBuilder struct {
	body     strings.Builder
	rels     strings.Builder // word/_rels/document.xml.rels 的 Relationship 条目
	media    []docxMedia     // 图片附件
	mediaDir string          // zip 内目录名（固定 word）
	relSeq   int
}

type docxMedia struct {
	relID string
	name  string // media/imageN.png
	data  []byte
	ext   string // png | jpeg（内容类型用）
}

func NewDocx() *docxBuilder {
	return &docxBuilder{mediaDir: "word"}
}

var xmlEscaper = strings.NewReplacer(
	"&", "&amp;", "<", "&lt;", ">", "&gt;",
	`"`, "&quot;", "'", "&apos;",
	"\r", "",
)

func escXML(s string) string { return xmlEscaper.Replace(s) }

// runProps 行内字符样式（加粗/颜色/字体）。
func (d *docxBuilder) rpr(bold bool, mono bool, color string) string {
	var b strings.Builder
	b.WriteString("<w:rPr>")
	if bold {
		b.WriteString(`<w:b/>`)
	}
	if mono {
		b.WriteString(`<w:rFonts w:ascii="Consolas" w:hAnsi="Consolas" w:eastAsia="Consolas"/><w:sz w:val="18"/>`)
	} else {
		b.WriteString(`<w:sz w:val="21"/>`)
	}
	if color != "" {
		b.WriteString(`<w:color w:val="` + color + `"/>`)
	}
	b.WriteString("</w:rPr>")
	return b.String()
}

// textRun 一段文字（自动换行转义）。
func (d *docxBuilder) textRun(text string, bold bool, mono bool, color string) string {
	if text == "" {
		return ""
	}
	return "<w:r>" + d.rpr(bold, mono, color) +
		"<w:t xml:space=\"preserve\">" + escXML(text) + "</w:t></w:r>"
}

// para 段落。style: Heading1/Heading2/Title/空(正文)。
func (d *docxBuilder) para(style, text string) {
	var b strings.Builder
	b.WriteString("<w:p>")
	if style != "" {
		b.WriteString(`<w:pPr><w:pStyle w:val="` + style + `"/><w:spacing w:before="160" w:after="80"/></w:pPr>`)
	} else {
		b.WriteString(`<w:pPr><w:spacing w:after="80"/></w:pPr>`)
	}
	switch style {
	case "Title":
		b.WriteString(d.textRun(text, true, false, "1F2937"))
	case "Heading1", "Heading2", "Heading3":
		b.WriteString(d.textRun(text, true, false, ""))
	default:
		b.WriteString(d.textRun(text, false, false, ""))
	}
	b.WriteString("</w:p>")
	d.body.WriteString(b.String())
}

// Para 对外导出的段落方法（style: Title / Heading1 / Heading2 / Heading3 / ""）。
func (d *docxBuilder) Para(style, text string) { d.para(style, text) }

// CodeBlock 等宽代码段（浅灰底、逐行段落）。空内容跳过。
func (d *docxBuilder) CodeBlock(text string) {
	for _, line := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
		var b strings.Builder
		b.WriteString(`<w:p><w:pPr><w:shd w:val="clear" w:fill="F3F4F6"/>` +
			`<w:spacing w:after="20"/><w:ind w:left="200"/></w:pPr>`)
		b.WriteString(d.textRun(line, false, true, "111827"))
		b.WriteString("</w:p>")
		d.body.WriteString(b.String())
	}
}

// Bullet 无序列表行（用项目符号字符，避免 numbering.xml）。
func (d *docxBuilder) Bullet(text string) {
	d.para("", "• " + text)
}

// Numbered 编号列表行。
func (d *docxBuilder) Numbered(n int, text string) {
	d.para("", fmt.Sprintf("%d. %s", n, text))
}

// FieldTable 两列字段表（label 列窄、值列宽）。
func (d *docxBuilder) FieldTable(rows [][2]string) {
	if len(rows) == 0 {
		return
	}
	var b strings.Builder
	b.WriteString(`<w:tbl><w:tblPr><w:tblBorders>` +
		`<w:top w:val="single" w:sz="4" w:color="D1D5DB"/><w:left w:val="single" w:sz="4" w:color="D1D5DB"/>` +
		`<w:bottom w:val="single" w:sz="4" w:color="D1D5DB"/><w:right w:val="single" w:sz="4" w:color="D1D5DB"/>` +
		`<w:insideH w:val="single" w:sz="4" w:color="E5E7EB"/><w:insideV w:val="single" w:sz="4" w:color="E5E7EB"/>` +
		`</w:tblBorders><w:tblW w:w="0" w:type="auto"/></w:tblPr>`)
	for _, row := range rows {
		b.WriteString(`<w:tr>`)
		for ci, cell := range row {
			w := map[bool]int{true: 2200, false: 6800}[ci == 0]
			b.WriteString(`<w:tc><w:tcPr><w:tcW w:w="` + strconv.Itoa(w) + `" w:type="dxa"/></w:tcPr>`)
			b.WriteString("<w:p><w:pPr><w:spacing w:after=\"20\"/></w:pPr>")
			b.WriteString(d.textRun(cell, ci == 0, false, ""))
			b.WriteString("</w:p></w:tc>")
		}
		b.WriteString("</w:tr>")
	}
	b.WriteString("</w:tbl>")
	d.body.WriteString(b.String())
}

// GridTable 通用表格（首行为表头）。
func (d *docxBuilder) GridTable(header []string, rows [][]string) {
	if len(header) == 0 {
		return
	}
	var b strings.Builder
	b.WriteString(`<w:tbl><w:tblPr><w:tblBorders>` +
		`<w:top w:val="single" w:sz="4" w:color="D1D5DB"/><w:left w:val="single" w:sz="4" w:color="D1D5DB"/>` +
		`<w:bottom w:val="single" w:sz="4" w:color="D1D5DB"/><w:right w:val="single" w:sz="4" w:color="D1D5DB"/>` +
		`<w:insideH w:val="single" w:sz="4" w:color="E5E7EB"/><w:insideV w:val="single" w:sz="4" w:color="E5E7EB"/>` +
		`</w:tblBorders><w:tblW w:w="0" w:type="auto"/></w:tblPr>`)
	writeRow := func(cells []string, head bool) {
		b.WriteString("<w:tr>")
		for _, c := range cells {
			b.WriteString(`<w:tc><w:tcPr><w:tcW w:w="0" w:type="auto"/></w:tcPr><w:p><w:pPr><w:spacing w:after="20"/></w:pPr>`)
			b.WriteString(d.textRun(c, head, false, ""))
			b.WriteString("</w:p></w:tc>")
		}
		b.WriteString("</w:tr>")
	}
	writeRow(header, true)
	for _, r := range rows {
		writeRow(r, false)
	}
	b.WriteString("</w:tbl>")
	d.body.WriteString(b.String())
}

// Image 嵌入一张图片（自动等比缩放到最大宽度）。
func (d *docxBuilder) Image(data []byte, caption string) error {
	cfg, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("无法解析图片: %w", err)
	}
	format = strings.ToLower(format)
	if format != "png" && format != "jpeg" {
		return fmt.Errorf("不支持的图片格式 %s", format)
	}
	d.relSeq++
	relID := "rIdImg" + strconv.Itoa(d.relSeq)
	name := fmt.Sprintf("media/image%d.%s", d.relSeq, map[string]string{"png": "png", "jpeg": "jpg"}[format])
	d.media = append(d.media, docxMedia{relID: relID, name: name, data: data, ext: format})
	// 关系条目在 Image 时即登记，Build 时统一落盘。
	d.rels.WriteString(`<Relationship Id="` + relID + `" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="` + name + `"/>`)

	wPx, hPx := cfg.Width, cfg.Height
	if wPx <= 0 || hPx <= 0 {
		return fmt.Errorf("图片尺寸无效")
	}
	cx := wPx * docxEMU
	cy := hPx * docxEMU
	if wPx > DocxMaxImageWidthPx {
		cx = DocxMaxImageWidthPx * docxEMU
		cy = int(float64(hPx) * float64(DocxMaxImageWidthPx) / float64(wPx)) * docxEMU
	}
	id := strconv.Itoa(d.relSeq)
	var b strings.Builder
	b.WriteString(`<w:p><w:pPr><w:jc w:val="center"/></w:pPr><w:r><w:drawing>` +
		`<wp:inline distT="0" distB="0" distL="0" distR="0" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing">` +
		`<wp:extent cx="` + strconv.Itoa(cx) + `" cy="` + strconv.Itoa(cy) + `"/>` +
		`<wp:docPr id="` + id + `" name="Picture` + id + `"/>` +
		`<a:graphic xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">` +
		`<a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">` +
		`<pic:pic xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture">` +
		`<pic:nvPicPr><pic:cNvPr id="` + id + `" name="image` + id + `"/><pic:cNvPicPr/></pic:nvPicPr>` +
		`<pic:blipFill><a:blip r:embed="` + relID + `" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/>` +
		`<a:stretch><a:fillRect/></a:stretch></pic:blipFill>` +
		`<pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="` + strconv.Itoa(cx) + `" cy="` + strconv.Itoa(cy) + `"/></a:xfrm>` +
		`<a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr>` +
		`</pic:pic></a:graphicData></a:graphic></w:drawing></w:r></w:p>`)
	d.body.WriteString(b.String())
	if caption != "" {
		b.Reset()
		b.WriteString(`<w:p><w:pPr><w:jc w:val="center"/><w:spacing w:after="120"/></w:pPr>`)
		b.WriteString(d.textRun(caption, false, false, "6B7280"))
		b.WriteString("</w:p>")
		d.body.WriteString(b.String())
	}
	return nil
}

// Build 组装最终 .docx 字节流。
func (d *docxBuilder) Build() ([]byte, error) {
	document := `<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" ` +
		`xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">` +
		`<w:body>` + d.body.String() + `<w:sectPr>` +
		`<w:pgSz w:w="11906" w:h="16838"/>` +
		`<w:pgMar w:top="1440" w:right="1200" w:bottom="1440" w:left="1200"/>` +
		`</w:sectPr></w:body></w:document>`

	contentTypes := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
		`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
		`<Default Extension="xml" ContentType="application/xml"/>` +
		`<Default Extension="png" ContentType="image/png"/>` +
		`<Default Extension="jpg" ContentType="image/jpeg"/>` +
		`<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>` +
		`</Types>`

	rels := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
		`<Relationship Id="rIdDoc" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>` +
		`</Relationships>`

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add := func(name, data string) error {
		fw, err := zw.Create(name)
		if err != nil {
			return err
		}
		_, err = io.WriteString(fw, data)
		return err
	}
	if err := add("[Content_Types].xml", contentTypes); err != nil {
		return nil, err
	}
	if err := add("_rels/.rels", rels); err != nil {
		return nil, err
	}
	if err := add("word/document.xml", document); err != nil {
		return nil, err
	}
	if len(d.media) > 0 {
		if err := add("word/_rels/document.xml.rels",
			`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`+
				`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">`+
				d.rels.String()+`</Relationships>`); err != nil {
			return nil, err
		}
		for _, m := range d.media {
			fw, err := zw.Create("word/" + m.name)
			if err != nil {
				return nil, err
			}
			if _, err := fw.Write(m.data); err != nil {
				return nil, err
			}
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

var docxNonFileChars = regexp.MustCompile(`[\\/:*?"<>|\s]+`)

// SanitizeDocxFilename 清理下载文件名。
func SanitizeDocxFilename(name string) string {
	name = docxNonFileChars.ReplaceAllString(strings.TrimSpace(name), "-")
	name = strings.Trim(name, "-.")
	if name == "" {
		name = "report"
	}
	return name + ".docx"
}
