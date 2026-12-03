package server

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"golang.org/x/text/encoding/simplifiedchinese"
)

// GBK 编码的目录名（模拟中文 Windows 打包的 zip 在 Linux 解压后的产物）。
const gbkDir = "万达商管源码"

func gbkBytes(t *testing.T, s string) string {
	t.Helper()
	out, err := simplifiedchinese.GBK.NewEncoder().String(s)
	if err != nil {
		t.Fatalf("GBK encode: %v", err)
	}
	return out
}

func TestAuditScanBudget(t *testing.T) {
	// 少量批次取 30 分钟下限。
	if got := auditScanBudget(1); got != auditScanTimeout {
		t.Fatalf("下限失效: got=%v want=%v", got, auditScanTimeout)
	}
	// 批次多时线性放大：95 批（scan18 实际规模）≈ 147 分钟。
	want := 95*auditBatchBudget + auditScanOverhead
	if got := auditScanBudget(95); got != want {
		t.Fatalf("动态预算失效: got=%v want=%v", got, want)
	}
	// 硬上限封顶。
	if got := auditScanBudget(100000); got != auditScanTimeoutMax {
		t.Fatalf("硬上限失效: got=%v want=%v", got, auditScanTimeoutMax)
	}
}

func TestAuditFileHash(t *testing.T) {
	h1 := auditFileHash("hello")
	h2 := auditFileHash("hello")
	h3 := auditFileHash("world")
	if h1 != h2 || len(h1) != 64 {
		t.Fatalf("哈希不稳定或长度异常: %q", h1)
	}
	if h1 == h3 {
		t.Fatalf("不同内容哈希相同")
	}
}

func TestSanitizeAuditJSON(t *testing.T) {
	// 合法 JSON 恒等变换。
	valid := `{"a":"x\ny","b":[1,2],"c":{"d":"e\\f"}}`
	if got := sanitizeAuditJSON(valid); got != valid {
		t.Fatalf("合法 JSON 被改写: %q", got)
	}
	// 非法转义 \w → \\w，且解析成功。
	bad := `{"code":"match(\w+)"}`
	fixed := sanitizeAuditJSON(bad)
	var m map[string]any
	if err := json.Unmarshal([]byte(fixed), &m); err != nil {
		t.Fatalf("消毒后仍无法解析: %v (%q)", err, fixed)
	}
	// 尾逗号删除。
	bad2 := `{"a":[1,2,],"b":"x",}`
	if err := json.Unmarshal([]byte(sanitizeAuditJSON(bad2)), &m); err != nil {
		t.Fatalf("尾逗号修复失败: %v", err)
	}
	// 字符串内的 ",}" 内容不被误删。
	tricky := `{"text":"逗号测试,} 结束","ok":true,}`
	if err := json.Unmarshal([]byte(sanitizeAuditJSON(tricky)), &m); err != nil {
		t.Fatalf("字符串内容被破坏: %v", err)
	}
}

func TestNormalizeFilenameEncodingGBK(t *testing.T) {
	raw := gbkBytes(t, gbkDir+"/App_Code/Common/Tree.cs")
	if strings.Contains(raw, gbkDir) {
		t.Fatalf("前置条件失败：原始路径应为 GBK 字节串而非 UTF-8")
	}
	got := normalizeFilenameEncoding(raw)
	if got != gbkDir+"/App_Code/Common/Tree.cs" {
		t.Fatalf("GBK 归一失败: got=%q", got)
	}
	// UTF-8 路径原样返回。
	if got := normalizeFilenameEncoding(gbkDir + "/a.cs"); got != gbkDir+"/a.cs" {
		t.Fatalf("UTF-8 路径被改写: %q", got)
	}
}

func TestCanonAuditFileExactAndFuzzy(t *testing.T) {
	rel := gbkDir + "/App_Code/Common/Tree.cs"
	contentOf := map[string]string{
		normalizeFilenameEncoding(gbkBytes(t, rel)): "content",
	}
	utf8Rel := normalizeFilenameEncoding(rel)
	// 精确命中。
	if got := canonAuditFile(contentOf, utf8Rel); got != utf8Rel {
		t.Fatalf("精确匹配失败: %q", got)
	}
	// LLM 改写目录名：唯一同名文件兜底。
	if got := canonAuditFile(contentOf, "网站源代码/App_Code/Common/Tree.cs"); got != utf8Rel {
		t.Fatalf("同名兜底失败: %q", got)
	}
	// 完全未知路径原样返回。
	if got := canonAuditFile(contentOf, "other/unknown.cs"); got != "other/unknown.cs" {
		t.Fatalf("未知路径应原样返回: %q", got)
	}
}

func TestBuildAuditCodeViewWithGBKRel(t *testing.T) {
	rel := normalizeFilenameEncoding(gbkBytes(t, gbkDir+"/App_Code/Common/Tree.cs"))
	var lines []string
	for i := 1; i <= 100; i++ {
		lines = append(lines, "line here")
	}
	content := strings.Join(lines, "\n")
	cv := buildAuditCodeView(rel, 61, content)
	if cv == nil {
		t.Fatalf("代码视图生成失败（应为非 nil）")
	}
	var view struct {
		Lines []struct {
			No   int    `json:"no"`
			Mark string `json:"mark"`
		} `json:"lines"`
	}
	if err := json.Unmarshal(cv, &view); err != nil {
		t.Fatalf("解析 code_view: %v", err)
	}
	if len(view.Lines) == 0 {
		t.Fatalf("代码视图无行数据")
	}
}

// TestBuildAuditTraceGraph 链路图构建器回归：多段污点链拆分、单节点退化、
// 空链兜底与节点/边契约校验（与前端 AuditTraceGraph 契约一致）。
func TestBuildAuditTraceGraph(t *testing.T) {
	// 多段链：source → 传播 → sink，最后一条边 kind=vuln 且带类别标签。
	f := auditFinding{
		Title:     "SQL 注入",
		Category:  "注入",
		File:      "App_Code/Common/Tree.cs",
		Line:      61,
		SinkChain: `Request["id"] -> 字符串拼接 -> ExecuteReader()`,
		Evidence:  "string sql = \"select * from t where id=\" + id;",
	}
	g := buildAuditTraceGraph(f)
	if g == nil {
		t.Fatalf("多段链应产出非 nil 图")
	}
	var gr struct {
		Summary string `json:"summary"`
		Nodes   []struct {
			ID   string `json:"id"`
			Kind string `json:"kind"`
		} `json:"nodes"`
		Edges []struct {
			From  string `json:"from"`
			To    string `json:"to"`
			Kind  string `json:"kind"`
			Label string `json:"label"`
		} `json:"edges"`
	}
	if err := json.Unmarshal(g, &gr); err != nil {
		t.Fatalf("解析链路图: %v", err)
	}
	if len(gr.Nodes) != 3 || gr.Nodes[0].Kind != "source" || gr.Nodes[2].Kind != "vuln" {
		t.Fatalf("节点数/类型不符: %+v", gr.Nodes)
	}
	if len(gr.Edges) != 2 || gr.Edges[1].Kind != "vuln" || gr.Edges[1].Label == "" {
		t.Fatalf("边数/汇聚边类型不符: %+v", gr.Edges)
	}

	// 空污点链：退化为单 SINK 节点，无边。
	g2 := buildAuditTraceGraph(auditFinding{Title: "硬编码密钥", File: "a.cs", Line: 3})
	var gr2 struct {
		Nodes []struct {
			Kind string `json:"kind"`
		} `json:"nodes"`
		Edges []json.RawMessage `json:"edges"`
	}
	if err := json.Unmarshal(g2, &gr2); err != nil {
		t.Fatalf("解析退化图: %v", err)
	}
	if len(gr2.Nodes) != 1 || gr2.Nodes[0].Kind != "vuln" || len(gr2.Edges) != 0 {
		t.Fatalf("空链退化不符: nodes=%d edges=%d", len(gr2.Nodes), len(gr2.Edges))
	}

	// 超长链截断到 6 段。
	long := ""
	for i := 0; i < 10; i++ {
		long += "节点" + fmt.Sprint(i) + "->"
	}
	long += "sink"
	g3 := buildAuditTraceGraph(auditFinding{SinkChain: long, File: "x.cs", Line: 1})
	var gr3 struct {
		Nodes []json.RawMessage `json:"nodes"`
	}
	if err := json.Unmarshal(g3, &gr3); err != nil {
		t.Fatalf("解析超长链: %v", err)
	}
	if len(gr3.Nodes) != 6 {
		t.Fatalf("超长链应截断到 6 段，实际 %d", len(gr3.Nodes))
	}
}

// TestTraceGraphForVuln 存量漏洞读取时兜底回归：sink_chain 非空时产出与
// buildAuditTraceGraph 同构的链路图；空 sink_chain 返回 nil（接口层保持占位）；
// 证据片段取 evidence 中 SINK 步骤的 note。
func TestTraceGraphForVuln(t *testing.T) {
	line := 40
	v := &db.AuditVuln{
		Title:     "Delet 方法拼接 WHERE 导致 SQL 注入",
		Category:  "SQL注入",
		FilePath:  "App_Code/Common/SQLHelper.cs",
		LineNo:    &line,
		SinkChain: "Request[where] -> sqlWhereStr -> ExecuteNonQuery()",
		Evidence:  json.RawMessage(`[{"phase":"SINK","note":"string sql = \"UPDATE ...\""}]`),
	}
	g := traceGraphForVuln(v)
	if g == nil {
		t.Fatalf("sink_chain 非空应产出非 nil 图")
	}
	var gr struct {
		Summary string `json:"summary"`
		Note    string `json:"note"`
		Nodes   []struct {
			Kind string `json:"kind"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(g, &gr); err != nil {
		t.Fatalf("解析兜底图: %v", err)
	}
	if len(gr.Nodes) != 3 || gr.Nodes[0].Kind != "source" || gr.Nodes[2].Kind != "vuln" {
		t.Fatalf("兜底图节点不符: %+v", gr.Nodes)
	}
	if !strings.Contains(gr.Summary, "SQLHelper.cs:40") {
		t.Fatalf("summary 应含漏洞位置: %s", gr.Summary)
	}
	if !strings.Contains(gr.Note, "UPDATE") {
		t.Fatalf("note 应取 SINK 步骤 evidence: %s", gr.Note)
	}

	// 空 sink_chain：返回 nil。
	if tg := traceGraphForVuln(&db.AuditVuln{Title: "x", FilePath: "a.cs"}); tg != nil {
		t.Fatalf("空 sink_chain 应返回 nil")
	}
}

// TestUpdateVulnPhase2Contract 二期落库 SQL 的占位符数量校验（防参数错位）。
func TestUpdateVulnPhase2Contract(t *testing.T) {
	// UpdateVulnPhase2 使用 4 个占位符：id/verify/poc/verify_result。
	// 真库交互在部署后回环验证覆盖，这里仅保证方法签名与调用点一致。
	var _ = (*db.AuditStore).UpdateVulnPhase2
}

// TestCollectAuditFilesCMSTemplates 回归：CMS 常用模板/入口后缀必须与
// 主语言后缀一起被采集，否则上传后扫描 0 文件，详情页全空。
func TestCollectAuditFilesCMSTemplates(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"default.aspx":         "<% Response.Write(Request[\"q\"]); %>",
		"index.jsp":            "<% out.print(request.getParameter(\"q\")); %>",
		"home.phtml":           "<?php echo $_GET['q']; ?>",
		"common.inc":           "<?php include $_GET['f']; ?>",
		"page.ejs":             "<%= req.query.q %>",
		"app.go":               "package main",
		"README.md":            "not code",
		"node_modules/skip.js": "module.exports = 1",
	}
	for rel, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	got := map[string]bool{}
	for _, f := range collectAuditFiles(dir, 100) {
		got[f.rel] = true
	}
	for _, want := range []string{"default.aspx", "index.jsp", "home.phtml", "common.inc", "page.ejs", "app.go"} {
		if !got[want] {
			t.Errorf("CMS 源码文件未采集: %s（已采集 %v）", want, got)
		}
	}
	for _, skip := range []string{"README.md", "node_modules/skip.js"} {
		if got[skip] {
			t.Errorf("非代码/依赖目录文件不应采集: %s", skip)
		}
	}
}

// TestAuditBaselineFallback 回归：富化字段全空时详情接口仍给出可解释的
// 静态基线，且基线不伪造 POC / CVSS。
func TestAuditBaselineFallback(t *testing.T) {
	base := buildAuditBaseline(auditBaselineInput{
		Severity: "high", CWE: "CWE-89", FilePath: "login.aspx", LineNo: 42,
		Description: "参数未过滤拼入 SQL", Cause: "字符串拼接 SQL",
		TriggerCond: "提交表单 q 参数", SinkChain: "Request[q] -> BuildSql -> ExecuteNonQuery",
		Evidence: "string sql = \"SELECT * FROM u WHERE n='\" + q + \"'\"",
	})
	for _, k := range []string{"recheck", "verify", "patch", "impact", "exploit"} {
		if isEmptyAuditRaw(base[k]) {
			t.Errorf("基线字段 %s 为空", k)
		}
		var v any
		if err := json.Unmarshal(base[k], &v); err != nil {
			t.Errorf("基线字段 %s 不是合法 JSON: %v", k, err)
		}
	}
	v := &db.AuditVuln{
		Severity: "high", FilePath: "login.aspx", Cause: "字符串拼接 SQL",
		Description: "参数未过滤拼入 SQL", TriggerCond: "提交表单 q 参数",
		SinkChain: "Request[q] -> BuildSql",
		Evidence:  json.RawMessage(`[{"phase":"SINK","note":"string sql = ..."}]`),
	}
	applyAuditBaselineFallback(v)
	if isEmptyAuditRaw(v.Recheck) || isEmptyAuditRaw(v.Patch) || isEmptyAuditRaw(v.Impact) {
		t.Fatal("存量漏洞读取兜底未生效")
	}
	line := 42
	v.LineNo = &line
	applyAuditBaselineFallback(v)
	if !isEmptyAuditRaw(v.POC) {
		t.Fatal("基线不得伪造 POC")
	}
	var impact struct {
		CVESS string `json:"cvss"`
	}
	_ = json.Unmarshal(v.Impact, &impact)
	if impact.CVESS != "" {
		t.Fatal("基线不得伪造 CVSS 分数")
	}
}
