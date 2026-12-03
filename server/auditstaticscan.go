package server

// =====================================================================
// 确定性静态引擎接入层（Gitleaks 硬编码凭据 + OpenGrep 语义 SAST 规则）
//
// 与 scaosvscanner.go 同一设计红线：
//   - 二进制缺失 / 调用失败 / 超时 → 静默降级为纯 LLM 审计，绝不阻塞主链；
//   - 二进制不由本仓库提交，由部署侧安装到 bin/ 或 PATH；
//   - 探测链：ARTEX_<TOOL>_BIN 显式路径 → 可执行文件同目录 bin/ →
//     工作目录 bin/ → PATH；
//   - 结果经统一落库通道（指纹去重 / 代码视图 / 详情基线），source=
//     gitleaks|opengrep、engine=Gitleaks|OpenGrep，与 LLM 结论同池去重；
//   - 预扫清单注入 LLM 提示词（staticCtx）供印证与周边深挖：工具先落库，
//     LLM 对同文件同类型的重复报告由指纹去重兜底，不产生重复工单。
//
// 接入时机：runAuditScan 采集完成后、LLM 批扫之前（零 LLM 成本，秒级）。
// 总开关：ARTEX_AUDIT_STATIC_SCAN=off 跳过全部静态引擎。
// =====================================================================

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

//go:embed staticrules/opengrep/*.yaml
var opengrepRulesFS embed.FS

const (
	// 单工具候选上限：超出截断，防止规则误报风暴淹没工单列表。
	staticScanGitleaksCap = 100
	staticScanOpenGrepCap = 60
	// 单工具调用墙钟预算（含大仓库遍历）。超时只废本工具，不阻塞 LLM 主链。
	staticScanGitleaksTimeout = 5 * time.Minute
	staticScanOpenGrepTimeout = 10 * time.Minute
)

// ---- 二进制探测链（与 findOSVScannerBin 同口径）--------------------------

// findToolBin 按 ARTEX_<TOOL>_BIN → exe 同目录 bin/ → 工作目录 bin/ → PATH
// 的优先级定位外部扫描器二进制；找不到返回空串（调用方静默跳过）。
func findToolBin(envVar, binName string) string {
	if p := strings.TrimSpace(os.Getenv(envVar)); p != "" {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
		return "" // 显式指定但不存在：视为明确关闭，不再向下探测
	}
	exe, err := os.Executable()
	if err == nil {
		cand := filepath.Join(filepath.Dir(exe), "bin", binName)
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand
		}
	}
	for _, cand := range []string{filepath.Join("bin", binName), binName} {
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			abs, _ := filepath.Abs(cand)
			return abs
		}
	}
	if p, err := exec.LookPath(binName); err == nil {
		return p
	}
	return ""
}

// staticScanSkipPath 命中采集黑名单（依赖目录 / 版本库内部）的路径直接丢弃。
func staticScanSkipPath(p string) bool {
	p = strings.ToLower(filepath.ToSlash(p))
	for _, seg := range strings.Split(p, "/") {
		if auditSkipDirs[seg] || seg == ".git" {
			return true
		}
	}
	return false
}

// truncateRunes：复用 auditchat.go 中的同名字符截断实现（evidence ≤200 字符）。

// ---- Gitleaks ---------------------------------------------------------------

// gitleaksHit gitleaks JSON 报告单条命中（v8 字段口径）。
type gitleaksHit struct {
	RuleID      string `json:"RuleID"`
	Description string `json:"Description"`
	StartLine   int    `json:"StartLine"`
	File        string `json:"File"`
	Secret      string `json:"Secret"`
	Match       string `json:"Match"`
}

// runGitleaksScan 调用 gitleaks 扫描目录（--no-git 纯文件扫描），返回解析结果。
// v8.19 起 detect 子命令更名 dir（旧名保留兼容）：先按 detect 调用，
// 失败且 stderr 提示未知命令时降级重试 dir。命中漏洞退出码 1 属正常。
func runGitleaksScan(ctx context.Context, bin, srcRoot string) ([]auditFinding, error) {
	report, err := os.CreateTemp("", "artex-gitleaks-*.json")
	if err != nil {
		return nil, err
	}
	reportPath := report.Name()
	if err := report.Close(); err != nil {
		return nil, err
	}
	defer os.Remove(reportPath)

	callCtx, cancel := context.WithTimeout(ctx, staticScanGitleaksTimeout)
	defer cancel()
	base := []string{"--no-git", "--report-format", "json", "--report-path", reportPath, "--no-banner"}
	var stderr bytes.Buffer
	runArgs := func(sub string) *exec.Cmd {
		args := append([]string{sub}, base...)
		if sub == "detect" {
			args = append(args, "--source", srcRoot)
		} else {
			args = append(args, srcRoot)
		}
		cmd := exec.CommandContext(callCtx, bin, args...)
		cmd.Stdout = nil
		cmd.Stderr = &stderr
		return cmd
	}
	cmd := runArgs("detect")
	runErr := cmd.Run()
	if runErr != nil && strings.Contains(strings.ToLower(stderr.String()), "unknown command") {
		stderr.Reset()
		runErr = runArgs("dir").Run()
	}
	// 退出码 1 = 命中凭据（属正常）；报告文件缺失或不可解析才算真错误。
	raw, rerr := os.ReadFile(reportPath)
	if rerr != nil {
		return nil, fmt.Errorf("gitleaks 执行失败: %v (stderr=%s)", runErr, strings.TrimSpace(stderr.String()))
	}
	var hits []gitleaksHit
	if jerr := json.Unmarshal(raw, &hits); jerr != nil {
		if runErr != nil {
			return nil, fmt.Errorf("gitleaks 执行失败: %v (stderr=%s)", runErr, strings.TrimSpace(stderr.String()))
		}
		return nil, fmt.Errorf("解析 gitleaks 报告失败: %v", jerr)
	}
	return gitleaksToFindings(hits, staticScanGitleaksCap), nil
}

// gitleaksToFindings 报告命中 → 统一审计发现。硬编码凭据统一归
// CWE-798（LLM 对同类问题的报告走同一指纹键，天然去重）。
func gitleaksToFindings(hits []gitleaksHit, cap int) []auditFinding {
	var out []auditFinding
	for _, h := range hits {
		if len(out) >= cap {
			break
		}
		if h.StartLine <= 0 || strings.TrimSpace(h.File) == "" {
			continue
		}
		// 路径归一：反斜杠转 slash、剥掉前导 ./ 或 /（Windows 侧报告可能带
		// 前导反斜杠），保证指纹去重键与代码视图引用同一份相对路径。
		file := filepath.ToSlash(strings.TrimSpace(h.File))
		file = strings.TrimPrefix(file, "./")
		file = strings.TrimPrefix(file, "/")
		if staticScanSkipPath(file) {
			continue
		}
		desc := strings.TrimSpace(h.Description)
		title := "硬编码凭据：" + desc
		if title == "硬编码凭据：" {
			title = "硬编码凭据：" + strings.TrimSpace(h.RuleID)
		}
		ev := truncateRunes(h.Match, 200)
		if ev == "" {
			ev = truncateRunes(h.Secret, 200)
		}
		out = append(out, auditFinding{
			Title:    title,
			Severity: "high",
			Category: "硬编码凭据",
			CWE:      "CWE-798",
			File:     file,
			Line:     h.StartLine,
			Description: "检测到硬编码敏感凭据（规则 " + h.RuleID + "：" + desc + "）。" +
				"凭据随源码分发，任何获得代码副本的一方均可直接复用该凭据访问受保护资源。",
			Cause:       "敏感凭据以明文形式写入源码（" + h.RuleID + "），未通过环境变量或密钥管理服务注入。",
			TriggerCond: "攻击者或内部人员获得源码副本（仓库泄露、构建产物、日志回显）即可复用凭据。",
			Evidence:    ev,
			Source:      "gitleaks",
			Engine:      "Gitleaks",
		})
	}
	return out
}

// ---- OpenGrep -----------------------------------------------------------------

// opengrepHit opengrep scan --json 输出单条命中（semgrep JSON 口径）。
type opengrepHit struct {
	CheckID string `json:"check_id"`
	Path    string `json:"path"`
	Start   struct {
		Line int `json:"line"`
	} `json:"start"`
	Extra struct {
		Message  string         `json:"message"`
		Severity string         `json:"severity"`
		Lines    string         `json:"lines"`
		Metadata map[string]any `json:"metadata"`
	} `json:"extra"`
}

type opengrepReport struct {
	Results []opengrepHit `json:"results"`
}

// opengrepRules 解析规则目录/文件：优先 ARTEX_OPENGREP_RULES 外置规则；
// 缺省使用内置规则集（server/staticrules/opengrep，随二进制发布、离线可用）。
// 返回 cleanup 供调用方 defer（外置规则不做清理）。
func opengrepRules() (string, func(), error) {
	if p := strings.TrimSpace(os.Getenv("ARTEX_OPENGREP_RULES")); p != "" {
		if _, err := os.Stat(p); err == nil {
			return p, func() {}, nil
		}
	}
	dir, err := os.MkdirTemp("", "artex-og-rules-")
	if err != nil {
		return "", func() {}, err
	}
	cleanup := func() { os.RemoveAll(dir) }
	entries, err := opengrepRulesFS.ReadDir("staticrules/opengrep")
	if err != nil || len(entries) == 0 {
		cleanup()
		return "", func() {}, fmt.Errorf("内置 OpenGrep 规则不可用: %v", err)
	}
	for _, e := range entries {
		data, rerr := opengrepRulesFS.ReadFile("staticrules/opengrep/" + e.Name())
		if rerr != nil {
			continue
		}
		if werr := os.WriteFile(filepath.Join(dir, e.Name()), data, 0o644); werr != nil {
			cleanup()
			return "", func() {}, werr
		}
	}
	return dir, cleanup, nil
}

// runOpenGrepScan 调用 opengrep 扫描目录并解析 JSON 输出。
// 退出码 1 = 有命中（属正常），退出码 2 = 真错误（stdout 无法解析时报出）。
func runOpenGrepScan(ctx context.Context, bin, srcRoot string) ([]auditFinding, error) {
	rulesPath, cleanup, err := opengrepRules()
	if err != nil {
		return nil, err
	}
	defer cleanup()

	callCtx, cancel := context.WithTimeout(ctx, staticScanOpenGrepTimeout)
	defer cancel()
	// opengrep 1.30.2 实测不支持 --metrics 选项；--timeout 为单文件秒数（默认 5s）。
	cmd := exec.CommandContext(callCtx, bin, "scan", "--config", rulesPath,
		"--json", "--timeout", "60", srcRoot)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()

	var report opengrepReport
	jerr := json.Unmarshal(stdout.Bytes(), &report)
	if jerr != nil {
		if runErr != nil {
			return nil, fmt.Errorf("opengrep 执行失败: %v (stderr=%s)", runErr, strings.TrimSpace(stderr.String()))
		}
		return nil, fmt.Errorf("解析 opengrep 输出失败: %v", jerr)
	}
	return opengrepToFindings(report.Results, staticScanOpenGrepCap), nil
}

// opengrepSeverity 映射：ERROR→high / WARNING→medium / INFO→low。
func opengrepSeverity(s string) string {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "ERROR":
		return "high"
	case "INFO":
		return "low"
	default:
		return "medium"
	}
}

// opengrepCWE 从 metadata.cwe 提取编号（兼容 "CWE-89: 说明" 与数组形式）。
func opengrepCWE(meta map[string]any) string {
	v, ok := meta["cwe"]
	if !ok {
		return ""
	}
	switch t := v.(type) {
	case string:
		if i := strings.IndexByte(t, ':'); i > 0 {
			t = t[:i]
		}
		return strings.TrimSpace(t)
	case []any:
		if len(t) > 0 {
			if s, ok := t[0].(string); ok {
				if i := strings.IndexByte(s, ':'); i > 0 {
					s = s[:i]
				}
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func opengrepMetaStr(meta map[string]any, key string) string {
	if s, ok := meta[key].(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

// opengrepToFindings 报告命中 → 统一审计发现。误报治理三道闸：
// ① confidence=LOW 丢弃；② 采集黑名单路径丢弃；③ 候选总量截断。
func opengrepToFindings(hits []opengrepHit, cap int) []auditFinding {
	var out []auditFinding
	for _, h := range hits {
		if len(out) >= cap {
			break
		}
		if h.Start.Line <= 0 || strings.TrimSpace(h.Path) == "" {
			continue
		}
		if strings.EqualFold(opengrepMetaStr(h.Extra.Metadata, "confidence"), "LOW") {
			continue
		}
		file := filepath.ToSlash(strings.TrimSpace(h.Path))
		if staticScanSkipPath(file) {
			continue
		}
		title := opengrepMetaStr(h.Extra.Metadata, "title")
		if title == "" {
			title = strings.TrimSpace(h.CheckID)
		}
		ev := truncateRunes(h.Extra.Lines, 200)
		if ev == "" {
			ev = truncateRunes(h.Extra.Message, 200)
		}
		out = append(out, auditFinding{
			Title:    title,
			Severity: opengrepSeverity(h.Extra.Severity),
			Category: opengrepMetaStr(h.Extra.Metadata, "category"),
			CWE:      opengrepCWE(h.Extra.Metadata),
			File:     file,
			Line:     h.Start.Line,
			Description: truncateRunes(h.Extra.Message, 400),
			Cause:       "语义规则 " + h.CheckID + " 命中：代码构造与不安全模式匹配。",
			TriggerCond: "外部输入到达该构造的参数位置即可触发对应漏洞类别（静态可达性由三路证伪链复核）。",
			Evidence:    ev,
			Source:      "opengrep",
			Engine:      "OpenGrep",
		})
	}
	return out
}

// ---- 统一入口 -------------------------------------------------------------------

// runAuditStaticScan 确定性静态引擎预扫总入口：顺序跑 Gitleaks（硬编码凭据）
// 与 OpenGrep（内置语义规则），任一工具失败只记日志继续另一个。
// 返回统一审计发现与注入 LLM 提示词的 staticCtx 清单。
func (s *Server) runAuditStaticScan(ctx context.Context, srcRoot string) ([]auditFinding, string) {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("ARTEX_AUDIT_STATIC_SCAN")), "off") {
		return nil, ""
	}
	var findings []auditFinding
	var ctxLines []string

	if bin := findToolBin("ARTEX_GITLEAKS_BIN", "gitleaks"); bin != "" {
		t0 := time.Now()
		gl, err := runGitleaksScan(ctx, bin, srcRoot)
		if err != nil {
			log.Printf("[audit-static] gitleaks 调用失败（跳过）: %v", err)
		} else {
			findings = append(findings, gl...)
			for _, f := range gl {
				ctxLines = append(ctxLines, fmt.Sprintf("[Gitleaks] %s:%d %s (%s)", f.File, f.Line, f.Title, f.CWE))
			}
			log.Printf("[audit-static] gitleaks 命中 %d 条（%dms）", len(gl), time.Since(t0).Milliseconds())
		}
	} else {
		log.Printf("[audit-static] gitleaks 二进制未找到（ARTEX_GITLEAKS_BIN / bin/ / PATH），跳过硬编码凭据扫描")
	}

	if bin := findToolBin("ARTEX_OPENGREP_BIN", "opengrep"); bin != "" {
		t0 := time.Now()
		og, err := runOpenGrepScan(ctx, bin, srcRoot)
		if err != nil {
			log.Printf("[audit-static] opengrep 调用失败（跳过）: %v", err)
		} else {
			findings = append(findings, og...)
			for _, f := range og {
				ctxLines = append(ctxLines, fmt.Sprintf("[OpenGrep] %s:%d %s (%s)", f.File, f.Line, f.Title, f.CWE))
			}
			log.Printf("[audit-static] opengrep 命中 %d 条（%dms）", len(og), time.Since(t0).Milliseconds())
		}
	} else {
		log.Printf("[audit-static] opengrep 二进制未找到（ARTEX_OPENGREP_BIN / bin/ / PATH），跳过语义 SAST 扫描")
	}

	// staticCtx 截断：清单过长会挤占 LLM 批次预算，只保留前 40 行提示。
	if len(ctxLines) > 40 {
		ctxLines = ctxLines[:40]
	}
	return findings, strings.Join(ctxLines, "\n")
}

// persistToolFinding 工具发现落库：从源码目录按需读取文件内容构造
// contentOf（工具可扫到 LLM 白名单之外的文件，如 .pem/.key/.env），
// 复用 persistAuditFinding 的指纹去重 / 代码视图 / 链路图 / 详情基线。
func (s *Server) persistToolFinding(st *db.AuditStore, projectID, scanID int64, f auditFinding, srcRoot string) error {
	contentOf := map[string]string{}
	if raw, err := os.ReadFile(filepath.Join(srcRoot, filepath.FromSlash(f.File))); err == nil && !isLikelyBinary(raw) {
		contentOf[f.File] = decodeUTF16(raw)
	}
	return s.persistAuditFinding(st, projectID, scanID, f, contentOf)
}
