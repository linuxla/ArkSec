package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/unicode"
	"golang.org/x/text/transform"
)

// =====================================================================
// 代码审计真实引擎（改造 B）：批扫式 LLM 流水线。
//
// 流程（替换原 runAuditScanStub 占位执行器）：
//   1. 前置校验：项目存在 / 源码目录就绪 / LLM 已配置——任一不满足直接
//      FinishScan("failed", 原因)，绝不静默标记完成（改造 B4）；
//   2. 采集：按扩展名白名单收集源码文件（数量/单文件截断有上限）；
//   3. 分批：按字符预算切批，逐批喂给 LLM 单次补全（审计提示词要求
//      只输出 JSON findings 数组，证据纪律 = 文件:行号 + 代码片段）；
//   4. 落库：解析结果经 CreateVuln 写 audit_vulns（去重：同项目同文件
//      同标题已存在则跳过），RecountProject 重算统计；
//   5. 进度：UpdateScanProgress 实时写 phase/intent_done/intent_total，
//      由 GET /api/audit/projects/{id}/scan-state 轮询消费（改造 B3）；
//   6. 收尾：FinishScan 写真实耗时与错误摘要。
// =====================================================================

const (
	// 单次扫描最多参与审计的源码文件数（超出按路径排序截断，超大仓库建议分模块建项目）。
	auditMaxFiles = 400
	// 单文件参与审计的内容上限：超长文件截断读取（截断说明会附在内容尾部）。
	auditMaxFileBytes = 64 << 10
	// 每批源码字符预算（LLM 单次补全的输入体量，控制上下文与稳定性）。
	auditBatchChars = 32000
	// 整次扫描墙钟下限（小项目保底）；实际预算按批次数动态放大，见 auditScanBudget。
	auditScanTimeout = 30 * time.Minute
	// 整次扫描墙钟硬上限（防 LLM 链路整体卡死无限拖）。
	auditScanTimeoutMax = 4 * time.Hour
	// 每批预算：实测约 36s/批（含重试），取 2 倍余量。
	auditBatchBudget = 90 * time.Second
	// 采集/落库/收尾的整体余量。
	auditScanOverhead = 5 * time.Minute
	// 单次 LLM 调用墙钟上限：防单批卡死吞掉整扫预算（超时只废当批，不废整扫）。
	auditLLMCallTimeout = 3 * time.Minute
	// 单批 LLM 输出 token 预算（重试时翻倍，见 auditBatchLLM）。
	auditMaxOutputTokens = 4096
	// 单批最多报告的漏洞条数：超出会被输出预算截断，宁可少报让下轮补扫。
	auditMaxFindingsPerBatch = 15
)

// auditLLMTag 为审计链路的 LLM 调用打会话归属标签：session_id=audit-s<scan>-
// <suffix>（worker=阶段名）。LLM 录制开启时，llm_records 每条记录都能按
// 扫描/漏洞/阶段检索——「AI 会话」页签与 LLM 录制页共用这套标记。
// suffix 示例：b3（批次3）、v2815-e（富化）、v2815-f（证伪）、v2815-p（POC）。
func auditLLMTag(ctx context.Context, suffix, worker string) context.Context {
	ctx = transcript.WithSessionID(ctx, "audit-"+suffix)
	ctx = llmrec.WithWorker(ctx, worker)
	return ctx
}

// auditCodeExts 参与审计的源码扩展名白名单（与上传语言统计保持一致）。
var auditCodeExts = map[string]bool{
	".go": true, ".java": true, ".py": true, ".js": true, ".ts": true, ".tsx": true,
	".jsx": true, ".php": true, ".rb": true, ".rs": true, ".c": true, ".h": true,
	".cpp": true, ".cs": true, ".sql": true, ".xml": true, ".yaml": true, ".yml": true,
	".vue": true, ".kt": true, ".swift": true,
	// 补齐小语种：Scala / Dart / CoffeeScript / Perl / Elixir / CFML。
	// 与上传语言统计（auditupload.go markAuditUploadProject）保持一致。
	".scala": true, ".sc": true, // Scala（.sc = Scala 脚本）
	".dart":   true,                          // Dart
	".coffee": true,                          // CoffeeScript
	".pl":     true, ".pm": true, ".t": true, // Perl（.t = 测试脚本）
	".ex": true, ".exs": true, // Elixir
	".cfm": true, ".cfc": true, // CFML / ColdFusion
	// CMS 常见模板/入口/脚本扩展：此前只收主语言后缀，ASP.NET 的 .aspx、
	// Java CMS 的 .jsp、PHP CMS 的 .phtml/.inc、Node 模板 .ejs/.hbs 等
	// 全部被白名单挡掉，导致「上传后扫不到漏洞、详情页全空」。
	".asp": true, ".aspx": true, ".ascx": true, ".ashx": true, ".asmx": true,
	".asax": true, ".master": true, ".cshtml": true, ".vbhtml": true, ".vb": true,
	".jsp": true, ".jspx": true, ".jspf": true, ".tag": true, ".tld": true,
	".ftl": true, ".vm": true, ".shtml": true,
	".phtml": true, ".php3": true, ".php4": true, ".php5": true, ".php7": true,
	".phps": true, ".inc": true, ".module": true, ".theme": true, ".tpl": true,
	".twig": true, ".smarty": true,
	".ejs": true, ".hbs": true, ".handlebars": true, ".mustache": true,
	".jade": true, ".pug": true, ".njk": true, ".liquid": true,
	".svelte": true, ".astro": true,
	// 配置/脚本常携带硬编码凭据与危险开关，纳入审计。
	".conf": true, ".ini": true, ".properties": true, ".env": true,
	".toml": true, ".sh": true, ".bash": true, ".bat": true, ".cmd": true,
	".ps1": true, ".lua": true, ".groovy": true, ".kts": true,
	".clj": true, ".cljs": true, ".cljc": true, ".hs": true, ".erl": true,
	".hrl": true, ".jl": true, ".nim": true, ".cr": true, ".zig": true,
	".r": true, ".rake": true, ".gemspec": true, ".gradle": true,
	".tf": true, ".tfvars": true,
}

// isAuditCodeFile 唯一后缀判定入口：上传语言统计与扫描采集共用，
// 避免两处白名单再次漂移（此前主语言与 CMS 模板文件就因不同步而漏审）。
func isAuditCodeFile(name string) bool {
	return auditCodeExts[strings.ToLower(filepath.Ext(name))]
}

// auditSkipDirs 采集时跳过的目录（依赖/构建产物/版本库）。
var auditSkipDirs = map[string]bool{
	"node_modules": true, "vendor": true, "dist": true, "build": true, "target": true,
	".git": true, ".svn": true, "__pycache__": true, ".idea": true, ".gradle": true,
	"out": true, "bin": true, "obj": true,
}

// auditFinding LLM 产出的一条漏洞（JSON 解析目标）。
// Source/Engine 不来自 LLM 输出：确定性静态引擎（Gitleaks/OpenGrep）复用
// 同一结构落库时程序化填入，空值时 persistAuditFinding 回退 SAST/LogicAgent。
type auditFinding struct {
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	Category    string `json:"category"`
	CWE         string `json:"cwe"`
	File        string `json:"file"`
	Line        int    `json:"line"`
	Description string `json:"description"`
	Evidence    string `json:"evidence"`
	Cause       string `json:"cause"`
	TriggerCond string `json:"trigger_cond"`
	SinkChain   string `json:"sink_chain"`
	Source      string `json:"-"`
	Engine      string `json:"-"`
}

// auditScanCancels 进行中扫描的取消注册表（scanID → CancelFunc）。
// 「停止任务」API 通过它向引擎 goroutine 发出取消信号；扫描结束后移除。
var auditScanCancels sync.Map

// auditScanPauses 暂停注册表（scanID → chan struct{}）：pause API 存入信号
// 通道，引擎在批次边界发现后挂起；resume API close 通道唤醒。扫描结束后移除。
var auditScanPauses sync.Map

// auditScanBudget 按批次数计算整扫墙钟预算：每批 90s + 5min 余量，
// 下限 30 分钟、硬上限 4 小时。
func auditScanBudget(batches int) time.Duration {
	budget := time.Duration(batches)*auditBatchBudget + auditScanOverhead
	if budget < auditScanTimeout {
		budget = auditScanTimeout
	}
	if budget > auditScanTimeoutMax {
		budget = auditScanTimeoutMax
	}
	return budget
}

// auditFileHash 文件内容哈希（文件级去重的指纹）。
func auditFileHash(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

// runAuditScan 真实扫描执行体（goroutine 内运行，见 startAuditScan）。
func (s *Server) runAuditScan(st *db.AuditStore, scanID, projectID int64) {
	start := time.Now()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	auditScanCancels.Store(scanID, context.CancelFunc(cancel))
	defer auditScanCancels.Delete(scanID)
	defer auditScanPauses.Delete(scanID)

	finishFailed := func(errMsg string) {
		log.Printf("[audit-engine] project=%d scan=%d 失败: %s", projectID, scanID, errMsg)
		_ = st.FinishScan(scanID, "failed", errMsg, time.Since(start).Milliseconds(), 0, 0, 0, 0)
	}
	// finishStopped 用户停止：保留已完成批次的结论，落 stopped 状态。
	finishStopped := func(doneBatches, totalBatches int) {
		log.Printf("[audit-engine] project=%d scan=%d 用户停止（完成 %d/%d 批）", projectID, scanID, doneBatches, totalBatches)
		_ = st.FinishScan(scanID, "stopped", "用户手动停止", time.Since(start).Milliseconds(), 0, 0, 0, 0)
		_ = st.RecountProject(projectID)
	}

	// ---- 1. 前置校验 ----------------------------------------------------
	p, err := st.GetProject(projectID)
	if err != nil || p == nil {
		finishFailed("项目不存在")
		return
	}
	if p.SourceDir == "" {
		finishFailed("源码目录不存在：Git 登记项目需等待仓库检出，或改用压缩包上传")
		return
	}
	srcRoot := filepath.Join(s.m.dir, filepath.FromSlash(p.SourceDir))
	if st1, err := os.Stat(srcRoot); err != nil || !st1.IsDir() {
		finishFailed("源码目录缺失：" + srcRoot)
		return
	}
	s.cfgMu.Lock()
	prov, on := s.llmProv, s.llmOn
	s.cfgMu.Unlock()
	if !on || prov == nil {
		finishFailed("未配置 LLM：请先在「系统配置 → LLM」添加并激活模型后重新触发扫描")
		return
	}

	// ---- 2. 采集源码文件 ------------------------------------------------
	files := collectAuditFiles(srcRoot, auditMaxFiles)
	if len(files) == 0 {
		finishFailed("未在源码目录中找到可审计的代码文件（扩展名白名单见引擎配置）")
		return
	}
	// ---- 3. 文件级去重：已审计且内容未变更的文件直接复用既有结论 ---------
	// 覆盖记录以「项目 + 相对路径 + 内容哈希」为准：哈希一致说明文件自上次
	// 审计后未变化，既不再送 LLM（省 Token/时长），也不会重复产出漏洞工单；
	// 内容变化的文件正常重审。覆盖随扫描成功批次逐步累积，超时/停止后续扫
	// 可以从断点继续。
	auditedHashes, err := st.AuditedFileHashes(projectID)
	if err != nil {
		log.Printf("[audit-engine] project=%d scan=%d 读取审计覆盖失败（忽略去重继续）: %v", projectID, scanID, err)
		auditedHashes = nil
	}
	if skipped := len(auditedHashes); skipped > 0 {
		var kept []auditSourceFile
		skipped = 0
		for _, f := range files {
			if h, ok := auditedHashes[f.rel]; ok && h == auditFileHash(f.content) {
				skipped++
				continue
			}
			kept = append(kept, f)
		}
		files = kept
		log.Printf("[audit-engine] project=%d scan=%d 跳过 %d 个已审计未变更文件（复用既有结论）", projectID, scanID, skipped)
	}

	batches := batchAuditFiles(files, auditBatchChars)
	// 动态墙钟预算：下限 30 分钟，按批次数线性放大（每批 90s + 5min 余量），
	// 硬上限 4 小时。实测约 36s/批，95 批约 57 分钟——固定 30 分钟上限必然超时。
	// 预算用批次边界的手动 deadline 检查实现（不做 context 超时包装）：暂停
	// 恢复时把 deadline 平移暂停时长即可，避免重建 context 的取消泄漏问题；
	// 单批内超限至多一个批次的时长（批内 LLM 调用有独立 3 分钟超时兜底）。
	budget := auditScanBudget(len(batches))
	budgetDeadline := time.Now().Add(budget)
	log.Printf("[audit-engine] project=%d scan=%d 采集源码 %d 个文件，分 %d 批审计（预算 %s）", projectID, scanID, len(files), len(batches), budget)
	_ = st.UpdateScanProgress(scanID, fmt.Sprintf("采集完成：%d 个文件，分 %d 批审计", len(files), len(batches)), 0, len(batches))

	// SCA 感知：组件清单（javadeps Ingest 产出）注入提示词，让 LLM 能
	// 结合已知组件版本识别组件相关漏洞模式（如旧版 log4j 反序列化）。
	scaCtx := s.auditSCAContext(st, projectID)
	// 覆盖账本：surface × boundary × attack_class × subsystem。文件级哈希去重
	// 仍负责「不重审未变更文件」，账本负责回答「覆盖了什么、缺什么、为何 deferred」。
	s.seedAuditCoverage(st, projectID, scanID, files, scaCtx)

	// ---- 2.5 确定性静态引擎预扫（Gitleaks / OpenGrep，可选二进制）-------
	// 零 LLM 成本的确定性候选：硬编码凭据与语义 SAST 规则先行落库，LLM 批扫
	// 结果经指纹去重不重复入库；预扫清单注入提示词（staticCtx）供 LLM 印证
	// 与周边深挖。二进制缺失/失败/超时静默跳过，绝不阻塞 LLM 主链。
	staticFindings, staticCtx := s.runAuditStaticScan(ctx, srcRoot)

	// ---- 3. 逐批 LLM 审计 + 4. 落库 --------------------------------------
	newFindings := 0
	batchErrs := 0
	var c, h, m, l int
	staticDone := 0
	for _, f := range staticFindings {
		if err := s.persistToolFinding(st, p.ID, scanID, f, srcRoot); err != nil {
			continue
		}
		staticDone++
		switch f.Severity {
		case "critical":
			c++
		case "high":
			h++
		case "medium":
			m++
		default:
			l++
		}
	}
	if len(staticFindings) > 0 {
		log.Printf("[audit-engine] project=%d scan=%d 静态引擎预扫落库 %d/%d 条（Gitleaks/OpenGrep）", projectID, scanID, staticDone, len(staticFindings))
		_ = st.UpdateScanProgress(scanID, fmt.Sprintf("静态引擎预扫：%d 条候选入库，开始 LLM 批扫", staticDone), 0, len(batches))
	}
	for i, batch := range batches {
		// 循环顶统一收尾判别：用户停止（ctx 取消）与预算耗尽（手动 deadline）。
		if ctx.Err() != nil {
			finishStopped(i, len(batches))
			return
		}
		if time.Now().After(budgetDeadline) {
			finishFailed(fmt.Sprintf("扫描超时中止（本次预算 %s，已完成的批次与文件覆盖已保留，重新扫描将从断点继续）", budget))
			return
		}
		// 批次边界暂停点：暂停请求只在批次之间生效（不打断进行中的 LLM 调用，
		// 避免白烧已消耗 token）。挂起期间监听恢复信号与取消——暂停中停止
		// 同样在这里生效。恢复时 deadline 平移暂停时长（暂停不消耗预算）。
		if raw, paused := auditScanPauses.Load(scanID); paused {
			pauseCh := raw.(chan struct{})
			_ = st.SetScanPaused(scanID)
			_ = st.UpdateScanProgress(scanID, fmt.Sprintf("已暂停（%d/%d 批完成），可继续或停止", i, len(batches)), i, len(batches))
			log.Printf("[audit-engine] project=%d scan=%d 已暂停（完成 %d/%d 批）", projectID, scanID, i, len(batches))
			pausedAt := time.Now()
			select {
			case <-pauseCh:
				budgetDeadline = budgetDeadline.Add(time.Since(pausedAt))
				log.Printf("[audit-engine] project=%d scan=%d 恢复执行（剩余预算 %s）", projectID, scanID, time.Until(budgetDeadline).Round(time.Second))
				_ = st.UpdateScanProgress(scanID, fmt.Sprintf("已恢复，继续批次 %d/%d", i+1, len(batches)), i, len(batches))
			case <-ctx.Done():
				// 停止信号：落到下方统一收尾。
			}
			if ctx.Err() != nil {
				finishStopped(i, len(batches))
				return
			}
		}
		_ = st.UpdateScanProgress(scanID, fmt.Sprintf("审计批次 %d/%d", i+1, len(batches)), i, len(batches))
		findings, err := s.auditBatchLLM(auditLLMTag(ctx, fmt.Sprintf("s%d-b%d", scanID, i+1), "audit"), prov, batch, scaCtx, staticCtx)
		if err != nil {
			// 停止信号会让当前批次的 LLM 调用中断——按用户停止处理而非批次失败。
			if errors.Is(ctx.Err(), context.Canceled) {
				finishStopped(i, len(batches))
				return
			}
			batchErrs++
			log.Printf("[audit-engine] project=%d scan=%d 批次 %d/%d 失败: %v", projectID, scanID, i+1, len(batches), err)
			continue
		}
		// 本批文件内容索引：落库时用于生成代码视图（零 LLM 成本）。
		contentOf := make(map[string]string, len(batch))
		for _, sf := range batch {
			contentOf[sf.rel] = sf.content
		}
		for _, f := range findings {
			if err := s.persistAuditFinding(st, p.ID, scanID, f, contentOf); err != nil {
				continue
			}
			newFindings++
			switch f.Severity {
			case "critical":
				c++
			case "high":
				h++
			case "medium":
				m++
			default:
				l++
			}
		}
		// 本批审计成功（即使 0 发现）：写入文件覆盖记录，后续扫描跳过
		// 未变更文件直接复用结论。失败批次不写覆盖，下次重扫自动补审。
		marked := make(map[string]string, len(batch))
		for _, sf := range batch {
			marked[sf.rel] = auditFileHash(sf.content)
		}
		if err := st.MarkAuditedFiles(p.ID, scanID, marked); err != nil {
			log.Printf("[audit-engine] project=%d scan=%d 批次 %d/%d 覆盖记录写入失败: %v", projectID, scanID, i+1, len(batches), err)
		}
	}

	// ---- 5. 收尾 --------------------------------------------------------
	_ = st.RecountProject(projectID)
	dur := time.Since(start).Milliseconds()
	if newFindings == 0 && batchErrs == len(batches) {
		// 全部文件已审计（0 批次）= 幂等重扫，无新发现属正常，落 done；
		// 真有批次失败（len(batches)>0 且全败）才判 failed。两条路径均照常
		// 进入自动闭环验证（靶场就绪时对存量未验证漏洞补验）。
		if len(batches) > 0 {
			finishFailed("全部审计批次失败（LLM 调用异常），请检查 LLM 配置后重试")
			go s.autoVerifyProjectVulns(st, projectID)
			return
		}
		_ = st.FinishScan(scanID, "done", "", dur, c, h, m, l)
		log.Printf("[audit-engine] project=%d scan=%d 幂等重扫（全部文件已审计，无新批次），进入富化/自动验证检查", projectID, scanID)
		// 幂等重扫没有新批次，但存量漏洞仍可能缺富化（上次 LLM 失败/被跳过），
		// 必须与正常扫描收尾走同一条富化链路，否则详情页六个字段会一直为空。
		go s.auditPostScanAsync(st, prov, projectID, scanID, srcRoot, files, scaCtx)
		return
	}
	// 部分批次失败不判 failed：已得结论照常入库，错误摘要留在扫描历史。
	_ = st.FinishScan(scanID, "done", "", dur, c, h, m, l)
	log.Printf("[audit-engine] project=%d scan=%d 完成: %d 批次（失败 %d），新增漏洞 %d（严重 %d / 高 %d / 中 %d / 低 %d），耗时 %dms",
		projectID, scanID, len(batches), batchErrs, newFindings, c, h, m, l, dur)
	if batchErrs > 0 {
		_ = st.UpdateScanProgress(scanID, fmt.Sprintf("完成（%d/%d 批成功）", len(batches)-batchErrs, len(batches)), len(batches), len(batches))
	}
	// ---- 6b. 扫描后异步富化（不阻塞扫描收尾）----------------------------
	//   威胁建模：语言构成 + 目录结构 + SCA 清单 → boundaries/untrusted/attacks。
	//   漏洞富化：本次扫描漏洞优先，随后回填项目内所有缺富化的存量漏洞。
	go s.auditPostScanAsync(st, prov, projectID, scanID, srcRoot, files, scaCtx)
}

// persistAuditFinding 单条漏洞去重后落库。去重口径：多智能体指纹（同项目 +
// 同文件 + 同有效类型 CWE/类别 + 行号邻近窗口 ±3 行，见 HasVulnFingerprintDuplicate）。
// contentOf 为本批源码内容索引（rel → 内容），用于零 LLM 成本生成代码视图。
func (s *Server) persistAuditFinding(st *db.AuditStore, projectID, scanID int64, f auditFinding, contentOf map[string]string) error {
	if strings.TrimSpace(f.Title) == "" || strings.TrimSpace(f.File) == "" {
		return fmt.Errorf("缺少标题或文件路径")
	}
	// 先把 LLM 回显路径对齐回批内真实相对路径，再做去重与落库：
	// 保证去重键、file_path 与代码视图引用同一份真实路径。
	f.File = canonAuditFile(contentOf, f.File)
	dup, err := st.HasVulnFingerprintDuplicate(projectID, f.File, strings.TrimSpace(f.Category), strings.TrimSpace(f.CWE), f.Line)
	if err == nil && dup {
		return fmt.Errorf("指纹重复")
	}
	severity := strings.ToLower(strings.TrimSpace(f.Severity))
	switch severity {
	case "critical", "high", "medium", "low":
	default:
		severity = "medium"
	}
	var lineNo *int
	if f.Line > 0 {
		lineNo = &f.Line
	}
	// 来源与引擎：LLM 产出默认 SAST/LogicAgent；静态引擎填 gitleaks/opengrep。
	source := strings.TrimSpace(f.Source)
	if source == "" {
		source = "SAST"
	}
	engineName := strings.TrimSpace(f.Engine)
	if engineName == "" {
		engineName = "LogicAgent"
	}
	// evidence 统一存攻击路径数组（与详情页 EvidenceTab 的 AuditEvidenceStep[]
	// 契约一致）：单步 SINK，location=文件:行号，note=关键代码片段。
	ev, _ := json.Marshal([]map[string]string{{
		"phase":    "SINK",
		"type":     strings.ToLower(engineName),
		"title":    strings.TrimSpace(f.Title),
		"location": fmt.Sprintf("%s:%d", f.File, f.Line),
		"note":     f.Evidence,
	}})
	// code_view：从本批源码内容截取漏洞行上下文（前后 40 行），无需 LLM。
	cv := buildAuditCodeView(f.File, f.Line, contentOf[f.File])
	// trace_graph：以 sink_chain 为骨架的确定性污点链路图（二期功能 A），零 LLM 成本。
	tg := buildAuditTraceGraph(f)
	engines, _ := json.Marshal([]string{engineName})
	base := buildAuditBaseline(auditBaselineInput{
		Severity:    severity,
		CWE:         strings.TrimSpace(f.CWE),
		FilePath:    strings.TrimSpace(f.File),
		LineNo:      f.Line,
		Description: strings.TrimSpace(f.Description),
		Cause:       strings.TrimSpace(f.Cause),
		TriggerCond: strings.TrimSpace(f.TriggerCond),
		SinkChain:   strings.TrimSpace(f.SinkChain),
		Evidence:    strings.TrimSpace(f.Evidence),
	})
	_, err = st.CreateVuln(&db.AuditVuln{
		ProjectID: projectID,
		Title:     strings.TrimSpace(f.Title),
		Severity:  severity,
		Category:  strings.TrimSpace(f.Category),
		CWE:       strings.TrimSpace(f.CWE),
		Source:    source,
		FilePath:  strings.TrimSpace(f.File),
		LineNo:    lineNo,
		Engines:   engines,
		// 假设态语义（AVDH 式流水线）：落库时是「待验证假设」，agent_verified=false；
		// 富化复核或多智能体证伪链输出「确认」后由 SetVulnAgentVerified 置 true，
		// 详情页「AI 证实」徽标从「落库即亮」变为「证实才亮」。
		AgentVerified: false,
		Description:   strings.TrimSpace(f.Description),
		Cause:         strings.TrimSpace(f.Cause),
		TriggerCond:   strings.TrimSpace(f.TriggerCond),
		SinkChain:     strings.TrimSpace(f.SinkChain),
		CodeView:      cv,
		TraceGraph:    tg,
		Evidence:      ev,
		Recheck:       base["recheck"],
		Verify:        base["verify"],
		Patch:         base["patch"],
		Impact:        base["impact"],
		Exploit:       base["exploit"],
		LastScanID:    &scanID,
	})
	return err
}

// ---- 详情基线兜底 ---------------------------------------------------------------
//
// 富化（复核/补丁/影响/利用/验证/POC）依赖 LLM 二次调用：LLM 未激活、调用超时、
// 输出截断或沙箱环境限流时，六个字段会保持空，详情页十个页签看起来「什么都没生成」。
// 这里在落库时用引擎首轮已经给出的真实证据做一份确定性基线，不臆造新结论；
// 后续富化成功时 UpdateVulnEnrichment/UpdateVulnPhase2 会逐字段覆盖基线。
type auditBaselineInput struct {
	Severity    string
	CWE         string
	FilePath    string
	LineNo      int
	Description string
	Cause       string
	TriggerCond string
	SinkChain   string
	Evidence    string
}

// auditBaselineJSON json.Marshal 的窄封装：输入全部是可序列化的 map/slice，
// 失败只可能是程序错误，直接返回 "{}" 保证写库永远是合法 JSONB。
func auditBaselineJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage("{}")
	}
	return b
}

func auditBaselineText(s string, max int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if max > 0 && len(r) > max {
		return string(r[:max]) + "…"
	}
	return s
}

// buildAuditBaseline 用首轮审计证据生成详情六字段的静态基线。
// POC 不做兜底：没有真实载荷形状时不伪造 HTTP 报文，保持空并显示「未生成」。
func buildAuditBaseline(in auditBaselineInput) map[string]json.RawMessage {
	loc := strings.TrimSpace(in.FilePath)
	if in.LineNo > 0 {
		loc += fmt.Sprintf(":%d", in.LineNo)
	}
	desc := auditBaselineText(in.Description, 400)
	cause := auditBaselineText(in.Cause, 200)
	trigger := auditBaselineText(in.TriggerCond, 200)
	sink := auditBaselineText(in.SinkChain, 200)
	evidence := auditBaselineText(in.Evidence, 200)
	if cause == "" {
		cause = desc
	}
	var detailParts []string
	if cause != "" {
		detailParts = append(detailParts, cause)
	}
	if trigger != "" {
		detailParts = append(detailParts, "触发条件："+trigger)
	}
	if evidence != "" {
		detailParts = append(detailParts, "证据："+evidence)
	}
	recheckDetail := auditBaselineText(strings.Join(detailParts, "；"), 400)
	if recheckDetail == "" {
		recheckDetail = "静态基线：引擎已给出漏洞位置与描述，复核结论待 AI 富化或人工确认。"
	}
	recheck := auditBaselineJSON([]map[string]any{{
		"engine": "LogicAgent 静态基线", "verdict": "待复核", "tone": "warn",
		"confidence": "中", "detail": recheckDetail, "ms": 0,
	}})
	verify := auditBaselineJSON(map[string]any{
		"static": map[string]any{
			"applicable": true,
			"note":       auditBaselineText("静态基线：依据源码证据确认污点路径"+sink+"；未执行动态验证。", 300),
		},
		"dynamic": map[string]any{"applicable": false, "target": "", "payload": "", "expect": ""},
	})
	summary := auditBaselineText("修复建议："+cause, 200)
	if summary == "修复建议：" {
		summary = "修复建议：依据上述漏洞成因实施输入校验/参数化处理，具体方案待 AI 富化生成"
	}
	basis := "依据源码证据（" + loc + "）"
	if in.CWE != "" {
		basis += "与 " + in.CWE + " 的通用修复原则"
	} else {
		basis += "与语言安全编码规范"
	}
	patch := auditBaselineJSON(map[string]any{
		"summary": summary,
		"reason": map[string]any{
			"background": auditBaselineText(cause, 200),
			"basis":      basis,
			"effect":     fmt.Sprintf("消除污点到达触发点的路径，降低 %s 风险", in.Severity),
		},
		"file":   in.FilePath,
		"before": []any{},
		"after":  []any{},
	})
	impact := auditBaselineJSON(map[string]any{
		"cvss": "",
		"rows": []map[string]any{
			{"k": "严重级别", "v": in.Severity},
			{"k": "影响位置", "v": loc},
			{"k": "CWE", "v": in.CWE},
			{"k": "风险说明", "v": desc},
		},
	})
	exploit := auditBaselineJSON(map[string]any{
		"time": "待动态验证",
		"rows": []map[string]any{
			{"k": "触发条件", "v": trigger},
			{"k": "污点链路", "v": sink},
			{"k": "证据片段", "v": evidence},
		},
	})
	return map[string]json.RawMessage{
		"recheck": recheck, "verify": verify, "patch": patch,
		"impact": impact, "exploit": exploit,
	}
}

// buildAuditCodeView 从源码内容构造漏洞详情页代码视图：漏洞行前后 40 行窗口，
// 漏洞行标记 danger 并写入 highlight。内容缺失或行号无效时返回 nil（落 NULL）。
func buildAuditCodeView(rel string, line int, content string) json.RawMessage {
	if content == "" || line <= 0 {
		return nil
	}
	const window = 40
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	if line > len(lines) {
		return nil
	}
	lo := line - window
	if lo < 1 {
		lo = 1
	}
	hi := line + window
	if hi > len(lines) {
		hi = len(lines)
	}
	type cl struct {
		No   int    `json:"no"`
		Code string `json:"code"`
		Mark string `json:"mark,omitempty"`
	}
	view := struct {
		File      string `json:"file"`
		Language  string `json:"language"`
		Size      string `json:"size"`
		Lines     []cl   `json:"lines"`
		Highlight []int  `json:"highlight"`
	}{
		File:      rel,
		Language:  strings.TrimPrefix(strings.ToLower(filepath.Ext(rel)), "."),
		Size:      fmt.Sprintf("%.1f KB", float64(len(content))/1024),
		Lines:     make([]cl, 0, hi-lo+1),
		Highlight: []int{line},
	}
	for i := lo; i <= hi; i++ {
		e := cl{No: i, Code: lines[i-1]}
		if i == line {
			e.Mark = "danger"
		}
		view.Lines = append(view.Lines, e)
	}
	b, err := json.Marshal(view)
	if err != nil {
		return nil
	}
	return b
}

// buildAuditTraceGraph 从漏洞固有信息确定性构建审计链路图（与详情页 GraphTab
// 的 AuditTraceGraph 契约一致）：以 sink_chain 污点链为骨架拆出 源头 → 传播 →
// 汇聚 节点链（SOURCE 蓝 / 中间普通 / SINK 红漏洞节点），终点指向漏洞行的
// 代码片段证据。零 LLM 成本，落库时机与漏洞同事务。sink_chain 缺失时退化为
// 单一 SINK 节点。返回 nil 表示无可用信息（落 NULL，前端显示占位）。
func buildAuditTraceGraph(f auditFinding) json.RawMessage {
	return traceGraphFromParts(strings.TrimSpace(f.Title), strings.TrimSpace(f.File), f.Line,
		strings.TrimSpace(f.Category), strings.TrimSpace(f.SinkChain), strings.TrimSpace(f.Evidence))
}

// traceGraphForVuln 从已落库漏洞固有字段兜底构建审计链路图（与 buildAuditTraceGraph
// 同一确定性算法）：用于存量漏洞 trace_graph 为空但 sink_chain 非空时的读取时补全，
// 仅作用于接口响应、不回写数据库，数据含义不变。证据片段取 evidence 中 SINK 步骤的 note。
func traceGraphForVuln(v *db.AuditVuln) json.RawMessage {
	if strings.TrimSpace(v.SinkChain) == "" {
		return nil
	}
	line := 0
	if v.LineNo != nil {
		line = *v.LineNo
	}
	return traceGraphFromParts(strings.TrimSpace(v.Title), strings.TrimSpace(v.FilePath), line,
		strings.TrimSpace(v.Category), strings.TrimSpace(v.SinkChain), auditEvidenceNote(v.Evidence))
}

// auditEvidenceNote 从 evidence JSONB 提取 SINK 步骤的 note 作为链路图证据片段
// （容错：无 evidence / 非 SINK 时取最后一步，均无则返回空）。
func auditEvidenceNote(ev json.RawMessage) string {
	var steps []struct {
		Phase string `json:"phase"`
		Note  string `json:"note"`
	}
	if json.Unmarshal(ev, &steps) != nil {
		return ""
	}
	for _, s := range steps {
		if s.Phase == "SINK" && strings.TrimSpace(s.Note) != "" {
			return strings.TrimSpace(s.Note)
		}
	}
	if len(steps) > 0 {
		return strings.TrimSpace(steps[len(steps)-1].Note)
	}
	return ""
}

// traceGraphFromParts 链路图构建核心（确定性，零 LLM 成本）：以污点链为骨架
// 拆出 源头 → 传播 → 汇聚 节点链，终点指向漏洞行的代码片段证据。
func traceGraphFromParts(title, file string, line int, category, sinkChain, evidence string) json.RawMessage {
	loc := fmt.Sprintf("%s:%d", file, line)
	type gn struct {
		ID    string `json:"id"`
		Kind  string `json:"kind"`
		Label string `json:"label"`
		Sub   string `json:"sub"`
	}
	type ge struct {
		From  string `json:"from"`
		To    string `json:"to"`
		Kind  string `json:"kind"`
		Label string `json:"label,omitempty"`
	}
	trunc := func(s string, n int) string {
		s = strings.TrimSpace(s)
		if len([]rune(s)) > n {
			r := []rune(s)
			return string(r[:n-1]) + "…"
		}
		return s
	}

	// 污点链拆段：兼容 → / -> / => 三种箭头写法，最多保留 6 段防爆炸。
	chain := sinkChain
	for _, arrow := range []string{"->", "=>"} {
		chain = strings.ReplaceAll(chain, arrow, "→")
	}
	segs := strings.Split(chain, "→")
	var clean []string
	for _, s := range segs {
		if t := strings.TrimSpace(s); t != "" {
			clean = append(clean, t)
		}
	}
	if len(clean) > 6 {
		clean = clean[:6]
	}

	nodes := make([]gn, 0, len(clean)+1)
	edges := make([]ge, 0, len(clean))
	if len(clean) == 0 {
		// 无污点链：单 SINK 节点（漏洞位置 + 证据片段）。
		nodes = append(nodes, gn{ID: "n0", Kind: "vuln", Label: trunc(title, 18), Sub: trunc(loc, 26)})
	} else {
		roles := make([]string, len(clean))
		for i := range clean {
			switch {
			case i == 0:
				roles[i] = "输入源（SOURCE）"
			case i == len(clean)-1:
				roles[i] = "汇聚点（SINK）"
			default:
				roles[i] = "传播（PROPAGATE）"
			}
		}
		for i, s := range clean {
			kind := "normal"
			if i == 0 {
				kind = "source"
			} else if i == len(clean)-1 {
				kind = "vuln"
			}
			nodes = append(nodes, gn{ID: fmt.Sprintf("n%d", i), Kind: kind, Label: trunc(s, 18), Sub: roles[i]})
			if i > 0 {
				k := "taint"
				label := ""
				if i == len(clean)-1 {
					k = "vuln" // 到达汇聚的最后一条边标红。
					label = trunc(category, 12)
				}
				edges = append(edges, ge{From: fmt.Sprintf("n%d", i-1), To: fmt.Sprintf("n%d", i), Kind: k, Label: label})
			}
		}
	}
	graph := struct {
		Summary string `json:"summary"`
		Note    string `json:"note,omitempty"`
		Nodes   []gn   `json:"nodes"`
		Edges   []ge   `json:"edges"`
	}{
		Summary: fmt.Sprintf("污点路径 %d 段 · 汇聚于 %s", max(len(clean), 1), loc),
		Note:    trunc(evidence, 160),
		Nodes:   nodes,
		Edges:   edges,
	}
	b, err := json.Marshal(graph)
	if err != nil {
		return nil
	}
	return b
}

// auditBatchLLM 单批审计：组装提示词 → 单次补全 → 容错解析 findings JSON。
// scaCtx 为 SCA 组件清单（group:artifact:version 每行一条），可为空；
// staticCtx 为确定性静态引擎预扫清单（Gitleaks/OpenGrep），可为空。
func (s *Server) auditBatchLLM(ctx context.Context, prov llm.Provider, batch []auditSourceFile, scaCtx, staticCtx string) ([]auditFinding, error) {
	var sb strings.Builder
	for _, f := range batch {
		sb.WriteString("### 文件: " + f.rel + "\n")
		content := f.content
		if len(content) > auditMaxFileBytes {
			content = content[:auditMaxFileBytes] + "\n// …（内容因超长被截断）"
		}
		sb.WriteString(content)
		sb.WriteString("\n\n")
	}
	if scaCtx != "" {
		sb.WriteString("\n### 已知第三方组件（SCA 清单，用于识别组件相关的已知漏洞模式）\n")
		sb.WriteString(scaCtx)
		sb.WriteString("\n（仅当批内源码确实使用某组件且存在可确认的不安全用法时才报告，禁止仅凭版本号臆测漏洞。）\n\n")
	}

	if staticCtx != "" {
		sb.WriteString("\n### 确定性静态引擎预扫结果（Gitleaks/OpenGrep，已单独入库）\n")
		sb.WriteString(staticCtx)
		sb.WriteString("\n（上述位置无需重复报告；请复核其周边代码是否有同类或关联漏洞。" +
			"你报告的位置若与预扫同文件同类型会自动去重，宁可多看周边、不要复读清单。）\n\n")
	}

	system := "你是资深代码审计引擎（LogicAgent）。对给出的源码逐文件审计，找出可确认的安全漏洞：" +
		"注入（SQL/命令/路径）、XSS、反序列化、SSRF、越权/IDOR、硬编码凭据、不安全反编译配置、" +
		"敏感信息泄露、不安全随机数、弱加密等。证据纪律：每条漏洞必须给出 文件:行号 与关键代码片段；" +
		"只报告有代码证据的问题，禁止臆测。" +
		"输出要求：只输出一个 JSON 数组，不要 Markdown 代码围栏、不要任何解释文字。" +
		fmt.Sprintf("单批最多报告 %d 条，按严重程度优先（超出预算会被截断作废，宁缺毋滥）；", auditMaxFindingsPerBatch) +
		"description/cause/trigger_cond/sink_chain 每项不超过 60 字，evidence 只截取关键行（≤200 字符）。" +
		`元素格式：{"title":"漏洞标题","severity":"critical|high|medium|low","category":"类别",` +
		`"cwe":"CWE-编号(可空)","file":"相对路径","line":行号,"description":"中文说明与修复建议",` +
		`"evidence":"关键代码片段","cause":"漏洞成因(一句话)","trigger_cond":"触发条件(一句话)",` +
		`"sink_chain":"污点调用链 source→…→sink(可空)"}` +
		"没有发现时输出 []。"

	// 单次调用墙钟上限：卡死只废当次尝试，不吞整扫预算（扫描级 ctx 仍可随时取消）。
	attemptCtx, cancelAttempt := context.WithTimeout(ctx, auditLLMCallTimeout)
	out, err := streamCollectTextBudget(attemptCtx, prov, system, sb.String(), auditMaxOutputTokens)
	cancelAttempt()
	if err != nil {
		return nil, err
	}
	findings, perr := parseAuditFindings(out)
	if perr != nil {
		// 解析失败（输出截断/夹带说明文字）自动重试一次：强化「只输出 JSON
		// 数组」指令并扩大输出预算；网络/传输错误不重试（由上层批次统计处理）。
		attemptCtx2, cancelAttempt2 := context.WithTimeout(ctx, auditLLMCallTimeout)
		out2, err2 := streamCollectTextBudget(attemptCtx2, prov, system+"\n再次强调：直接输出 JSON 数组，不要任何解释文字或代码围栏；每条元素必须完整闭合。",
			sb.String(), auditMaxOutputTokens*2)
		cancelAttempt2()
		if err2 != nil {
			return nil, err
		}
		findings, perr = parseAuditFindings(out2)
		if perr != nil {
			return nil, perr
		}
	}
	return findings, nil
}

// parseAuditFindings 容错解析：剥掉可能的 ```json 围栏、前后杂讯，取首个
// JSON 数组；输出在 token 上限处被截断时，依次尝试 ① 取到最后一个右括号
// ② 补救已完整闭合的对象元素（丢弃残尾后补全数组右括号）。
func parseAuditFindings(out string) ([]auditFinding, error) {
	s := sanitizeAuditJSON(strings.TrimSpace(out))
	s = strings.TrimPrefix(s, "```json")
	s = strings.TrimPrefix(s, "```")
	s = strings.TrimSuffix(s, "```")
	start := strings.Index(s, "[")
	if start < 0 {
		return nil, fmt.Errorf("LLM 输出不含 JSON 数组")
	}
	// ① 完整数组：首个 [ 到最后一个 ]。
	if end := strings.LastIndex(s, "]"); end > start {
		var findings []auditFinding
		if err := json.Unmarshal([]byte(s[start:end+1]), &findings); err == nil {
			return findings, nil
		}
	}
	// ② 截断补救：数组未闭合时，取最后一个完整对象收尾补 ]。
	if last := strings.LastIndex(s, "}"); last > start {
		var salvaged []auditFinding
		if err := json.Unmarshal([]byte(s[start:last+1]+"]"), &salvaged); err == nil && len(salvaged) > 0 {
			return salvaged, nil
		}
	}
	return nil, fmt.Errorf("解析 LLM 输出失败: 输出被截断或不含有效 JSON 数组")
}

// ---- 采集与分批 ---------------------------------------------------------------

type auditSourceFile struct {
	rel     string
	abs     string
	content string
}

// collectAuditFiles 按白名单收集源码文件并读出内容（单文件截断到
// auditMaxFileBytes；UTF-16 BOM 自动转 UTF-8；二进制探测跳过）。
func collectAuditFiles(root string, limit int) []auditSourceFile {
	type cand struct{ rel, abs string }
	var cands []cand
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if auditSkipDirs[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		if !isAuditCodeFile(p) {
			return nil
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return nil
		}
		cands = append(cands, cand{filepath.ToSlash(normalizeFilenameEncoding(rel)), p})
		return nil
	})
	// 路径排序保证截断确定性；分批按顺序就近聚合。
	sort.Slice(cands, func(i, j int) bool { return cands[i].rel < cands[j].rel })
	if len(cands) > limit {
		cands = cands[:limit]
	}
	var out []auditSourceFile
	for _, c := range cands {
		raw, err := os.ReadFile(c.abs)
		if err != nil || isLikelyBinary(raw) {
			continue
		}
		out = append(out, auditSourceFile{rel: c.rel, abs: c.abs, content: decodeUTF16(raw)})
	}
	return out
}

// normalizeFilenameEncoding 把文件系统返回的非 UTF-8 文件名归一为 UTF-8。
// 典型场景：中文 Windows 打包的 zip 以 GBK 存储文件名，解压后目录名为 GBK
// 字节串——不归一的话 LLM 看到的是乱码，回显的路径与批内索引键不一致，
// 代码视图生成与 file_path 落库全部错位。GBK 对 ASCII 透明，整路径解码安全。
func normalizeFilenameEncoding(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	out, err := simplifiedchinese.GBK.NewDecoder().String(s)
	if err != nil || !utf8.ValidString(out) {
		return s
	}
	return out
}

// canonAuditFile 把 LLM 回显的文件路径对齐回批内真实相对路径（LLM 可能
// 改写目录名/编码/大小写）：整路径后缀命中优先，其次唯一同名文件兜底；
// 无唯一匹配时原样返回。保证去重键、file_path 与代码视图三者一致。
func canonAuditFile(contentOf map[string]string, file string) string {
	if _, ok := contentOf[file]; ok {
		return file
	}
	norm := func(s string) string {
		return strings.ToLower(strings.ReplaceAll(s, "\\", "/"))
	}
	target := norm(file)
	var suffixHits, baseHits []string
	for k := range contentOf {
		kl := norm(k)
		switch {
		case strings.HasSuffix(target, "/"+kl) || strings.HasSuffix(kl, "/"+target):
			suffixHits = append(suffixHits, k)
		case strings.EqualFold(filepath.Base(kl), filepath.Base(file)):
			baseHits = append(baseHits, k)
		}
	}
	for _, hits := range [][]string{suffixHits, baseHits} {
		if len(hits) == 1 {
			return hits[0]
		}
	}
	return file
}

// batchAuditFiles 按字符预算把文件切成若干批（单文件超预算独占一批）。
func batchAuditFiles(files []auditSourceFile, budget int) [][]auditSourceFile {
	var batches [][]auditSourceFile
	var cur []auditSourceFile
	used := 0
	for _, f := range files {
		n := len(f.content)
		if n > budget {
			if cur != nil {
				batches = append(batches, cur)
				cur, used = nil, 0
			}
			batches = append(batches, []auditSourceFile{f})
			continue
		}
		if used+n > budget && cur != nil {
			batches = append(batches, cur)
			cur, used = nil, 0
		}
		cur = append(cur, f)
		used += n
	}
	if cur != nil {
		batches = append(batches, cur)
	}
	return batches
}

// isLikelyBinary 简易二进制探测：出现 NUL 字节或高比例不可打印字节即跳过。
func isLikelyBinary(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	sample := b
	if len(sample) > 4096 {
		sample = sample[:4096]
	}
	nonPrint := 0
	for _, c := range sample {
		if c == 0 {
			return true
		}
		if c < 0x09 || (c > 0x0d && c < 0x20) {
			nonPrint++
		}
	}
	return nonPrint*100/len(sample) > 30
}

// decodeUTF16 处理 Windows 侧产出的 UTF-16 BOM 文件（如 VS 导出的 XML）。
func decodeUTF16(raw []byte) string {
	if len(raw) >= 2 && (raw[0] == 0xFE && raw[1] == 0xFF || raw[0] == 0xFF && raw[1] == 0xFE) {
		dec := unicode.UTF16(unicode.BigEndian, unicode.UseBOM)
		out, _, err := transform.Bytes(dec.NewDecoder(), raw)
		if err == nil {
			return string(out)
		}
	}
	return string(raw)
}

// ---- 扫描后异步富化：威胁建模 + 漏洞复核/补丁/影响/利用 ----------------------

// auditThreatModelAsync 扫描完成后生成威胁模型（1 次 LLM 补全）：以语言构成、
// 目录结构与 SCA 清单为输入，产出 boundaries/untrusted/attacks 结构并落库。
// 失败只记日志，不影响扫描结果。
func (s *Server) auditThreatModelAsync(st *db.AuditStore, projectID int64, srcRoot string, files []auditSourceFile, scaCtx string) {
	s.cfgMu.Lock()
	prov, on := s.llmProv, s.llmOn
	s.cfgMu.Unlock()
	if !on || prov == nil {
		log.Printf("[audit-threat] project=%d 跳过威胁模型：LLM 未激活", projectID)
		return
	}
	// 顶层目录概览（目录 → 文件数），限制条数防提示词过长。
	dirCount := map[string]int{}
	for _, f := range files {
		dir := f.rel
		if i := strings.IndexByte(dir, '/'); i >= 0 {
			dir = dir[:i]
		} else {
			dir = "(根目录)"
		}
		dirCount[dir]++
	}
	type dc struct {
		Dir   string `json:"dir"`
		Count int    `json:"files"`
	}
	var dirs []dc
	for d, n := range dirCount {
		dirs = append(dirs, dc{d, n})
	}
	sort.Slice(dirs, func(i, j int) bool { return dirs[i].Count > dirs[j].Count })
	if len(dirs) > 30 {
		dirs = dirs[:30]
	}
	dirsJSON, _ := json.Marshal(dirs)
	p, err := st.GetProject(projectID)
	if err != nil || p == nil {
		return
	}

	system := "你是威胁建模引擎。基于项目结构信息产出 STRIDE 风格威胁模型，只输出一个 JSON 对象，不要围栏与解释：" +
		`{"boundaries":[{"level":"network|authz|data","label":"边界名","location":"体现位置","note":"说明"}],` +
		`"untrusted":[{"level":"high|medium|low","type":"输入类型","title":"输入点","location":"文件或端点","note":"说明"}],` +
		`"attacks":[{"module":"模块名","items":[{"file":"文件路径","note":"攻击面说明"}]}]}。` +
		"只写有结构信息支撑的内容，禁止臆造具体文件。"
	user := "项目名：" + p.Name +
		"\n语言构成：" + string(p.Languages) +
		"\n顶层目录分布：" + string(dirsJSON) +
		"\n已知第三方组件：\n" + scaCtx

	t0 := time.Now()
	out, err := streamCollectTextBudget(auditLLMTag(context.Background(),
		fmt.Sprintf("p%d-tm", projectID), "audit-tm"), prov, system, user, 4096)
	if err != nil {
		log.Printf("[audit-threat] project=%d 威胁模型生成失败: %v", projectID, err)
		return
	}
	if obj := parseAuditJSONObject(out); obj != nil {
		if err := st.UpdateProjectThreatModel(projectID, string(obj)); err != nil {
			log.Printf("[audit-threat] project=%d 威胁模型落库失败: %v", projectID, err)
			return
		}
		log.Printf("[audit-threat] project=%d 威胁模型已生成（%dms）", projectID, time.Since(t0).Milliseconds())
	}
}

// auditEnrichActive 富化任务单飞标记：同一时间只允许一个富化循环在跑，
// 防止连续触发扫描导致重复消耗。
var auditEnrichActive int32

const (
	// 富化循环每轮取出的待补漏洞条数。
	auditEnrichBatch = 30
	// 单次富化任务总量硬上限（防 LLM 成本失控；未补完部分下次扫描后继续）。
	auditEnrichMaxTotal = 600
)

// auditEnrichVulnsAsync 扫描后富化：本次扫描的漏洞优先，随后自动回填同项目
// 内所有缺富化数据的存量漏洞（此前解析失败的条目字段仍为空，会在后续轮次
// 自动重试），循环至补完或达硬上限。失败不阻塞扫描收尾。
func (s *Server) auditEnrichVulnsAsync(st *db.AuditStore, projectID, scanID int64, srcRoot string) {
	s.cfgMu.Lock()
	prov, on := s.llmProv, s.llmOn
	s.cfgMu.Unlock()
	if !on || prov == nil {
		log.Printf("[audit-enrich] project=%d scan=%d 跳过富化：LLM 未激活（复核/补丁/影响/利用/验证/POC 字段将保持为空）", projectID, scanID)
		return
	}
	if !atomic.CompareAndSwapInt32(&auditEnrichActive, 0, 1) {
		log.Printf("[audit-enrich] 已有富化任务在运行，本次跳过（下次扫描后继续补全）")
		return
	}
	defer atomic.StoreInt32(&auditEnrichActive, 0)

	var total, failed int32
	// 威胁模型上下文：auditThreatModelAsync 在本函数之前已完成落库，
	// 供证伪链理解信任边界；拿不到（LLM 关闭/首次扫描）时为空串，不影响链路。
	tmCtx := ""
	if p, perr := st.GetProject(projectID); perr == nil && p != nil && len(p.ThreatModel) > 2 {
		tmCtx = string(p.ThreatModel)
		if len(tmCtx) > 1500 {
			tmCtx = tmCtx[:1500]
		}
	}
	for {
		briefs, err := st.ListVulnsMissingEnrichment(projectID, scanID, auditEnrichBatch)
		if err != nil {
			log.Printf("[audit-enrich] scan=%d 读取待富化漏洞失败: %v", scanID, err)
			return
		}
		if len(briefs) == 0 {
			break
		}
		// 单条 LLM 补全约 20~30s，串行时数百条漏洞要数小时；改为有界并发
		// 4 路（限流保护 LLM 供应商），同批内互不依赖，落库各自单行。
		sem := make(chan struct{}, 4)
		var wg sync.WaitGroup
		for _, b := range briefs {
			sem <- struct{}{}
			wg.Add(1)
			go func(brief *db.AuditVulnBrief) {
				defer wg.Done()
				defer func() { <-sem }()
				if !s.enrichOneVuln(st, projectID, scanID, srcRoot, brief, prov, tmCtx) {
					atomic.AddInt32(&failed, 1)
				}
				atomic.AddInt32(&total, 1)
			}(b)
		}
		wg.Wait()
		log.Printf("[audit-enrich] scan=%d 进度：本轮 %d 条 / 累计 %d 条（失败 %d）", scanID, len(briefs), total, failed)
		if total >= auditEnrichMaxTotal {
			log.Printf("[audit-enrich] scan=%d 达单次任务上限 %d 条，剩余下次扫描后继续", scanID, auditEnrichMaxTotal)
			break
		}
	}
	log.Printf("[audit-enrich] scan=%d 富化完成：共 %d 条（失败 %d，失败条目下次扫描自动重试）", scanID, total, failed)
}

// enrichOneVuln 单漏洞富化：读源码上下文 →（critical/high 先跑三路证伪链）
// → 1 次 LLM 补全 → 解析落库。返回是否成功；失败（含解析失败）条目保持空
// 字段，等待回填循环重试。证伪链任一环节失败时静默降级回原单 LLM 富化。
func (s *Server) enrichOneVuln(st *db.AuditStore, projectID, scanID int64, srcRoot string, b *db.AuditVulnBrief, prov llm.Provider, threatModel string) bool {
	t0 := time.Now()
	// 源码上下文：漏洞行前后各 40 行（文件缺失或行号无效则跳过代码段）。
	var codeCtx string
	if b.LineNo > 0 {
		if raw, err := os.ReadFile(filepath.Join(srcRoot, filepath.FromSlash(b.FilePath))); err == nil {
			content := decodeUTF16(raw)
			lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
			lo := b.LineNo - 40
			if lo < 1 {
				lo = 1
			}
			hi := b.LineNo + 40
			if hi > len(lines) {
				hi = len(lines)
			}
			var sb strings.Builder
			for i := lo; i <= hi; i++ {
				marker := "  "
				if i == b.LineNo {
					marker = ">>"
				}
				sb.WriteString(fmt.Sprintf("%s%d: %s\n", marker, i, lines[i-1]))
			}
			codeCtx = sb.String()
		}
	}

	// ---- 多智能体证伪链（AVDH 式假设验证，仅 critical/high 触发）-----------
	// 三路高温证伪（可达性/过滤净化/鉴权边界）+ 综合裁决；产物写入 recheck
	// 前部并在富化提示词中互相印证。失败静默降级，不影响下方富化主链路。
	var falsifyEntries []map[string]any
	falsifyVerdict := ""
	falsifyDetail := ""
	if sev := strings.ToLower(strings.TrimSpace(b.Severity)); sev == "critical" || sev == "high" {
		if entries, syn, ok := s.auditFalsifyChain(prov, scanID, projectID, b.ID, b, codeCtx, threatModel); ok {
			falsifyEntries = entries
			falsifyVerdict = strings.TrimSpace(syn.Verdict)
			falsifyDetail = strings.TrimSpace(syn.Detail)
		}
	}

	system := "你是代码审计复核与修复建议引擎。对给定的已发现漏洞做二次确认并给出修复建议，只输出一个 JSON 对象，不要围栏与解释：" +
		`{"verdict":"确认|存疑","confidence":"高|中|低","detail":"复核说明",` +
		`"patch":{"summary":"修复建议摘要","reason":{"background":"问题背景：该漏洞的成因与风险场景（≤120字）","basis":"修复依据：采用该修复方案的依据（如语言官方最佳实践、参数化查询规范、CWE 修复建议，≤120字）","effect":"预期效果：修复后系统的安全行为变化（≤120字）"},"file":"应修改的文件","before":[{"no":行号,"code":"原代码行"}],"after":[{"no":行号,"code":"修复后代码行"}]},` +
		`"impact":{"cvss":"CVSS 分数如 7.5","rows":[{"k":"影响项","v":"说明"}]},` +
		`"exploit":{"time":"利用难度评估","rows":[{"k":"利用项","v":"说明"}]},` +
		`"static_verify":{"applicable":true|false,"note":"静态验证结论：基于代码上下文确认污点是否真实可达、是否有过滤/编码防护，≤100字"},` +
		`"dynamic_verify":{"applicable":true|false,"target":"验证目标（接口/参数位置/触发路径）","payload":"验证载荷示例（≤200字符）","expect":"真实响应特征标记（命中即证实漏洞，多个用|分隔，≤3个，如 SQL 错误关键字/回显探针）"},` +
		`"poc":{"type":"HTTP|SQL|命令|脚本|其他","method":"GET|POST","request":{"raw":"请求报文 / 命令行 / Python 验证脚本（≤40行）"},"response":{"raw":"预期特征响应或判定输出，≤10行"}} 或 null}` +
		"patch.before/after 各 3~6 行即可；复核必须基于给出的代码上下文，无把握时输出存疑。" +
		"硬编码凭据、弱加密等非注入类漏洞 dynamic_verify.applicable=false，但 poc 应尽量给出可执行验证方式：Web 接口类给 HTTP 报文，反序列化/模板注入等代码级漏洞给 Python 验证脚本（request.raw，type=脚本，触发漏洞路径并输出 EXPLOIT_CONFIRMED/EXPLOIT_FAILED 判定标记行）；确实无法构造任何验证方式才置 null。" +
		"poc 仅描述验证报文/脚本模板（主机用 TARGET 占位），仅限授权测试用途，不包含真实破坏性载荷。"
	var sb strings.Builder
	sb.WriteString("漏洞：" + b.Title + "（" + b.Severity + "）\n文件：" + b.FilePath + ":" + fmt.Sprint(b.LineNo) + "\n描述：" + b.Description)
	if codeCtx != "" {
		sb.WriteString("\n代码上下文（>> 为漏洞行）：\n" + codeCtx)
	}
	if falsifyVerdict != "" {
		sb.WriteString("\n\n[多智能体预裁决] 三路证伪引擎（可达性/过滤净化/鉴权边界）的综合判定：" +
			falsifyVerdict + "。说明：" + falsifyDetail +
			"。请与该预裁决互相印证；若不同意，必须给出具体代码证据。")
	}
	attemptCtx, cancelAttempt := context.WithTimeout(context.Background(), auditLLMCallTimeout)
	// 输出预算 6144：一期四结构 + 二期验证/POC 扩展字段，提示词已约束各段长度。
	// 会话标签：录制开启时按 audit-s<scan>-v<vuln>-e 归属到「AI 会话」页签。
	attemptCtx = auditLLMTag(attemptCtx, fmt.Sprintf("s%d-v%d-e", scanID, b.ID), "audit-enrich")
	out, err := streamCollectTextBudget(attemptCtx, prov, system, sb.String(), 6144)
	cancelAttempt()
	if err != nil {
		log.Printf("[audit-enrich] scan=%d vuln=%d 富化失败: %v", scanID, b.ID, err)
		return false
	}
	parsed, ok := parseEnrichJSON(parseAuditJSONObject(out))
	if !ok {
		// 解析失败自动重试一次：强化「只输出 JSON 对象」指令。
		attemptCtx2, cancelAttempt2 := context.WithTimeout(
			auditLLMTag(context.Background(), fmt.Sprintf("s%d-v%d-e", scanID, b.ID), "audit-enrich"), auditLLMCallTimeout)
		out2, err2 := streamCollectTextBudget(attemptCtx2, prov, system+"\n再次强调：直接输出完整闭合的 JSON 对象，不要解释文字；字符串中的反斜杠必须写成 \\\\ 转义。",
			sb.String(), 6144)
		cancelAttempt2()
		if err2 == nil {
			parsed, ok = parseEnrichJSON(parseAuditJSONObject(out2))
		}
	}
	if !ok {
		log.Printf("[audit-enrich] scan=%d vuln=%d 富化输出无法解析（重试后仍失败）", scanID, b.ID)
		return false
	}
	verdict := strings.TrimSpace(parsed.Verdict)
	tone := "warn"
	if strings.Contains(verdict, "确认") {
		tone = "ok"
	}
	// 证伪链预裁决偏置：富化给出「存疑」但三路证伪明确「证伪」时，
	// 采信证伪结论（裁决规则：证据冲突时偏向保留，但证伪者有三路独立证据背书）。
	if falsifyVerdict != "" && !strings.Contains(verdict, "确认") && strings.Contains(falsifyVerdict, "证伪") {
		verdict = "证伪"
		tone = "bad"
	}
	recheck, _ := json.Marshal(append(falsifyEntries, map[string]any{
		"engine":     "LogicAgent 复核",
		"verdict":    verdict,
		"tone":       tone,
		"confidence": parsed.Confidence,
		"detail":     parsed.Detail,
		"ms":         time.Since(t0).Milliseconds(),
	}))
	if err := st.UpdateVulnEnrichment(b.ID, string(recheck), string(parsed.Patch), string(parsed.Impact), string(parsed.Exploit)); err != nil {
		log.Printf("[audit-enrich] scan=%d vuln=%d 富化落库失败: %v", scanID, b.ID, err)
		return false
	}
	// AI 证实徽标联动：多智能体（证伪链/富化复核）确认后才置 true（假设态语义）。
	if strings.Contains(verdict, "确认") {
		_ = st.SetVulnAgentVerified(b.ID, true)
	}
	// ---- 二期：验证与 POC 组装落库 -----------------------------------------
	// verify = {static, dynamic}；verify_result 联动：复核确认 → verified，否则维持 unverified。
	// POC 补齐展示元信息（footer/meta），null（不适用）不落库（保持 {}）。
	verifyObj := map[string]json.RawMessage{}
	if len(parsed.StaticVerify) > 0 && string(parsed.StaticVerify) != "null" {
		verifyObj["static"] = parsed.StaticVerify
	}
	if len(parsed.DynamicVerify) > 0 && string(parsed.DynamicVerify) != "null" {
		verifyObj["dynamic"] = parsed.DynamicVerify
	}
	var verifyJSON string
	if len(verifyObj) > 0 {
		if v, err := json.Marshal(verifyObj); err == nil {
			verifyJSON = string(v)
		}
	}
	verifyResult := ""
	if strings.Contains(verdict, "确认") {
		verifyResult = "verified"
	}
	var pocJSON string
	if len(parsed.POC) > 0 && string(parsed.POC) != "null" {
		var pocMap map[string]any
		if json.Unmarshal(parsed.POC, &pocMap) == nil && pocMap != nil {
			pocMap["notes"] = "载荷为主机占位模板（TARGET），重放前替换为授权测试目标"
			pocMap["footer"] = "AI 生成 · 仅限授权测试环境使用"
			pocMap["meta"] = "LogicAgent POC 生成 · " + time.Now().Format("2006-01-02 15:04")
			if p, err := json.Marshal(pocMap); err == nil {
				pocJSON = string(p)
			}
		}
	}
	if verifyJSON != "" || pocJSON != "" || verifyResult != "" {
		if err := st.UpdateVulnPhase2(b.ID, verifyJSON, pocJSON, verifyResult); err != nil {
			log.Printf("[audit-enrich] scan=%d vuln=%d 二期数据落库失败: %v", scanID, b.ID, err)
		}
	}
	// ---- POC 专项补齐 -------------------------------------------------------
	// 主富化六结构共享输出预算，poc 排在末尾最易被模型保守置 null；主富化
	// 完成后 POC 仍为空且未被证伪时，用独立小调用专项产出（见 auditpoc.go）。
	if pocJSON == "" && !strings.Contains(verdict, "证伪") {
		s.auditGeneratePOC(st, prov, scanID, b, codeCtx)
	}
	log.Printf("[audit-enrich] scan=%d vuln=%d 复核=%s（%dms）", scanID, b.ID, verdict, time.Since(t0).Milliseconds())
	return true
}

// enrichParsed 富化 LLM 输出的解析目标（recheck 由复核字段另行组装；
// static_verify / dynamic_verify / poc 为二期验证与 POC 扩展字段）。
type enrichParsed struct {
	Verdict       string          `json:"verdict"`
	Confidence    string          `json:"confidence"`
	Detail        string          `json:"detail"`
	Patch         json.RawMessage `json:"patch"`
	Impact        json.RawMessage `json:"impact"`
	Exploit       json.RawMessage `json:"exploit"`
	StaticVerify  json.RawMessage `json:"static_verify"`
	DynamicVerify json.RawMessage `json:"dynamic_verify"`
	POC           json.RawMessage `json:"poc"`
}

// parseEnrichJSON 两段式解析：先按标准 JSON 解析；失败则做宽松消毒
// （修复 LLM 常见的 \w 非法转义、尾逗号）后再试。
func parseEnrichJSON(obj json.RawMessage) (*enrichParsed, bool) {
	if obj == nil {
		return nil, false
	}
	var p enrichParsed
	if err := json.Unmarshal(obj, &p); err == nil {
		return &p, true
	}
	if err := json.Unmarshal(json.RawMessage(sanitizeAuditJSON(string(obj))), &p); err == nil {
		return &p, true
	}
	return nil, false
}

// sanitizeAuditJSON 宽松 JSON 消毒（对合法 JSON 是恒等变换）：
// ① 字符串内非法转义（如 \w、\S）补成合法的 \\w；② 删除 } / ] 前的尾逗号。
// 仅在字符串外做结构修复，字符串内容除转义外不动。
func sanitizeAuditJSON(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inStr, esc := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inStr {
			b.WriteByte(c)
			if esc {
				esc = false
			} else if c == '\\' {
				if i+1 < len(s) {
					n := s[i+1]
					if n == '"' || n == '\\' || n == '/' || n == 'b' || n == 'f' || n == 'n' || n == 'r' || n == 't' || n == 'u' {
						esc = true // 合法转义：下一轮原样写出
					} else {
						b.WriteByte('\\') // 非法转义 \w → \\w
						esc = true
					}
				}
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
			b.WriteByte(c)
		case ' ', '\t', '\r', '\n':
			b.WriteByte(c)
		case ',':
			// 尾逗号：后瞻到下一个非空白字符，若是 } 或 ] 则丢弃。
			j := i + 1
			for j < len(s) && (s[j] == ' ' || s[j] == '\t' || s[j] == '\r' || s[j] == '\n') {
				j++
			}
			if !(j < len(s) && (s[j] == '}' || s[j] == ']')) {
				b.WriteByte(c)
			}
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// parseAuditJSONObject 容错解析：剥围栏取首个平衡的 JSON 对象；截断时尝试
// 补救最后完整对象（对象内无嵌套数组元素层面的大括号歧义，按深度扫描）。
func parseAuditJSONObject(out string) json.RawMessage {
	s := sanitizeAuditJSON(strings.TrimSpace(out))
	s = strings.TrimPrefix(s, "```json")
	s = strings.TrimPrefix(s, "```")
	s = strings.TrimSuffix(s, "```")
	start := strings.Index(s, "{")
	if start < 0 {
		return nil
	}
	// 深度扫描找平衡对象（忽略字符串内的花括号）。
	depth, inStr, esc := 0, false, false
	for i := start; i < len(s); i++ {
		c := s[i]
		if inStr {
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return json.RawMessage(s[start : i+1])
			}
		}
	}
	// 输出预算截断会让对象缺少闭合括号。按已打开的括号栈补齐后仍合法时
	// 采用该前缀：截断处之前的 verdict/patch/impact 等字段仍可落库，
	// 好过整条漏洞六个字段全空（下次扫描会自动重试补全）。
	var stack []byte
	inStr, esc = false, false
	for i := start; i < len(s); i++ {
		c := s[i]
		if inStr {
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '{', '[':
			stack = append(stack, c)
		case '}', ']':
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
	cand := s[start:]
	if inStr {
		cand += "\""
	}
	cand = strings.TrimRight(cand, " \t\r\n")
	for len(stack) > 0 {
		top := stack[len(stack)-1]
		cand = strings.TrimRight(cand, " \t\r\n")
		cand = strings.TrimSuffix(cand, ",")
		if top == '{' {
			cand += "}"
		} else {
			cand += "]"
		}
		stack = stack[:len(stack)-1]
	}
	if json.Valid([]byte(cand)) {
		return json.RawMessage(cand)
	}
	return nil
}
