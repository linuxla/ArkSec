package server

// 代码审计 · PoC 攻击计划 Agent（Phase A 第 2/3 项 + Phase C 闭环第 2 步）：
//
//	POST /api/audit/vulns/{id}/gen-script   生成沙箱 PoC 脚本草稿（白盒推演）
//	POST /api/audit/vulns/{id}/auto-verify  一键闭环：目标就绪（未提供 target 时
//	                                        懒拉起真实靶场）→生成→沙箱对真实目标
//	                                        执行→未复现带失败反馈自我修正（≤3 轮）
//	                                        →六档终认
//
// 方法论（Crucible 白盒优先）：先读漏洞行上下文推演调用链与防御层到「理论
// 可通」，再生成针对性脚本；推演不通直接输出 EXPLOIT_FAILED 语义的脚本而非
// 盲试。硬约束：
//   ① 只面向 artex-sandbox:1.0 运行时（python 3.11 + requests，USER nobody）；
//   ② 生成的脚本必须通过 sbAuditScript 静态审查才落库/执行（违规→带反馈重试）；
//   ③ 判定只认 EXPLOIT_CONFIRMED / EXPLOIT_FAILED 标记行（机器可验证证据），
//     且只有对真实靶场目标实际触发才终认 confirmed（闭环验证原则）；
//   ④ 自我修正上限 3 轮（token 与时长预算封顶），终认失败只能降档不删漏洞。

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// auditGenActive 生成任务单飞（gen-script / auto-verify 共用，按 vulnID）。
var auditGenActive sync.Map

// sbAutoMaxRounds 自我修正轮次上限（1 次初始 + 2 次反馈重试）。
const sbAutoMaxRounds = 3

// genScriptRequest 校验并收集生成上下文（两个端点共用）。
func (s *Server) genScriptContext(w http.ResponseWriter, r *http.Request, st *db.AuditStore) (*db.AuditVuln, string, llm.Provider, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid vuln id")
		return nil, "", nil, false
	}
	s.cfgMu.Lock()
	prov, on := s.llmProv, s.llmOn
	s.cfgMu.Unlock()
	if !on || prov == nil {
		writeErr(w, 503, "未配置 LLM：请先在「系统配置 → LLM」添加并激活模型")
		return nil, "", nil, false
	}
	if verifyMode() != "sandbox" {
		writeErr(w, 409, "沙箱脚本生成依赖沙箱节点：请设置 ARTEX_VERIFY_MODE=sandbox 并重启服务")
		return nil, "", nil, false
	}
	v, err := st.GetVuln(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return nil, "", nil, false
	}
	if v == nil {
		writeErr(w, 404, "漏洞不存在")
		return nil, "", nil, false
	}
	p, err := st.GetProject(v.ProjectID)
	if err != nil || p == nil || p.SourceDir == "" {
		writeErr(w, 400, "项目源码目录缺失，无法读取代码上下文")
		return nil, "", nil, false
	}
	srcRoot := filepath.Join(s.m.dir, filepath.FromSlash(p.SourceDir))
	if st1, err := os.Stat(srcRoot); err != nil || !st1.IsDir() {
		writeErr(w, 400, "项目源码目录缺失："+srcRoot)
		return nil, "", nil, false
	}
	return v, srcRoot, prov, true
}

// genScriptVuln POST /api/audit/vulns/{id}/gen-script
func (s *Server) genScriptVuln(w http.ResponseWriter, r *http.Request) {
	st := s.auditStore()
	if st == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	v, srcRoot, prov, ok := s.genScriptContext(w, r, st)
	if !ok {
		return
	}
	if _, busy := auditGenActive.LoadOrStore(v.ID, struct{}{}); busy {
		writeErr(w, 409, "该漏洞已有脚本生成任务")
		return
	}
	go func() {
		defer auditGenActive.Delete(v.ID)
		script, note, err := s.sbGenScript(v, srcRoot, prov, "")
		if err != nil {
			log.Printf("[sandbox-gen] vuln=%d 生成失败: %v", v.ID, err)
			_ = sbUpdateSandboxFields(st, v.ID, map[string]any{"gen_status": "error", "gen_error": err.Error(), "gen_at": sbNow()})
			return
		}
		_ = sbUpdateSandboxFields(st, v.ID, map[string]any{"gen_status": "done", "script": script, "gen_note": note, "gen_at": sbNow()})
		log.Printf("[sandbox-gen] vuln=%d 生成完成（%d 字节）", v.ID, len(script))
	}()
	writeJSON(w, 200, map[string]any{"running": true})
}

// sbGenScript 白盒推演生成脚本；feedback 非空时为自我修正轮（带上一轮失败原因）。
func (s *Server) sbGenScript(v *db.AuditVuln, srcRoot string, prov llm.Provider, feedback string) (script, note string, err error) {
	// 代码上下文：漏洞行前后 40 行（与富化同口径）。
	var codeCtx string
	lineNo := 0
	if v.LineNo != nil {
		lineNo = *v.LineNo
	}
	if lineNo > 0 {
		if raw, rerr := os.ReadFile(filepath.Join(srcRoot, filepath.FromSlash(v.FilePath))); rerr == nil {
			content := decodeUTF16(raw)
			lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
			lo, hi := lineNo-40, lineNo+40
			if lo < 1 {
				lo = 1
			}
			if hi > len(lines) {
				hi = len(lines)
			}
			var sb strings.Builder
			for i := lo; i <= hi; i++ {
				marker := "  "
				if i == lineNo {
					marker = ">>"
				}
				sb.WriteString(fmt.Sprintf("%s%d: %s\n", marker, i, lines[i-1]))
			}
			codeCtx = sb.String()
		}
	}
	// 现有 POC 报文与验证计划（富化产出）作为推演输入。
	var poc struct {
		Request struct {
			Raw string `json:"raw"`
		} `json:"request"`
	}
	_ = json.Unmarshal(v.POC, &poc)
	var dy struct {
		Payload string `json:"payload"`
		Expect  string `json:"expect"`
	}
	_ = json.Unmarshal(dynamicOf(v.Verify), &dy)

	system := "你是白盒优先的 PoC 工程师，为 ARTEX Docker 沙箱（artex-sandbox:1.0：python 3.11、可用 requests、非 root、无 root 写权限）生成针对性验证脚本。" +
		"方法论：先读代码上下文推演污点调用链与防御层，确认「理论可通」后再写脚本；推演不通时输出一个直接 print(\"EXPLOIT_FAILED: <白盒推演不通的原因>\") 的脚本。" +
		"硬性要求：\n" +
		"1. 只输出一段 python 代码，不要 markdown 围栏、不要解释文字；\n" +
		"2. 脚本末尾必须 print(\"EXPLOIT_CONFIRMED: <可读证据>\")（攻击成功）或 print(\"EXPLOIT_FAILED: <原因>\")（未复现/推演不通）；\n" +
		"3. 目标地址读取环境变量 SB_TARGET（如 os.environ.get(\"SB_TARGET\", \"\")），不要硬编码主机；\n" +
		"4. 禁止破坏性语法（rm、mkfs、fork、sudo、mount、iptables 等，会被静态审查拒绝）；\n" +
		"5. 全程 try/except 包裹，任何异常都落 EXPLOIT_FAILED；≤80 行；仅授权测试用途。" +
		"载荷尽量复用给定的验证载荷与 POC 报文模板，不要另起炉灶。" +
		"6. 判定失败的反馈质量：EXPLOIT_FAILED 时必须在原因中附带最后一次请求的 HTTP 状态码与响应 body 前 200 字符（如 no marker in response: status=404 body=<!doctype html>...）——" +
		"404/连接类失败说明靶场无该接口，不要继续用同一接口换载荷空转，应改打靶场实际存在的等价注入面或如实报告接口缺失。" +
		"黑盒载荷策略：先做语法破坏探测——对参数逐一追加 ' \" ) ; -- %27 等字符并比对响应（出现 SQL 错误关键字/异常页/响应差异即注入点坐实），再做布尔/时间盲注判别；" +
		"参数在引号内拼接时（POC 模板可见 %s/%d 占位或引号包裹）必须先用引号闭合再注入，纯 AND/OR 数字拼接不会触发报错。"
	var user strings.Builder
	user.WriteString("漏洞：" + v.Title + "（" + v.Severity + "）\n文件：" + v.FilePath + ":" + fmt.Sprint(lineNo) + "\n描述：" + v.Description)
	if dy.Payload != "" || dy.Expect != "" {
		user.WriteString("\n验证载荷：" + dy.Payload + "\n预期特征：" + dy.Expect)
	}
	if poc.Request.Raw != "" {
		user.WriteString("\n现有 POC 报文模板：\n" + poc.Request.Raw)
	}
	if codeCtx != "" {
		user.WriteString("\n代码上下文（>> 为漏洞行）：\n" + codeCtx)
	} else {
		user.WriteString("\n（代码上下文不可读，仅基于描述与载荷保守推演）")
	}
	if feedback != "" {
		user.WriteString("\n\n上一轮尝试失败，反馈如下（请修正脚本后重新输出完整代码）：\n" + feedback)
	}
	ctx, cancel := genCtx()
	defer cancel()
	out, err := streamCollectTextBudget(ctx, prov, system, user.String(), 3072)
	if err != nil {
		return "", "", fmt.Errorf("LLM 调用失败: %w", err)
	}
	script = sbExtractPython(out)
	if violations := sbAuditScript(script); len(violations) > 0 {
		return "", "", fmt.Errorf("生成的脚本未通过静态审查: %s", strings.Join(violations, "；"))
	}
	note = "白盒推演 · LLM 生成"
	return script, note, nil
}

// sbExtractPython 从 LLM 输出提取代码：剥围栏、去解释行首杂散文本。
func sbExtractPython(out string) string {
	s := strings.TrimSpace(out)
	if i := strings.Index(s, "```python"); i >= 0 {
		s = s[i+len("```python"):]
	} else if i := strings.Index(s, "```"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.LastIndex(s, "```"); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
}

// autoVerifyVuln POST /api/audit/vulns/{id}/auto-verify
// 闭环：目标就绪（intranet 无 target 时懒拉起真实靶场）→ 生成 → 沙箱对真实
// 目标执行 → 未复现带反馈重生成（≤3 轮）→ 六档终认落库。
// 闭环验证原则：只有对真实靶场目标实际触发（EXPLOIT_CONFIRMED 且证据留存）
// 才终认 confirmed；未连接真实目标的 harness 命中只是「脚本可运行」，
// 不作为漏洞确认依据。
func (s *Server) autoVerifyVuln(w http.ResponseWriter, r *http.Request) {
	st := s.auditStore()
	if st == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	v, srcRoot, prov, ok := s.genScriptContext(w, r, st)
	if !ok {
		return
	}
	var in struct {
		Network string `json:"network"`
		Target  string `json:"target"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, 400, "invalid json body")
		return
	}
	network := strings.ToLower(strings.TrimSpace(in.Network))
	if network == "" {
		network = "none"
	}
	if network != "none" && network != "intranet" {
		writeErr(w, 400, "network 仅支持 none 或 intranet")
		return
	}
	target := strings.TrimSpace(in.Target)
	provision := false
	if network == "intranet" {
		if target == "" {
			// 闭环验证原则：目标在 POC 验证阶段懒拉起——不预填地址时由后端
			// 「构建源码镜像 → 拉起靶场容器」自动供给真实目标（ensureProjectTarget）。
			p, perr := st.GetProject(v.ProjectID)
			if perr != nil || p == nil || p.SourceDir == "" {
				writeErr(w, 400, "项目源码目录缺失，无法在验证阶段自动拉起靶场；请手动填写内网靶场地址")
				return
			}
			provision = true
		} else {
			u, perr := url.Parse(target)
			if perr != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || !isSandboxTarget(u.Hostname()) {
				writeErr(w, 400, "intranet 模式需要内网/回环靶场地址（http(s)://内网IP:端口）")
				return
			}
			// 目标可达性预检：地址合法但端口不通/缺端口时立刻 400 给出排查指引，
			// 避免进入 LLM 生成 + ≤3 轮修正后才发现根本连不上（实测案例：
			// target=http://172.30.0.3 缺端口，requests 默认连 80 被靶场拒绝）。
			if perr := sbTargetProbe(target); perr != nil {
				writeErr(w, 400, perr.Error())
				return
			}
		}
	} else {
		target = ""
	}
	if _, busy := auditSBActive.LoadOrStore(v.ID, struct{}{}); busy {
		writeErr(w, 409, "该漏洞已有沙箱验证任务")
		return
	}
	if _, busy := auditGenActive.LoadOrStore(v.ID, struct{}{}); busy {
		auditSBActive.Delete(v.ID)
		writeErr(w, 409, "该漏洞已有脚本生成任务")
		return
	}
	_ = sbUpdateSandboxFields(st, v.ID, map[string]any{
		"status": "running", "auto": true, "network": network, "target": target,
		"verdict": "", "evidence": "", "rounds_done": 0, "rounds_max": sbAutoMaxRounds,
		"attempts": []any{}, "gen_status": "running", "auto_started_at": sbNow(),
	})
	go func() {
		defer auditSBActive.Delete(v.ID)
		defer auditGenActive.Delete(v.ID)
		if provision {
			// POC 验证阶段懒拉起真实靶场目标（构建源码镜像 + 启动容器），
			// 失败落可追踪中断态，漏洞保持 unverified 供人工。
			p, perr := st.GetProject(v.ProjectID)
			if perr != nil || p == nil {
				_ = sbPersistAuto(st, v.ID, "执行中断（靶场懒拉起失败：项目不存在）", false, "", nil, 0, time.Now())
				return
			}
			plog := func(f string, a ...any) {
				log.Printf("[poc-range] vuln=%d "+f, append([]any{v.ID}, a...)...)
			}
			t, terr := s.ensureProjectTarget(st, p, plog)
			if terr != nil {
				_ = sbPersistAuto(st, v.ID, "执行中断（靶场懒拉起失败："+terr.Error()+"）", false, "", nil, 0, time.Now())
				return
			}
			target = t
			_ = sbUpdateSandboxFields(st, v.ID, map[string]any{"target": target})
		}
		s.runAutoVerify(st, v, srcRoot, prov, network, target)
	}()
	writeJSON(w, 200, map[string]any{"running": true, "provisioning": provision})
}

// runAutoVerify 闭环执行体：每轮「生成→审查→执行」，失败带反馈重试；
// 每轮结束即落库（前端可见进度）；终态联动六档（真实目标实际触发才 confirmed）。
func (s *Server) runAutoVerify(st *db.AuditStore, v *db.AuditVuln, srcRoot string, prov llm.Provider, network, target string) {
	start := time.Now()
	var attempts []map[string]any
	var res *sbRunResult
	feedback := ""
	for round := 1; round <= sbAutoMaxRounds; round++ {
		script, _, err := s.sbGenScript(v, srcRoot, prov, feedback)
		if err != nil {
			attempts = append(attempts, map[string]any{"round": round, "stage": "gen", "ok": false, "error": err.Error()})
			_ = sbPersistAuto(st, v.ID, "执行中断（脚本生成失败）", false, "", attempts, round, start)
			return
		}
		res, err = sbRun("python", script, network, target)
		if err != nil {
			attempts = append(attempts, map[string]any{"round": round, "stage": "run", "ok": false, "error": err.Error()})
			_ = sbPersistAuto(st, v.ID, "执行中断（沙箱不可用："+err.Error()+"）", false, "", attempts, round, start)
			return
		}
		attempts = append(attempts, map[string]any{
			"round": round, "stage": "run", "ok": res.Confirmed,
			"verdict": res.Verdict, "evidence": res.Evidence,
			"exit_code": res.ExitCode, "duration_ms": res.Duration.Milliseconds(),
			"script_head": sbTail(script, 1024),
		})
		_ = sbPersistAutoProgress(st, v.ID, attempts, round, "running")
		// 仅攻击成功提前结束；未判定/执行失败/未复现（脚本判定失败）一律带
		// 上一轮 stdout/stderr 反馈自我修正（≤3 轮），与详情页「未复现自动
		// 修正」承诺一致——首版脚本载荷不强时，重试常能补上触发路径。
		if res.Confirmed {
			break
		}
		feedback = fmt.Sprintf("第 %d 轮脚本执行结论：%s；exit=%d\nstdout 尾部：%s\nstderr：%s",
			round, res.Verdict, res.ExitCode, sbTail(res.Stdout, 600), sbTail(res.Stderr, 400))
	}
	finalVerdict, tier := res.Verdict, ""
	evidenceLevel := ""
	// 闭环验证原则：只有在隔离环境（artex-sandbox 专用内网）中对真实靶场
	// 目标实际触发（EXPLOIT_CONFIRMED，执行日志与证据留存）才终认 confirmed；
	// 未连接真实目标的 harness 命中只是「脚本可运行」，不升档、不升证据。
	realTarget := network == "intranet" && strings.TrimSpace(target) != ""
	switch {
	case res.Confirmed && realTarget:
		tier = tierConfirmed
		evidenceLevel = EvidenceE3
	case res.Confirmed:
		// none 模式：脚本在通用沙箱自证命中，无法证明漏洞真实可触发——
		// verify_result 保持不变，等待真实目标验证或人工终认。
		finalVerdict = "脚本在沙箱可运行（未连接真实目标，不作为漏洞确认依据）"
	case strings.Contains(res.Verdict, "未复现"):
		tier = tierNotReproduced
	default:
		// 修正轮全部跑完仍未确认（未判定/执行失败/超时）→ 未复现
		// （不删漏洞，保留人工接管入口）。
		finalVerdict = "未复现（" + strconv.Itoa(len(attempts)) + " 轮自我修正后仍未取得可验证证据）"
		tier = tierNotReproduced
	}
	sb := map[string]any{
		"status": "done", "auto": true,
		"verdict": finalVerdict, "confirmed": res.Confirmed,
		"evidence": res.Evidence, "exit_code": res.ExitCode,
		"log": res.Log, "stdout": sbTail(res.Stdout, 4096), "stderr": sbTail(res.Stderr, 2048),
		"network": network, "target": target,
		"executed_at": sbNow(), "duration_ms": time.Since(start).Milliseconds(),
		"attempts": attempts, "rounds_done": len(attempts), "rounds_max": sbAutoMaxRounds,
		"gen_status": "done",
	}
	if err := sbUpdateSandboxResult(st, v.ID, sb, tier); err != nil {
		log.Printf("[sandbox-auto] vuln=%d 结果落库失败: %v", v.ID, err)
	}
	if evidenceLevel != "" {
		signals := []string{"target-exploit-hit"}
		if res.Evidence != "" {
			signals = append(signals, res.Evidence)
		}
		if target != "" {
			signals = append(signals, "target="+target)
		}
		signals = append(signals, "network="+network)
		detail := NewEvidenceDetail("sandbox",
			"隔离环境实际触发：POC 对真实靶场目标攻击成功（EXPLOIT_CONFIRMED），执行日志与证据已留存", signals...)
		if fresh, ferr := st.GetVuln(v.ID); ferr == nil && fresh != nil {
			if _, eerr := PromoteVulnEvidence(st, fresh, evidenceLevel, detail); eerr != nil {
				log.Printf("[sandbox-auto] vuln=%d 证据等级落库失败: %v", v.ID, eerr)
			}
		}
	}
	log.Printf("[sandbox-auto] vuln=%d 闭环完成：%s（%d 轮，%dms，confirmed=%v）",
		v.ID, finalVerdict, len(attempts), time.Since(start).Milliseconds(), res.Confirmed)
}

// ---- verify.sandbox 子对象合并写入（保留 dynamic/static 与其他 sandbox 键） ----

// sbUpdateSandboxFields 增量更新 sandbox 子对象的若干键。
func sbUpdateSandboxFields(st *db.AuditStore, vulnID int64, fields map[string]any) error {
	v, err := st.GetVuln(vulnID)
	if err != nil || v == nil {
		if err == nil {
			err = errSandboxVulnGone
		}
		return err
	}
	m := sbVerifyMap(v.Verify)
	sb := map[string]any{}
	if raw, ok := m["sandbox"]; ok {
		_ = json.Unmarshal(raw, &sb)
	}
	for k, val := range fields {
		sb[k] = val
	}
	m["sandbox"] = sbMustJSON(sb)
	return st.UpdateVulnPhase2(vulnID, sbMergeVerify(m), "", "")
}

// sbUpdateSandboxResult 覆盖 sandbox 子对象并联动六档 verify_result。
func sbUpdateSandboxResult(st *db.AuditStore, vulnID int64, sb map[string]any, tier string) error {
	v, err := st.GetVuln(vulnID)
	if err != nil || v == nil {
		if err == nil {
			err = errSandboxVulnGone
		}
		return err
	}
	m := sbVerifyMap(v.Verify)
	m["sandbox"] = sbMustJSON(sb)
	return st.UpdateVulnPhase2(vulnID, sbMergeVerify(m), "", tier)
}

func sbPersistAuto(st *db.AuditStore, vulnID int64, verdict string, confirmed bool, evidence string, attempts []map[string]any, round int, start time.Time) error {
	return sbUpdateSandboxResult(st, vulnID, map[string]any{
		"status": "done", "auto": true, "verdict": verdict, "confirmed": confirmed,
		"evidence": evidence, "attempts": attempts, "rounds_done": round,
		"rounds_max": sbAutoMaxRounds, "executed_at": sbNow(),
		"duration_ms": time.Since(start).Milliseconds(),
	}, "")
}

func sbPersistAutoProgress(st *db.AuditStore, vulnID int64, attempts []map[string]any, round int, status string) error {
	return sbUpdateSandboxFields(st, vulnID, map[string]any{
		"status": status, "attempts": attempts, "rounds_done": round,
	})
}

func sbNow() string { return time.Now().Format("2006-01-02 15:04:05") }

// genCtx 生成任务超时预算（与富化调用一致）。
func genCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), auditLLMCallTimeout)
}
