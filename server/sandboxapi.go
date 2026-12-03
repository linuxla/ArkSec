package server

// 代码审计 · 沙箱验证 HTTP 端点（Phase B 第 2 项）：把 Docker 沙箱执行器
// 接入漏洞详情验证管线。
//   GET  /api/audit/sandbox/status          节点状态（模式/docker/镜像/网络/占用）
//   POST /api/audit/vulns/{id}/sandbox-run  提交 PoC 脚本异步执行
// 约束：
//   ① 模式守卫：ARTEX_VERIFY_MODE=off 直接拒绝；replay 提示切换；sandbox 才放行；
//   ② intranet 网络模式必须通过既有 isSandboxTarget 内网守卫（防执行器沦为
//      对外攻击跳板），none 模式不注入目标；
//   ③ 每漏洞单飞 + 全局并发 1（sbRun 内），异步执行不阻塞；
//   ④ 结果落 verify.sandbox（与 dynamic/static 并列的 JSONB 子对象）；闭环
//      验证原则：只有对真实靶场目标（intranet+target）实际触发才联动
//      confirmed，harness 命中不升档；
//   ⑤ 全程留痕：脚本全文、执行日志、结论证据均可追踪。

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

// auditSBActive 沙箱执行单飞注册表（vulnID → struct{}{}）。
var auditSBActive sync.Map

// sandboxStatus GET /api/audit/sandbox/status
func (s *Server) sandboxStatus(w http.ResponseWriter, r *http.Request) {
	mode := verifyMode()
	st := map[string]any{"mode": mode}
	if mode == "sandbox" {
		st["docker"] = sbDockerAvailable()
		st["image"] = sbImageReady()
		st["network"] = sbNetworkReady()
	} else {
		// 非沙箱模式不探测 docker（off 无意义，replay 避免无谓开销）。
		st["docker"] = nil
		st["image"] = nil
		st["network"] = nil
	}
	// 全局槽位占用：非阻塞 try-acquire + 立即归还。
	select {
	case sbSlots <- struct{}{}:
		<-sbSlots
		st["busy"] = false
	default:
		st["busy"] = true
	}
	st["concurrency"] = sbConcurrency
	writeJSON(w, 200, st)
}

// sandboxRunVuln POST /api/audit/vulns/{id}/sandbox-run
func (s *Server) sandboxRunVuln(w http.ResponseWriter, r *http.Request) {
	st := s.auditStore()
	if st == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	mode := verifyMode()
	if mode == "off" {
		writeErr(w, 403, "动态验证已关闭（ARTEX_VERIFY_MODE=off）")
		return
	}
	if mode != "sandbox" {
		writeErr(w, 409, "当前为 replay 模式：如需沙箱脚本执行，请设置 ARTEX_VERIFY_MODE=sandbox 并重启服务")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid vuln id")
		return
	}
	var in struct {
		Language string `json:"language"`
		Script   string `json:"script"`
		Network  string `json:"network"` // none（默认，全隔离）| intranet（专用内网网络）
		Target   string `json:"target"`  // intranet 模式下的靶场地址
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, 400, "invalid json body")
		return
	}
	language := strings.ToLower(strings.TrimSpace(in.Language))
	if language == "" {
		language = "python"
	}
	script := strings.ReplaceAll(in.Script, "\r\n", "\n")
	network := strings.ToLower(strings.TrimSpace(in.Network))
	if network == "" {
		network = "none"
	}
	if network != "none" && network != "intranet" {
		writeErr(w, 400, "network 仅支持 none（全隔离）或 intranet（专用内网网络）")
		return
	}
	target := strings.TrimSpace(in.Target)
	if network == "intranet" {
		u, perr := url.Parse(target)
		if perr != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			writeErr(w, 400, "intranet 模式必须提供 http(s)://host:port 靶场地址")
			return
		}
		if !isSandboxTarget(u.Hostname()) {
			writeErr(w, 400, "沙箱安全约束：仅允许内网/回环靶场地址（RFC1918 / 127.0.0.0/8 / ::1）")
			return
		}
		// 目标可达性预检：缺端口/端口不通时立即 400 并给排查指引（与一键闭环
		// 入口同口径），避免脚本执行完才发现 Connection refused。
		if perr := sbTargetProbe(target); perr != nil {
			writeErr(w, 400, perr.Error())
			return
		}
	} else {
		target = "" // none 模式不注入目标（容器无网络，注入无意义）
	}
	if violations := sbAuditScript(script); len(violations) > 0 {
		writeJSON(w, 400, map[string]any{"error": "脚本未通过静态审查", "violations": violations})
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
	if _, busy := auditSBActive.LoadOrStore(id, struct{}{}); busy {
		writeErr(w, 409, "该漏洞已有沙箱执行任务")
		return
	}
	// 置 running 态（前端轮询立即可见）。
	if err := sbSetRunning(st, id, script, network, target); err != nil {
		auditSBActive.Delete(id)
		writeErr(w, 500, "写入运行状态失败: "+err.Error())
		return
	}
	go func() {
		defer auditSBActive.Delete(id)
		s.runSandboxScript(st, id, language, script, network, target)
	}()
	writeJSON(w, 200, map[string]any{"running": true})
}

// runSandboxScript 异步执行体：跑沙箱 → 落库 → 联动 verify_result。任何失败
// 都落可追踪状态，绝不吞错。
func (s *Server) runSandboxScript(st *db.AuditStore, vulnID int64, language, script, network, target string) {
	res, err := sbRun(language, script, network, target)
	if err != nil {
		log.Printf("[sandbox] vuln=%d 执行被拒绝: %v", vulnID, err)
		_ = sbPersistResult(st, vulnID, map[string]any{
			"status":      "done",
			"verdict":     "执行被拒绝",
			"error":       err.Error(),
			"network":     network,
			"target":      target,
			"executed_at": time.Now().Format("2006-01-02 15:04:05"),
		}, "")
		return
	}
	// 六档终认联动（闭环验证原则）：只有对真实靶场目标（intranet + target）
	// 实际触发才终认 confirmed；未连接真实目标的 harness 命中只是「脚本可
	// 运行」，verify_result 不动；明确未复现→not_reproduced；其余不动。
	sb := map[string]any{
		"status":      "done",
		"verdict":     res.Verdict,
		"confirmed":   res.Confirmed,
		"evidence":    res.Evidence,
		"exit_code":   res.ExitCode,
		"log":         res.Log,
		"stdout":      sbTail(res.Stdout, 4096),
		"stderr":      sbTail(res.Stderr, 2048),
		"network":     network,
		"target":      target,
		"executed_at": time.Now().Format("2006-01-02 15:04:05"),
		"duration_ms": res.Duration.Milliseconds(),
	}
	verifyResult := ""
	realTarget := network == "intranet" && strings.TrimSpace(target) != ""
	switch {
	case res.Confirmed && realTarget:
		verifyResult = tierConfirmed
	case res.Confirmed:
		sb["verdict"] = res.Verdict + "（未连接真实目标，不作为漏洞确认依据）"
	case strings.Contains(res.Verdict, "未复现"):
		verifyResult = tierNotReproduced
	}
	if err := sbPersistResult(st, vulnID, sb, verifyResult); err != nil {
		log.Printf("[sandbox] vuln=%d 结果落库失败: %v", vulnID, err)
		return
	}
	if res.Confirmed && realTarget {
		signals := []string{"target-exploit-hit"}
		if res.Evidence != "" {
			signals = append(signals, res.Evidence)
		}
		signals = append(signals, "target="+target, "network="+network)
		detail := NewEvidenceDetail("sandbox",
			"隔离环境实际触发：POC 对真实靶场目标攻击成功（EXPLOIT_CONFIRMED），执行日志与证据已留存", signals...)
		if fresh, ferr := st.GetVuln(vulnID); ferr == nil && fresh != nil {
			if _, eerr := PromoteVulnEvidence(st, fresh, EvidenceE3, detail); eerr != nil {
				log.Printf("[sandbox] vuln=%d 证据等级落库失败: %v", vulnID, eerr)
			}
		}
	}
	log.Printf("[sandbox] vuln=%d 完成: %s（%dms，confirmed=%v）", vulnID, res.Verdict, res.Duration.Milliseconds(), res.Confirmed)
}

// sbSetRunning 置 running 态（保留 dynamic/static，追加 sandbox 子对象；脚本全文入库留痕）。
func sbSetRunning(st *db.AuditStore, vulnID int64, script, network, target string) error {
	v, err := st.GetVuln(vulnID)
	if err != nil || v == nil {
		if err == nil {
			err = errSandboxVulnGone
		}
		return err
	}
	m := sbVerifyMap(v.Verify)
	m["sandbox"] = sbMustJSON(map[string]any{
		"status":   "running",
		"script":   sbTail(script, 8192),
		"network":  network,
		"target":   target,
		"verdict":  "",
		"evidence": "",
	})
	return st.UpdateVulnPhase2(vulnID, sbMergeVerify(m), "", "")
}

// sbPersistResult 合并 sandbox 结果并联动 verify_result。
func sbPersistResult(st *db.AuditStore, vulnID int64, sb map[string]any, verifyResult string) error {
	v, err := st.GetVuln(vulnID)
	if err != nil || v == nil {
		if err == nil {
			err = errSandboxVulnGone
		}
		return err
	}
	m := sbVerifyMap(v.Verify)
	m["sandbox"] = sbMustJSON(sb)
	return st.UpdateVulnPhase2(vulnID, sbMergeVerify(m), "", verifyResult)
}

// sbVerifyMap 把 verify JSONB 拆成顶层 key → raw（保持 dynamic/static 原样）。
func sbVerifyMap(raw json.RawMessage) map[string]json.RawMessage {
	m := map[string]json.RawMessage{}
	_ = json.Unmarshal(raw, &m)
	if m == nil {
		m = map[string]json.RawMessage{}
	}
	return m
}

// sbMergeVerify 重组 verify JSONB（dynamic/static/sandbox 并列，其他键保留）。
func sbMergeVerify(m map[string]json.RawMessage) string {
	b, _ := json.Marshal(map[string]json.RawMessage(m))
	return string(b)
}

func sbMustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

// sbTail 尾部截断（头部丢弃，保留最有判定价值的末段）。
func sbTail(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return "…（已截断）" + s[len(s)-max:]
}

var errSandboxVulnGone = errors.New("漏洞不存在")
