package server

// 代码审计 · 动态验证真实执行器（二期）：把富化阶段产出的「验证计划」
// （poc.request.raw 报文模板 + dynamic_verify.expect 特征标记）在沙箱靶场
// 中真实执行并回传结果。边界与安全约束：
//   ① 目标必须是内网/回环地址（RFC1918 / 127.0.0.0/8 / ::1 / 169.254/16），
//      防止执行器被滥用为对外扫描器；
//   ② 单次执行 30s 硬超时，响应体截断 256KB，禁止重定向；
//   ③ 每漏洞单飞（同一漏洞不允许并发验证），异步执行不阻塞主流程；
//   ④ 全程留痕：执行日志逐行写入 verify.dynamic.log，失败/超时/异常均落
//      verdict=unverified 或 not_reachable，可追踪、不吞错。

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

const (
	// 单次动态验证的总墙钟上限（含连接、请求、响应读取）。
	auditDVTimeout = 30 * time.Second
	// 响应体读取上限（防超大响应拖垮内存）。
	auditDVBodyCap = 256 << 10
	// 持久化到 verify.dynamic.log 的最大行数。
	auditDVLogMax = 40
	// TCP 建连超时（比总预算短，保证连接失败也能快速反馈）。
	auditDVDialTimeout = 10 * time.Second
)

// auditDVActive 动态验证单飞注册表（vulnID → struct{}{}）：
// 同一漏洞同一时间只允许一个验证任务在跑。
var auditDVActive sync.Map

// auditRunDynamicVerify POST /api/audit/vulns/{id}/verify
// 入参 {target}：沙箱靶场地址（http(s)://内网IP:端口）。同步校验后异步执行。
func (s *Server) auditRunDynamicVerify(w http.ResponseWriter, r *http.Request) {
	st := s.auditStore()
	if st == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid vuln id")
		return
	}
	var in struct {
		Target string `json:"target"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, 400, "invalid json body")
		return
	}
	target := strings.TrimSpace(in.Target)
	u, perr := url.Parse(target)
	if perr != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		writeErr(w, 400, "靶场地址必须为 http(s)://host:port 形式")
		return
	}
	if !isSandboxTarget(u.Hostname()) {
		writeErr(w, 400, "沙箱安全约束：仅允许内网/回环靶场地址（RFC1918 / 127.0.0.0/8 / ::1）")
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
	var poc struct {
		Request struct {
			Raw string `json:"raw"`
		} `json:"request"`
	}
	_ = json.Unmarshal(v.POC, &poc)
	if strings.TrimSpace(poc.Request.Raw) == "" {
		writeErr(w, 400, "暂无 POC 报文模板（富化完成并生成 POC 后才可执行动态验证）")
		return
	}
	if _, busy := auditDVActive.LoadOrStore(id, struct{}{}); busy {
		writeErr(w, 409, "该漏洞已有验证任务在执行")
		return
	}
	// 置 running 态（前端轮询即见），随后异步执行。
	if err := dvSetRunning(st, id, target); err != nil {
		auditDVActive.Delete(id)
		writeErr(w, 500, "写入运行状态失败: "+err.Error())
		return
	}
	go s.runDynamicVerify(st, id, target)
	writeJSON(w, 200, map[string]any{"running": true})
}

// isSandboxTarget 沙箱目标守卫：主机名解析出的全部 IP 必须落在内网/回环段。
// DNS 解析失败按不合规处理（宁可拒绝也不放行）。
func isSandboxTarget(host string) bool {
	if host == "" {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return isPrivateIP(ip)
	}
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		return false
	}
	for _, ip := range ips {
		if !isPrivateIP(ip) {
			return false
		}
	}
	return true
}

func isPrivateIP(ip net.IP) bool {
	privates := []*net.IPNet{
		{IP: net.IPv4(10, 0, 0, 0), Mask: net.CIDRMask(8, 32)},
		{IP: net.IPv4(172, 16, 0, 0), Mask: net.CIDRMask(12, 32)},
		{IP: net.IPv4(192, 168, 0, 0), Mask: net.CIDRMask(16, 32)},
		{IP: net.IPv4(127, 0, 0, 0), Mask: net.CIDRMask(8, 32)},
		{IP: net.IPv4(169, 254, 0, 0), Mask: net.CIDRMask(16, 32)},
	}
	ip4 := ip.To4()
	if ip4 != nil {
		for _, n := range privates {
			if n.Contains(ip4) {
				return true
			}
		}
		return false
	}
	return ip.IsLoopback() || ip.IsLinkLocalUnicast()
}

// dvHTTPRequest 由 POC 报文模板构造真实 HTTP 请求：模板中的 TARGET 占位符
// 统一替换为靶场主机名，请求行相对路径拼接靶场基地址。
func dvHTTPRequest(raw, target string) (*http.Request, error) {
	u, err := url.Parse(target)
	if err != nil {
		return nil, err
	}
	normalized := strings.ReplaceAll(raw, "TARGET", u.Host)
	lines := strings.Split(strings.ReplaceAll(normalized, "\r\n", "\n"), "\n")
	first := strings.Fields(strings.TrimSpace(lines[0]))
	if len(first) < 2 {
		return nil, fmt.Errorf("POC 报文首行格式非法（应为 METHOD /path HTTP/1.1）")
	}
	method, path := first[0], first[1]
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	var hdrs []string
	bodyStart := len(lines)
	for i := 1; i < len(lines); i++ {
		l := strings.TrimRight(lines[i], "\r")
		if l == "" {
			bodyStart = i + 1
			break
		}
		if strings.Contains(l, ":") {
			hdrs = append(hdrs, l)
		}
	}
	body := strings.Join(lines[bodyStart:], "\n")
	req, err := http.NewRequest(method, target+path, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	for _, h := range hdrs {
		k, v, _ := strings.Cut(h, ":")
		req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
	}
	if req.Header.Get("Host") == "" {
		req.Host = u.Host
	}
	return req, nil
}

// dvEvalVerdict 真实结果判定：
//   - expect 特征标记（LLM 给出的响应特征，| 分隔）任一命中 → 已确认；
//   - 载荷回显：载荷中 ≥8 位的字母数字探针串出现在响应体 → 已确认（反射型证据）；
//   - 其余 → 未复现（响应正常返回但无特征）。
func dvEvalVerdict(expect, payload, body string) (confirmed bool, hit string) {
	low := strings.ToLower(body)
	for _, m := range strings.Split(expect, "|") {
		m = strings.TrimSpace(m)
		if m != "" && strings.Contains(low, strings.ToLower(m)) {
			return true, "特征标记: " + m
		}
	}
	// 载荷回显探针：提取载荷中的长字母数字串（注入探针典型形态）。
	var probe string
	for _, tok := range strings.FieldsFunc(payload, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_')
	}) {
		if len(tok) >= 8 {
			probe = tok
			break
		}
	}
	if probe != "" && strings.Contains(low, strings.ToLower(probe)) {
		return true, "载荷回显: " + probe
	}
	return false, ""
}

// runDynamicVerify 执行体：真实发送请求 → 判定 → 落库。任何失败都写日志
// 行并落可追踪状态，绝不 panic 外泄、不阻塞主流程。
func (s *Server) runDynamicVerify(st *db.AuditStore, vulnID int64, target string) {
	defer auditDVActive.Delete(vulnID)
	start := time.Now()
	var logLines []string
	addLog := func(f string, a ...any) {
		if len(logLines) < auditDVLogMax {
			logLines = append(logLines, fmt.Sprintf(f, a...))
		}
	}
	verdict, verifyResult, execErr := s.dvExecute(st, vulnID, target, addLog)
	dur := time.Since(start)
	if execErr != nil {
		addLog("[错误] %v", execErr)
		log.Printf("[audit-dv] vuln=%d 执行失败: %v", vulnID, execErr)
	}
	addLog("[结束] 耗时 %dms · 结论: %s", dur.Milliseconds(), verdict)
	if err := dvPersistResult(st, vulnID, verdict, verifyResult, logLines, dur); err != nil {
		log.Printf("[audit-dv] vuln=%d 结果落库失败: %v", vulnID, err)
	}
	log.Printf("[audit-dv] vuln=%d 完成: %s（%dms）", vulnID, verdict, dur.Milliseconds())
}

// dvExecute 组装并发送真实请求（独立函数便于单测注入 Transport）。
func (s *Server) dvExecute(st *db.AuditStore, vulnID int64, target string, addLog func(string, ...any)) (verdict, verifyResult string, execErr error) {
	v, err := st.GetVuln(vulnID)
	if err != nil {
		return "验证中断", "", err
	}
	var poc struct {
		Request struct {
			Raw string `json:"raw"`
		} `json:"request"`
	}
	_ = json.Unmarshal(v.POC, &poc)
	var dy struct {
		Target  string `json:"target"`
		Payload string `json:"payload"`
		Expect  string `json:"expect"`
	}
	_ = json.Unmarshal(dynamicOf(v.Verify), &dy)

	req, err := dvHTTPRequest(poc.Request.Raw, target)
	if err != nil {
		return "验证中断", "", fmt.Errorf("构造请求失败: %w", err)
	}
	addLog("[请求] %s %s", req.Method, req.URL.String())
	client := &http.Client{
		Timeout: auditDVTimeout,
		Transport: &http.Transport{
			DialContext:           (&net.Dialer{Timeout: auditDVDialTimeout}).DialContext,
			TLSClientConfig:       &tls.Config{InsecureSkipVerify: true}, // 靶场自签证书放行
			DisableKeepAlives:     true,
			ResponseHeaderTimeout: auditDVTimeout,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse // 禁止跟随重定向：靶场内可控
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), auditDVTimeout)
	defer cancel()

	// 基线请求（Phase A 判定升级）：载荷替换为等长无害填充先打一发，拿到
	// 「无攻击」参照响应；之后攻击响应与基线做差异比对，区分「攻击成功」与
	// 「响应本来就有这些特征」（Crucible：诊断信号≠已确认）。
	var baseStatus int
	var baseBody []byte
	if base := baselineRaw(poc.Request.Raw, dy.Payload); base != "" {
		if baseReq, berr := dvHTTPRequest(base, target); berr == nil {
			addLog("[基线] %s %s（载荷已无害化）", baseReq.Method, baseReq.URL.String())
			bctx, bcancel := context.WithTimeout(context.Background(), auditDVTimeout)
			defer bcancel()
			if bresp, berr2 := client.Do(baseReq.WithContext(bctx)); berr2 == nil {
				bio := io.LimitReader(bresp.Body, auditDVBodyCap)
				bbody, _ := io.ReadAll(bio)
				bresp.Body.Close()
				baseStatus, baseBody = bresp.StatusCode, bbody
				addLog("[基线] HTTP %d · %d 字节", bresp.StatusCode, len(bbody))
			} else {
				addLog("[基线] 发送失败（跳过比对）: %v", berr2)
			}
		}
	}

	resp, err := client.Do(req.WithContext(ctx))
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return "目标不可达", "not_reachable", fmt.Errorf("执行超时（%s）", auditDVTimeout)
		}
		return "目标不可达", "not_reachable", fmt.Errorf("连接失败: %w", err)
	}
	defer resp.Body.Close()
	addLog("[响应] HTTP %d · %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	body, _ := io.ReadAll(io.LimitReader(resp.Body, auditDVBodyCap))
	addLog("[响应体] %d 字节（超出部分截断）", len(body))
	confirmed, hit := dvEvalVerdict(dy.Expect, dy.Payload, string(body))
	// 基线差异比对（基线发送失败时 diffBaseline 按无差异处理，退化为旧行为）。
	diffBaseline := baseBody != nil && !respSame(baseStatus, baseBody, resp.StatusCode, body)
	if confirmed {
		addLog("[命中] %s", hit)
		if diffBaseline {
			addLog("[差异] 攻击响应与基线存在差异（排除响应固有特征）")
			return "已确认（特征命中且与基线存在差异）", tierConfirmed, nil
		}
		addLog("[差异] 基线响应相同，特征为响应固有内容")
		return "部分确认（特征为响应固有内容，未见攻击差异）", tierPartial, nil
	}
	if diffBaseline {
		addLog("[差异] 无特征命中，但攻击响应与基线存在差异")
		return "部分确认（响应与基线存在差异，属诊断信号）", tierPartial, nil
	}
	addLog("[未命中] 响应与基线无差异，未出现特征标记或载荷回显")
	return "未复现（与基线无差异）", tierNotReproduced, nil
}

// dynamicOf 从 verify JSONB 提取 dynamic 子对象（容错：无 dynamic 返回 {}）。
func dynamicOf(verify json.RawMessage) json.RawMessage {
	var m map[string]json.RawMessage
	if json.Unmarshal(verify, &m) != nil {
		return json.RawMessage("{}")
	}
	if d, ok := m["dynamic"]; ok {
		return d
	}
	return json.RawMessage("{}")
}

// dvSetRunning 执行前置 running 态落库（前端轮询立即可见）。
func dvSetRunning(st *db.AuditStore, vulnID int64, target string) error {
	v, err := st.GetVuln(vulnID)
	if err != nil || v == nil {
		return err
	}
	var m map[string]json.RawMessage
	_ = json.Unmarshal(v.Verify, &m)
	if m == nil {
		m = map[string]json.RawMessage{}
	}
	dy := map[string]any{"status": "running", "target": target, "verdict": ""}
	if raw, ok := m["dynamic"]; ok {
		_ = json.Unmarshal(raw, &dy)
		dy["status"] = "running"
	}
	b, _ := json.Marshal(map[string]any{"dynamic": dy, "static": json.RawMessage(m["static"])})
	return st.UpdateVulnPhase2(vulnID, string(b), "", "")
}

// dvPersistResult 执行结果落库：合并 dynamic（verdict/log/status/executed_at/
// duration_ms/error），联动 verify_result。失败信息全部保留可追踪。
func dvPersistResult(st *db.AuditStore, vulnID int64, verdict, verifyResult string, logs []string, dur time.Duration) error {
	v, err := st.GetVuln(vulnID)
	if err != nil || v == nil {
		return err
	}
	var m map[string]json.RawMessage
	_ = json.Unmarshal(v.Verify, &m)
	if m == nil {
		m = map[string]json.RawMessage{}
	}
	dy := map[string]any{}
	if raw, ok := m["dynamic"]; ok {
		_ = json.Unmarshal(raw, &dy)
	}
	dy["status"] = "done"
	dy["verdict"] = verdict
	dy["log"] = logs
	dy["executed_at"] = time.Now().Format("2006-01-02 15:04:05")
	dy["duration_ms"] = dur.Milliseconds()
	b, _ := json.Marshal(map[string]any{"dynamic": dy, "static": json.RawMessage(m["static"])})
	if err := st.UpdateVulnPhase2(vulnID, string(b), "", verifyResult); err != nil {
		return err
	}
	// dynamic verify 打的是用户指定的真实内网目标，特征命中 + 基线差异
	// 才是唯一允许写入 E3 的路径。沙箱命中（E2）不能走到这里。
	if verifyResult == tierConfirmed {
		if fresh, ferr := st.GetVuln(vulnID); ferr == nil && fresh != nil {
			detail := NewEvidenceDetail("dynamic",
				"目标端特征命中且与基线存在差异："+verdict, "http-feature-hit", "baseline-diff")
			if _, eerr := PromoteVulnEvidence(st, fresh, EvidenceE3, detail); eerr != nil {
				log.Printf("[audit-dv] vuln=%d 证据等级落库失败: %v", vulnID, eerr)
			}
		}
	}
	return nil
}
