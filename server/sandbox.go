package server

// 代码审计 · Docker 沙箱验证节点（Phase B）：在宿主 Docker 中以严苛限额运行
// LLM/人工编写的 PoC 攻击脚本，以「攻击是否成功」的机器可验证标记作为漏洞
// 真实性判据。安全边界（评估文档 3.5 节落地）：
//   ① 资源：内存 512m 硬限 / CPU 1 核 / pids 64 / 只读 rootfs / tmpfs 64m；
//   ② 权限：--user 65534（非 root）+ --cap-drop=ALL + no-new-privileges；
//   ③ 网络：默认 --network none 全隔离；intranet 模式走专用 docker 网络
//      artex-sandbox，宿主 DOCKER-USER 链强制「仅 RFC1918 目的可达」，
//      公网出联被内核丢弃（net-setup.sh 配置，见部署脚本）；
//   ④ 时限：单次执行 60s 硬超时，超时 docker kill，输出截断 256KB；
//   ⑤ 并发：全局信号量锁死 1（4GB 内存硬约束），同一漏洞单飞；
//   ⑥ 准入：脚本静态审查（破坏性语法拒绝）+ 体积上限 64KB + 不可打印字符拒绝；
//   ⑦ 判定：只认机器可验证证据 —— 脚本输出 EXPLOIT_CONFIRMED/EXPLOIT_FAILED
//      标记行（与 Crucible「诊断信号≠已确认」同理，Agent 口述不入档）；
//   ⑧ 模式：ARTEX_VERIFY_MODE=sandbox|replay|off（默认 replay），docker 缺位
//      或镜像缺失时自动降级并给出明确提示，绝不静默失败。

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	sbImage         = "artex-sandbox:1.0" // 沙箱镜像（python:3.11-alpine + requests，USER nobody）
	sbNetwork       = "artex-sandbox"     // intranet 模式专用网络（DOCKER-USER 限内网出联）
	sbTimeout       = 60 * time.Second
	sbOutCap        = 256 << 10
	sbScriptMax     = 64 << 10
	sbLogMax        = 40
	sbConcurrency   = 1 // 4GB 内存硬约束：全局同时只能跑一个沙箱容器
	sbDockerCache   = 60 * time.Second
	sbTargetEnvName = "SB_TARGET"
)

// sbSlots 全局执行信号量：并发锁死 1，超卖即拒绝（宁可排队提示也不 OOM 宿主）。
var (
	sbSlots    = make(chan struct{}, sbConcurrency)
	sbDockerMu sync.Mutex
	sbDockerOK bool
	sbDockerAt time.Time
)

// sbRunResult 沙箱一次执行的完整结果。
type sbRunResult struct {
	Confirmed bool   // 机器判定：脚本输出 EXPLOIT_CONFIRMED 标记
	Verdict   string // 人类可读结论（落库展示）
	Evidence  string // 标记行携带的证据片段
	ExitCode  int
	Log       []string
	Stdout    string // 尾部（截断后）
	Stderr    string
	Duration  time.Duration
}

// verifyMode 三态：sandbox=允许沙箱执行；replay=仅 HTTP 重放（默认，向后兼容）；
// off=完全关闭动态验证。
func verifyMode() string {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_VERIFY_MODE"))) {
	case "sandbox":
		return "sandbox"
	case "off":
		return "off"
	case "replay", "":
		return "replay"
	default:
		log.Printf("[sandbox] 未知 ARTEX_VERIFY_MODE=%q，按 replay 处理", os.Getenv("ARTEX_VERIFY_MODE"))
		return "replay"
	}
}

// sbDockerAvailable docker 守护进程是否可用（结果缓存 60s，避免每请求探测）。
func sbDockerAvailable() bool {
	sbDockerMu.Lock()
	defer sbDockerMu.Unlock()
	if time.Since(sbDockerAt) < sbDockerCache {
		return sbDockerOK
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := exec.CommandContext(ctx, "docker", "version", "--format", "ok").Run()
	sbDockerOK = err == nil
	sbDockerAt = time.Now()
	return sbDockerOK
}

// sbImageReady 沙箱镜像是否存在（docker image inspect）。
func sbImageReady() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "docker", "image", "inspect", sbImage).Run() == nil
}

// sbNetworkReady intranet 专用网络是否存在。
func sbNetworkReady() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "docker", "network", "inspect", sbNetwork).Run() == nil
}

// sbAuditScript PoC 脚本静态审查（准入防线第一层；容器隔离是第二层）。
// 返回违规清单；非空即拒绝执行。
func sbAuditScript(script string) []string {
	var bad []string
	if script == "" {
		return []string{"脚本为空"}
	}
	if len(script) > sbScriptMax {
		bad = append(bad, fmt.Sprintf("脚本超过 %dKB 上限", sbScriptMax/1024))
	}
	for _, r := range script {
		if r == '\n' || r == '\r' || r == '\t' {
			continue
		}
		if r < 0x20 || r == 0x7f {
			bad = append(bad, "脚本包含不可打印控制字符")
			break
		}
	}
	low := strings.ToLower(script)
	// 破坏性/越权语法黑名单：命中即拒。容器只读 rootfs + cap-drop=ALL 已兜底，
	// 此处是准入提示层（让作者知道这类内容不会被放行）。
	for _, p := range []string{
		"rm -rf", "mkfs", "dd if=", ":(){", "os.fork", "sudo ", "sudo\n",
		"chmod 777 /", "mount ", "iptables", "nft ", "shutdown", "reboot",
		"halt -", "/proc/sys", "kill -9 1", "insmod", "modprobe",
	} {
		if strings.Contains(low, p) {
			bad = append(bad, "包含禁止语法："+p)
		}
	}
	return bad
}

// sbDockerArgs 构造 docker run 参数（独立函数便于单测断言；arg 只含常量与
// 本函数自建的临时目录路径，用户输入一律走挂载文件与环境变量，不进 argv）。
func sbDockerArgs(name, hostDir, network, target string) []string {
	args := []string{
		"run", "--rm", "--name", name,
		"--memory=512m", "--memory-swap=512m", "--cpus=1", "--pids-limit=64",
		"--read-only", "--tmpfs", "/tmp:rw,size=64m,noexec",
		"--cap-drop=ALL", "--security-opt", "no-new-privileges",
		"--user", "65534",
		"--network", network,
		"-v", hostDir + ":/task:ro",
	}
	if target != "" {
		args = append(args, "--env", sbTargetEnvName+"="+target)
	}
	args = append(args, sbImage, "python", "/task/poc.py")
	return args
}

// sandboxToolArgs 构造自定义工具 script 的 docker run 参数（V-01 加固：script 工具
// 默认进沙箱）。与 sbDockerArgs 同级隔离：只读 rootfs / cap-drop=ALL / 非 root /
// 资源限额；差异点：-i 透传 stdin（参数 JSON）、envPairs 显式注入（TOOL_* 与会话
// 代理 env）、网络由调用方归一化（none | artex-sandbox）。用户输入一律不进 argv。
func sandboxToolArgs(name, hostDir, network string, envPairs []string) []string {
	args := []string{
		"run", "--rm", "-i", "--name", name,
		"--memory=512m", "--memory-swap=512m", "--cpus=1", "--pids-limit=64",
		"--read-only", "--tmpfs", "/tmp:rw,size=64m,noexec",
		"--cap-drop=ALL", "--security-opt", "no-new-privileges",
		"--user", "65534",
		"--network", network,
		"-v", hostDir + ":/task:ro",
	}
	for _, e := range envPairs {
		// 只接受显式 K=V：防止裸变量名被 docker 解释成「透传宿主同名环境变量」。
		if e == "" || !strings.Contains(e, "=") || strings.ContainsAny(e, "\x00") {
			continue
		}
		args = append(args, "--env", e)
	}
	args = append(args, sbImage, "python", "/task/tool.py")
	return args
}

// normalizeSandboxNetwork 归一化 script 工具的沙箱网络取值：默认 none（全隔离，
// 任何 Docker 环境可用），显式 intranet → 专用网络 artex-sandbox（RFC1918 出联，
// 需 net-setup.sh）；未知取值按 none 并记录日志。
func normalizeSandboxNetwork(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "intranet":
		return sbNetwork
	case "", "none":
		return "none"
	default:
		log.Printf("[custom-tool] 未知 sandbox_network=%q，按 none 处理", v)
		return "none"
	}
}

// sbVerdictFromOutput 机器判定：只认脚本显式输出的标记行。
//   - EXPLOIT_CONFIRMED[: 证据] → 攻击成功坐实；
//   - EXPLOIT_FAILED[: 原因]  → 明确未复现；
//   - 其余                     → 未判定（脚本跑完但没给结论）。
func sbVerdictFromOutput(stdout, stderr string, exitCode int) (confirmed bool, verdict, evidence string) {
	for _, line := range strings.Split(stdout, "\n") {
		t := strings.TrimSpace(strings.TrimRight(line, "\r"))
		if strings.HasPrefix(t, "EXPLOIT_CONFIRMED") {
			return true, "已确认（沙箱攻击成功）", sbMarkerPayload(t, "EXPLOIT_CONFIRMED")
		}
	}
	for _, line := range strings.Split(stdout, "\n") {
		t := strings.TrimSpace(strings.TrimRight(line, "\r"))
		if strings.HasPrefix(t, "EXPLOIT_FAILED") {
			return false, "未复现（脚本判定失败）", sbMarkerPayload(t, "EXPLOIT_FAILED")
		}
	}
	if exitCode != 0 {
		return false, "执行失败（脚本异常退出）", sbFirstLine(stderr)
	}
	return false, "未判定（脚本无结论标记）", ""
}

func sbFirstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// sbMarkerPayload 提取标记行载荷：去掉标记名与可选冒号分隔。
func sbMarkerPayload(line, marker string) string {
	p := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), marker))
	return strings.TrimSpace(strings.TrimPrefix(p, ":"))
}

// sbRun 在 Docker 沙箱中执行脚本。调用方需已完成静态审查与模式/网络校验。
// 全局并发=1，拿不到槽位返回明确错误（不排队，快速反馈）。
// sbTargetProbe 沙箱执行前的目标可达性预检：解析 SB_TARGET 的 scheme://host:port，
// 宿主侧 TCP 拨测 3 秒。不可达时返回带排查指引的错误（含缺端口提示），让用户在
// 第一时间修正目标地址，而不是烧掉 ≤3 轮脚本修正额度后在证据里看到 python 的
// Connection refused。target 为空（none 模式）或解析不出 host 时跳过。
func sbTargetProbe(target string) error {
	target = strings.TrimSpace(target)
	if target == "" {
		return nil
	}
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		return nil // 交给脚本生成/静态审查环节处理畸形地址
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			// http 无端口 → requests/urllib 默认 80；靶场容器几乎不可能监听
			// 80（EXPOSE 端口自动识别默认取应用声明端口，常见 5000/8000/8080），
			// 主动提示缺端口，这正是实测踩中的坑。
			port = "80"
			hostport := net.JoinHostPort(host, port)
			conn, derr := net.DialTimeout("tcp", hostport, 3*time.Second)
			if derr == nil {
				conn.Close()
				return nil // 80 真的开着，放行
			}
			return fmt.Errorf("目标 %s 未写端口且默认 80 不可达（%v）；靶场容器实际监听端口请查看靶场状态（常见 5000/8000/8080），应填完整地址如 http://%s:8080", target, derr, host)
		}
	}
	hostport := net.JoinHostPort(host, port)
	conn, err := net.DialTimeout("tcp", hostport, 3*time.Second)
	if err != nil {
		return fmt.Errorf("目标 %s 不可达（%v）：请确认 ① 靶场容器仍在运行（靶场状态页可查）② 端口正确 ③ 地址与靶场 build_target 一致", hostport, err)
	}
	conn.Close()
	return nil
}

func sbRun(language, script, network, target string) (*sbRunResult, error) {
	select {
	case sbSlots <- struct{}{}:
		defer func() { <-sbSlots }()
	default:
		return nil, fmt.Errorf("沙箱执行槽位已占用（并发上限 1），请稍后重试")
	}
	// 模式名 → docker 网络名映射（单一收口）：intranet 是对外的模式语义，
	// 实际专用网络为 artex-sandbox；修复「docker: network intranet not found」。
	if network == "intranet" {
		network = sbNetwork
	}
	if language != "python" {
		return nil, fmt.Errorf("暂仅支持 python 脚本（沙箱镜像 %s）", sbImage)
	}
	if !sbDockerAvailable() {
		return nil, fmt.Errorf("宿主 Docker 守护进程不可用，沙箱执行降级为不可用（ARTEX_VERIFY_MODE 可回退 replay）")
	}
	if !sbImageReady() {
		return nil, fmt.Errorf("沙箱镜像 %s 不存在，请先构建（docker build /opt/artex-sandbox）", sbImage)
	}
	if network == sbNetwork && !sbNetworkReady() {
		return nil, fmt.Errorf("专用内网网络 %s 未配置，请运行部署脚本 net-setup.sh", sbNetwork)
	}
	// 目标可达性预检：SB_TARGET 的 host:port 在宿主侧 TCP 探测（3s 超时）。
	// 目的：把「连接拒绝」在进入 LLM 修正循环前就拦下——实测案例：target 填成
	// http://172.30.0.3（缺端口）→ requests 默认连 80 → 靶场只监听 8080 →
	// 3 轮自我修正全部空转在同一个网络错误上。注意宿主与沙箱容器同在
	// artex-sandbox 内网，容器 IP 从宿主直达，预检结论与容器内一致。
	if err := sbTargetProbe(target); err != nil {
		return nil, err
	}

	// 脚本落宿主临时目录，以只读方式挂载进容器；执行后即焚。权限注意：容器
	// 以 nobody(65534) 运行，挂载点目录必须对 other 可穿越（x 位）、脚本必须
	// 可读（r 位），否则容器内报 /task/poc.py Permission denied（0700/0600 的
	// 教训）。安全性：挂载为 :ro，目录名随机且位于 /tmp（sticky），脚本内容
	// 本就要在容器内执行，短暂可读无新增攻击面。
	tmpDir, err := os.MkdirTemp("", "artex-sb-")
	if err != nil {
		return nil, fmt.Errorf("创建临时目录失败: %w", err)
	}
	defer os.RemoveAll(tmpDir)
	scriptPath := filepath.Join(tmpDir, "poc.py")
	if err := os.WriteFile(scriptPath, []byte(script), 0o644); err != nil {
		return nil, fmt.Errorf("写入脚本失败: %w", err)
	}
	if err := os.Chmod(tmpDir, 0o755); err != nil {
		return nil, fmt.Errorf("放开挂载点穿越权限失败: %w", err)
	}

	name := fmt.Sprintf("artex-sb-%d", time.Now().UnixNano()%1_000_000)
	ctx, cancel := context.WithTimeout(context.Background(), sbTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", sbDockerArgs(name, tmpDir, network, target)...)
	stdoutBuf := &strings.Builder{}
	stderrBuf := &strings.Builder{}
	// 输出截断：通过管道限制读取量，防超大输出拖垮内存。
	cmd.Stdout = &capWriter{b: stdoutBuf, cap: sbOutCap}
	cmd.Stderr = &capWriter{b: stderrBuf, cap: sbOutCap}

	start := time.Now()
	runErr := cmd.Run()
	dur := time.Since(start)
	exitCode := 0
	if runErr != nil {
		exitCode = 1
		var exitErr *exec.ExitError
		if asExit(runErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		}
	}
	// 超时兜底：容器可能残留（docker run 超时不一定完成清理），按名强杀。
	if ctx.Err() == context.DeadlineExceeded {
		killCtx, killCancel := context.WithTimeout(context.Background(), 10*time.Second)
		_ = exec.CommandContext(killCtx, "docker", "kill", name).Run()
		killCancel()
	}

	res := &sbRunResult{
		ExitCode: exitCode,
		Stdout:   stdoutBuf.String(),
		Stderr:   stderrBuf.String(),
		Duration: dur,
	}
	res.Confirmed, res.Verdict, res.Evidence = sbVerdictFromOutput(res.Stdout, res.Stderr, exitCode)
	if ctx.Err() == context.DeadlineExceeded {
		res.Verdict = "执行超时（60s 上限，容器已强杀）"
		res.Confirmed = false
	}
	// 留痕日志（与重放执行器同风格，落 verify.sandbox.log）。
	addLog := func(f string, a ...any) {
		if len(res.Log) < sbLogMax {
			res.Log = append(res.Log, fmt.Sprintf(f, a...))
		}
	}
	addLog("[启动] 网络=%s 目标=%s 语言=%s", network, target, language)
	addLog("[退出] code=%d 耗时=%dms", exitCode, dur.Milliseconds())
	if res.Evidence != "" {
		addLog("[证据] %s", res.Evidence)
	}
	addLog("[结论] %s", res.Verdict)
	return res, nil
}

// capWriter 带 256KB 截断的写入器（超出部分丢弃并打标）。
type capWriter struct {
	b   *strings.Builder
	cap int
}

func (w *capWriter) Write(p []byte) (int, error) {
	if w.b.Len() < w.cap {
		n := w.cap - w.b.Len()
		if n > len(p) {
			n = len(p)
		}
		w.b.Write(p[:n])
		if w.b.Len() >= w.cap {
			w.b.WriteString("\n[输出已截断至 256KB]")
		}
	}
	return len(p), nil
}

// asExit exec.ExitError 类型断言的小包装（errors.As，供单测注入）。
func asExit(err error, target **exec.ExitError) bool {
	if e, ok := err.(*exec.ExitError); ok {
		*target = e
		return true
	}
	return false
}
