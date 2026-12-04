// Command artex runs the ARTEX backend: the dual SQLite graph stores,
// the event-driven exploration engine, and the JSON HTTP API consumed by the
// shadcn/ui frontend.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/selfupdate"
	"github.com/Autumn-27/artex/server"
)

// version is the build version, injected at release time via
// -ldflags "-X main.version=<tag>". Defaults to "dev" for local builds.
var version = "dev"

const banner = `
    _    ____ _____ _______  __
   / \  |  _ \_   _| ____\ \/ /
  / _ \ | |_) || | |  _|  \  /
 / ___ \|  _ < | | | |___ /  \
/_/   \_\_| \_\|_| |_____/_/\_\
`

// printBanner writes the startup banner + version/runtime info to stdout.
func printBanner(addr string) {
	fmt.Print(banner)
	fmt.Println("  AI 自主渗透测试系统")
	fmt.Printf("  版本 %s  ·  %s/%s  ·  %s  ·  监听 %s\n\n",
		version, runtime.GOOS, runtime.GOARCH, runtime.Version(), addr)
}

// main only maps run's result onto the process exit code. The exit code is part
// of the update protocol — the supervising start script reads it to decide
// whether to relaunch us (see selfupdate.ExitRestart) — so the body has to live
// in a function that can *return* rather than os.Exit past its own defers.
func main() {
	os.Exit(run())
}

func run() int {
	var (
		addr    = flag.String("addr", ":8787", "HTTP listen address")
		dataDir = flag.String("data", filepath.Join(config.BaseDir(), "data"), "data directory for SQLite stores (default: data/ next to the executable)")
		proxy   = flag.String("proxy", "127.0.0.1:8788", "traffic recording proxy address (empty to disable)")
		tlsCert = flag.String("tls-cert", "", "TLS certificate file (with -tls-key; enables HTTPS directly)")
		tlsKey  = flag.String("tls-key", "", "TLS private key file (with -tls-cert)")
	)
	flag.Parse()

	// hand the build version to the server package so GET /api/health can report it
	// to the frontend top bar.
	server.BuildVersion = version

	printBanner(*addr)

	// capture backend logs into the in-memory sink (still to stderr) so the /logs
	// page can show a live log stream. Do this first, to catch startup logs too.
	server.StartLogCapture()

	// Self-update bootstrap: swap in a staged binary, or count a post-swap boot
	// attempt and roll back if the new build keeps dying. Must run before we open
	// the stores or bind a port — this may end with "exit and let the start script
	// relaunch me", and there is no point paying for either first.
	action, upState := selfupdate.Bootstrap()
	server.SetBootUpdateState(upState)
	if action == selfupdate.Restart {
		return selfupdate.ExitRestart
	}

	// surface which config file the binary reads (absolute, so `go run`'s relative
	// "config.json" — resolved against the CWD — is unambiguous).
	cfgPath := config.Path()
	config.TightenConfigPerms() // 审计加固 V-12：含数据库口令的配置文件权限兜底
	if abs, e := filepath.Abs(cfgPath); e == nil {
		cfgPath = abs
	}
	if _, e := os.Stat(cfgPath); e == nil {
		log.Printf("[config] 配置文件: %s", cfgPath)
	} else {
		log.Printf("[config] 配置文件: %s (不存在 — 将仅尝试环境变量 ARTEX_PG_DSN)", cfgPath)
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, shutdown := shutdownContext(sigCtx)
	defer shutdown(agent.AbortShutdown)

	// IP → 省级归属库（内嵌在二进制里，可用 ARTEX_IP_PROVINCE_FILE 覆盖）。
	// 在这里预加载，把解压/解析成本从首个资产汇总请求挪到启动阶段；加载失败
	// 只是让纯 IP 资产在地图上落"未定位"，不影响服务启动。
	if n := db.WarmIPProvince(); n > 0 {
		log.Printf("[geo] IP 归属库: %d 个省级网段", n)
	} else if err := db.IPProvinceError(); err != nil {
		log.Printf("[geo] IP 归属库不可用（纯 IP 资产将不计入地图）: %v", err)
	}

	mgr, err := server.NewManager(*dataDir, *proxy)
	if err != nil {
		log.Fatalf("open stores: %v", err)
	}
	defer mgr.Close()

	// Surviving this long means a freshly swapped-in build actually works, so drop
	// the upgrade marker and stop counting attempts. Until it fires, every boot
	// increments the count and a build that keeps dying gets rolled back.
	settle := time.AfterFunc(selfupdate.SettleDelay, selfupdate.Settle)
	defer settle.Stop()

	skillDir := config.SkillDir()
	if abs, err := filepath.Abs(skillDir); err == nil {
		skillDir = abs
	}
	log.Printf("[config] skill 目录: %s", skillDir)
	srv := server.New(ctx, mgr, skillDir, *dataDir, config.BaseDir())
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		// 审计修复 L-5：补上读/空闲超时，慢速请求（slowloris）不能长期占用连接。
		// WriteTimeout 保持 0：SSE 流（日志 / 活动 / 更新进度）是长连接响应，写超时
		// 会按固定时限掐断它们。
		ReadTimeout:    60 * time.Second,
		IdleTimeout:    120 * time.Second,
		MaxHeaderBytes: 1 << 20,
	}

	// 审计修复 M-1：管理面默认监听通配地址且无 TLS 时，口令、JWT、审批操作与抓到
	// 的目标流量全在明文链路里。这里不再静默起服——要么用 -tls-cert/-tls-key 直接
	// 提供 HTTPS，要么明确提示运维前置 TLS 反代 / 改绑回环。
	logSecurityPosture()
	useTLS := *tlsCert != "" && *tlsKey != ""
	if (*tlsCert == "") != (*tlsKey == "") {
		log.Fatalf("TLS 需要同时提供 -tls-cert 与 -tls-key")
	}
	if !useTLS && !isLoopbackListen(*addr) {
		log.Printf("[security] 警告：监听 %s 且未启用 TLS，管理口令/会话/抓包内容将以明文传输。"+
			"请使用 -tls-cert/-tls-key 直接启用 HTTPS，或前置 TLS 反代并把 -addr 改为 127.0.0.1:8787", *addr)
	}

	go func() {
		if useTLS {
			log.Printf("ARTEX %s backend listening on %s (https, data=%s, workers=%d)", version, *addr, *dataDir, mgr.Workers())
			if err := httpSrv.ListenAndServeTLS(*tlsCert, *tlsKey); err != nil && err != http.ErrServerClosed {
				log.Fatalf("serve: %v", err)
			}
			return
		}
		log.Printf("ARTEX %s backend listening on %s (data=%s, workers=%d)", version, *addr, *dataDir, mgr.Workers())
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("serve: %v", err)
		}
	}()

	// Two ways out: a signal (normal stop → exit 0, the start script stops looping)
	// or a staged update / rollback (→ exit 75, the script relaunches us and the
	// bootstrap above installs the new build).
	code := 0
	select {
	case <-ctx.Done():
	case <-server.RestartRequested():
		code = selfupdate.ExitRestart
		shutdown(agent.AbortShutdown)
	}

	log.Println("shutting down...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	return code
}

// shutdownContext deliberately does not derive from signalCtx. If it did, the
// parent's plain context.Canceled could win the race before AbortShutdown was
// attached to the child, losing the diagnostic cause in every running Agent.
func shutdownContext(signalCtx context.Context) (context.Context, context.CancelCauseFunc) {
	ctx, shutdown := context.WithCancelCause(context.Background())
	go func() {
		select {
		case <-signalCtx.Done():
			shutdown(agent.AbortShutdown)
		case <-ctx.Done():
		}
	}()
	return ctx, shutdown
}

// isLoopbackListen reports whether addr only accepts connections from the local
// machine (127.0.0.1, ::1, localhost). An empty host — ":8787" — listens on every
// interface and is therefore not loopback.
func isLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// logSecurityPosture prints the effective hardening switches once at startup.
//
// 审计修复留下的几个默认值是 fail-closed 的（模型审批失败即拒绝、后台禁止被
// iframe 嵌入、抓包流量脱敏）。自动化渗透测试 / 联调场景可能需要放宽，但放宽必须
// 是显式且可见的 —— 这里把「当前到底按哪套策略在跑」打出来，省得事后从行为反推。
func logSecurityPosture() {
	val := func(key, def string) string {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" {
			return v
		}
		return def
	}
	log.Printf("[security] 审批失败策略=%s 流量脱敏=%s 允许iframe=%s JSON体上限=%s",
		val("ARTEX_INTERCEPT_FAIL_MODE", "strict(高危命中即拒绝)"),
		val("ARTEX_TRAFFIC_REDACT", "off(完整保留原始报文与凭据)"),
		val("ARTEX_ALLOW_IFRAME", "off"),
		val("ARTEX_MAX_JSON_BODY", "8MiB(默认)"),
	)
	log.Printf("[security] 可信代理=%s 额外跨域来源=%s",
		val("ARTEX_TRUSTED_PROXIES", "127.0.0.1/32,::1/128"),
		val("ARTEX_ALLOWED_ORIGINS", "(仅同源+本地回环)"),
	)
	// V-01/V-02/V-03 加固后的三个运营开关，一屏可见。
	log.Printf("[security] 出网防护=%s 自定义工具宿主执行=%s 靶场构建网络=%s",
		val("ARTEX_OUTBOUND_UNRESTRICTED", "on(拦云元数据；自定义工具另拦回环)"),
		val("ARTEX_CUSTOM_TOOL_HOST_EXEC", "off(script 工具默认 docker 沙箱)"),
		val("ARTEX_RANGE_BUILD_NETWORK", "docker默认(RUN 可出网)"),
	)
}
