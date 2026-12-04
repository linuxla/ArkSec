package server

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

const (
	jwtKeyFilename = "jwt.key"
	authPassKey    = "auth.password_hash"
	jwtTTL         = 7 * 24 * time.Hour
	keyChars       = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

	// 下限与 setup 页的前端校验一致——校验只放在前端等于没放，直接打 API 就能
	// 绕过。上限是 bcrypt 的硬限制：超过 72 字节 GenerateFromPassword 会返回
	// ErrPasswordTooLong，提前挡掉好过让用户收到一句含义不明的「密码加密失败」。
	minPasswordRunes = 8
	maxPasswordBytes = 72
)

// errDataSourceUnavailable 是密码相关读操作失败时统一的回复。这些 handler 绝不能
// 把"读不到"当成"没有设置"：authInit 曾因此在数据库报错时放行，让未认证请求覆盖
// 掉已有的管理员密码。
const errDataSourceUnavailable = "数据源暂时不可用，请稍后重试"

// validatePassword 返回空串表示通过，否则返回可直接展示给用户的中文原因。
func validatePassword(pw string) string {
	if utf8.RuneCountInString(pw) < minPasswordRunes {
		return fmt.Sprintf("密码长度至少 %d 位", minPasswordRunes)
	}
	if len(pw) > maxPasswordBytes {
		return fmt.Sprintf("密码长度不能超过 %d 字节", maxPasswordBytes)
	}
	return ""
}

// loadOrCreateJWTKey reads the 32-byte signing key from keyDir/jwt.key. keyDir is
// the project base dir (next to the executable), NOT the browsable workspace root
// (dataDir) — the signing key must never be listable/downloadable via the file
// manager. Legacy installs kept it at dataDir/jwt.key; if present there and not yet
// at the new location, it is migrated (key preserved, so sessions stay valid) and
// the old file removed so it disappears from the workspace. On first run a random
// key is generated and persisted.
func loadOrCreateJWTKey(keyDir, dataDir string) ([]byte, error) {
	path := filepath.Join(keyDir, jwtKeyFilename)
	// one-time migration out of the old in-workspace location.
	if legacy := filepath.Join(dataDir, jwtKeyFilename); legacy != path {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			if data, rerr := os.ReadFile(legacy); rerr == nil {
				if werr := os.WriteFile(path, data, 0o600); werr == nil {
					_ = os.Remove(legacy)
					log.Printf("[auth] JWT key 已从 %s 迁移到 %s（移出可浏览工作区）", legacy, path)
				}
			}
		}
	}
	if data, err := os.ReadFile(path); err == nil && len(strings.TrimSpace(string(data))) >= 32 {
		return []byte(strings.TrimSpace(string(data))), nil
	}
	key, err := generateJWTKey()
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, key, 0600); err != nil {
		return nil, fmt.Errorf("write jwt key: %w", err)
	}
	log.Printf("[auth] 新 JWT key 已写入 %s", path)
	return key, nil
}

// generateJWTKey returns 32 chars drawn from keyChars via crypto/rand (~190 bit).
func generateJWTKey() ([]byte, error) {
	buf := make([]byte, 32)
	for i := range buf {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(keyChars))))
		if err != nil {
			return nil, fmt.Errorf("generate jwt key: %w", err)
		}
		buf[i] = keyChars[n.Int64()]
	}
	return buf, nil
}

// jwtKeyNow returns the current signing key (safe against concurrent rotation).
func (s *Server) jwtKeyNow() []byte {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	return s.jwtKey
}

// rotateJWTKey generates a fresh signing key, persists it to keyDir/jwt.key and
// installs it. Every previously issued token becomes invalid immediately — called
// after a successful password change so a leaked token can't outlive the credential
// it was issued for.
func (s *Server) rotateJWTKey() (string, error) {
	// 先在取锁前读吊销代际（tokenGenNow 内部也拿 authMu，锁内再取会死锁）。
	gen := s.tokenGenNow()
	s.authMu.Lock()
	defer s.authMu.Unlock()
	key, err := generateJWTKey()
	if err != nil {
		return "", err
	}
	path := filepath.Join(s.keyDir, jwtKeyFilename)
	if err := os.WriteFile(path, key, 0600); err != nil {
		return "", fmt.Errorf("write jwt key: %w", err)
	}
	s.jwtKey = key
	log.Printf("[auth] 密码已修改，JWT key 已轮换（旧会话全部失效）")
	tok, err := signJWTWithGen(s.jwtKey, gen)
	if err != nil {
		return "", err
	}
	return tok, nil
}

// signJWT issues a 7-day HS256 token for user ARTEX with gen=0（测试与旧兼容路径）。
func signJWT(key []byte) (string, error) {
	return signJWTWithGen(key, 0)
}

// signJWTWithGen 签发带会话吊销代际的 7 天 HS256 token（审计加固 V-08）。
func signJWTWithGen(key []byte, gen int64) (string, error) {
	now := time.Now()
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sub": "ARTEX",
		"exp": now.Add(jwtTTL).Unix(),
		"iat": now.Unix(),
		"gen": gen,
	}).SignedString(key)
}

// verifyJWT returns true when tokenStr is a valid, non-expired HS256 token.
func verifyJWT(tokenStr string, key []byte) bool {
	t, err := jwt.Parse(tokenStr, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return key, nil
	})
	return err == nil && t.Valid
}

// verifyAdminJWT 在签名校验之上比对会话吊销代际（审计加固 V-08）：gen 缺失按 0
// 处理（旧格式 token 在未吊销时依然有效），代际不匹配即刻 401。
func (s *Server) verifyAdminJWT(tokenStr string) bool {
	key := s.jwtKeyNow()
	t, err := jwt.Parse(tokenStr, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return key, nil
	})
	if err != nil || !t.Valid {
		return false
	}
	mc, _ := t.Claims.(jwt.MapClaims)
	gen := int64(0)
	if v, ok := mc["gen"].(float64); ok {
		gen = int64(v)
	}
	return gen == s.tokenGenNow()
}

const authTokenGenKey = "auth.token_gen"

// tokenGenNow 返回当前会话吊销代际（懒加载自 settings 表）。读失败按 0 兜底：
// 吊销是尽力而为机制，不能因数据库抖动把管理员全部拒之门外。
func (s *Server) tokenGenNow() int64 {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	if s.tokenGenLoaded {
		return s.tokenGen
	}
	s.tokenGen = 0
	s.tokenGenLoaded = true
	if s.m != nil && s.m.pg != nil {
		if raw, _, err := s.m.pg.GetSetting(authTokenGenKey); err == nil {
			if n, perr := strconv.ParseInt(strings.TrimSpace(raw), 10, 64); perr == nil && n > 0 {
				s.tokenGen = n
			}
		}
	}
	return s.tokenGen
}

// bumpTokenGen 使所有已签发会话即刻失效（审计加固 V-08）。持久化失败仅记日志：
// 内存代际已生效，本设计是单实例，重启后回到持久值即可接受。
func (s *Server) bumpTokenGen() {
	gen := s.tokenGenNow() + 1
	s.authMu.Lock()
	s.tokenGen = gen
	s.tokenGenLoaded = true
	s.authMu.Unlock()
	if s.m != nil && s.m.pg != nil {
		if err := s.m.pg.SetSetting(authTokenGenKey, strconv.FormatInt(gen, 10)); err != nil {
			log.Printf("[auth] 会话吊销代际持久化失败（内存态已生效）: %v", err)
		}
	}
}

// signAdminJWT 用当前 key + 当前吊销代际签发管理员会话。
func (s *Server) signAdminJWT() (string, error) {
	return signJWTWithGen(s.jwtKeyNow(), s.tokenGenNow())
}

// extractToken reads the JWT from the Authorization: Bearer header or the
// artex_token cookie.
//
// 审计修复 H-2：不再接受 ?token= 查询参数。该分支原本给 SSE 用，但它是全局的——
// 任何 /api/* 都能用 URL 里的 7 天凭据认证，令牌会落进浏览器历史、反代 access log、
// Referer 和监控探针。SSE 已改用一次性 ticket（见 sseTicket*），这里直接删掉。
func extractToken(r *http.Request) string {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	if c, err := r.Cookie(authCookieName); err == nil && c.Value != "" {
		return c.Value
	}
	return ""
}

// ---------- 会话 Cookie（审计修复 H-2）----------
//
// 服务端下发 HttpOnly 会话 cookie，前端不再把 JWT 写进 localStorage。这样即使
// 出现 XSS，攻击者也读不到凭据；SameSite=Strict 同时挡掉跨站请求携带会话。
// Secure 只在确实走 TLS 时设置——自托管默认明文 HTTP，无条件 Secure 会让 cookie
// 根本发不出去，等于把所有人挡在门外。
const authCookieName = "artex_token"

// remoteHost 提取直连地址的 host 部分（clientIP 与 requestIsHTTPS 共用）。
func remoteHost(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	return strings.Trim(host, "[]")
}

// requestIsHTTPS reports whether the client connection (or the trusted reverse
// proxy in front of it) is HTTPS. Only then is the Secure flag meaningful.
// 审计加固 V-09：X-Forwarded-Proto 仅在与本机直连的地址属于「可信反代」时采信
// （与 clientIP 的 M-3 同口径）——直连客户端自报的 XFP 不再触发 Secure cookie
// / HSTS 下发。单管理员场景下影响有限，属防御深度修正。
func requestIsHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if !isTrustedProxy(remoteHost(r)) {
		return false
	}
	return strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

// setAuthCookie issues the session cookie after a successful login / password set.
func setAuthCookie(w http.ResponseWriter, r *http.Request, tok string) {
	http.SetCookie(w, &http.Cookie{
		Name:     authCookieName,
		Value:    tok,
		Path:     "/",
		MaxAge:   int(jwtTTL.Seconds()),
		HttpOnly: true,
		Secure:   requestIsHTTPS(r),
		SameSite: http.SameSiteStrictMode,
	})
}

// clearAuthCookie expires the session cookie (logout).
func clearAuthCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     authCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   requestIsHTTPS(r),
		SameSite: http.SameSiteStrictMode,
	})
}

// ---------- SSE ticket（CWE-598）----------
//
// EventSource 无法自定义请求头，此前前端把 7 天 JWT 拼进 SSE URL 的 ?token=。
// 改为短时效 ticket：认证后 POST /api/sse/ticket 换取，URL 里只出现分钟级
// 有效期的凭据。
//
// 审计修复 L-4：ticket 进一步收紧为「只对 SSE 流端点生效 + 绑定 UA/IP」，断线
// 重连会重新换票，不影响体验。
//
// TTL 取 10 分钟而不是 60 秒：同源部署下 EventSource 会自动携带 HttpOnly 会话
// cookie，ticket 只在「页面与 API 跨源」时才真正承担鉴权。TTL 太短会让长任务的
// 日志流在一次网络抖动后重连失败（浏览器对 4xx 不做自动重试），而它已经是 SSE
// 专用、绑定 UA/IP、可随时作废的凭据，10 分钟的暴露窗口可以接受。
const sseTicketTTL = 10 * time.Minute

type sseTicket struct {
	exp time.Time
	ua  string
	ip  string
}

var sseTickets = struct {
	sync.Mutex
	m map[string]sseTicket
}{m: map[string]sseTicket{}}

// handleSSETicket serves POST /api/sse/ticket (behind requireAuth).
func (s *Server) handleSSETicket(w http.ResponseWriter, r *http.Request) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		writeErr(w, 500, "生成 ticket 失败")
		return
	}
	tk := hex.EncodeToString(b)
	now := time.Now()
	sseTickets.Lock()
	for k, t := range sseTickets.m {
		if now.After(t.exp) {
			delete(sseTickets.m, k)
		}
	}
	sseTickets.m[tk] = sseTicket{exp: now.Add(sseTicketTTL), ua: truncateUA(r.UserAgent()), ip: clientIP(r)}
	sseTickets.Unlock()
	writeJSON(w, 200, map[string]any{"ticket": tk, "expires_in": int(sseTicketTTL.Seconds())})
}

// truncateUA bounds the fingerprint stored per ticket (User-Agent is attacker
// controlled and unbounded).
func truncateUA(ua string) string {
	if len(ua) > 256 {
		return ua[:256]
	}
	return ua
}

// sseStreamPath reports whether p is an SSE endpoint that may accept a ticket.
// 审计修复 L-4：ticket 不是通用凭据，只对流端点放行，避免"一张票调所有 API"。
func sseStreamPath(p string) bool {
	switch p {
	case "/api/logs/stream", "/api/update/stream", "/api/exploration/activity/stream":
		return true
	}
	// 侧问事件的 SSE：/api/side-questions/{requestID}/events
	return strings.HasPrefix(p, "/api/side-questions/") && strings.HasSuffix(p, "/events")
}

// sseTicketValid reports whether tk is a live ticket usable by this request.
func sseTicketValid(tk string, r *http.Request) bool {
	if tk == "" || !sseStreamPath(r.URL.Path) {
		return false
	}
	sseTickets.Lock()
	defer sseTickets.Unlock()
	t, ok := sseTickets.m[tk]
	if !ok {
		return false
	}
	if time.Now().After(t.exp) {
		delete(sseTickets.m, tk)
		return false
	}
	// 绑定 UA 与来源 IP，ticket 被转发到别处即失效。
	if t.ua != truncateUA(r.UserAgent()) || t.ip != clientIP(r) {
		return false
	}
	return true
}

// requireAuth wraps h with JWT validation.
//
// 审计修复 L-1：豁免路由改为精确白名单。原来用 strings.HasPrefix(p, "/api/auth/")，
// 以后任何新增在 /api/auth/ 下的接口都会自动免鉴权（fail-open），一次疏忽就是
// 认证绕过。change-password 不在此列——它自己校验 token。
func (s *Server) requireAuth(h http.Handler) http.Handler {
	exempt := map[string]bool{
		"/api/auth/login":  true,
		"/api/auth/init":   true,
		"/api/auth/status": true,
		"/api/auth/logout": true,
		"/api/health":      true,
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if exempt[r.URL.Path] {
			h.ServeHTTP(w, r)
			return
		}
		// SSE ticket channel: short-lived, purpose-bound credential instead of a
		// long-lived JWT in the query string (CWE-598 / 审计修复 L-4).
		if tk := r.URL.Query().Get("ticket"); tk != "" && sseTicketValid(tk, r) {
			h.ServeHTTP(w, r)
			return
		}
		tok := extractToken(r)
		if tok == "" {
			writeErr(w, 401, "未授权")
			return
		}
		if !s.verifyAdminJWT(tok) {
			writeErr(w, 401, "token 无效或已过期")
			return
		}
		h.ServeHTTP(w, r)
	})
}

// GET /api/auth/status — reports whether the admin password has been initialised.
// 读失败必须回 503 而不是 initialized:false：前端在 initialized:false 时会把用户
// 送到 /setup 去设置密码（login/page.tsx），把数据库故障包装成 200 等于把用户往
// 覆盖已有密码的路上推。
func (s *Server) authStatus(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	hash, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	writeJSON(w, 200, map[string]any{"initialized": hash != ""})
}

// POST /api/auth/init — sets the password for the first time; rejected if already set.
func (s *Server) authInit(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	existing, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if existing != "" {
		writeErr(w, 403, "密码已设置")
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil || req.Password == "" {
		writeErr(w, 400, "密码不能为空")
		return
	}
	if msg := validatePassword(req.Password); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "密码加密失败")
		return
	}
	// 用 INSERT ... ON CONFLICT DO NOTHING 而不是 upsert：上面那次 GetSetting 只是
	// 快速失败路径，真正"仅首次可设"的保证落在主键约束上。bcrypt 要跑几十毫秒，
	// 这期间别的请求完全可能先把密码设好，而读检查本身也可能因故障而失效。
	inserted, err := pg.InsertSettingIfAbsent(authPassKey, string(hash))
	if err != nil {
		writeInternalErr(w, "保存失败", err)
		return
	}
	if !inserted {
		writeErr(w, 403, "密码已设置")
		return
	}
	tok, err := s.signAdminJWT()
	if err != nil {
		writeErr(w, 500, "token 生成失败")
		return
	}
	setAuthCookie(w, r, tok)
	writeJSON(w, 200, map[string]any{"token": tok})
}

// POST /api/auth/logout — clears the HttpOnly session cookie. Exempt from auth
// (an already-expired session must still be able to clear its cookie); it only
// removes client-side state, so there is nothing to protect.
func (s *Server) authLogout(w http.ResponseWriter, r *http.Request) {
	clearAuthCookie(w, r)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// POST /api/auth/change-password — changes the admin password. Requires a valid
// token (this route is under /api/auth/* which requireAuth exempts, so the token
// is validated here) AND the current password.
func (s *Server) authChangePassword(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if !s.verifyAdminJWT(extractToken(r)) {
		writeErr(w, 401, "未授权")
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	if req.NewPassword == "" {
		writeErr(w, 400, "新密码不能为空")
		return
	}
	if msg := validatePassword(req.NewPassword); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, ok, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if !ok || hash == "" {
		writeErr(w, 403, "密码未初始化，请先设置密码")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.OldPassword)); err != nil {
		writeErr(w, 401, "当前密码错误")
		return
	}
	newHash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "密码加密失败")
		return
	}
	if err := pg.SetSetting(authPassKey, string(newHash)); err != nil {
		writeInternalErr(w, "保存失败", err)
		return
	}
	// 修复 M-1：密码修改成功后立即轮换 jwt.key，此前签发的所有 token（可能已通过
	// 日志/Referer/浏览器泄露且 7 天内无法吊销）即刻失效。轮换失败时密码变更仍生效
	// （记日志、沿用旧 key——退化到修复前行为），不影响本次响应。
	var tok string
	if newTok, err := s.rotateJWTKey(); err != nil {
		log.Printf("[auth] JWT key 轮换失败（旧 token 在过期前仍有效）: %v", err)
	} else {
		tok = newTok
	}
	if tok == "" {
		// 轮换失败时旧 token 仍有效，但 cookie 里存的那张必须换掉：重新签发一张
		// 用当前 key 的票，避免用户改完密码反而被登出。
		if newTok, err := s.signAdminJWT(); err == nil {
			tok = newTok
		}
	}
	if tok != "" {
		setAuthCookie(w, r, tok)
	}
	writeJSON(w, 200, map[string]any{"ok": true, "token": tok})
}

// POST /api/auth/login — validates username/password and returns a JWT.
// 修复 M-2：失败尝试按来源 IP 计数 + 全局兜底计数，达阈值后锁定 loginLockout
// 时长，阻断对唯一管理员账号的在线爆破（bcrypt 降速是缓解、限速才是防线）。
const (
	loginFailWindow    = 10 * time.Minute // 计数窗口
	loginFailMaxPerIP  = 5                // 单 IP 窗口内允许的失败次数
	loginFailMaxGlobal = 20               // 全局兜底（防 XFF 伪造换 IP 绕过单 IP 限）
	loginLockout       = 15 * time.Minute
	loginLimiterGlobal = "__global__"
)

type loginFailures struct {
	times       []time.Time
	lockedUntil time.Time
}

// loginLimiter tracks failed login attempts per source IP plus a global counter.
// 内存态，重启即清零——对自托管单管理员场景足够。
type loginLimiter struct {
	mu    sync.Mutex
	fails map[string]*loginFailures
}

func newLoginLimiter() *loginLimiter { return &loginLimiter{fails: map[string]*loginFailures{}} }

func (l *loginLimiter) blocked(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if f := l.fails[key]; f != nil && f.lockedUntil.After(now) {
		return true, time.Until(f.lockedUntil)
	}
	return false, 0
}

func (l *loginLimiter) recordFail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	f := l.fails[key]
	if f == nil {
		f = &loginFailures{}
		l.fails[key] = f
	}
	kept := f.times[:0]
	for _, t := range f.times {
		if now.Sub(t) < loginFailWindow {
			kept = append(kept, t)
		}
	}
	f.times = append(kept, now)
	limit := loginFailMaxPerIP
	if key == loginLimiterGlobal {
		limit = loginFailMaxGlobal
	}
	if len(f.times) >= limit {
		f.lockedUntil = now.Add(loginLockout)
		f.times = f.times[:0]
		log.Printf("[auth] 登录失败次数达到阈值，已锁定 %s %s", key, loginLockout)
	}
}

func (l *loginLimiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.fails, key)
}

// limiterNow lazily creates the limiter — tests construct Server directly without
// New(), so the field may be nil at first use.
func (s *Server) limiterNow() *loginLimiter {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	if s.loginLim == nil {
		s.loginLim = newLoginLimiter()
	}
	return s.loginLim
}

// clientIP resolves the best-effort source IP for rate limiting.
//
// 审计修复 M-3：只在与本机直连的地址属于「可信反代」时才采信 X-Forwarded-For。
// 原来无条件信任 XFF，攻击者不需要经过任何代理，直接发 `X-Forwarded-For: <管理员
// 出口 IP>` 连续失败 5 次就能把管理员锁 15 分钟，反复执行即可持续拒绝登录。
//
// 可信反代默认只有回环（同机 nginx / caddy 反代），多机部署可用
// ARTEX_TRUSTED_PROXIES="10.0.0.0/8,192.168.1.5/32" 追加。
func clientIP(r *http.Request) string {
	host := remoteHost(r)
	if !isTrustedProxy(host) {
		// 直连（或来自不可信来源）：XFF 一律忽略，用真实连接地址。
		return host
	}
	xff := r.Header.Get("X-Forwarded-For")
	if xff == "" {
		return host
	}
	// 从右往左找第一个非可信代理的地址：左侧是客户端可伪造的，右侧才是我们的
	// 基础设施追加的。整条链都不可信时退回连接地址。
	parts := strings.Split(xff, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		ip := strings.TrimSpace(parts[i])
		if ip == "" {
			continue
		}
		if net.ParseIP(ip) == nil {
			return host
		}
		if isTrustedProxy(ip) {
			continue
		}
		return ip
	}
	return host
}

var (
	trustedProxyOnce sync.Once
	trustedProxyNets []*net.IPNet
)

// isTrustedProxy reports whether ip belongs to the configured proxy allowlist.
func isTrustedProxy(ip string) bool {
	trustedProxyOnce.Do(func() {
		raw := os.Getenv("ARTEX_TRUSTED_PROXIES")
		if strings.TrimSpace(raw) == "" {
			raw = "127.0.0.1/32,::1/128"
		}
		for _, item := range strings.Split(raw, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			if !strings.Contains(item, "/") {
				if strings.Contains(item, ":") {
					item += "/128"
				} else {
					item += "/32"
				}
			}
			if _, n, err := net.ParseCIDR(item); err == nil {
				trustedProxyNets = append(trustedProxyNets, n)
			} else {
				log.Printf("[auth] 忽略无效的可信代理条目 %q: %v", item, err)
			}
		}
	})
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	for _, n := range trustedProxyNets {
		if n.Contains(parsed) {
			return true
		}
	}
	return false
}

func (s *Server) authLogin(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	lim := s.limiterNow()
	ip := clientIP(r)
	if blocked, wait := lim.blocked(ip); blocked {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", int(wait.Seconds())+1))
		writeErr(w, 429, fmt.Sprintf("尝试次数过多，请约 %s 后重试", wait.Truncate(time.Second)))
		return
	}
	if blocked, wait := lim.blocked(loginLimiterGlobal); blocked {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", int(wait.Seconds())+1))
		writeErr(w, 429, "尝试次数过多，请稍后重试")
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	if req.Username != "ARTEX" {
		lim.recordFail(ip)
		lim.recordFail(loginLimiterGlobal)
		writeErr(w, 401, "用户名或密码错误")
		return
	}
	hash, ok, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if !ok || hash == "" {
		writeErr(w, 403, "密码未初始化，请先设置密码")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)); err != nil {
		lim.recordFail(ip)
		lim.recordFail(loginLimiterGlobal)
		writeErr(w, 401, "用户名或密码错误")
		return
	}
	lim.reset(ip)
	tok, err := s.signAdminJWT()
	if err != nil {
		writeErr(w, 500, "token 生成失败")
		return
	}
	log.Printf("[auth] 管理员登录成功 ip=%s", ip)
	setAuthCookie(w, r, tok)
	writeJSON(w, 200, map[string]any{"token": tok})
}

// POST /api/auth/revoke-sessions — 吊销全部已签发会话（审计加固 V-08）。settings
// 表里的吊销代际 +1，所有旧 token（可能已通过日志/Referer/代理泄露且无法逐个
// 追回）即刻 401；为当前请求者重签新票，避免"踢完把自己也踢了"。
func (s *Server) authRevokeSessions(w http.ResponseWriter, r *http.Request) {
	if !s.verifyAdminJWT(extractToken(r)) {
		writeErr(w, 401, "未授权")
		return
	}
	s.bumpTokenGen()
	tok, err := s.signAdminJWT()
	if err != nil {
		writeErr(w, 500, "token 生成失败")
		return
	}
	setAuthCookie(w, r, tok)
	log.Printf("[auth] 管理员吊销了全部会话，吊销代际=%d", s.tokenGenNow())
	writeJSON(w, 200, map[string]any{"ok": true, "token": tok})
}
