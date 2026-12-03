// 会话状态（审计修复 H-2）
//
// 凭据由服务端以 HttpOnly + SameSite=Strict cookie 下发，前端完全不接触 token：
// 之前这里把 7 天 JWT 写进 localStorage 并同步写一个 JS 可读的 cookie，任何 XSS
// 或第三方脚本都能直接读走，且服务端无法单点吊销。现在本地只保存一个不含任何
// 秘密的"已登录"标记，仅用于客户端路由守卫；真正的凭据永远读不到。
const SESSION_KEY = "artex_session";

// 旧版本遗留的键：清理时一并删掉，避免升级后残留可用凭据。
const LEGACY_TOKEN_KEY = "artex_token";

export interface CurrentUser {
  id: string;
  name: string;
  username: string;
  email: string;
  avatar: string;
  role: string;
}

export const auth = {
  // hasSession 只代表"本浏览器登录过"，不代表凭据仍有效；真正的判定在每次 API
  // 请求上由服务端做（401 → 统一跳登录页）。
  hasSession(): boolean {
    if (typeof window === "undefined") return false;
    return localStorage.getItem(SESSION_KEY) === "1";
  },

  // getToken 保留给历史调用点，但不再返回任何凭据：请求走同源 cookie 认证。
  // 注意：绝不能返回标记值——调用方会把它拼成 "Bearer <标记>"，而服务端优先
  // 读 Authorization，那样反而会顶掉有效的 cookie 并得到 401。
  getToken(): string | null {
    return null;
  },

  // setToken 的入参已不再使用；保留签名以便调用点无需改动，同时清掉旧版本可能
  // 残留在 localStorage / document.cookie 里的 token。
  setToken(_token?: string): void {
    if (typeof window === "undefined") return;
    localStorage.setItem(SESSION_KEY, "1");
    localStorage.removeItem(LEGACY_TOKEN_KEY);
    document.cookie = `${LEGACY_TOKEN_KEY}=; path=/; max-age=0; SameSite=Strict`;
  },

  clearToken(): void {
    if (typeof window === "undefined") return;
    localStorage.removeItem(SESSION_KEY);
    localStorage.removeItem(LEGACY_TOKEN_KEY);
    document.cookie = `${LEGACY_TOKEN_KEY}=; path=/; max-age=0; SameSite=Strict`;
  },

  // 用户展示信息来自服务端固定的管理员账号，不再从 JWT payload 解析。
  getCurrentUser(): CurrentUser | null {
    if (!this.hasSession()) return null;
    const username = "ARTEX";
    return { id: "1", name: username, username, email: "", avatar: "", role: "operator" };
  },
};
