// 域名工具：从完整域名推断根域名。
// 判据是"常见二级后缀取三段、其余取两段"，与后端 db.RootDomain 的口径保持一致
// （见 db 包 RootDomain）；前端只用它做展示与推导，落库仍由后端决定。

const SECOND_LEVEL = new Set([
  "com.cn",
  "net.cn",
  "org.cn",
  "gov.cn",
  "edu.cn",
  "ac.cn",
  "com.hk",
  "com.tw",
  "com.mo",
  "co.uk",
  "co.jp",
  "com.au",
  "com.sg",
  "com.br",
]);

/** 去掉协议、路径、端口后取根域名。空输入返回空字符串。 */
export function guessRootDomain(input: string): string {
  const clean = String(input ?? "")
    .trim()
    .toLowerCase()
    .replace(/^[a-z]+:\/\//, "")
    .split("/")[0]
    .split(":")[0]
    .replace(/\.$/, "");
  if (!clean) return "";
  const parts = clean.split(".").filter(Boolean);
  if (parts.length <= 2) return clean;
  const tail2 = parts.slice(-2).join(".");
  return SECOND_LEVEL.has(tail2) ? parts.slice(-3).join(".") : tail2;
}
