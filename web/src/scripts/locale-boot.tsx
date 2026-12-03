/**
 * 语言引导脚本：水合前从 localStorage 读取语言并同步 <html lang>，
 * 与 ThemeBootScript 同机制，保证刷新后语言状态一致且无闪烁。
 * 文案渲染由 zustand store 在水合时接管，这里只负责 lang 属性。
 */
export function LocaleBootScript() {
  const code = `
    (function () {
      try {
        var v = window.localStorage.getItem("arksec.locale");
        if (v === "en" || v === "ko" || v === "zh") {
          document.documentElement.lang = v;
        }
      } catch (e) {}
    })();
  `;

  /* biome-ignore lint/security/noDangerouslySetInnerHtml: required for pre-hydration boot script */
  return <script dangerouslySetInnerHTML={{ __html: code }} />;
}
