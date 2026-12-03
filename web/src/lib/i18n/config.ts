/**
 * 多语言基础配置：支持的语言、默认语言与本地存储键。
 *
 * 设计约定：
 * - zh（简体中文）是源语言/兜底语言：字典缺 key 或翻译缺失时一律回退 zh，
 *   因此界面在 zh 下永远完整，en/ko 可按页面渐进迁移。
 * - locale 持久化在 localStorage，刷新后由 LocaleBootScript 在水合前读取，
 *   同步设置 <html lang>，保证状态刷新后一致。
 */
export const LOCALES = ["zh", "en", "ko"] as const;

export type Locale = (typeof LOCALES)[number];

export const DEFAULT_LOCALE: Locale = "zh";

export const LOCALE_STORAGE_KEY = "arksec.locale";

/** 切换器里展示的语言自称（各语言固定显示自己的名字，不翻译）。 */
export const LOCALE_LABELS: Record<Locale, string> = {
  zh: "中文",
  en: "English",
  ko: "한국어",
};

export function isLocale(value: unknown): value is Locale {
  return typeof value === "string" && (LOCALES as readonly string[]).includes(value);
}
