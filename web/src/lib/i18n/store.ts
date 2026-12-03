"use client";

import { useMemo } from "react";

import { useStore } from "zustand";
import { createStore } from "zustand/vanilla";

import { DEFAULT_LOCALE, isLocale, LOCALE_STORAGE_KEY, type Locale } from "./config";
import { en } from "./locales/en";
import { ko } from "./locales/ko";
import type { DictKey } from "./locales/zh";
import { zh } from "./locales/zh";

const dictionaries: Record<Locale, Partial<Record<DictKey, string>>> = { zh, en, ko };

export type Translate = (key: DictKey, fallback?: string, vars?: Record<string, string | number>) => string;

interface I18nState {
  locale: Locale;
  setLocale: (locale: Locale) => void;
}

function readStoredLocale(): Locale {
  if (typeof window === "undefined") return DEFAULT_LOCALE;
  try {
    const raw = window.localStorage.getItem(LOCALE_STORAGE_KEY);
    return isLocale(raw) ? raw : DEFAULT_LOCALE;
  } catch {
    return DEFAULT_LOCALE;
  }
}

/**
 * 全局 i18n 单例 store（vanilla zustand，无需 Provider）。
 * locale 在浏览器端从 localStorage 同步初始化；SSR/静态导出阶段恒为 zh。
 */
export const i18nStore = createStore<I18nState>()((set) => ({
  locale: readStoredLocale(),
  setLocale: (locale) => {
    set({ locale });
    try {
      window.localStorage.setItem(LOCALE_STORAGE_KEY, locale);
    } catch {
      /* 隐私模式等场景下持久化失败不影响本次会话切换 */
    }
    if (typeof document !== "undefined") document.documentElement.lang = locale;
  },
}));

/** 纯函数版 t：给定语言查词典，缺 key 回退 zh，再回退中文缺省文案，最后回退 key。 */
export function createTranslate(locale: Locale): Translate {
  return (key, fallback, vars) => {
    let text = dictionaries[locale][key] ?? dictionaries.zh[key] ?? fallback ?? key;
    if (vars) {
      for (const [name, value] of Object.entries(vars)) {
        text = text.replaceAll(`{${name}}`, String(value));
      }
    }
    return text;
  };
}

/** 非 React 环境使用的当前语言 t（如工具函数、事件回调外的模块级逻辑）。 */
export const translate: Translate = (key, fallback, vars) =>
  createTranslate(i18nStore.getState().locale)(key, fallback, vars);

/** 组件内使用的 t：语言切换时自动触发重渲染。 */
export function useT(): Translate {
  const locale = useStore(i18nStore, (s) => s.locale);
  return useMemo(() => createTranslate(locale), [locale]);
}

/** 组件内读取当前语言（切换入口、<html lang> 同步等场景）。 */
export function useLocale(): Locale {
  return useStore(i18nStore, (s) => s.locale);
}

export type { DictKey };
