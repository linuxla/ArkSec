"use client";

import { Globe } from "lucide-react";

import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import type { Locale } from "@/lib/i18n";
import { i18nStore, LOCALE_LABELS, LOCALES, useLocale, useT } from "@/lib/i18n";
import { cn } from "@/lib/utils";

/**
 * 语言切换入口：中文 / English / 한국어。
 * 放在顶栏（主题切换旁）与登录页右上角；选择后立即生效并持久化到 localStorage。
 */
export function LocaleSwitcher({ className }: { readonly className?: string }) {
  const t = useT();
  const locale = useLocale();

  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button
          size="icon"
          variant="ghost"
          className={className}
          aria-label={`${t("locale.label", "语言")}: ${LOCALE_LABELS[locale]}`}
          title={`${t("locale.label", "语言")}: ${LOCALE_LABELS[locale]}`}
        >
          <Globe className="size-4" />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="min-w-36">
        <DropdownMenuLabel className="text-xs text-muted-foreground">{t("locale.label", "语言")}</DropdownMenuLabel>
        <DropdownMenuSeparator />
        {LOCALES.map((l: Locale) => (
          <DropdownMenuItem
            key={l}
            onClick={() => {
              if (l !== locale) i18nStore.getState().setLocale(l);
            }}
            className={cn(l === locale && "bg-accent text-accent-foreground")}
          >
            <span className="flex-1">{LOCALE_LABELS[l]}</span>
            {l === locale && <span className="text-primary text-xs">✓</span>}
          </DropdownMenuItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
