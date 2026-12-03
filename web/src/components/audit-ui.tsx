"use client";

// 代码审计域共用展示件：严重度/状态/复核徽章、漏洞统计 chips、小统计卡。
// 颜色沿用设计稿语义：严重=红、高危=橙、中危=黄、低危=灰蓝；
// 状态流转徽章与项目既有 status-badge 色系一致。

import type * as React from "react";

import { cn } from "@/lib/utils";

export function fmtDuration(ms: number): string {
  if (!ms || ms <= 0) return "—";
  const s = Math.round(ms / 1000);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  return `${m}m ${String(s % 60).padStart(2, "0")}s`;
}

export function fmtTime(t?: string | null): string {
  if (!t) return "—";
  const d = new Date(t);
  if (Number.isNaN(d.getTime())) return t;
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

export function relTime(t?: string | null): string {
  if (!t) return "—";
  const d = new Date(t).getTime();
  if (Number.isNaN(d)) return t;
  const diff = Date.now() - d;
  if (diff < 60_000) return "刚刚";
  if (diff < 3_600_000) return `${Math.floor(diff / 60_000)} 分钟前`;
  if (diff < 86_400_000) return `${Math.floor(diff / 3_600_000)} 小时前`;
  return `${Math.floor(diff / 86_400_000)} 天前`;
}

type Tone = "red" | "orange" | "amber" | "green" | "blue" | "slate" | "violet";

const toneCls: Record<Tone, string> = {
  red: "bg-red-500/15 text-red-600 dark:text-red-400 border-red-500/30",
  orange: "bg-orange-500/15 text-orange-600 dark:text-orange-400 border-orange-500/30",
  amber: "bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30",
  green: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30",
  blue: "bg-blue-500/15 text-blue-600 dark:text-blue-400 border-blue-500/30",
  slate: "bg-slate-500/15 text-slate-600 dark:text-slate-400 border-slate-500/30",
  violet: "bg-violet-500/15 text-violet-600 dark:text-violet-400 border-violet-500/30",
};

const dotCls: Record<Tone, string> = {
  red: "bg-red-500",
  orange: "bg-orange-500",
  amber: "bg-amber-500",
  green: "bg-emerald-500",
  blue: "bg-blue-500",
  slate: "bg-slate-400",
  violet: "bg-violet-500",
};

function Pill({
  tone,
  children,
  dot,
  className,
}: {
  tone: Tone;
  children: React.ReactNode;
  dot?: boolean;
  className?: string;
}) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[11px] font-medium whitespace-nowrap",
        toneCls[tone],
        className,
      )}
    >
      {dot && <span className={cn("size-1.5 rounded-full", dotCls[tone])} />}
      {children}
    </span>
  );
}

export const SEVERITY_META: Record<string, { label: string; tone: Tone }> = {
  critical: { label: "严重", tone: "red" },
  high: { label: "高危", tone: "orange" },
  medium: { label: "中危", tone: "amber" },
  low: { label: "低危", tone: "slate" },
};

export const VULN_STATUS_META: Record<string, { label: string; tone: Tone }> = {
  pending: { label: "待处理", tone: "amber" },
  processing: { label: "处理中", tone: "blue" },
  fixed: { label: "已修复", tone: "green" },
  whitelisted: { label: "已加白", tone: "violet" },
  false_positive: { label: "误报", tone: "slate" },
};

export const VERIFY_META: Record<string, { label: string; tone: Tone }> = {
  // 六档终认（Phase A）+ 旧三态兼容。
  confirmed: { label: "已确认", tone: "green" },
  partial: { label: "部分确认", tone: "amber" },
  reachable: { label: "代码可达", tone: "blue" },
  false_positive: { label: "误报", tone: "red" },
  not_reproduced: { label: "未复现", tone: "amber" },
  verified: { label: "已验证", tone: "green" },
  unverified: { label: "未验证", tone: "slate" },
  not_reachable: { label: "目标不可达", tone: "amber" },
};

export const SCAN_STATUS_META: Record<string, { label: string; tone: Tone }> = {
  idle: { label: "待扫描", tone: "slate" },
  running: { label: "进行中", tone: "blue" },
  stopping: { label: "停止中", tone: "amber" },
  stopped: { label: "已停止", tone: "orange" },
  pausing: { label: "暂停中", tone: "amber" },
  paused: { label: "已暂停", tone: "blue" },
  done: { label: "已完成", tone: "green" },
  failed: { label: "失败", tone: "red" },
};

export const SCAN_MODE_META: Record<string, { label: string }> = {
  标准: { label: "标准" },
  快速: { label: "快速" },
  深度: { label: "深度" },
};

export function SeverityBadge({ severity, className }: { severity: string; className?: string }) {
  const m = SEVERITY_META[severity] ?? { label: severity, tone: "slate" as Tone };
  return (
    <Pill tone={m.tone} dot className={className}>
      {m.label}
    </Pill>
  );
}

export function VulnStatusBadge({ status, className }: { status: string; className?: string }) {
  const m = VULN_STATUS_META[status] ?? { label: status, tone: "slate" as Tone };
  return (
    <Pill tone={m.tone} dot className={className}>
      {m.label}
    </Pill>
  );
}

export function VerifyBadge({ verify, className }: { verify: string; className?: string }) {
  const m = VERIFY_META[verify] ?? { label: verify, tone: "slate" as Tone };
  return (
    <Pill tone={m.tone} dot className={className}>
      {m.label}
    </Pill>
  );
}

export function ScanStatusBadge({ status, className }: { status: string; className?: string }) {
  const m = SCAN_STATUS_META[status] ?? { label: status, tone: "slate" as Tone };
  return (
    <Pill tone={m.tone} dot className={className}>
      {m.label}
    </Pill>
  );
}

// 引擎 id → 展示名。真实引擎只有 LogicAgent（LLM 审计）；SCA 条目来自
// javadeps 组件索引（非独立引擎）。历史占位引擎标签已在库迁移中归一化，
// 前端不再保留其映射。
const ENGINE_LABELS: Record<string, string> = {
  LogicAgent: "LLM 审计",
  SCA: "组件索引",
};

export function engineLabel(name: string): string {
  return ENGINE_LABELS[name] ?? name;
}

export function EngineBadge({ name, className }: { name: string; className?: string }) {
  return (
    <span
      title={name !== engineLabel(name) ? name : undefined}
      className={cn(
        "inline-flex items-center rounded-md border bg-muted/60 px-1.5 py-0.5 font-mono text-[11px] text-foreground/80",
        className,
      )}
    >
      {engineLabel(name)}
    </span>
  );
}

// 漏洞统计 chips：严重 / 高危 / 中危 / 低危 四个彩色计数（仅非零显示）。
export function VulnCountChips({
  counts,
  size = "sm",
  className,
}: {
  counts: [number, number, number, number];
  size?: "sm" | "xs";
  className?: string;
}) {
  const tones: Tone[] = ["red", "orange", "amber", "blue"];
  const pad = size === "sm" ? "px-1.5 py-0.5 text-[11px]" : "px-1 py-px text-[10px]";
  return (
    <span className={cn("inline-flex items-center gap-1", className)}>
      {counts.map((n, i) =>
        n > 0 ? (
          <span
            key={i}
            className={cn("rounded border font-mono tabular-nums", pad, toneCls[tones[i]])}
            title={SEVERITY_META[["critical", "high", "medium", "low"][i]].label}
          >
            {n}
          </span>
        ) : null,
      )}
      {counts.every((n) => n === 0) && <span className="text-xs text-muted-foreground">—</span>}
    </span>
  );
}

// 详情页小统计卡（数字 + 标签 + 脚注），风格对齐项目既有 StatTile。
export function DetailStat({
  label,
  value,
  foot,
  tone,
}: {
  label: string;
  value: React.ReactNode;
  foot?: React.ReactNode;
  tone?: "green" | "red" | "orange" | "default";
}) {
  const valueCls =
    tone === "green"
      ? "text-emerald-600 dark:text-emerald-400"
      : tone === "red"
        ? "text-red-600 dark:text-red-400"
        : tone === "orange"
          ? "text-orange-600 dark:text-orange-400"
          : "text-foreground";
  return (
    <div className="min-w-0">
      <div className="text-xs text-muted-foreground">{label}</div>
      <div className={cn("mt-1 text-xl font-semibold tabular-nums", valueCls)}>{value}</div>
      {foot != null && <div className="mt-0.5 text-[11px] text-muted-foreground">{foot}</div>}
    </div>
  );
}
