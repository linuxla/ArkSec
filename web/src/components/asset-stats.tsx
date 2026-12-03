"use client";

import * as React from "react";

import { Card } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { FindingAssetTree, NewAssetType } from "@/lib/types";
import { cn } from "@/lib/utils";

// =====================================================================
// 资产视图的共用展示件
//
// 设计稿（设计稿/arksec-ui-mockup.html · #view-assets / #view-companydetail）
// 把资产页拆成「统计卡 → 分布面板 → 表格」三段。这里把三段里可复用的视觉件
// 收敛到一处，资产页与企业资产弹窗共用，避免两边各写一套数字样式。
//
// 所有数字都来自现有接口（counts / companies / finding asset-tree），
// 没有的指标不做占位——宁可少一张卡，也不编造趋势或来源。
// =====================================================================

export type StatTone = "default" | "accent" | "critical" | "warning" | "success";

const TONE_VALUE: Record<StatTone, string> = {
  default: "",
  accent: "text-primary",
  critical: "text-destructive",
  warning: "text-amber-600 dark:text-amber-500",
  success: "text-emerald-600 dark:text-emerald-500",
};

const TONE_BAR: Record<StatTone, string> = {
  default: "bg-foreground/25",
  accent: "bg-primary",
  critical: "bg-destructive",
  warning: "bg-amber-500",
  success: "bg-emerald-500",
};

// StatTile 对应设计稿里的 .stat：小标题 / 大数字 / 一行脚注。
export function StatTile({
  icon: Icon,
  label,
  value,
  hint,
  tone = "default",
}: {
  icon?: React.ElementType;
  label: string;
  value: React.ReactNode;
  hint?: React.ReactNode;
  tone?: StatTone;
}) {
  return (
    <Card className="gap-1 px-3.5 py-2.5" size="sm">
      <div className="flex items-center gap-1.5 text-[10px] text-muted-foreground">
        {Icon ? <Icon className="size-3" /> : null}
        {label}
      </div>
      <div className={cn("font-mono text-2xl leading-tight font-semibold tabular-nums", TONE_VALUE[tone])}>{value}</div>
      <div className="truncate text-[10px] text-muted-foreground">{hint ?? "\u00a0"}</div>
    </Card>
  );
}

export interface DistributionRow {
  key: string;
  label: string;
  value: number;
  tone?: StatTone;
  /** false = 只展示不可点（例如没有对应后端筛选条件的「未归属」）。 */
  selectable?: boolean;
}

// DistributionCard 对应设计稿里的「资产类型分布」：标签 + 细横条 + 数字。
// 条宽按本卡片内的最大值归一，避免小类目被大数字压成一条线。
export function DistributionCard({
  title,
  hint,
  rows,
  onSelect,
  activeKey,
  emptyText = "暂无数据",
}: {
  title: string;
  hint?: React.ReactNode;
  rows: DistributionRow[];
  onSelect?: (key: string) => void;
  activeKey?: string | null;
  emptyText?: string;
}) {
  const max = rows.reduce((m, r) => Math.max(m, r.value), 0);
  return (
    <Card className="gap-0 p-0">
      <div className="flex items-center gap-2 border-b px-3.5 py-2">
        <b className="text-xs font-medium">{title}</b>
        {hint ? <span className="truncate text-[10px] text-muted-foreground">{hint}</span> : null}
      </div>
      <div className="flex flex-col gap-1.5 px-3.5 py-2.5">
        {rows.length === 0 || max === 0 ? (
          <p className="py-3 text-[11px] text-muted-foreground">{emptyText}</p>
        ) : (
          rows.map((r) => {
            const pct = max > 0 ? Math.max(2, Math.round((r.value / max) * 100)) : 0;
            const active = activeKey === r.key;
            const clickable = Boolean(onSelect) && r.value > 0 && r.selectable !== false;
            return (
              <button
                key={r.key}
                type="button"
                disabled={!clickable}
                onClick={() => onSelect?.(r.key)}
                className={cn(
                  "grid grid-cols-[84px_minmax(0,1fr)_40px] items-center gap-2 rounded text-left",
                  clickable && "hover:bg-muted/60",
                  active && "bg-muted",
                  !clickable && "cursor-default",
                )}
              >
                <span className={cn("truncate text-[11px]", active ? "text-foreground" : "text-muted-foreground")}>
                  {r.label}
                </span>
                <span className="h-2 overflow-hidden rounded-[3px] bg-muted">
                  <span
                    className={cn("block h-full rounded-[3px]", TONE_BAR[r.tone ?? "accent"])}
                    style={{ width: `${pct}%` }}
                  />
                </span>
                <span className="text-right font-mono text-[11px] tabular-nums text-foreground/80">
                  {r.value.toLocaleString()}
                </span>
              </button>
            );
          })
        )}
      </div>
    </Card>
  );
}

const SEV_PARTS = [
  { key: "critical", label: "严重", cls: "bg-destructive/15 text-destructive" },
  { key: "high", label: "高", cls: "bg-orange-500/15 text-orange-600 dark:text-orange-400" },
  { key: "medium", label: "中", cls: "bg-amber-500/15 text-amber-600 dark:text-amber-400" },
  { key: "low", label: "低", cls: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400" },
] as const;

// SeverityBar 对应设计稿的 .sev-bar：把严重度分布压成一条窄色带。
export function SeverityBar({
  counts,
  emptyText = "—",
}: {
  counts: { critical: number; high: number; medium: number; low: number };
  emptyText?: string;
}) {
  const total = counts.critical + counts.high + counts.medium + counts.low;
  if (total === 0) return <span className="text-xs text-muted-foreground">{emptyText}</span>;
  return (
    <span className="inline-flex overflow-hidden rounded font-mono text-[10px] font-semibold">
      {SEV_PARTS.map((p) =>
        counts[p.key] > 0 ? (
          <span key={p.key} className={cn("px-1.5 py-0.5", p.cls)} title={`${p.label} ${counts[p.key]}`}>
            {counts[p.key]}
          </span>
        ) : null,
      )}
    </span>
  );
}

// relTime 复刻设计稿的「12 分钟前」写法，直接用 last_seen，不做时区换算。
export function relTime(iso?: string): string {
  if (!iso) return "—";
  const t = Date.parse(iso);
  if (!Number.isFinite(t)) return "—";
  const diff = Date.now() - t;
  if (diff < 0) return "刚刚";
  const s = Math.floor(diff / 1000);
  if (s < 60) return `${s} 秒前`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} 分钟前`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h} 小时前`;
  const d = Math.floor(h / 24);
  if (d < 30) return `${d} 天前`;
  return new Date(t).toLocaleDateString("zh-CN");
}

// ── 关联发现索引 ─────────────────────────────────────────────────────
// 资产表里没有「关联发现」这一列，发现与资产的归属关系在 findings 侧。
// 后端 /exploration/findings/asset-tree 一次返回整棵树的聚合计数（含 self），
// 正好可以还原「每个资产上有几条发现、严重度怎么分布」，无需新增接口。

export interface AssetFindingStat {
  critical: number;
  high: number;
  medium: number;
  low: number;
  total: number;
  last?: string;
}

export interface RiskyAsset {
  asset_id: number;
  label: string;
  kind: string;
  stat: AssetFindingStat;
}

export interface FindingIndexState {
  index: Map<number, AssetFindingStat>;
  totals: AssetFindingStat;
  riskAssets: number;
  /** 按严重度加权排序的高风险资产，供「Top 风险资产」面板直接渲染。 */
  risky: RiskyAsset[];
  loading: boolean;
  error: string;
}

const EMPTY_STAT: AssetFindingStat = { critical: 0, high: 0, medium: 0, low: 0, total: 0 };

export const EMPTY_FINDING_INDEX: FindingIndexState = {
  index: new Map(),
  totals: EMPTY_STAT,
  riskAssets: 0,
  risky: [],
  loading: false,
  error: "",
};

// 加权只用于排序，不影响任何展示出来的数字。
function severityWeight(s: AssetFindingStat): number {
  return s.critical * 8 + s.high * 4 + s.medium * 2 + s.low;
}

function buildFindingIndex(
  tree: FindingAssetTree,
): Pick<FindingIndexState, "index" | "totals" | "riskAssets" | "risky"> {
  const index = new Map<number, AssetFindingStat>();
  const totals = { ...EMPTY_STAT };
  const risky: RiskyAsset[] = [];
  let riskAssets = 0;
  for (const n of tree.nodes) {
    if (!n.asset_id) continue; // 企业节点与合成根域名节点不落到具体资产上
    const stat: AssetFindingStat = {
      critical: n.critical,
      high: n.high,
      medium: n.medium,
      low: n.low,
      total: n.self, // self=直接挂在该资产上的发现；子孙发现由各自资产行计入
      last: n.last_found_at,
    };
    if (stat.total > 0) {
      riskAssets++;
      totals.critical += stat.critical;
      totals.high += stat.high;
      totals.medium += stat.medium;
      totals.low += stat.low;
      totals.total += stat.total;
      risky.push({ asset_id: n.asset_id, label: n.label, kind: n.kind, stat });
    }
    index.set(n.asset_id, stat);
  }
  risky.sort((a, b) => severityWeight(b.stat) - severityWeight(a.stat) || a.label.localeCompare(b.label));
  return { index, totals, riskAssets, risky };
}

// 树是导航结构，一次取全量；同一页面里多处使用只发一次请求。
let treePromise: Promise<FindingAssetTree> | null = null;

export function useAssetFindingIndex(): FindingIndexState {
  const [state, setState] = React.useState<FindingIndexState>(EMPTY_FINDING_INDEX);

  React.useEffect(() => {
    let alive = true;
    setState((prev) => ({ ...prev, loading: true }));
    if (!treePromise) {
      treePromise = api.findingAssetTree({}).catch((e) => {
        treePromise = null; // 失败不缓存，下次进入页面重试
        throw e;
      });
    }
    treePromise
      .then((tree) => {
        if (!alive) return;
        setState({ ...buildFindingIndex(tree), loading: false, error: "" });
      })
      .catch((e) => {
        if (!alive) return;
        // 发现数据取不到不影响资产视图本身，静默降级为「—」。
        setState({ ...EMPTY_FINDING_INDEX, error: String((e as Error)?.message ?? e) });
      });
    return () => {
      alive = false;
    };
  }, []);

  return state;
}

// ── 技术指纹聚合 ─────────────────────────────────────────────────────
// 企业资产弹窗的「架构与指纹」页签按技术名聚合出现次数（设计稿的 chip 行）。
export function aggregateTechnologies(assets: { technologies?: string[] }[]): { name: string; count: number }[] {
  const m = new Map<string, number>();
  for (const a of assets) {
    for (const raw of a.technologies ?? []) {
      const name = String(raw).trim();
      if (!name) continue;
      m.set(name, (m.get(name) ?? 0) + 1);
    }
  }
  return [...m.entries()]
    .map(([name, count]) => ({ name, count }))
    .sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));
}

// 资产类型的中文名：分布卡与表格标签共用，避免三处各写一份。
export const ASSET_TYPE_LABEL: Record<NewAssetType, string> = {
  root_domain: "根域名",
  subdomain: "子域名",
  ip: "IP",
  service: "服务",
  app: "应用",
  endpoint: "接口",
};
