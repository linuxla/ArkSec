"use client";

import * as React from "react";

import {
  AlertTriangleIcon,
  Building2Icon,
  ChevronDownIcon,
  ChevronRightIcon,
  FilterIcon,
  GlobeIcon,
  KeyRoundIcon,
  Link2Icon,
  Loader2Icon,
  MapIcon,
  NetworkIcon,
  RefreshCwIcon,
  ShieldAlertIcon,
  SmartphoneIcon,
  WaypointsIcon,
} from "lucide-react";

import { AssetFieldGrid } from "@/components/asset-field-list";
import { AssetGeoMap } from "@/components/asset-geo-map";
import { buildRelations, type RelationIndex, relationsOf, scopeCoverage } from "@/components/asset-relations";
import {
  type AssetFindingStat,
  aggregateTechnologies,
  type FindingIndexState,
  relTime,
  SeverityBar,
  StatTile,
  useAssetFindingIndex,
} from "@/components/asset-stats";
import { AssetTopology } from "@/components/asset-topology";
import { Avatar, AvatarFallback, AvatarImage } from "@/components/ui/avatar";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import type {
  Asset,
  Company,
  CompanyAssetSummary,
  CompanyGeoPoint,
  ExposureDimension,
  NewAssetType,
} from "@/lib/types";
import { cn } from "@/lib/utils";

// =====================================================================
// 企业资产汇总（点击企业名打开）
//
// 三个视图共用后端一次返回的 CompanyAssetSummary：
//   清单 —— 按资产类型分组的全字段明细
//   拓扑 —— 企业为根的关系图（AssetTopology）
//   地图 —— 省级分布气泡图（AssetGeoMap）
// 左侧固定「资产构成 + 暴露面维度」，两个视图都从这里下钻。
// =====================================================================

const TYPE_ORDER: NewAssetType[] = ["root_domain", "subdomain", "ip", "service", "app", "endpoint"];

const TYPE_META: Record<NewAssetType, { label: string; icon: React.ElementType }> = {
  root_domain: { label: "根域名", icon: GlobeIcon },
  subdomain: { label: "子域名", icon: WaypointsIcon },
  ip: { label: "IP", icon: NetworkIcon },
  service: { label: "服务", icon: GlobeIcon },
  app: { label: "应用", icon: SmartphoneIcon },
  endpoint: { label: "接口", icon: Link2Icon },
};

const LEVEL_STYLE: Record<string, { text: string; bg: string; border: string; label: string }> = {
  high: { text: "text-red-700", bg: "bg-red-500", border: "border-red-500/40", label: "高" },
  medium: { text: "text-amber-700", bg: "bg-amber-500", border: "border-amber-500/40", label: "中" },
  low: { text: "text-slate-600", bg: "bg-slate-400", border: "border-slate-400/40", label: "低" },
};

const PRECISION_TEXT: Record<string, string> = {
  geo: "按资产经纬度定位",
  icp: "按 ICP 备案省份聚合",
  ipdb: "按 IP 归属库定位到省",
  mixed: "经纬度优先，其余按备案省份 / IP 归属库",
  none: "暂无可用的定位信号",
};

// 定位依据的中文名与展示顺序：精确度从高到低，和 sign 的优先级一致。
const SOURCE_ORDER = ["geo", "icp", "ipdb"] as const;
const SOURCE_LABEL: Record<string, string> = {
  geo: "经纬度",
  icp: "ICP 备案",
  ipdb: "IP 归属库",
};

// sourceSummary 把各省的 sources 汇总成「经纬度 3 · ICP 备案 12 · IP 归属库 8」，
// 让用户一眼看出这张地图有多少结论是靠备案、多少是靠 IP 段推断的。
function sourceSummary(points: CompanyGeoPoint[]): string {
  const totals: Record<string, number> = {};
  for (const p of points) {
    for (const [key, n] of Object.entries(p.sources)) {
      totals[key] = (totals[key] ?? 0) + n;
    }
  }
  return SOURCE_ORDER.filter((key) => (totals[key] ?? 0) > 0)
    .map((key) => `${SOURCE_LABEL[key]} ${totals[key]}`)
    .join(" · ");
}

// recordCount 统计解析值条数（record_value 可能是数组，也可能是逗号分隔字符串）。
function recordCount(a: Asset): number {
  const v = a.record_value;
  if (Array.isArray(v)) return v.length;
  if (typeof v === "string" && v.trim()) return v.split(/[,，\s]+/).filter(Boolean).length;
  return 0;
}

function CompanyLogo({ name, logo, className }: { name: string; logo?: string; className?: string }) {
  const initial = name.trim().slice(0, 1).toUpperCase() || "?";
  return (
    <Avatar className={cn("size-9 rounded-lg", className)}>
      {logo ? <AvatarImage src={logo} alt={name} /> : null}
      <AvatarFallback className="rounded-lg bg-primary/10 text-sm font-medium text-primary">{initial}</AvatarFallback>
    </Avatar>
  );
}

export function CompanyAssetSummaryDialog({
  company,
  open,
  onOpenChange,
}: {
  company: Company | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const [summary, setSummary] = React.useState<CompanyAssetSummary | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");
  const [tab, setTab] = React.useState("list");
  const [expandedDim, setExpandedDim] = React.useState<string | null>(null);
  const [selectedProvince, setSelectedProvince] = React.useState<string | null>(null);
  const [highlight, setHighlight] = React.useState<number | null>(null);
  // 点左侧「资产构成」的某一行 → 只留该类资产的清单；再点一次取消。
  const [typeFilter, setTypeFilter] = React.useState<NewAssetType | null>(null);

  const load = React.useCallback(async (id: number) => {
    setLoading(true);
    setError("");
    try {
      const data = await api.companyAssetSummary(id);
      // 后端空 slice 可能序列化成 null，这里统一兜底成数组，渲染层不做裸遍历。
      setSummary({
        ...data,
        assets: data.assets ?? [],
        exposure: data.exposure ?? [],
        graph: data.graph ?? { nodes: [], edges: [] },
      });
    } catch (e) {
      setError(String((e as Error)?.message ?? e));
      setSummary(null);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    if (!open || !company) return;
    setTab("list");
    setExpandedDim(null);
    setSelectedProvince(null);
    setHighlight(null);
    setTypeFilter(null);
    void load(company.id);
  }, [open, company, load]);

  const byType = React.useMemo(() => {
    const m = new Map<NewAssetType, Asset[]>();
    for (const t of TYPE_ORDER) m.set(t, []);
    for (const a of summary?.assets ?? []) {
      const bucket = m.get(a.type);
      if (bucket) bucket.push(a);
    }
    return m;
  }, [summary]);

  const riskCount = React.useMemo(
    () => summary?.exposure.reduce((n, d) => (d.level === "high" ? n + d.count : n), 0) ?? 0,
    [summary],
  );

  // assetID → 命中的暴露面维度，用于在清单卡片上直接标出风险来源。
  const tagsByAsset = React.useMemo(() => {
    const m = new Map<number, ExposureDimension[]>();
    for (const d of summary?.exposure ?? []) {
      for (const it of d.items) {
        if (!it.asset_id) continue;
        const arr = m.get(it.asset_id) ?? [];
        arr.push(d);
        m.set(it.asset_id, arr);
      }
    }
    return m;
  }, [summary]);

  // 资产之间的派生关系（根域名下面挂了多少子域名 / IP / 服务 / 端口）。
  const relIdx = React.useMemo(() => buildRelations(summary?.assets ?? []), [summary]);

  // 资产完整度：三个"缺口"指标，全部由现有列直接统计，不引入外部情报。
  const completeness = React.useMemo(() => {
    const assets = summary?.assets ?? [];
    const domainLike = assets.filter((a) => a.type === "root_domain" || a.type === "subdomain" || a.type === "app");
    const noICP = domainLike.filter((a) => !((a.type === "app" ? a.app_icp : a.icp) ?? "").trim());
    const subs = assets.filter((a) => a.type === "subdomain");
    const noRecord = subs.filter((a) => recordCount(a) === 0);
    const ips = assets.filter((a) => a.type === "ip");
    const svcIPs = new Set(
      assets
        .filter((a) => a.type === "service")
        .map((a) => (a.ip ?? "").trim())
        .filter(Boolean),
    );
    const bareIP = ips.filter((a) => !svcIPs.has((a.ip ?? "").trim()));
    return [
      { key: "no_icp", label: "未备案域名/应用", count: noICP.length, total: domainLike.length, level: "medium" },
      { key: "no_record", label: "子域名无解析记录", count: noRecord.length, total: subs.length, level: "low" },
      { key: "bare_ip", label: "IP 无对应服务", count: bareIP.length, total: ips.length, level: "low" },
    ];
  }, [summary]);

  // 统计条：对应设计稿企业详情页的 .stats 六格。全部由同一批资产现算。
  const stats = React.useMemo(() => {
    const assets = summary?.assets ?? [];
    const rootDomains = assets.filter((a) => a.type === "root_domain");
    const subdomains = assets.filter((a) => a.type === "subdomain");
    const ips = assets.filter((a) => a.type === "ip");
    const services = assets.filter((a) => a.type === "service");
    const icpCount = new Set(rootDomains.map((a) => (a.icp ?? "").trim()).filter(Boolean)).size;
    const resolvedSubs = subdomains.filter((a) => recordCount(a) > 0).length;
    const cSegments = new Set(ips.map((a) => (a.c_segment ?? "").trim()).filter(Boolean)).size;
    const ports = new Set(services.map((a) => a.port).filter((p): p is number => Boolean(p)));
    const techs = new Set<string>();
    for (const s of services) for (const t of s.technologies ?? []) if (t.trim()) techs.add(t.trim());
    return {
      icpCount,
      resolvedSubs,
      subdomains: subdomains.length,
      cSegments,
      ports: ports.size,
      techs: techs.size,
    };
  }, [summary]);

  // 关联发现：与资产页共用同一份 asset-tree 聚合（模块级缓存，不会重复请求）。
  const findings = useAssetFindingIndex();

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        className="flex h-[92vh] max-h-[92vh] w-[96vw] max-w-[96vw] flex-col gap-0 overflow-hidden p-0 sm:max-w-[1500px]"
        showCloseButton
      >
        <DialogHeader className="flex shrink-0 flex-row items-center gap-3 space-y-0 border-b px-4 py-3">
          {company && <CompanyLogo name={company.name} logo={company.logo} />}
          <div className="min-w-0 flex-1">
            <DialogTitle className="truncate text-base">{company?.name ?? "企业资产汇总"}</DialogTitle>
            <DialogDescription className="mt-0.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px]">
              {summary ? (
                <>
                  <span>
                    资产 <span className="font-medium text-foreground tabular-nums">{summary.total}</span> 项
                  </span>
                  {TYPE_ORDER.filter((t) => (summary.counts[t] ?? 0) > 0).map((t) => (
                    <span key={t}>
                      {TYPE_META[t].label}{" "}
                      <span className="font-medium text-foreground tabular-nums">{summary.counts[t]}</span>
                    </span>
                  ))}
                  {riskCount > 0 && <span className="text-red-600">高危暴露 {riskCount}</span>}
                  {summary.truncated && (
                    <span className="text-amber-600">明细已截断，仅展示前 {summary.assets.length} 项</span>
                  )}
                </>
              ) : (
                <span>正在汇总该企业名下资产…</span>
              )}
            </DialogDescription>
          </div>
          <Button
            variant="ghost"
            size="icon"
            className="size-8 shrink-0"
            onClick={() => company && void load(company.id)}
            disabled={loading || !company}
            aria-label="刷新"
          >
            <RefreshCwIcon className={cn("size-4", loading && "animate-spin")} />
          </Button>
        </DialogHeader>

        {error && (
          <div className="flex shrink-0 items-center gap-2 border-b bg-destructive/5 px-4 py-2 text-xs text-destructive">
            <AlertTriangleIcon className="size-3.5" /> 加载失败：{error}
          </div>
        )}

        {loading && !summary ? (
          <div className="flex min-h-0 flex-1 items-center justify-center gap-2 text-sm text-muted-foreground">
            <Loader2Icon className="size-4 animate-spin" /> 加载中…
          </div>
        ) : (
          <>
            {/* 统计条：根域名 / 子域名 / IP / 开放端口 / 指纹 / 关联发现（设计稿企业详情 .stats） */}
            <div className="grid shrink-0 grid-cols-3 gap-2 border-b px-3 py-2 lg:grid-cols-6">
              <StatTile
                icon={GlobeIcon}
                label="根域名"
                value={summary?.counts.root_domain ?? 0}
                hint={`ICP 备案 ${stats.icpCount} 条`}
              />
              <StatTile
                icon={WaypointsIcon}
                label="子域名"
                value={summary?.counts.subdomain ?? 0}
                hint={`有解析记录 ${stats.resolvedSubs}`}
              />
              <StatTile
                icon={NetworkIcon}
                label="IP"
                value={summary?.counts.ip ?? 0}
                hint={`C 段 ${stats.cSegments} 个`}
              />
              <StatTile
                icon={GlobeIcon}
                label="服务"
                value={summary?.counts.service ?? 0}
                hint={`开放端口 ${stats.ports}`}
              />
              <StatTile
                icon={SmartphoneIcon}
                label="技术指纹"
                value={stats.techs}
                hint={`应用 ${summary?.counts.app ?? 0} · 接口 ${summary?.counts.endpoint ?? 0}`}
              />
              <StatTile
                icon={ShieldAlertIcon}
                label="关联发现"
                value={findings.totals.total}
                hint={
                  findings.totals.total > 0
                    ? `严重 ${findings.totals.critical} · 高危 ${findings.totals.high}`
                    : findings.loading
                      ? "统计中…"
                      : "暂无关联发现"
                }
                tone={findings.totals.critical > 0 ? "critical" : "default"}
              />
            </div>

            <div className="grid min-h-0 flex-1 grid-cols-1 lg:grid-cols-[300px_minmax(0,1fr)]">
              {/* 左栏：资产构成 + 完整度 + 暴露面 + 资产范围 */}
              <aside className="hidden min-h-0 flex-col border-r lg:flex">
                <ScrollArea className="min-h-0 flex-1">
                  <div className="space-y-4 p-3">
                    <section>
                      <h3 className="mb-2 flex items-center gap-1.5 text-[11px] font-medium text-muted-foreground">
                        <Building2Icon className="size-3.5" /> 资产构成
                        {typeFilter && (
                          <button
                            type="button"
                            onClick={() => setTypeFilter(null)}
                            className="ml-auto inline-flex items-center gap-0.5 text-[10px] text-primary hover:underline"
                          >
                            <FilterIcon className="size-2.5" /> 全部
                          </button>
                        )}
                      </h3>
                      <div className="space-y-1">
                        {TYPE_ORDER.map((t) => {
                          const n = summary?.counts[t] ?? 0;
                          const total = summary?.total || 1;
                          const Icon = TYPE_META[t].icon;
                          const active = typeFilter === t;
                          return (
                            <button
                              key={t}
                              type="button"
                              disabled={n === 0}
                              onClick={() => {
                                setTypeFilter(active ? null : t);
                                if (tab !== "list") setTab("list");
                              }}
                              className={cn(
                                "flex w-full items-center gap-2 rounded px-1 py-0.5 text-left text-[11px] transition-colors",
                                n === 0 ? "cursor-default opacity-60" : "hover:bg-muted",
                                active && "bg-primary/10 text-primary",
                              )}
                              title={n === 0 ? "该企业暂无此类资产" : `只看${TYPE_META[t].label}`}
                            >
                              <Icon className="size-3 shrink-0 text-muted-foreground" />
                              <span className="w-14 shrink-0">{TYPE_META[t].label}</span>
                              <span className="h-1.5 flex-1 overflow-hidden rounded-full bg-muted">
                                <span
                                  className={cn("block h-full rounded-full", active ? "bg-primary" : "bg-primary/60")}
                                  style={{ width: `${Math.round((n / total) * 100)}%` }}
                                />
                              </span>
                              <span className="w-8 shrink-0 text-right tabular-nums">{n}</span>
                            </button>
                          );
                        })}
                      </div>
                    </section>

                    {/* 资产完整度：三个缺口指标，只统计现有列，不引入外部情报。 */}
                    <section>
                      <h3 className="mb-2 flex items-center gap-1.5 text-[11px] font-medium text-muted-foreground">
                        <AlertTriangleIcon className="size-3.5" /> 资产完整度
                      </h3>
                      <div className="space-y-1.5">
                        {completeness.map((c) => {
                          const style = LEVEL_STYLE[c.level] ?? LEVEL_STYLE.low;
                          const pct = c.total > 0 ? Math.round((c.count / c.total) * 100) : 0;
                          return (
                            <div key={c.key} className="text-[11px]">
                              <div className="flex items-center gap-2">
                                <span className="flex-1 truncate text-muted-foreground">{c.label}</span>
                                <span className={cn("shrink-0 tabular-nums", c.count > 0 ? style.text : "")}>
                                  {c.count}
                                  <span className="text-muted-foreground">/{c.total}</span>
                                </span>
                              </div>
                              <span className="mt-1 block h-1 overflow-hidden rounded-full bg-muted">
                                <span
                                  className={cn("block h-full rounded-full", style.bg)}
                                  style={{ width: `${pct}%` }}
                                />
                              </span>
                            </div>
                          );
                        })}
                      </div>
                      <p className="mt-1.5 text-[10px] leading-relaxed text-muted-foreground">
                        缺口越大，说明这块资产还没摸清；不填不外联，只按 assets 现有列统计。
                      </p>
                    </section>

                    <section>
                      <h3 className="mb-2 flex items-center gap-1.5 text-[11px] font-medium text-muted-foreground">
                        <ShieldAlertIcon className="size-3.5" /> 暴露面（{summary?.exposure.length ?? 0} 类）
                      </h3>
                      {summary && summary.exposure.length === 0 ? (
                        <p className="rounded-md border bg-muted/20 px-2 py-2 text-[11px] text-muted-foreground">
                          当前字段没有命中任何暴露面规则。
                        </p>
                      ) : (
                        <div className="space-y-1.5">
                          {summary?.exposure.map((d) => {
                            const style = LEVEL_STYLE[d.level] ?? LEVEL_STYLE.low;
                            const openDim = expandedDim === d.key;
                            return (
                              <div key={d.key} className={cn("rounded-md border", style.border)}>
                                <button
                                  type="button"
                                  onClick={() => setExpandedDim(openDim ? null : d.key)}
                                  className="flex w-full items-center gap-1.5 px-2 py-1.5 text-left"
                                >
                                  <span className={cn("size-1.5 shrink-0 rounded-full", style.bg)} />
                                  <span className="min-w-0 flex-1 truncate text-[11px] font-medium">{d.title}</span>
                                  <span className={cn("shrink-0 text-[11px] tabular-nums", style.text)}>
                                    {d.count}
                                    {d.total > 0 && <span className="text-muted-foreground">/{d.total}</span>}
                                  </span>
                                  {openDim ? (
                                    <ChevronDownIcon className="size-3 shrink-0 text-muted-foreground" />
                                  ) : (
                                    <ChevronRightIcon className="size-3 shrink-0 text-muted-foreground" />
                                  )}
                                </button>
                                {openDim && (
                                  <div className="border-t px-2 py-1.5">
                                    <p className="mb-1.5 text-[10px] leading-relaxed text-muted-foreground">{d.hint}</p>
                                    <ul className="space-y-1">
                                      {d.items.map((it, i) => {
                                        // 点条目直接跳到清单里的这条资产（拓扑/地图之外的第三条下钻路径）。
                                        const jumpable = Boolean(it.asset_id);
                                        return (
                                          <li key={`${it.asset_id}-${i}`}>
                                            <button
                                              type="button"
                                              disabled={!jumpable}
                                              onClick={() => {
                                                if (!it.asset_id) return;
                                                setHighlight(it.asset_id);
                                                setTypeFilter(null);
                                                setTab("list");
                                              }}
                                              className={cn(
                                                "flex w-full items-start gap-1.5 rounded px-0.5 py-0.5 text-left",
                                                jumpable ? "hover:bg-muted" : "cursor-default",
                                              )}
                                              title={jumpable ? "在资产清单中定位" : undefined}
                                            >
                                              <span className="mt-0.5 shrink-0 text-[9px] text-muted-foreground">
                                                {it.type ? TYPE_META[it.type]?.label : ""}
                                              </span>
                                              <span className="min-w-0 flex-1 break-all font-mono text-[10px]">
                                                {it.label}
                                              </span>
                                              {it.detail && (
                                                <span className="shrink-0 text-[10px] text-muted-foreground">
                                                  {it.detail}
                                                </span>
                                              )}
                                            </button>
                                          </li>
                                        );
                                      })}
                                    </ul>
                                    {d.count > d.items.length && (
                                      <p className="mt-1 text-[10px] text-muted-foreground">
                                        仅列出前 {d.items.length} 项，共 {d.count} 项
                                      </p>
                                    )}
                                  </div>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      )}
                    </section>

                    {summary?.company.scope && summary.company.scope.length > 0 && (
                      <section>
                        <h3 className="mb-2 text-[11px] font-medium text-muted-foreground">
                          资产范围
                          <span className="ml-1 font-normal text-muted-foreground/80">
                            （{summary.company.scope.length} 条）
                          </span>
                        </h3>
                        <div className="space-y-1">
                          {summary.company.scope.map((s) => {
                            // 范围只是授权边界，这里额外算出"已经纳管到几条资产"，
                            // 让"我加了范围为什么列表还是空"一眼可见。
                            const n = scopeCoverage(s, summary.assets ?? []);
                            return (
                              <div key={s.id} className="flex items-center gap-1.5 text-[10px]">
                                <Badge
                                  variant="secondary"
                                  className="min-w-0 max-w-full truncate font-mono font-normal"
                                >
                                  {s.raw}
                                </Badge>
                                {n < 0 ? (
                                  <span className="shrink-0 text-muted-foreground">Agent 提示</span>
                                ) : n > 0 ? (
                                  <span className="shrink-0 text-emerald-600">已纳管 {n}</span>
                                ) : (
                                  <span className="shrink-0 text-amber-600">未纳管</span>
                                )}
                              </div>
                            );
                          })}
                        </div>
                        <p className="mt-1.5 text-[10px] leading-relaxed text-muted-foreground">
                          范围只决定「谁能归属给这家企业」，不会自动生成资产。
                        </p>
                      </section>
                    )}
                  </div>
                </ScrollArea>
              </aside>

              {/* 右栏：三视图 */}
              <Tabs value={tab} onValueChange={setTab} className="flex min-h-0 flex-col gap-0">
                <div className="shrink-0 border-b px-3 pt-2">
                  <div className="overflow-x-auto">
                    <TabsList>
                      <TabsTrigger value="list">
                        资产清单
                        <span className="ml-1 text-[10px] text-muted-foreground tabular-nums">
                          {summary?.assets.length ?? 0}
                        </span>
                      </TabsTrigger>
                      <TabsTrigger value="domains">域名与子域</TabsTrigger>
                      <TabsTrigger value="services">IP · 端口 · 服务</TabsTrigger>
                      <TabsTrigger value="stack">架构与指纹</TabsTrigger>
                      <TabsTrigger value="findings">
                        关联发现
                        <span className="ml-1 text-[10px] text-muted-foreground tabular-nums">
                          {findings.totals.total}
                        </span>
                      </TabsTrigger>
                      <TabsTrigger value="graph">
                        资产拓扑
                        <span className="ml-1 text-[10px] text-muted-foreground tabular-nums">
                          {summary?.graph.nodes.length ?? 0}
                        </span>
                      </TabsTrigger>
                      <TabsTrigger value="map">
                        地理分布
                        <span className="ml-1 text-[10px] text-muted-foreground tabular-nums">
                          {summary?.geo.points.length ?? 0}
                        </span>
                      </TabsTrigger>
                    </TabsList>
                  </div>
                </div>

                <TabsContent value="list" className="mt-0 min-h-0 flex-1">
                  <ScrollArea className="h-full">
                    <div className="space-y-4 p-3">
                      {typeFilter && (
                        <div className="flex items-center gap-1.5 rounded-md border border-primary/30 bg-primary/5 px-2 py-1 text-[11px]">
                          <FilterIcon className="size-3 text-primary" />
                          <span>只显示 {TYPE_META[typeFilter].label}</span>
                          <button
                            type="button"
                            onClick={() => setTypeFilter(null)}
                            className="ml-auto text-[10px] text-primary hover:underline"
                          >
                            取消筛选
                          </button>
                        </div>
                      )}
                      {TYPE_ORDER.filter((t) => !typeFilter || t === typeFilter).map((t) => {
                        const items = byType.get(t) ?? [];
                        if (items.length === 0) return null;
                        return (
                          <AssetGroup
                            key={t}
                            type={t}
                            items={items}
                            tagsByAsset={tagsByAsset}
                            relIdx={relIdx}
                            highlight={highlight}
                          />
                        );
                      })}
                      {summary && summary.assets.length === 0 && (
                        <p className="py-10 text-center text-sm text-muted-foreground">
                          该企业名下还没有资产。资产范围只决定「谁能归属给这家企业」，不会自动生成资产；到资产页用
                          「录入资产」把范围里的域名/IP 登记进来，或运行任务由 Agent 采集后自动归属。
                        </p>
                      )}
                    </div>
                  </ScrollArea>
                </TabsContent>

                <TabsContent value="domains" className="mt-0 min-h-0 flex-1">
                  <ScrollArea className="h-full">
                    <DomainView assets={summary?.assets ?? []} relIdx={relIdx} findings={findings} />
                  </ScrollArea>
                </TabsContent>

                <TabsContent value="services" className="mt-0 min-h-0 flex-1">
                  <ScrollArea className="h-full">
                    <ServiceView assets={summary?.assets ?? []} findings={findings} />
                  </ScrollArea>
                </TabsContent>

                <TabsContent value="stack" className="mt-0 min-h-0 flex-1">
                  <ScrollArea className="h-full">
                    <StackView assets={summary?.assets ?? []} />
                  </ScrollArea>
                </TabsContent>

                <TabsContent value="findings" className="mt-0 min-h-0 flex-1">
                  <ScrollArea className="h-full">
                    <FindingsView assets={summary?.assets ?? []} findings={findings} />
                  </ScrollArea>
                </TabsContent>

                <TabsContent value="graph" className="mt-0 min-h-0 flex-1 p-3">
                  {summary && summary.graph.nodes.length > 1 ? (
                    <AssetTopology
                      nodes={summary.graph.nodes}
                      edges={summary.graph.edges}
                      onSelectAsset={(id) => {
                        setHighlight(id);
                        setTab("list");
                      }}
                    />
                  ) : (
                    <p className="flex h-full items-center justify-center text-sm text-muted-foreground">
                      该企业暂无可构建拓扑的资产关系。
                    </p>
                  )}
                </TabsContent>

                <TabsContent value="map" className="mt-0 min-h-0 flex-1">
                  <div className="grid h-full min-h-0 grid-cols-1 lg:grid-cols-[minmax(0,1fr)_260px]">
                    <div className="min-h-0 p-2">
                      {summary && (
                        <AssetGeoMap
                          points={summary.geo.points}
                          selectedProvince={selectedProvince}
                          onSelectProvince={setSelectedProvince}
                        />
                      )}
                    </div>
                    <div className="hidden min-h-0 flex-col border-l lg:flex">
                      <div className="shrink-0 border-b px-3 py-2">
                        <div className="flex items-center gap-1.5 text-[11px] font-medium">
                          <MapIcon className="size-3.5" /> 省级分布
                        </div>
                        <p className="mt-1 text-[10px] leading-relaxed text-muted-foreground">
                          {PRECISION_TEXT[summary?.geo.precision ?? "none"]}：已定位 {summary?.geo.located ?? 0}，
                          未定位 {summary?.geo.unlocated ?? 0}
                        </p>
                        {summary && summary.geo.points.length > 0 && (
                          <p className="mt-0.5 text-[10px] leading-relaxed text-muted-foreground">
                            定位依据：{sourceSummary(summary.geo.points)}
                          </p>
                        )}
                      </div>
                      <ScrollArea className="min-h-0 flex-1">
                        <ul className="space-y-1 p-2">
                          {summary?.geo.points.map((p) => (
                            <li key={p.province}>
                              <button
                                type="button"
                                onClick={() => setSelectedProvince(selectedProvince === p.province ? null : p.province)}
                                className={cn(
                                  "flex w-full items-center gap-2 rounded px-1.5 py-1 text-[11px] hover:bg-muted",
                                  selectedProvince === p.province && "bg-muted",
                                )}
                              >
                                <span className="w-14 shrink-0 truncate text-left">{p.province}</span>
                                <span className="h-1.5 flex-1 overflow-hidden rounded-full bg-muted">
                                  <span
                                    className="block h-full rounded-full bg-primary/50"
                                    style={{
                                      width: `${Math.max(
                                        6,
                                        Math.round((p.count / Math.max(1, summary?.geo.points[0]?.count ?? 1)) * 100),
                                      )}%`,
                                    }}
                                  />
                                </span>
                                <span className="w-7 shrink-0 text-right tabular-nums">{p.count}</span>
                                {p.risk > 0 && (
                                  <span className="w-6 shrink-0 text-right text-[10px] text-red-600">{p.risk}</span>
                                )}
                              </button>
                            </li>
                          ))}
                          {summary && summary.geo.points.length === 0 && (
                            <li className="px-1.5 py-3 text-[11px] text-muted-foreground">
                              没有任何资产能确定省份。定位只用三种信号：ICP 备案省份、IP 归属库（离线 IPv4→省）、
                              assets.extra.geo 的经纬度；都不会为缺失位置的资产编造坐标。
                            </li>
                          )}
                        </ul>
                      </ScrollArea>
                    </div>
                  </div>
                </TabsContent>
              </Tabs>
            </div>
          </>
        )}
      </DialogContent>
    </Dialog>
  );
}

// AssetGroup 是清单视图里的一个资产类型分区：默认展开，可分页"显示更多"。
function AssetGroup({
  type,
  items,
  tagsByAsset,
  relIdx,
  highlight,
}: {
  type: NewAssetType;
  items: Asset[];
  tagsByAsset: Map<number, ExposureDimension[]>;
  relIdx: RelationIndex;
  highlight: number | null;
}) {
  const [open, setOpen] = React.useState(true);
  const [shown, setShown] = React.useState(30);
  const meta = TYPE_META[type];
  const Icon = meta.icon;
  const visible = items.slice(0, shown);

  React.useEffect(() => {
    if (highlight == null) return;
    const idx = items.findIndex((a) => a.id === highlight);
    if (idx >= 0 && idx >= shown) setShown(idx + 1);
  }, [highlight, items, shown]);

  return (
    <section>
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="mb-2 flex w-full items-center gap-1.5 text-xs font-medium"
      >
        {open ? (
          <ChevronDownIcon className="size-3.5 text-muted-foreground" />
        ) : (
          <ChevronRightIcon className="size-3.5 text-muted-foreground" />
        )}
        <Icon className="size-3.5 text-muted-foreground" />
        {meta.label}
        <span className="text-muted-foreground tabular-nums">{items.length}</span>
      </button>
      {open && (
        <div className="space-y-1.5">
          {visible.map((a) => {
            const hits = tagsByAsset.get(a.id) ?? [];
            return (
              <article
                key={a.id}
                id={`asset-${a.id}`}
                className={cn("rounded-lg border bg-card px-3 py-2", a.id === highlight && "ring-2 ring-primary/50")}
              >
                {hits.length > 0 && (
                  <div className="mb-1.5 flex flex-wrap gap-1">
                    {hits.map((d) => {
                      const style = LEVEL_STYLE[d.level] ?? LEVEL_STYLE.low;
                      return (
                        <span
                          key={d.key}
                          className={cn(
                            "inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] leading-none",
                            style.border,
                            style.text,
                          )}
                        >
                          <span className={cn("size-1 rounded-full", style.bg)} />
                          {d.title}
                        </span>
                      );
                    })}
                  </div>
                )}
                <AssetFieldGrid asset={a} />
                <RelationRows rows={relationsOf(a, relIdx)} />
              </article>
            );
          })}
          {items.length > shown && (
            <Button variant="ghost" size="sm" className="w-full text-xs" onClick={() => setShown((n) => n + 50)}>
              显示更多（还有 {items.length - shown} 项）
            </Button>
          )}
        </div>
      )}
    </section>
  );
}

// RelationRows 是资产卡片底部的"派生关系"行：子域名数 / 关联 IP / 服务 / 端口，
// 由同一批资产现算，assets 表里没有这些列。没有可推导内容时整行不渲染。
function RelationRows({ rows }: { rows: { label: string; value: string }[] }) {
  if (rows.length === 0) return null;
  return (
    <div className="mt-1.5 flex flex-wrap gap-x-3 gap-y-1 border-t pt-1.5">
      {rows.map((r) => (
        <span key={r.label} className="inline-flex items-baseline gap-1 text-[10px] text-muted-foreground">
          {r.label}
          <span className="font-mono text-[10px] text-foreground/80">{r.value}</span>
        </span>
      ))}
    </div>
  );
}

// =====================================================================
// 企业详情按「主体」分开的四个页签
//
// 设计稿的企业 360 页不是一张大清单，而是按审计时的关注点分组：
// 域名与子域 / IP·端口·服务 / 架构与指纹 / 关联发现。分组只是同一批资产的
// 不同切面，任何一列都直接来自 assets 表或发现库，不做推断。
// =====================================================================

// assetLabel 给表格第一列一个稳定的短标签。空串要视为缺失（后端省略字段时为空串），
// 所以这里逐个判空而不是用 ?? 兜底。
function firstNonEmpty(...values: (string | undefined)[]): string {
  for (const v of values) {
    if (v && v.trim()) return v.trim();
  }
  return "";
}

function assetLabel(a: Asset): string {
  const hostPort = a.ip ? `${a.ip}${a.port ? `:${a.port}` : ""}` : "";
  let label = "";
  switch (a.type) {
    case "root_domain":
    case "subdomain":
      label = firstNonEmpty(a.domain);
      break;
    case "ip":
      label = firstNonEmpty(a.ip);
      break;
    case "service":
      label = firstNonEmpty(a.url, hostPort, a.service_name);
      break;
    case "app":
      label = firstNonEmpty(a.app_name, a.bundle_id);
      break;
    case "endpoint":
      label = firstNonEmpty(a.url);
      break;
    default:
      label = "";
  }
  return label === "" ? `#${a.id}` : label;
}

function valuesOf(v: string[] | string | undefined): string[] {
  if (Array.isArray(v)) return v.map((x) => String(x).trim()).filter(Boolean);
  if (typeof v === "string" && v.trim()) return [v.trim()];
  return [];
}

function SectionCard({ title, hint, children }: { title: string; hint?: React.ReactNode; children: React.ReactNode }) {
  return (
    <Card className="gap-0 p-0">
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1 border-b px-3.5 py-2">
        <b className="text-xs font-medium">{title}</b>
        {hint ? <span className="text-[10px] text-muted-foreground">{hint}</span> : null}
      </div>
      {children}
    </Card>
  );
}

function EmptyHint({ children }: { children: React.ReactNode }) {
  return <p className="px-3.5 py-6 text-center text-[11px] text-muted-foreground">{children}</p>;
}

function Th({ children, className }: { children: React.ReactNode; className?: string }) {
  return <TableHead className={cn("h-8 text-[10px] whitespace-nowrap", className)}>{children}</TableHead>;
}

function Td({ children, className, title }: { children: React.ReactNode; className?: string; title?: string }) {
  return (
    <TableCell className={cn("py-1.5 text-xs", className)} title={title}>
      {children}
    </TableCell>
  );
}

function MutedTd({ children }: { children: React.ReactNode }) {
  return <Td className="text-muted-foreground">{children}</Td>;
}

// DomainView：ICP 备案 / 根域名 / 子域名三段，对应设计稿「工商与备案 + 域名与子域」。
function DomainView({
  assets,
  relIdx,
  findings,
}: {
  assets: Asset[];
  relIdx: RelationIndex;
  findings: FindingIndexState;
}) {
  const roots = assets.filter((a) => a.type === "root_domain");
  const subs = assets.filter((a) => a.type === "subdomain");
  const icpRows = roots
    .filter((a) => (a.icp ?? "").trim())
    .map((a) => ({ icp: a.icp as string, domain: a.domain ?? "", lastSeen: a.last_seen }))
    .sort((x, y) => x.icp.localeCompare(y.icp));

  return (
    <div className="space-y-3 p-3">
      <SectionCard title="ICP 备案" hint={`${icpRows.length} 条 · 与根域名自动关联`}>
        {icpRows.length === 0 ? (
          <EmptyHint>名下资产还没有登记 ICP 备案号。备案号可随根域名资产一起录入。</EmptyHint>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <Th>备案号</Th>
                <Th>域名</Th>
                <Th>最近探测</Th>
              </TableRow>
            </TableHeader>
            <TableBody>
              {icpRows.map((r, i) => (
                <TableRow key={`${r.icp}-${r.domain}-${i}`}>
                  <Td className="font-mono text-[11px]">{r.icp}</Td>
                  <Td className="font-mono text-[11px]">{r.domain || "—"}</Td>
                  <MutedTd>{relTime(r.lastSeen)}</MutedTd>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </SectionCard>

      <SectionCard title="根域名" hint={`${roots.length} 个 · 解析/子域/探测自动关联`}>
        {roots.length === 0 ? (
          <EmptyHint>还没有根域名资产。</EmptyHint>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <Th>根域名</Th>
                <Th>ICP 备案</Th>
                <Th>解析 IP</Th>
                <Th className="w-20 text-right">子域数</Th>
                <Th className="w-24">最近探测</Th>
              </TableRow>
            </TableHeader>
            <TableBody>
              {roots.map((a) => {
                const key = (a.domain ?? a.root_domain ?? "").toLowerCase();
                const ips = [...(relIdx.ipsByRoot.get(key) ?? new Set<string>())];
                const subCount = relIdx.subdomainsByRoot.get(key)?.length ?? 0;
                const recordIPList = valuesOf(a.record_value).filter((v) => /^\d{1,3}(\.\d{1,3}){3}$/.test(v));
                const shown = (ips.length > 0 ? ips : recordIPList).slice(0, 3);
                return (
                  <TableRow key={a.id}>
                    <Td className="font-mono text-[11px] font-medium">{a.domain || "—"}</Td>
                    <Td className="font-mono text-[11px]">
                      {a.icp ? a.icp : <span className="text-muted-foreground">—</span>}
                    </Td>
                    <Td className="font-mono text-[11px]">
                      {shown.length === 0 ? (
                        <span className="text-muted-foreground">—</span>
                      ) : (
                        <span title={shown.join(", ")}>
                          {shown.join(", ")}
                          {(ips.length || recordIPList.length) > shown.length ? " …" : ""}
                        </span>
                      )}
                    </Td>
                    <Td className="text-right font-mono tabular-nums">{subCount}</Td>
                    <MutedTd>{relTime(a.last_seen)}</MutedTd>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        )}
      </SectionCard>

      <SectionCard title="子域名" hint={`${subs.length} 个 · 按最近探测排序`}>
        {subs.length === 0 ? (
          <EmptyHint>还没有子域名资产。</EmptyHint>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <Th>子域名</Th>
                <Th>解析 IP</Th>
                <Th>CNAME</Th>
                <Th>根域名</Th>
                <Th>关联发现</Th>
                <Th className="w-24">最近探测</Th>
              </TableRow>
            </TableHeader>
            <TableBody>
              {subs.slice(0, 80).map((a) => {
                const values = valuesOf(a.record_value);
                const isCname = (a.record_type ?? "").toUpperCase().includes("CNAME");
                const ips = isCname ? [] : values.filter((v) => /^\d{1,3}(\.\d{1,3}){3}$/.test(v));
                return (
                  <TableRow key={a.id}>
                    <Td className="max-w-[18rem] truncate font-mono text-[11px]" title={a.domain}>
                      {a.domain || "—"}
                    </Td>
                    <Td className="max-w-[14rem] truncate font-mono text-[11px]">
                      {ips.length > 0 ? ips.join(", ") : <span className="text-muted-foreground">—</span>}
                    </Td>
                    <Td className="max-w-[16rem] truncate font-mono text-[11px]">
                      {isCname && values.length > 0 ? (
                        values.join(", ")
                      ) : (
                        <span className="text-muted-foreground">—</span>
                      )}
                    </Td>
                    <Td className="font-mono text-[11px]">{a.root_domain || "—"}</Td>
                    <Td>
                      <SeverityBar counts={findings.index.get(a.id) ?? { critical: 0, high: 0, medium: 0, low: 0 }} />
                    </Td>
                    <MutedTd>{relTime(a.last_seen)}</MutedTd>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        )}
        {subs.length > 80 && (
          <p className="border-t px-3.5 py-1.5 text-[10px] text-muted-foreground">
            仅列出前 80 个，共 {subs.length} 个；完整清单见「资产清单」页签。
          </p>
        )}
      </SectionCard>
    </div>
  );
}

// ServiceView：IP / 端口 / 协议 / 服务识别（设计稿「IP · 端口 · 服务」）。
function ServiceView({ assets, findings }: { assets: Asset[]; findings: FindingIndexState }) {
  const services = assets.filter((a) => a.type === "service");
  const ips = assets.filter((a) => a.type === "ip");
  const withService = new Set(services.map((s) => (s.ip ?? "").trim()).filter(Boolean));
  const bareIPs = ips.filter((a) => !withService.has((a.ip ?? "").trim()));

  return (
    <div className="space-y-3 p-3">
      <SectionCard title="端口与服务识别" hint={`${services.length} 条 · 端口测绘 + 服务指纹自动归并`}>
        {services.length === 0 ? (
          <EmptyHint>还没有服务资产。运行任务做端口/HTTP 探测后会自动入库。</EmptyHint>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <Th>IP</Th>
                <Th className="w-16 text-right">端口</Th>
                <Th className="w-20">协议</Th>
                <Th>服务识别</Th>
                <Th className="w-16">状态码</Th>
                <Th>关联发现</Th>
                <Th className="w-24">最近探测</Th>
              </TableRow>
            </TableHeader>
            <TableBody>
              {services.map((a) => (
                <TableRow key={a.id}>
                  <Td className="font-mono text-[11px]">{a.ip || "—"}</Td>
                  <Td className="text-right font-mono tabular-nums">{a.port ?? "—"}</Td>
                  <Td className="text-[11px]">{a.service_type || "—"}</Td>
                  <Td className="max-w-[20rem]">
                    <div className="flex items-center gap-1">
                      <span className="truncate text-xs" title={a.url || a.service_name}>
                        {a.service_name || a.page_title || a.url || "—"}
                      </span>
                      {(a.auth ?? []).length > 0 && <KeyRoundIcon className="size-3 shrink-0 text-muted-foreground" />}
                    </div>
                    {(a.technologies ?? []).length > 0 && (
                      <div className="truncate text-[10px] text-muted-foreground">
                        {(a.technologies ?? []).join(" · ")}
                      </div>
                    )}
                  </Td>
                  <Td className="font-mono text-[11px] tabular-nums">{a.status_code ?? "—"}</Td>
                  <Td>
                    <SeverityBar counts={findings.index.get(a.id) ?? { critical: 0, high: 0, medium: 0, low: 0 }} />
                  </Td>
                  <MutedTd>{relTime(a.last_seen)}</MutedTd>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </SectionCard>

      <SectionCard title="未识别服务的 IP" hint={`${bareIPs.length} 个 · 只有 IP 行，没有对应服务`}>
        {bareIPs.length === 0 ? (
          <EmptyHint>每个 IP 都已有服务记录。</EmptyHint>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <Th>IP</Th>
                <Th>C 段</Th>
                <Th>绑定域名</Th>
                <Th>开放端口</Th>
                <Th className="w-24">最近探测</Th>
              </TableRow>
            </TableHeader>
            <TableBody>
              {bareIPs.slice(0, 50).map((a) => (
                <TableRow key={a.id}>
                  <Td className="font-mono text-[11px]">{a.ip || "—"}</Td>
                  <Td className="font-mono text-[11px]">{a.c_segment || "—"}</Td>
                  <Td className="max-w-[16rem] truncate font-mono text-[11px]">
                    {(a.bound_domains ?? []).join(", ") || "—"}
                  </Td>
                  <Td className="max-w-[14rem] truncate font-mono text-[11px]">
                    {(a.open_ports ?? [])
                      .map((p) => (p.service ? `${p.port}/${p.service}` : String(p.port)))
                      .join(", ") || "—"}
                  </Td>
                  <MutedTd>{relTime(a.last_seen)}</MutedTd>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </SectionCard>
    </div>
  );
}

// StackView：技术指纹 chip 行 + 站点指纹表（设计稿「架构与 CMS」）。
function StackView({ assets }: { assets: Asset[] }) {
  const services = assets.filter((a) => a.type === "service");
  const techs = aggregateTechnologies(services);
  const fingerprinted = services.filter((a) => (a.technologies ?? []).length > 0 || a.favicon_mmh3 || a.page_title);

  return (
    <div className="space-y-3 p-3">
      <SectionCard title="技术组件" hint={`${techs.length} 种 · 从 HTTP 响应头 / 页面特征 / JS 资产自动提取`}>
        {techs.length === 0 ? (
          <EmptyHint>还没有识别到技术指纹。</EmptyHint>
        ) : (
          <div className="flex flex-wrap gap-1.5 px-3.5 py-2.5">
            {techs.map((t) => (
              <span
                key={t.name}
                className="inline-flex items-center gap-1.5 rounded-full bg-muted px-2.5 py-1 text-[11px]"
                title={`${t.name} · ${t.count} 个站点`}
              >
                {t.name}
                <span className="font-mono text-[10px] text-muted-foreground">· {t.count}</span>
              </span>
            ))}
          </div>
        )}
      </SectionCard>

      <SectionCard title="站点指纹" hint={`${fingerprinted.length} 个站点已识别 · 低置信度指纹待复核`}>
        {fingerprinted.length === 0 ? (
          <EmptyHint>还没有带指纹的站点。</EmptyHint>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <Th>站点</Th>
                <Th>指纹</Th>
                <Th className="w-16">状态码</Th>
                <Th className="w-24 text-right">页面大小</Th>
                <Th className="w-32">favicon</Th>
              </TableRow>
            </TableHeader>
            <TableBody>
              {fingerprinted.map((a) => (
                <TableRow key={a.id}>
                  <Td className="max-w-[18rem]">
                    <div className="truncate font-mono text-[11px]" title={a.domain || a.url}>
                      {a.domain || a.url || "—"}
                    </div>
                    {a.page_title ? (
                      <div className="truncate text-[10px] text-muted-foreground" title={a.page_title}>
                        {a.page_title}
                      </div>
                    ) : null}
                  </Td>
                  <Td>
                    <div className="flex flex-wrap gap-1">
                      {(a.technologies ?? []).length === 0 ? (
                        <span className="text-muted-foreground">—</span>
                      ) : (
                        (a.technologies ?? []).map((t) => (
                          <Badge key={t} variant="outline" className="text-[10px]">
                            {t}
                          </Badge>
                        ))
                      )}
                    </div>
                  </Td>
                  <Td className="font-mono text-[11px] tabular-nums">{a.status_code ?? "—"}</Td>
                  <Td className="text-right font-mono text-[11px] tabular-nums">
                    {a.content_length != null ? a.content_length.toLocaleString() : "—"}
                  </Td>
                  <Td className="max-w-[10rem] truncate font-mono text-[10px] text-muted-foreground">
                    {a.favicon_mmh3 || "—"}
                  </Td>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </SectionCard>
    </div>
  );
}

// FindingsView：按资产聚合的关联发现（数据来自全局发现库的资产树接口）。
function FindingsView({ assets, findings }: { assets: Asset[]; findings: FindingIndexState }) {
  const rows = assets
    .map((a) => ({ asset: a, stat: findings.index.get(a.id) }))
    .filter((r) => (r.stat?.total ?? 0) > 0)
    .map((r) => ({ asset: r.asset, stat: r.stat as AssetFindingStat }))
    .sort((x, y) => y.stat.critical - x.stat.critical || y.stat.high - x.stat.high || y.stat.total - x.stat.total);

  return (
    <div className="space-y-3 p-3">
      <SectionCard
        title="该公司资产的关联发现"
        hint={`严重 ${findings.totals.critical} · 高危 ${findings.totals.high} · 中危 ${findings.totals.medium} · 低危 ${findings.totals.low}`}
      >
        {findings.loading && assets.length > 0 && rows.length === 0 ? (
          <EmptyHint>正在读取关联发现…</EmptyHint>
        ) : rows.length === 0 ? (
          <EmptyHint>
            该企业资产还没有关联到漏洞发现。发现来自任务中的 Agent 验证结果，出现在这里需要发现记录已绑定资产。
          </EmptyHint>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <Th>资产</Th>
                <Th className="w-24">类型</Th>
                <Th className="w-40">严重度分布</Th>
                <Th className="w-24 text-right">发现数</Th>
                <Th className="w-24">最近发现</Th>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map(({ asset, stat }) => (
                <TableRow key={asset.id}>
                  <Td className="max-w-[24rem] truncate font-mono text-[11px]" title={assetLabel(asset)}>
                    {assetLabel(asset)}
                  </Td>
                  <Td>
                    <Badge variant="secondary" className="text-[10px]">
                      {TYPE_META[asset.type]?.label ?? asset.type}
                    </Badge>
                  </Td>
                  <Td>
                    <SeverityBar counts={stat} />
                  </Td>
                  <Td className="text-right font-mono tabular-nums">{stat.total}</Td>
                  <MutedTd>{relTime(stat.last)}</MutedTd>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
        <p className="border-t px-3.5 py-1.5 text-[10px] text-muted-foreground">
          数字由「发现 → 资产」归属聚合而来：同一发现挂在多个资产上时只在各自资产内计一次。完整发现详情见
          「漏洞发现」页。
        </p>
      </SectionCard>
    </div>
  );
}
