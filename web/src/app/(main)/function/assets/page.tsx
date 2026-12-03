"use client";

import * as React from "react";

import Link from "next/link";

import {
  BuildingIcon,
  ChevronDownIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  ChevronUpIcon,
  GlobeIcon,
  InfoIcon,
  KeyRoundIcon,
  LayersIcon,
  LayoutTemplateIcon,
  LinkIcon,
  type LucideIcon,
  NetworkIcon,
  RefreshCwIcon,
  ShieldAlertIcon,
  SmartphoneIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";

import { AssetCreateDialog } from "@/components/asset-create-dialog";
import { AssetDslSearch } from "@/components/asset-dsl-search";
import {
  ASSET_TYPE_LABEL,
  DistributionCard,
  type DistributionRow,
  relTime,
  SeverityBar,
  StatTile,
  useAssetFindingIndex,
} from "@/components/asset-stats";
import { CompanyAssetSummaryDialog } from "@/components/company-asset-summary";
import { ScopeTextEditor } from "@/components/scope-text-editor";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Avatar, AvatarFallback, AvatarImage } from "@/components/ui/avatar";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
  SheetTrigger,
} from "@/components/ui/sheet";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import { parseCompanyScopeText } from "@/lib/company-scope";
import type { Asset, Collection, Company, CompanyScopeRule } from "@/lib/types";
import { cn } from "@/lib/utils";

const METHOD_COLOR: Record<string, string> = {
  GET: "bg-emerald-100 text-emerald-700",
  POST: "bg-blue-100 text-blue-700",
  PUT: "bg-amber-100 text-amber-700",
  PATCH: "bg-orange-100 text-orange-700",
  DELETE: "bg-red-100 text-red-700",
  HEAD: "bg-purple-100 text-purple-700",
  OPTIONS: "bg-slate-100 text-slate-600",
};

function MethodBadge({ method }: { method: string }) {
  const m = method.toUpperCase();
  return (
    <span
      className={cn(
        "inline-block rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold leading-none",
        METHOD_COLOR[m] ?? "bg-muted text-muted-foreground",
      )}
    >
      {m || "—"}
    </span>
  );
}

function statusTone(code: number) {
  if (code >= 500) return "text-red-500";
  if (code >= 400) return "text-amber-500";
  if (code >= 300) return "text-blue-500";
  if (code >= 200) return "text-emerald-500";
  return "text-muted-foreground";
}

const PAGE_SIZES = [25, 50, 100, 200];

const TABS: { key: string; label: string; icon: LucideIcon }[] = [
  { key: "company", label: "企业", icon: BuildingIcon },
  { key: "root_domain", label: "根域名", icon: GlobeIcon },
  { key: "ip", label: "IP", icon: NetworkIcon },
  { key: "subdomain", label: "子域名", icon: GlobeIcon },
  { key: "app", label: "应用", icon: SmartphoneIcon },
  { key: "service", label: "服务", icon: LayoutTemplateIcon },
  { key: "endpoint", label: "接口", icon: LinkIcon },
];

export default function AssetsPage() {
  const [rows, setRows] = React.useState<Asset[]>([]);
  const [total, setTotal] = React.useState(0);
  const [companies, setCompanies] = React.useState<Company[]>([]);
  const [counts, setCounts] = React.useState<Record<string, number>>({});
  const [tab, setTab] = React.useState("company");
  const [query, setQuery] = React.useState("");
  const [loaded, setLoaded] = React.useState(false);
  const [loading, setLoading] = React.useState(false);
  const [page, setPage] = React.useState(0);
  const [size, setSize] = React.useState(50);
  const [dslError, setDslError] = React.useState("");
  const [refreshKey, setRefreshKey] = React.useState(0);
  const assetsRequestRef = React.useRef(0);
  const [rowsTab, setRowsTab] = React.useState("");

  // 归属企业筛选（设计稿的「公司」筛选器）。空 = 全部企业。
  const [companyFilter, setCompanyFilter] = React.useState<string>("all");
  // 概览区（类型分布 / 归属分布 / Top 风险）可收起，把高度让给表格。
  const [showOverview, setShowOverview] = React.useState(true);
  const [collections, setCollections] = React.useState<Collection[]>([]);
  // 发现按资产聚合：表格里的「关联发现」列与风险统计都读这一份。
  const findings = useAssetFindingIndex();

  // asset selection & delete
  const [selected, setSelected] = React.useState<Set<number>>(new Set());
  const [deleteIds, setDeleteIds] = React.useState<number[]>([]);
  const [deleteOpen, setDeleteOpen] = React.useState(false);
  const [deleting, setDeleting] = React.useState(false);

  // company delete
  const [companyDeleteTarget, setCompanyDeleteTarget] = React.useState<Company | null>(null);
  const [companyDeleteAssets, setCompanyDeleteAssets] = React.useState(false);
  const [companyDeleting, setCompanyDeleting] = React.useState(false);

  // 企业资产全景汇总（点击企业名打开）：清单 / 拓扑 / 地图三视图
  const [summaryCompany, setSummaryCompany] = React.useState<Company | null>(null);
  const [summaryOpen, setSummaryOpen] = React.useState(false);

  const openCompanySummary = React.useCallback((c: Company) => {
    setSummaryCompany(c);
    setSummaryOpen(true);
  }, []);

  // Companies + per-type counts (tab badges) — loaded on demand, no background polling.
  const loadMeta = React.useCallback(() => {
    api
      .companies()
      .then(setCompanies)
      .catch(() => {
        /* Keep the last successful company snapshot on a transient failure. */
      });
    api
      .assetCounts()
      .then(setCounts)
      .catch(() => {
        /* Keep the last successful counters on a transient failure. */
      });
    api
      .collections()
      .then(setCollections)
      .catch(() => {
        /* 合集是附加信息，取不到时整块不渲染，不影响资产列表。 */
      });
  }, []);

  // Manual refresh: reload counts/companies and re-fetch the current page.
  const refresh = React.useCallback(() => {
    loadMeta();
    setRefreshKey((k) => k + 1);
    setSelected(new Set());
  }, [loadMeta]);

  const toggleSelect = (id: number) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleSelectAll = (ids: number[]) => {
    setSelected((prev) => {
      const allSelected = ids.every((id) => prev.has(id));
      const next = new Set(prev);
      if (allSelected) {
        ids.forEach((id) => {
          next.delete(id);
        });
      } else {
        ids.forEach((id) => {
          next.add(id);
        });
      }
      return next;
    });
  };

  const openDelete = (ids: number[]) => {
    setDeleteIds(ids);
    setDeleteOpen(true);
  };

  const confirmDelete = async () => {
    setDeleting(true);
    try {
      const res = await api.deleteAssets(deleteIds);
      toast.success(`已删除 ${res.deleted} 条资产`);
      setSelected(new Set());
      refresh();
    } catch (e) {
      toast.error("删除失败：" + String((e as Error)?.message ?? e));
    } finally {
      setDeleting(false);
      setDeleteOpen(false);
    }
  };

  const confirmDeleteCompany = async () => {
    if (!companyDeleteTarget) return;
    setCompanyDeleting(true);
    try {
      const res = await api.deleteCompany(companyDeleteTarget.id, companyDeleteAssets);
      const msg =
        companyDeleteAssets && res.assets_deleted > 0
          ? `已删除企业，同时删除 ${res.assets_deleted} 条资产`
          : "已删除企业";
      toast.success(msg);
      refresh();
    } catch (e) {
      toast.error("删除失败：" + String((e as Error)?.message ?? e));
    } finally {
      setCompanyDeleting(false);
      setCompanyDeleteTarget(null);
      setCompanyDeleteAssets(false);
    }
  };

  React.useEffect(() => {
    loadMeta();
  }, [loadMeta]);

  // 切换类型页签只重置本页的分页/选中；DSL 与企业筛选是页面级条件，跨页签保留。
  // biome-ignore lint/correctness/useExhaustiveDependencies: tab changes intentionally reset tab-local controls.
  React.useEffect(() => {
    setDslError("");
    setSelected(new Set());
    setRows([]);
    setRowsTab("");
    setTotal(0);
    setLoaded(false);
  }, [tab, companyFilter]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: these controls intentionally reset server pagination.
  React.useEffect(() => setPage(0), [tab, size, query, companyFilter]);

  const companyId = companyFilter === "all" ? 0 : Number(companyFilter);
  const dslMode = query.trim() !== "";
  // 企业筛选复用后端既有的 company_id DSL 字段，避免为一个筛选器再开一个接口。
  // 用户输入框里始终只显示他自己写的那一段。
  const effectiveDsl = React.useMemo(() => {
    const q = query.trim();
    if (!companyId) return q;
    return q ? `(${q}) AND company_id == ${companyId}` : `company_id == ${companyId}`;
  }, [query, companyId]);

  // Server-side paginated page loader for the active data tab (company tab excluded).
  // biome-ignore lint/correctness/useExhaustiveDependencies: refreshKey is an explicit manual-reload trigger.
  React.useEffect(() => {
    if (tab === "company") return;
    const request = ++assetsRequestRef.current;
    const dsl = effectiveDsl;
    setLoading(true);
    const offset = page * size;
    const run = async () => {
      try {
        const r = dsl ? await api.searchAssets(dsl, tab, size, offset) : await api.assets(tab, size, offset);
        if (assetsRequestRef.current !== request) return;
        setRows(r.assets);
        setRowsTab(tab);
        setTotal(r.total);
        setDslError("");
      } catch (e) {
        if (assetsRequestRef.current !== request) return;
        setDslError(String((e as Error)?.message ?? e));
        setRows([]);
        setRowsTab(tab);
        setTotal(0);
      } finally {
        if (assetsRequestRef.current === request) {
          setLoading(false);
          setLoaded(true);
        }
      }
    };
    const tid = setTimeout(run, query.trim() ? 400 : 0);
    return () => {
      clearTimeout(tid);
      if (assetsRequestRef.current === request) assetsRequestRef.current++;
    };
  }, [tab, page, size, effectiveDsl, query, refreshKey]);

  React.useEffect(() => {
    if (tab === "company") return;
    const lastPage = Math.max(0, Math.ceil(total / size) - 1);
    if (page > lastPage) setPage(lastPage);
  }, [page, size, tab, total]);

  const companyById = React.useMemo(() => {
    const m = new Map<number, Company>();
    for (const c of companies) m.set(c.id, c);
    return m;
  }, [companies]);

  const companyName = (id?: number) => (id ? (companyById.get(id)?.name ?? "") : "");
  const companyOf = (id?: number) => (id ? companyById.get(id) : undefined);

  const tabCounts: Record<string, number> = { ...counts, company: companies.length };
  const totalAssets = Object.values(counts).reduce((a, b) => a + b, 0);
  // 有资产范围但名下还没有资产的企业：空状态提示里点名，解释"范围 ≠ 资产"。
  const scopedCompanies = companies.filter((c) => (c.scope?.length ?? 0) > 0);

  // ── 概览区数字（全部来自 counts / companies / findings，不做估算） ──
  const scopedRuleCount = companies.reduce((n, c) => n + (c.scope?.length ?? 0), 0);
  const attributed = companies.reduce((n, c) => n + (c.asset_count ?? 0), 0);
  const unattributed = Math.max(0, totalAssets - attributed);
  const typeRows: DistributionRow[] = TABS.filter((t) => t.key !== "company").map((t) => ({
    key: t.key,
    label: ASSET_TYPE_LABEL[t.key as keyof typeof ASSET_TYPE_LABEL] ?? t.label,
    value: counts[t.key] ?? 0,
    tone: "accent",
  }));
  const companyRows: DistributionRow[] = [...companies]
    .sort((a, b) => (b.asset_count ?? 0) - (a.asset_count ?? 0) || a.name.localeCompare(b.name))
    .slice(0, 7)
    .map((c) => ({ key: String(c.id), label: c.name, value: c.asset_count ?? 0, tone: "accent" }));
  if (unattributed > 0)
    companyRows.push({ key: "none", label: "未归属", value: unattributed, tone: "warning", selectable: false });

  // rows are already the current server-side page.
  const tabData = (type: string): Asset[] => (rowsTab === type ? rows : []);
  const currentRows = tabData(tab);
  const slice = <T,>(list: T[]) => list;

  const openCompanyById = React.useCallback(
    (id: number) => {
      const c = companyById.get(id);
      if (c) openCompanySummary(c);
    },
    [companyById, openCompanySummary],
  );

  const searchBox = (
    <AssetDslSearch
      query={query}
      onChange={setQuery}
      loading={loading}
      error={dslError}
      count={dslMode ? total : undefined}
    />
  );

  return (
    // 概览展开时内容天然超出固定高度，若仍锁死 100vh 会把下面的页签面板挤压成
    // 0 高、内容溢出后又被「资产合集」卡片盖住（企业名点不动）。展开时改为自然
    // 高度交文档滚动；收起概览才用固定高度 + 表格内滚。
    <div
      className={cn(
        "flex min-h-0 flex-col gap-3",
        !showOverview && "h-[calc(100vh-6rem)]",
      )}
    >
      {/* ── 页头：标题 + 副标题 + 操作（设计稿 page-head） ── */}
      <div className="flex shrink-0 items-start justify-between gap-4">
        <div className="min-w-0">
          <h1 className="text-xl font-semibold tracking-tight">资产</h1>
          <p className="mt-0.5 text-xs text-muted-foreground">
            企业 / 范围 / 资产三级管理 · DSL 过滤 · 资产合集可挂到任务 scope
          </p>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          {selected.size > 0 && (
            <Button variant="destructive" size="sm" onClick={() => openDelete(Array.from(selected) as number[])}>
              <Trash2Icon className="size-3.5" /> 删除已选 ({selected.size})
            </Button>
          )}
          <Button variant="outline" size="sm" onClick={refresh} disabled={loading}>
            <RefreshCwIcon className={cn("size-4", loading && "animate-spin")} /> 刷新
          </Button>
          <CompanyDialog onSaved={refresh} />
          <AssetCreateDialog companies={companies} onSaved={refresh} />
        </div>
      </div>

      {/* ── 统计卡：企业 / 资产 / IP / 归属 / 风险 / 合集（设计稿 .stats） ── */}
      <div className="grid shrink-0 grid-cols-2 gap-2.5 sm:grid-cols-3 xl:grid-cols-6">
        <StatTile icon={BuildingIcon} label="企业" value={companies.length} hint={`授权范围 ${scopedRuleCount} 条`} />
        <StatTile
          icon={LayersIcon}
          label="资产总数"
          value={totalAssets.toLocaleString()}
          hint={`根域 ${counts.root_domain ?? 0} · 子域 ${counts.subdomain ?? 0}`}
        />
        <StatTile
          icon={NetworkIcon}
          label="服务与接口"
          value={((counts.service ?? 0) + (counts.endpoint ?? 0)).toLocaleString()}
          hint={`IP ${counts.ip ?? 0} · 服务 ${counts.service ?? 0} · 接口 ${counts.endpoint ?? 0}`}
        />
        <StatTile
          icon={GlobeIcon}
          label="已归属"
          value={attributed.toLocaleString()}
          hint={unattributed > 0 ? `未归属 ${unattributed} 条` : "全部资产均已归属"}
          tone={unattributed > 0 ? "warning" : "success"}
        />
        <StatTile
          icon={ShieldAlertIcon}
          label="风险资产"
          value={findings.riskAssets}
          hint={
            findings.totals.total > 0
              ? `严重 ${findings.totals.critical} · 高危 ${findings.totals.high}`
              : findings.loading
                ? "统计中…"
                : "暂无关联发现"
          }
          tone={findings.totals.critical > 0 ? "critical" : "default"}
        />
        <StatTile
          icon={LayoutTemplateIcon}
          label="资产合集"
          value={collections.length}
          hint={`成员合计 ${collections.reduce((n, c) => n + (c.member_count ?? 0), 0)}`}
        />
      </div>

      {/* ── 分布与风险：类型分布 / 归属分布 / Top 风险资产 ── */}
      {showOverview && (
        <div className="grid shrink-0 gap-2.5 lg:grid-cols-3">
          <DistributionCard
            title="资产类型分布"
            hint="按 assets.type 聚合"
            rows={typeRows}
            activeKey={tab}
            onSelect={(key) => setTab(key)}
          />
          <DistributionCard
            title="企业归属分布"
            hint="按 assets.company_id 聚合"
            rows={companyRows}
            activeKey={companyFilter === "all" ? null : companyFilter}
            onSelect={(key) => {
              if (key === "none") return; // 未归属没有对应的后端筛选参数
              setCompanyFilter((prev) => (prev === key ? "all" : key));
            }}
            emptyText="还没有企业，先在上方新增企业并配置资产范围。"
          />
          <Card className="gap-0 p-0">
            <div className="flex items-center gap-2 border-b px-3.5 py-2">
              <b className="text-xs font-medium">Top 风险资产</b>
              <span className="truncate text-[10px] text-muted-foreground">按关联发现的严重度加权排序</span>
            </div>
            <div className="flex flex-col">
              {findings.risky.length === 0 ? (
                <p className="px-3.5 py-4 text-[11px] text-muted-foreground">
                  {findings.loading ? "正在读取关联发现…" : "还没有资产关联到漏洞发现。"}
                </p>
              ) : (
                findings.risky.slice(0, 5).map((r) => (
                  <div key={r.asset_id} className="flex items-center gap-2 px-3.5 py-1.5 text-[11px]">
                    <span className="min-w-0 flex-1 truncate font-mono" title={r.label}>
                      {r.label}
                    </span>
                    <SeverityBar counts={r.stat} />
                    <span className="w-16 shrink-0 text-right text-[10px] text-muted-foreground">
                      {relTime(r.stat.last)}
                    </span>
                  </div>
                ))
              )}
            </div>
          </Card>
        </div>
      )}

      {/* ── 筛选条：公司 / 类型（页签）/ DSL（设计稿 .filters） ── */}
      <div className="flex shrink-0 flex-wrap items-center gap-2">
        {/* 企业页签按企业维度浏览，公司/DSL 只对资产表生效，这里不给出无效的筛选器。 */}
        {tab === "company" ? (
          <span className="text-xs text-muted-foreground">企业列表 · 点企业名查看资产汇总与资产范围</span>
        ) : (
          <>
            <Select value={companyFilter} onValueChange={setCompanyFilter}>
              <SelectTrigger size="sm" className="h-8 w-[190px]">
                <SelectValue placeholder="公司：全部" />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  <SelectItem value="all">公司：全部</SelectItem>
                  {companies.map((c) => (
                    <SelectItem key={c.id} value={String(c.id)}>
                      {c.name}
                    </SelectItem>
                  ))}
                </SelectGroup>
              </SelectContent>
            </Select>
            {(companyId > 0 || query.trim()) && (
              <Button
                variant="ghost"
                size="sm"
                className="h-8 text-xs"
                onClick={() => {
                  setQuery("");
                  setCompanyFilter("all");
                }}
              >
                清除筛选
              </Button>
            )}
            <div className="min-w-[220px] flex-1">{searchBox}</div>
          </>
        )}
        <Button
          variant="outline"
          size="sm"
          className="h-8 text-xs"
          onClick={() => setShowOverview((v) => !v)}
          aria-expanded={showOverview}
        >
          {showOverview ? <ChevronUpIcon className="size-3.5" /> : <ChevronDownIcon className="size-3.5" />}
          {showOverview ? "收起概览" : "展开概览"}
        </Button>
      </div>

      <Tabs value={tab} onValueChange={setTab} className="flex min-h-0 flex-1 flex-col gap-3">
        <div className="overflow-x-auto overflow-y-hidden">
          <TabsList variant="default">
            {TABS.map((t) => (
              <TabsTrigger key={t.key} value={t.key}>
                <t.icon className="size-3.5" />
                {t.label}
                <span className="ml-1 tabular-nums text-muted-foreground">{tabCounts[t.key]}</span>
              </TabsTrigger>
            ))}
          </TabsList>
        </div>

        {/* 一条资产都没有时说清楚"为什么空"，否则很容易被误认为范围没保存成功。 */}
        {loaded && totalAssets === 0 && (
          <div className="flex shrink-0 flex-wrap items-center gap-x-2 gap-y-1 rounded-lg border border-dashed bg-muted/30 px-3 py-2 text-xs text-muted-foreground">
            <InfoIcon className="size-3.5 shrink-0" />
            <span>
              还没有任何资产。企业上的「资产范围」是授权边界，不会自动生成资产——用右上角「录入资产」手工登记，或运行任务由
              Agent 采集后自动入库。
            </span>
            {scopedCompanies.length > 0 && (
              <span className="text-foreground/80">
                已登记范围：
                {scopedCompanies.map((c) => `${c.name}（${c.scope?.length ?? 0} 条）`).join("、")}
              </span>
            )}
          </div>
        )}

        {/* 企业 */}
        <TabsContent value="company" className="mt-0 flex min-h-0 flex-1 flex-col">
          <Card className="flex min-h-0 flex-1 flex-col overflow-hidden py-0">
            <div className="min-h-0 flex-1 overflow-auto">
              <Table>
                <TableHeader className="sticky top-0 z-10 bg-card">
                  <TableRow>
                    <TableHead>企业</TableHead>
                    <TableHead className="w-24 text-right">资产数</TableHead>
                    <TableHead>资产范围</TableHead>
                    <TableHead className="w-36 text-right">操作</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {companies.map((c) => (
                    <TableRow key={c.id}>
                      <TableCell>
                        <div className="flex items-center gap-2">
                          <CompanyAvatar name={c.name} logo={c.logo} />
                          <button
                            type="button"
                            onClick={() => openCompanySummary(c)}
                            className="truncate text-left font-medium underline-offset-4 hover:text-primary hover:underline"
                            title={`查看 ${c.name} 的资产汇总`}
                          >
                            {c.name}
                          </button>
                        </div>
                      </TableCell>
                      <TableCell className="text-right tabular-nums text-sm">{c.asset_count}</TableCell>
                      <TableCell>
                        {c.scope?.length ? (
                          <div className="flex flex-wrap gap-1">
                            {c.scope.map((s, i) => (
                              <Badge key={i} variant="secondary" className="font-mono text-[11px]">
                                {s.raw}
                              </Badge>
                            ))}
                          </div>
                        ) : (
                          <span className="text-xs text-muted-foreground">未设置范围</span>
                        )}
                      </TableCell>
                      <TableCell className="text-right">
                        <div className="flex items-center justify-end gap-1.5">
                          <EditScopeDialog company={c} onSaved={refresh} />
                          <AppendScopeDialog company={c} onSaved={refresh} />
                          <Button
                            variant="ghost"
                            size="icon"
                            className="size-7 text-muted-foreground hover:text-destructive"
                            onClick={() => {
                              setCompanyDeleteTarget(c);
                              setCompanyDeleteAssets(false);
                            }}
                            aria-label={`删除企业 ${c.name}`}
                          >
                            <Trash2Icon className="size-3.5" />
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))}
                  {companies.length === 0 && (
                    <TableRow>
                      <TableCell colSpan={4} className="py-10 text-center text-sm text-muted-foreground">
                        还没有企业。点击右上角「新增企业」并填写资产范围，系统会自动认领命中的资产。
                      </TableCell>
                    </TableRow>
                  )}
                </TableBody>
              </Table>
            </div>
          </Card>
        </TabsContent>

        {/* 根域名 */}
        <TabsContent value="root_domain" className="mt-0 flex min-h-0 flex-1 flex-col gap-2">
          <AssetCard
            cols={["", "域名", "ICP 备案", "归属企业", "关联发现", "最近探测", ""]}
            loaded={loaded}
            total={total}
            page={page}
            size={size}
            onSize={setSize}
            onPage={setPage}
            rows={currentRows}
            selected={selected}
            onToggleAll={(ids) => toggleSelectAll(ids)}
          >
            {slice(tabData("root_domain")).map((a) => (
              <TableRow key={a.id} className={selected.has(a.id) ? "bg-muted/40" : undefined}>
                <TableCell className="w-8 pr-0">
                  <Checkbox checked={selected.has(a.id)} onCheckedChange={() => toggleSelect(a.id)} />
                </TableCell>
                <TableCell>
                  <div className="font-mono text-xs font-medium">{a.domain}</div>
                  {a.task_ids?.length ? (
                    <div className="text-[10px] text-muted-foreground">{a.task_ids.length} 个关联任务</div>
                  ) : null}
                </TableCell>
                <TableCell className="text-xs">{a.icp || "—"}</TableCell>
                <TableCell>
                  <CompanyCell id={a.company_id} name={companyName(a.company_id)} onOpen={openCompanyById} />
                </TableCell>
                <TableCell>
                  <FindingCell id={a.id} index={findings.index} />
                </TableCell>
                <TableCell>
                  <LastSeen iso={a.last_seen} />
                </TableCell>
                <TableCell className="w-8 pl-0">
                  <DeleteAssetButton id={a.id} label={a.domain || String(a.id)} onDelete={openDelete} />
                </TableCell>
              </TableRow>
            ))}
          </AssetCard>
        </TabsContent>

        {/* IP */}
        <TabsContent value="ip" className="mt-0 flex min-h-0 flex-1 flex-col gap-2">
          <AssetCard
            cols={["", "IP", "C 段", "绑定域名", "开放端口", "归属企业", "关联发现", "最近探测", ""]}
            loaded={loaded}
            total={total}
            page={page}
            size={size}
            onSize={setSize}
            onPage={setPage}
            rows={currentRows}
            selected={selected}
            onToggleAll={(ids) => toggleSelectAll(ids)}
          >
            {slice(tabData("ip")).map((a) => (
              <TableRow key={a.id} className={selected.has(a.id) ? "bg-muted/40" : undefined}>
                <TableCell className="w-8 pr-0">
                  <Checkbox checked={selected.has(a.id)} onCheckedChange={() => toggleSelect(a.id)} />
                </TableCell>
                <TableCell className="font-mono text-xs font-medium">{a.ip}</TableCell>
                <TableCell className="font-mono text-xs">{a.c_segment || "—"}</TableCell>
                <TableCell>
                  <Chips items={a.bound_domains ?? []} mono />
                </TableCell>
                <TableCell>
                  <Chips
                    items={(a.open_ports ?? []).map((p) => (p.service ? `${p.port}/${p.service}` : String(p.port)))}
                    mono
                  />
                </TableCell>
                <TableCell>
                  <CompanyCell id={a.company_id} name={companyName(a.company_id)} onOpen={openCompanyById} />
                </TableCell>
                <TableCell>
                  <FindingCell id={a.id} index={findings.index} />
                </TableCell>
                <TableCell>
                  <LastSeen iso={a.last_seen} />
                </TableCell>
                <TableCell className="w-8 pl-0">
                  <DeleteAssetButton id={a.id} label={a.ip || String(a.id)} onDelete={openDelete} />
                </TableCell>
              </TableRow>
            ))}
          </AssetCard>
        </TabsContent>

        {/* 子域名 */}
        <TabsContent value="subdomain" className="mt-0 flex min-h-0 flex-1 flex-col gap-2">
          <AssetCard
            cols={["", "子域名", "根域名", "解析", "归属企业", "关联发现", "最近探测", ""]}
            loaded={loaded}
            total={total}
            page={page}
            size={size}
            onSize={setSize}
            onPage={setPage}
            rows={currentRows}
            selected={selected}
            onToggleAll={(ids) => toggleSelectAll(ids)}
          >
            {slice(tabData("subdomain")).map((a) => (
              <TableRow key={a.id} className={selected.has(a.id) ? "bg-muted/40" : undefined}>
                <TableCell className="w-8 pr-0">
                  <Checkbox checked={selected.has(a.id)} onCheckedChange={() => toggleSelect(a.id)} />
                </TableCell>
                <TableCell className="font-mono text-xs font-medium">{a.domain}</TableCell>
                <TableCell className="font-mono text-xs">{a.root_domain || "—"}</TableCell>
                <TableCell>
                  <div className="flex max-w-[18rem] items-center gap-1.5">
                    {a.record_type ? (
                      <Badge variant="outline" className="font-mono text-[10px]">
                        {a.record_type}
                      </Badge>
                    ) : null}
                    <span className="truncate font-mono text-xs" title={recordText(a)}>
                      {recordText(a)}
                    </span>
                  </div>
                </TableCell>
                <TableCell>
                  <CompanyCell id={a.company_id} name={companyName(a.company_id)} onOpen={openCompanyById} />
                </TableCell>
                <TableCell>
                  <FindingCell id={a.id} index={findings.index} />
                </TableCell>
                <TableCell>
                  <LastSeen iso={a.last_seen} />
                </TableCell>
                <TableCell className="w-8 pl-0">
                  <DeleteAssetButton id={a.id} label={a.domain || String(a.id)} onDelete={openDelete} />
                </TableCell>
              </TableRow>
            ))}
          </AssetCard>
        </TabsContent>

        {/* 应用 */}
        <TabsContent value="app" className="mt-0 flex min-h-0 flex-1 flex-col gap-2">
          <AssetCard
            cols={["", "应用名", "Bundle ID", "分类", "ICP 备案", "归属企业", "最近探测", ""]}
            loaded={loaded}
            total={total}
            page={page}
            size={size}
            onSize={setSize}
            onPage={setPage}
            rows={currentRows}
            selected={selected}
            onToggleAll={(ids) => toggleSelectAll(ids)}
          >
            {slice(tabData("app")).map((a) => (
              <TableRow key={a.id} className={selected.has(a.id) ? "bg-muted/40" : undefined}>
                <TableCell className="w-8 pr-0">
                  <Checkbox checked={selected.has(a.id)} onCheckedChange={() => toggleSelect(a.id)} />
                </TableCell>
                <TableCell className="text-xs font-medium">{a.app_name || "—"}</TableCell>
                <TableCell className="font-mono text-xs">{a.bundle_id || "—"}</TableCell>
                <TableCell className="text-xs">{a.category || "—"}</TableCell>
                <TableCell className="text-xs">{a.app_icp || "—"}</TableCell>
                <TableCell>
                  <CompanyCell id={a.company_id} name={companyName(a.company_id)} onOpen={openCompanyById} />
                </TableCell>
                <TableCell>
                  <LastSeen iso={a.last_seen} />
                </TableCell>
                <TableCell className="w-8 pl-0">
                  <DeleteAssetButton id={a.id} label={a.app_name || String(a.id)} onDelete={openDelete} />
                </TableCell>
              </TableRow>
            ))}
          </AssetCard>
        </TabsContent>

        {/* 服务 */}
        <TabsContent value="service" className="mt-0 flex min-h-0 flex-1 flex-col gap-2">
          <AssetCard
            cols={["", "服务", "域名 / 标题", "IP · 端口", "状态码", "指纹", "归属企业", "关联发现", "最近探测", ""]}
            loaded={loaded}
            total={total}
            page={page}
            size={size}
            onSize={setSize}
            onPage={setPage}
            rows={currentRows}
            selected={selected}
            onToggleAll={(ids) => toggleSelectAll(ids)}
          >
            {slice(tabData("service")).map((a) => {
              const isHttp = a.service_type === "http";
              const svc = a.service_name || (isHttp ? "http" : "") || a.service_type || "";
              let domainCell: React.ReactNode = "—";
              if (isHttp && a.url) {
                domainCell = (
                  <a
                    href={a.url}
                    target="_blank"
                    rel="noreferrer"
                    className="text-blue-600 hover:underline dark:text-blue-400"
                  >
                    {a.domain || a.url}
                  </a>
                );
              } else if (a.domain) {
                domainCell = a.domain;
              }
              const authItems = (a.auth ?? []).map((authItem) => {
                const item = authItem as Record<string, string>;
                return item.type || item.username || "认证";
              });
              return (
                <TableRow key={a.id} className={selected.has(a.id) ? "bg-muted/40" : undefined}>
                  <TableCell className="w-8 pr-0">
                    <Checkbox checked={selected.has(a.id)} onCheckedChange={() => toggleSelect(a.id)} />
                  </TableCell>
                  <TableCell>
                    <div className="flex items-center gap-1">
                      <Badge variant={isHttp ? "default" : "secondary"} className="font-mono text-[10px]">
                        {svc || "—"}
                      </Badge>
                      {authItems.length > 0 ? (
                        <span
                          className="inline-flex items-center gap-0.5 text-[10px] text-muted-foreground"
                          title={`认证信息：${authItems.join("、")}`}
                        >
                          <KeyRoundIcon className="size-3" />
                          {authItems.length}
                        </span>
                      ) : null}
                    </div>
                  </TableCell>
                  <TableCell className="max-w-[16rem]">
                    <div className="truncate font-mono text-xs" title={a.domain || a.url}>
                      {domainCell}
                    </div>
                    {a.page_title ? (
                      <div className="truncate text-[10px] text-muted-foreground" title={a.page_title}>
                        {a.page_title}
                      </div>
                    ) : null}
                  </TableCell>
                  <TableCell className="font-mono text-xs tabular-nums">
                    {a.ip || a.port ? `${a.ip ?? "—"}${a.port ? `:${a.port}` : ""}` : "—"}
                  </TableCell>
                  <TableCell>
                    {a.status_code != null ? (
                      <span className={cn("font-mono text-xs font-semibold tabular-nums", statusTone(a.status_code))}>
                        {a.status_code}
                      </span>
                    ) : (
                      "—"
                    )}
                  </TableCell>
                  <TableCell>
                    <Chips items={a.technologies ?? []} />
                  </TableCell>
                  <TableCell>
                    <CompanyCell id={a.company_id} name={companyName(a.company_id)} onOpen={openCompanyById} />
                  </TableCell>
                  <TableCell>
                    <FindingCell id={a.id} index={findings.index} />
                  </TableCell>
                  <TableCell>
                    <LastSeen iso={a.last_seen} />
                  </TableCell>
                  <TableCell className="w-8 pl-0">
                    <DeleteAssetButton id={a.id} label={a.url || String(a.id)} onDelete={openDelete} />
                  </TableCell>
                </TableRow>
              );
            })}
          </AssetCard>
        </TabsContent>

        {/* 接口 */}
        <TabsContent value="endpoint" className="mt-0 flex min-h-0 flex-1 flex-col gap-2">
          <AssetCard
            cols={["", "方法", "完整地址", "参数", "归属企业", "关联发现", "最近探测", ""]}
            loaded={loaded}
            total={total}
            page={page}
            size={size}
            onSize={setSize}
            onPage={setPage}
            rows={currentRows}
            selected={selected}
            onToggleAll={(ids) => toggleSelectAll(ids)}
          >
            {slice(tabData("endpoint")).map((a) => (
              <TableRow key={a.id} className={selected.has(a.id) ? "bg-muted/40" : undefined}>
                <TableCell className="w-8 pr-0">
                  <Checkbox checked={selected.has(a.id)} onCheckedChange={() => toggleSelect(a.id)} />
                </TableCell>
                <TableCell className="w-16">
                  <MethodBadge method={a.method || ""} />
                </TableCell>
                <TableCell className="max-w-sm truncate font-mono text-xs" title={a.url}>
                  {a.url || "—"}
                </TableCell>
                <TableCell>
                  <Chips
                    items={(a.params ?? []).map((p) => {
                      const item = p as Record<string, string>;
                      return item.name ? `${item.name}(${item.location || "?"})` : "?";
                    })}
                    mono
                  />
                </TableCell>
                <TableCell>
                  <CompanyCell id={a.company_id} name={companyName(a.company_id)} onOpen={openCompanyById} />
                </TableCell>
                <TableCell>
                  <FindingCell id={a.id} index={findings.index} />
                </TableCell>
                <TableCell>
                  <LastSeen iso={a.last_seen} />
                </TableCell>
                <TableCell className="w-8 pl-0">
                  <DeleteAssetButton id={a.id} label={a.url || String(a.id)} onDelete={openDelete} />
                </TableCell>
              </TableRow>
            ))}
          </AssetCard>
        </TabsContent>

        {/* 资产合集：跨来源组织资产，挂到任务即成为授权 scope（设计稿底部 chip 行） */}
        <div className="shrink-0 rounded-xl bg-card px-3 py-2.5 ring-1 ring-foreground/10">
          <div className="mb-1.5 flex items-center gap-2">
            <b className="text-xs font-medium">资产合集</b>
            <span className="text-[10px] text-muted-foreground">跨来源资产组织 · 挂载到任务即成为授权 scope</span>
            <Link
              href="/function/sync"
              className="ml-auto text-[11px] text-muted-foreground underline-offset-4 hover:text-primary hover:underline"
            >
              资产同步 →
            </Link>
          </div>
          {collections.length === 0 ? (
            <p className="text-[11px] text-muted-foreground">
              还没有合集。在「资产同步」里执行 FOFA 检索后会自动生成合集。
            </p>
          ) : (
            <div className="flex flex-wrap gap-1.5">
              {collections.map((c) => (
                <span
                  key={c.id}
                  className="inline-flex max-w-[18rem] items-center gap-1.5 rounded-full bg-muted px-2.5 py-1 text-[11px]"
                  title={c.query || c.name}
                >
                  <span className="truncate">{c.name}</span>
                  <span className="shrink-0 font-mono text-[10px] text-muted-foreground">· {c.member_count}</span>
                </span>
              ))}
            </div>
          )}
        </div>
      </Tabs>

      <CompanyAssetSummaryDialog company={summaryCompany} open={summaryOpen} onOpenChange={setSummaryOpen} />

      <AlertDialog open={deleteOpen} onOpenChange={setDeleteOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>确认删除</AlertDialogTitle>
            <AlertDialogDescription>
              将永久删除 <span className="font-semibold tabular-nums">{deleteIds.length}</span>{" "}
              条资产记录，此操作不可撤销。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleting}>取消</AlertDialogCancel>
            <AlertDialogAction
              onClick={(e) => {
                e.preventDefault();
                void confirmDelete();
              }}
              disabled={deleting}
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
            >
              {deleting ? "删除中…" : "确认删除"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog
        open={!!companyDeleteTarget}
        onOpenChange={(o) => {
          if (!o) {
            setCompanyDeleteTarget(null);
            setCompanyDeleteAssets(false);
          }
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>删除企业 · {companyDeleteTarget?.name}</AlertDialogTitle>
            <AlertDialogDescription asChild>
              <div className="space-y-3">
                <p>此操作将永久删除该企业及其资产范围配置，不可撤销。</p>
                <label
                  htmlFor="delete-assets-opt"
                  className="flex cursor-pointer items-center gap-2.5 rounded-md border p-3 hover:bg-muted/50"
                >
                  <Checkbox
                    id="delete-assets-opt"
                    checked={companyDeleteAssets}
                    onCheckedChange={(v) => setCompanyDeleteAssets(!!v)}
                  />
                  <span className="text-sm leading-snug">
                    同时删除该企业下的所有资产
                    <span className="block text-xs text-muted-foreground">不勾选则保留资产，仅取消归属关系</span>
                  </span>
                </label>
              </div>
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={companyDeleting}>取消</AlertDialogCancel>
            <AlertDialogAction
              onClick={(e) => {
                e.preventDefault();
                void confirmDeleteCompany();
              }}
              disabled={companyDeleting}
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
            >
              {companyDeleting ? "删除中…" : "确认删除"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

function AssetCard({
  cols,
  loaded,
  total,
  page,
  size,
  onSize,
  onPage,
  rows: dataRows,
  selected,
  onToggleAll,
  children,
}: {
  cols: string[];
  loaded: boolean;
  total: number;
  page: number;
  size: number;
  onSize: React.Dispatch<React.SetStateAction<number>>;
  onPage: React.Dispatch<React.SetStateAction<number>>;
  rows?: Asset[];
  selected?: Set<number>;
  onToggleAll?: (ids: number[]) => void;
  children: React.ReactNode;
}) {
  const childRows = React.Children.toArray(children);
  const pageCount = Math.max(1, Math.ceil(total / size));
  const start = total === 0 ? 0 : page * size + 1;
  const end = page * size + childRows.length;

  const pageIds = dataRows?.map((r) => r.id) ?? [];
  const allSelected = pageIds.length > 0 && selected != null && pageIds.every((id) => selected.has(id));
  const someSelected = selected != null && pageIds.some((id) => selected.has(id));

  return (
    <Card className="flex min-h-0 flex-1 flex-col overflow-hidden py-0">
      <div className="min-h-0 flex-1 overflow-auto scrollbar-thin scrollbar-track-transparent">
        <Table>
          <TableHeader className="sticky top-0 z-10 bg-card">
            <TableRow>
              {cols.map((c, i) =>
                c === "" && i === 0 && onToggleAll ? (
                  <TableHead key={i} className="w-8 pr-0">
                    <Checkbox
                      checked={allSelected ? true : someSelected ? "indeterminate" : false}
                      onCheckedChange={() => onToggleAll(pageIds)}
                    />
                  </TableHead>
                ) : (
                  <TableHead key={c + i}>{c}</TableHead>
                ),
              )}
            </TableRow>
          </TableHeader>
          <TableBody>
            {childRows.length > 0 ? (
              childRows
            ) : (
              <TableRow>
                <TableCell colSpan={cols.length} className="py-12 text-center text-sm text-muted-foreground">
                  {loaded ? "暂无数据。" : "加载中…"}
                </TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
      </div>
      {total > 0 && (
        <div className="flex shrink-0 items-center gap-2 border-t px-3 py-1.5 text-xs text-muted-foreground">
          <Select value={String(size)} onValueChange={(v) => onSize(Number(v))}>
            <SelectTrigger size="sm" className="h-7 w-24">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectGroup>
                {PAGE_SIZES.map((n) => (
                  <SelectItem key={n} value={String(n)}>
                    {n} / 页
                  </SelectItem>
                ))}
              </SelectGroup>
            </SelectContent>
          </Select>
          <span className="tabular-nums">
            {start}–{end} / {total}
          </span>
          {pageCount > 1 && (
            <div className="flex items-center gap-2">
              <Button
                variant="outline"
                size="icon"
                className="size-7"
                disabled={page <= 0}
                onClick={() => onPage((p) => Math.max(0, p - 1))}
              >
                <ChevronLeftIcon />
              </Button>
              <span className="tabular-nums">
                {page + 1} / {pageCount}
              </span>
              <Button
                variant="outline"
                size="icon"
                className="size-7"
                disabled={page + 1 >= pageCount}
                onClick={() => onPage((p) => Math.min(pageCount - 1, p + 1))}
              >
                <ChevronRightIcon />
              </Button>
            </div>
          )}
        </div>
      )}
    </Card>
  );
}

// recordText 把解析值压成一行：数组用逗号连接，空值统一显示为 —。
function recordText(a: Asset): string {
  const v = a.record_value;
  const text = Array.isArray(v) ? v.join(", ") : (v ?? "");
  return text.trim() || "—";
}

// 归属企业单元格：企业名可点，直接打开该企业的资产汇总（对应设计稿的 rowlink）。
function CompanyCell({ id, name, onOpen }: { id?: number; name: string; onOpen: (id: number) => void }) {
  if (!id || !name) return <span className="text-xs text-muted-foreground">未归属</span>;
  return (
    <button
      type="button"
      onClick={() => onOpen(id)}
      className="max-w-[10rem] truncate text-left text-xs underline-offset-4 hover:text-primary hover:underline"
      title={`查看 ${name} 的资产汇总`}
    >
      {name}
    </button>
  );
}

const NO_FINDING = { critical: 0, high: 0, medium: 0, low: 0 };

// 关联发现单元格：读 /exploration/findings/asset-tree 的聚合计数。
function FindingCell({
  id,
  index,
}: {
  id: number;
  index: Map<number, { critical: number; high: number; medium: number; low: number }>;
}) {
  return <SeverityBar counts={index.get(id) ?? NO_FINDING} />;
}

function LastSeen({ iso }: { iso?: string }) {
  return (
    <span className="whitespace-nowrap text-[11px] text-muted-foreground" title={iso ?? ""}>
      {relTime(iso)}
    </span>
  );
}

function DeleteAssetButton({ id, label, onDelete }: { id: number; label: string; onDelete: (ids: number[]) => void }) {
  return (
    <Button
      variant="ghost"
      size="icon"
      className="size-7 text-muted-foreground hover:text-destructive"
      onClick={() => onDelete([id])}
      aria-label={`删除资产 ${label}`}
    >
      <Trash2Icon className="size-3.5" />
    </Button>
  );
}

function Chips({ items, mono }: { items: string[]; mono?: boolean }) {
  const clean = items.filter(Boolean);
  if (clean.length === 0) return <span className="text-xs text-muted-foreground">—</span>;
  return (
    <div className="flex flex-wrap gap-1">
      {clean.map((s, i) => (
        <Badge key={i} variant="outline" className={cn("text-[10px]", mono && "font-mono")}>
          {s}
        </Badge>
      ))}
    </div>
  );
}

function CompanyAvatar({ name, logo }: { name: string; logo?: string }) {
  const initial = (name.trim()[0] ?? "?").toUpperCase();
  return (
    <Avatar className="size-7 shrink-0">
      {logo ? <AvatarImage src={logo} alt={name} /> : null}
      <AvatarFallback className="text-xs">{initial}</AvatarFallback>
    </Avatar>
  );
}

// 后端返回的 warnings 说的是既有数据问题（不是本次提交的行有错），保存本身已经
// 成功。给更长的停留时间，因为它需要用户去处理具体的资产，扫一眼标题不够。
function showScopeWarnings(warnings?: string[]) {
  for (const warning of warnings ?? []) {
    toast.warning(warning, { duration: 15000 });
  }
}

function savedScopeRules(company: Company): CompanyScopeRule[] {
  return (company.scope ?? [])
    .map((scope) => ({ kind: scope.kind, value: scope.raw.trim() }))
    .filter((scope) => scope.value);
}

function savedScopeText(company: Company): string {
  return savedScopeRules(company)
    .map((scope) => scope.value)
    .join("\n");
}

// 新增企业使用与任务、LLM 编辑一致的右侧抽屉。
function CompanyDialog({ onSaved }: { onSaved: () => void }) {
  const [open, setOpen] = React.useState(false);
  const [name, setName] = React.useState("");
  const [scopeText, setScopeText] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const parsedScope = React.useMemo(() => parseCompanyScopeText(scopeText), [scopeText]);

  React.useEffect(() => {
    if (!open) return;
    setName("");
    setScopeText("");
  }, [open]);

  const submit = async () => {
    if (!name.trim()) {
      toast.error("请填写企业名称");
      return;
    }
    if (parsedScope.errors.length > 0) {
      toast.error("请修正无效的资产范围");
      return;
    }
    setBusy(true);
    try {
      const res = await api.createCompany(name.trim(), parsedScope.rules);
      const added = res.scope_added ?? 0;
      const invalid = res.scope_invalid ?? 0;
      if (invalid > 0) toast.warning(`已创建企业，添加 ${added} 条范围；${invalid} 行无效`);
      else toast.success(`已创建企业，添加 ${added} 条范围`);
      setOpen(false);
      onSaved();
    } catch (e) {
      const msg = String((e as Error)?.message ?? e);
      if (/:\s*409$/.test(msg)) toast.error("企业已存在，请换个名称");
      else toast.error(`保存失败：${msg}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Sheet open={open} onOpenChange={setOpen}>
      <SheetTrigger asChild>
        <Button size="sm">
          <BuildingIcon data-icon="inline-start" /> 新增企业
        </Button>
      </SheetTrigger>
      <SheetContent className="w-full! max-w-none! gap-0 p-0 sm:w-[520px]! sm:max-w-[520px]!">
        <SheetHeader className="border-b p-6">
          <SheetTitle>新增企业</SheetTitle>
          <SheetDescription>配置企业及其资产范围。关键词只作为 Agent 提示，不会自动归属资产。</SheetDescription>
        </SheetHeader>
        <div className="flex-1 overflow-y-auto p-6">
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="cn-name">企业名称</FieldLabel>
              <Input
                id="cn-name"
                placeholder="如 Acme Corp（名称唯一）"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </Field>
            <ScopeTextEditor id="cn-scope" value={scopeText} onValueChange={setScopeText} parsed={parsedScope} />
          </FieldGroup>
        </div>
        <SheetFooter className="flex-row justify-end gap-2 border-t p-4">
          <Button variant="outline" onClick={() => setOpen(false)} disabled={busy}>
            取消
          </Button>
          <Button onClick={submit} disabled={busy || !name.trim() || parsedScope.errors.length > 0}>
            {busy ? "保存中…" : "保存"}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  );
}

// 编辑（覆盖）资产范围弹窗
function EditScopeDialog({ company, onSaved }: { company: Company; onSaved: () => void }) {
  const [open, setOpen] = React.useState(false);
  const [scopeText, setScopeText] = React.useState("");
  const [reason, setReason] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const preservedScopeRules = React.useMemo(() => savedScopeRules(company), [company]);
  const parsedScope = React.useMemo(
    () => parseCompanyScopeText(scopeText, { preservedRules: preservedScopeRules }),
    [preservedScopeRules, scopeText],
  );

  React.useEffect(() => {
    if (!open) return;
    setScopeText(savedScopeText(company));
    setReason("");
  }, [open, company]);

  const submit = async () => {
    if (parsedScope.errors.length > 0) {
      toast.error("请修正无效的资产范围");
      return;
    }
    setBusy(true);
    try {
      const res = await api.updateCompanyScope(company.id, parsedScope.rules, reason);
      const errCount = res.invalid ?? 0;
      if (errCount > 0) toast.warning(`已保存；${errCount} 行无效`);
      else toast.success(`范围已更新，共 ${res.added} 条`);
      showScopeWarnings(res.warnings);
      setOpen(false);
      onSaved();
    } catch (e) {
      toast.error(`保存失败：${String((e as Error)?.message ?? e)}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button variant="outline" size="sm" className="h-7">
          编辑
        </Button>
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>编辑资产范围 · {company.name}</DialogTitle>
          <DialogDescription>
            编辑后将替换全部现有范围。ICP 精确匹配资产，企业关键词仅作为 Agent 提示。
          </DialogDescription>
        </DialogHeader>
        <FieldGroup className="py-2">
          <ScopeTextEditor
            id={`edit-company-scope-${company.id}`}
            value={scopeText}
            onValueChange={setScopeText}
            parsed={parsedScope}
          />
          <Field>
            <FieldLabel htmlFor="es-reason">归属依据（可选）</FieldLabel>
            <Input
              id="es-reason"
              placeholder="如 证书 / whois / ASN 佐证"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
            />
          </Field>
        </FieldGroup>
        <DialogFooter>
          <Button variant="outline" onClick={() => setOpen(false)} disabled={busy}>
            取消
          </Button>
          <Button onClick={submit} disabled={busy || parsedScope.errors.length > 0}>
            {busy ? "保存中…" : "覆盖保存"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// 追加资产范围弹窗
function AppendScopeDialog({ company, onSaved }: { company: Company; onSaved: () => void }) {
  const [open, setOpen] = React.useState(false);
  const [scopeText, setScopeText] = React.useState("");
  const [reason, setReason] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const parsedScope = React.useMemo(() => parseCompanyScopeText(scopeText), [scopeText]);

  React.useEffect(() => {
    if (!open) return;
    setScopeText("");
    setReason("");
  }, [open]);

  const submit = async () => {
    if (parsedScope.rules.length === 0) {
      toast.error("请填写要追加的范围");
      return;
    }
    if (parsedScope.errors.length > 0) {
      toast.error("请修正无效的资产范围");
      return;
    }
    setBusy(true);
    try {
      const res = await api.addCompanyScope(company.id, parsedScope.rules, reason);
      const errCount = res.invalid ?? 0;
      if (errCount > 0) toast.warning(`已保存；${errCount} 行无效`);
      else toast.success(`已追加 ${res.added} 条范围`);
      showScopeWarnings(res.warnings);
      setOpen(false);
      onSaved();
    } catch (e) {
      toast.error(`保存失败：${String((e as Error)?.message ?? e)}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button variant="outline" size="sm" className="h-7">
          追加
        </Button>
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>追加资产范围 · {company.name}</DialogTitle>
          <DialogDescription>新范围会追加到现有范围。ICP 精确匹配资产，企业关键词仅作为 Agent 提示。</DialogDescription>
        </DialogHeader>
        <FieldGroup className="py-2">
          <ScopeTextEditor
            id={`append-company-scope-${company.id}`}
            value={scopeText}
            onValueChange={setScopeText}
            parsed={parsedScope}
          />
          <Field>
            <FieldLabel htmlFor="as-reason">归属依据（可选）</FieldLabel>
            <Input
              id="as-reason"
              placeholder="如 证书 / whois / ASN 佐证"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
            />
          </Field>
        </FieldGroup>
        <DialogFooter>
          <Button variant="outline" onClick={() => setOpen(false)} disabled={busy}>
            取消
          </Button>
          <Button onClick={submit} disabled={busy || parsedScope.rules.length === 0 || parsedScope.errors.length > 0}>
            {busy ? "保存中…" : "追加"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
