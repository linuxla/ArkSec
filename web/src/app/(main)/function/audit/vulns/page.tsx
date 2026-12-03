"use client";

// 代码审计 · 漏洞管理（设计稿 #view-audit-vulns 对齐实现）：
// 全部项目的漏洞工单池 · 多引擎结果聚合去重。状态页签（全部/待处理/处理中/
// 已修复/已加白/误报）→ 筛选条（严重程度/分类/复核结果/来源/扫描引擎 + 搜索）
// → 漏洞表格（标题·严重程度·状态·复核结果·分类·所属项目·来源·发现文件·引擎）
// → 列配置 / 导出 CSV。

import * as React from "react";

import Link from "next/link";

import { Columns3Icon, DownloadIcon, SearchIcon } from "lucide-react";
import { toast } from "sonner";

import { EngineBadge, SeverityBadge, VerifyBadge, VulnStatusBadge } from "@/components/audit-ui";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import { useT } from "@/lib/i18n";
import type { AuditProject, AuditVuln } from "@/lib/types";
import { cn } from "@/lib/utils";

const STATUS_TABS: { key: string; label: string; labelKey: string }[] = [
  { key: "all", label: "全部", labelKey: "vuln.stAll" },
  { key: "pending", label: "待处理", labelKey: "vuln.stPending" },
  { key: "processing", label: "处理中", labelKey: "vuln.stProcessing" },
  { key: "fixed", label: "已修复", labelKey: "vuln.stFixed" },
  { key: "whitelisted", label: "已加白", labelKey: "vuln.stWhitelisted" },
  { key: "false_positive", label: "误报", labelKey: "vuln.stFalsePositive" },
];

// 列配置：可隐藏次要列，偏好存 localStorage。
const ALL_COLUMNS = [
  { key: "severity", label: "严重程度", labelKey: "vuln.colSeverity" },
  { key: "status", label: "状态", labelKey: "vuln.colStatus" },
  { key: "verify", label: "复核结果", labelKey: "vuln.colVerify" },
  { key: "category", label: "分类", labelKey: "vuln.colCategory" },
  { key: "project", label: "所属项目", labelKey: "vuln.colProject" },
  { key: "source", label: "来源", labelKey: "vuln.colSource" },
  { key: "file", label: "发现文件", labelKey: "vuln.colFile" },
  { key: "engines", label: "扫描引擎", labelKey: "vuln.colEngines" },
];
const COL_PREF_KEY = "artex_audit_vuln_columns";

export default function AuditVulnsPage() {
  const t = useT();
  const [vulns, setVulns] = React.useState<AuditVuln[]>([]);
  const [total, setTotal] = React.useState(0);
  const [counts, setCounts] = React.useState<Record<string, number>>({});
  const [categories, setCategories] = React.useState<string[]>([]);
  const [statusTab, setStatusTab] = React.useState("all");
  const [severity, setSeverity] = React.useState("all");
  const [category, setCategory] = React.useState("all");
  const [verify, setVerify] = React.useState("all");
  const [source, setSource] = React.useState("all");
  const [engine, setEngine] = React.useState("all");
  const [q, setQ] = React.useState("");
  const [debouncedQ, setDebouncedQ] = React.useState("");
  const [loading, setLoading] = React.useState(true);
  const [hiddenCols, setHiddenCols] = React.useState<string[]>([]);
  const [projectId, setProjectId] = React.useState(0);
  const [projects, setProjects] = React.useState<AuditProject[]>([]);
  const [selected, setSelected] = React.useState<Set<number>>(new Set());

  const toggleSelect = (id: number) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
      }
      return next;
    });
  };
  // 全选范围 = 当前筛选结果页（不含已隐藏列影响）。
  const allSelected = vulns.length > 0 && vulns.every((v) => selected.has(v.id));
  const toggleSelectAll = () => {
    setSelected(allSelected ? new Set() : new Set(vulns.map((v) => v.id)));
  };

  React.useEffect(() => {
    try {
      const raw = localStorage.getItem(COL_PREF_KEY);
      if (raw) setHiddenCols(JSON.parse(raw));
    } catch {
      /* ignore */
    }
    const sp = new URLSearchParams(window.location.search);
    const pid = Number(sp.get("project_id") ?? 0);
    if (pid) setProjectId(pid);
    api
      .auditProjects({ limit: 500 })
      .then((r) => setProjects(r.projects ?? []))
      .catch(() => {
        /* 项目列表拉取失败仅影响筛选下拉选项，不阻塞页面 */
      });
  }, []);

  // 切换所属项目时同步 URL，刷新/分享链接后筛选保持。
  const changeProject = (v: string) => {
    const pid = v === "all" ? 0 : Number(v);
    setProjectId(pid);
    const sp = new URLSearchParams(window.location.search);
    if (pid) sp.set("project_id", String(pid));
    else sp.delete("project_id");
    const qs = sp.toString();
    window.history.replaceState(null, "", window.location.pathname + (qs ? `?${qs}` : ""));
  };

  React.useEffect(() => {
    const t = setTimeout(() => setDebouncedQ(q), 400);
    return () => clearTimeout(t);
  }, [q]);

  const load = React.useCallback(() => {
    setLoading(true);
    api
      .auditVulns({
        q: debouncedQ,
        status: statusTab === "all" ? "" : statusTab,
        severity: severity === "all" ? "" : severity,
        category: category === "all" ? "" : category,
        verify: verify === "all" ? "" : verify,
        source: source === "all" ? "" : source,
        engine: engine === "all" ? "" : engine,
        project_id: projectId || undefined,
        limit: 100,
      })
      .then((r) => {
        setVulns(r.vulns ?? []);
        setTotal(r.total);
        setCounts(r.counts ?? {});
        setCategories(r.categories ?? []);
      })
      .catch((e) => toast.error(t("vuln.errLoad", "加载漏洞池失败：{msg}", { msg: (e as Error).message })))
      .finally(() => setLoading(false));
  }, [debouncedQ, statusTab, severity, category, verify, source, engine, projectId]);

  React.useEffect(load, [load]);

  const tabCount = (key: string) =>
    key === "all" ? Object.values(counts).reduce((a, b) => a + b, 0) : (counts[key] ?? 0);

  const toggleCol = (key: string) => {
    setHiddenCols((prev) => {
      const next = prev.includes(key) ? prev.filter((k) => k !== key) : [...prev, key];
      localStorage.setItem(COL_PREF_KEY, JSON.stringify(next));
      return next;
    });
  };

  const col = (key: string) => hiddenCols.includes(key);

  return (
    <div className="flex flex-col gap-4 pb-8">
      {/* 页头 */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="font-semibold text-xl tracking-tight">{t("vuln.title", "漏洞管理")}</h1>
          <p className="mt-1 text-muted-foreground text-sm">
            {t("vuln.subtitle", "全部项目的漏洞工单池 · 多引擎结果已聚合去重")}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <ColumnConfigPopover hiddenCols={hiddenCols} onToggle={toggleCol} />
          <Button
            variant="outline"
            size="sm"
            onClick={async () => {
              try {
                const sp = new URLSearchParams({
                  status: statusTab === "all" ? "" : statusTab,
                  severity: severity === "all" ? "" : severity,
                });
                window.open(`/api/audit/vulns/export?${sp}`, "_blank");
              } catch {
                toast.error(t("vuln.errExport", "导出失败"));
              }
            }}
          >
            <DownloadIcon className="size-4" /> {t("common.export", "导出")}
          </Button>
        </div>
      </div>

      {/* 状态页签 */}
      <Tabs value={statusTab} onValueChange={setStatusTab}>
        <TabsList>
          {STATUS_TABS.map((tab) => (
            <TabsTrigger key={tab.key} value={tab.key}>
              {t(tab.labelKey as never, tab.label)}
              <span className="ml-1 text-[10px] text-muted-foreground tabular-nums">{tabCount(tab.key)}</span>
            </TabsTrigger>
          ))}
        </TabsList>
      </Tabs>

      {/* 筛选条 */}
      <div className="flex flex-wrap items-center gap-2">
        <FilterSelect
          value={projectId ? String(projectId) : "all"}
          onChange={changeProject}
          label={t("vuln.colProject", "所属项目")}
          options={projects.map((p) => [String(p.id), p.name] as [string, string])}
        />
        <FilterSelect
          value={severity}
          onChange={setSeverity}
          label={t("vuln.colSeverity", "严重程度")}
          options={[
            ["critical", t("sev.critical", "严重")],
            ["high", t("sev.high", "高危")],
            ["medium", t("sev.medium", "中危")],
            ["low", t("sev.low", "低危")],
          ]}
        />
        <FilterSelect
          value={category}
          onChange={setCategory}
          label={t("vuln.colCategory", "分类")}
          options={categories.map((c) => [c, c] as [string, string])}
        />
        <FilterSelect
          value={verify}
          onChange={setVerify}
          label={t("vuln.colVerify", "复核结果")}
          options={[
            ["verified", t("vuln.verifyOk", "已验证")],
            ["unverified", t("vuln.verifyUn", "未验证")],
            ["not_reachable", t("vuln.verifyUnreachable", "目标不可达")],
          ]}
        />
        <FilterSelect
          value={source}
          onChange={setSource}
          label={t("vuln.colSource", "来源")}
          options={[
            ["SAST", "SAST"],
            ["SCA", "SCA"],
            ["gitleaks", "Gitleaks"],
            ["opengrep", "OpenGrep"],
          ]}
        />
        <FilterSelect
          value={engine}
          onChange={setEngine}
          label={t("vuln.colEngines", "扫描引擎")}
          options={[
            ["LogicAgent", t("vuln.engineLLM", "LLM 审计")],
            ["Gitleaks", "Gitleaks"],
            ["OpenGrep", "OpenGrep"],
          ]}
        />
        <div className="relative ml-auto w-56">
          <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
          <Input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder={t("vuln.searchPlaceholder", "在结果中搜索标题...")}
            className="h-8 pl-8 text-xs"
          />
        </div>
      </div>

      {/* 漏洞表格 */}
      <Card className="px-0 py-0">
        <div className="border-b px-3 py-2 font-medium text-sm">
          {t("vuln.listLabel", "漏洞列表")}{" "}
          <span className="font-normal text-muted-foreground text-xs">
            {t("vuln.listSub", "当前项目的漏洞明细 · 已过滤")}
          </span>
        </div>
        {/* table-fixed + 比例列宽：标题列限宽防止单列吃掉全部富余空间把状态类
            列挤到最右；窄屏在卡片内横向滚动（min-w 兜底）。 */}
        <Table className="min-w-[64rem] table-fixed">
          <TableHeader>
            <TableRow className="hover:bg-transparent">
              <TableHead className="w-10">
                <Checkbox
                  aria-label={t("vuln.selectPage", "全选当前页")}
                  checked={allSelected}
                  onCheckedChange={toggleSelectAll}
                  className="translate-y-[2px]"
                />
              </TableHead>
              <TableHead className="w-[32%]">{t("vuln.colTitle", "漏洞标题")}</TableHead>
              {!col("severity") && <TableHead className="w-[8%]">{t("vuln.colSeverity", "严重程度")}</TableHead>}
              {!col("status") && <TableHead className="w-[8%]">{t("vuln.colStatus", "状态")}</TableHead>}
              {!col("verify") && <TableHead className="w-[9%]">{t("vuln.colVerify", "复核结果")}</TableHead>}
              {!col("category") && <TableHead className="w-[8%]">{t("vuln.colCategory", "分类")}</TableHead>}
              {!col("project") && <TableHead className="w-[10%]">{t("vuln.colProject", "所属项目")}</TableHead>}
              {!col("source") && <TableHead className="w-[7%]">{t("vuln.colSource", "来源")}</TableHead>}
              {!col("file") && <TableHead className="w-[10%]">{t("vuln.colFile", "发现文件")}</TableHead>}
              {!col("engines") && <TableHead className="w-[8%]">{t("vuln.colEngines", "扫描引擎")}</TableHead>}
            </TableRow>
          </TableHeader>
          <TableBody>
            {loading && vulns.length === 0 && (
              <TableRow>
                <TableCell colSpan={10} className="h-28 text-center text-muted-foreground text-sm">
                  <Spinner className="mr-2 inline size-4" /> {t("common.loading", "加载中…")}
                </TableCell>
              </TableRow>
            )}
            {!loading && vulns.length === 0 && (
              <TableRow>
                <TableCell colSpan={10} className="h-28 text-center text-muted-foreground text-sm">
                  {t("vuln.noMatch", "没有符合条件的漏洞工单。")}
                </TableCell>
              </TableRow>
            )}
            {vulns.map((v) => (
              <TableRow
                key={v.id}
                className="cursor-pointer"
                onClick={() => (window.location.href = `/function/audit/vulns/detail?id=${v.id}`)}
              >
                <TableCell onClick={(e) => e.stopPropagation()}>
                  <Checkbox
                    aria-label={`选择 ${v.title}`}
                    checked={selected.has(v.id)}
                    onCheckedChange={() => toggleSelect(v.id)}
                    className="translate-y-[2px]"
                  />
                </TableCell>
                <TableCell title={v.title}>
                  <div className="flex min-w-0 items-center gap-2">
                    <Link
                      href={`/function/audit/vulns/detail?id=${v.id}`}
                      className="truncate font-medium text-foreground hover:underline"
                      onClick={(e) => e.stopPropagation()}
                    >
                      {v.title}
                    </Link>
                    {v.vuln_no && (
                      <span className="shrink-0 font-mono text-[10px] text-muted-foreground">{v.vuln_no}</span>
                    )}
                  </div>
                </TableCell>
                {!col("severity") && (
                  <TableCell>
                    <SeverityBadge severity={v.severity} />
                  </TableCell>
                )}
                {!col("status") && (
                  <TableCell>
                    <VulnStatusBadge status={v.status} />
                  </TableCell>
                )}
                {!col("verify") && (
                  <TableCell>
                    <VerifyBadge verify={v.verify_result} />
                  </TableCell>
                )}
                {!col("category") && (
                  <TableCell title={v.category}>
                    <div className="truncate text-xs">{v.category || "—"}</div>
                  </TableCell>
                )}
                {!col("project") && (
                  <TableCell>
                    <Link
                      href={`/function/audit/detail?id=${v.project_id}`}
                      className="block truncate text-muted-foreground text-xs hover:text-foreground hover:underline"
                      title={v.project_name}
                    >
                      {v.project_name}
                    </Link>
                  </TableCell>
                )}
                {!col("source") && (
                  <TableCell>
                    <span
                      className={cn(
                        "text-xs",
                        v.source === "渗透 Agent"
                          ? "font-medium text-emerald-600 dark:text-emerald-400"
                          : "text-muted-foreground",
                      )}
                    >
                      {v.source}
                    </span>
                  </TableCell>
                )}
                {!col("file") && (
                  <TableCell title={`${v.file_path}${v.line_no ? `:${v.line_no}` : ""}`}>
                    <div className="truncate font-mono text-emerald-600 text-xs dark:text-emerald-400">
                      {v.file_path}
                      {v.line_no ? `:${v.line_no}` : ""}
                    </div>
                  </TableCell>
                )}
                {!col("engines") && (
                  <TableCell>
                    <span className="flex flex-wrap gap-1">
                      {v.engines.map((e) => (
                        <EngineBadge key={e} name={e} />
                      ))}
                    </span>
                  </TableCell>
                )}
              </TableRow>
            ))}
          </TableBody>
        </Table>
        <div className="flex items-center gap-3 border-t px-3 py-2 text-muted-foreground text-xs">
          <span>{t("common.totalN", "共 {n} 条", { n: total })}</span>
          {selected.size > 0 && (
            <span className="font-medium text-foreground">
              {t("common.selectedN", "已选 {n} 条", { n: selected.size })}
              <button
                type="button"
                className="ml-2 text-muted-foreground underline hover:text-foreground"
                onClick={() => setSelected(new Set())}
              >
                {t("common.clearSelection", "清空选择")}
              </button>
            </span>
          )}
        </div>
      </Card>
    </div>
  );
}

function FilterSelect({
  value,
  onChange,
  label,
  options,
}: {
  value: string;
  onChange: (v: string) => void;
  label: string;
  options: [string, string][];
}) {
  const t = useT();
  return (
    <Select value={value} onValueChange={onChange}>
      <SelectTrigger size="sm" className="h-8 w-36">
        <SelectValue placeholder={label} />
      </SelectTrigger>
      <SelectContent>
        <SelectGroup>
          <SelectItem value="all">{`${label}: ${t("common.all", "全部")}`}</SelectItem>
          {options.map(([v, l]) => (
            <SelectItem key={v} value={v}>
              {l}
            </SelectItem>
          ))}
        </SelectGroup>
      </SelectContent>
    </Select>
  );
}

function ColumnConfigPopover({ hiddenCols, onToggle }: { hiddenCols: string[]; onToggle: (key: string) => void }) {
  const t = useT();
  return (
    <Popover>
      <PopoverTrigger asChild>
        <Button variant="outline" size="sm">
          <Columns3Icon className="size-4" /> {t("vuln.colConfig", "列配置")}
        </Button>
      </PopoverTrigger>
      <PopoverContent align="end" className="w-44">
        <Label className="mb-2 block text-muted-foreground text-xs">{t("vuln.showCols", "显示列")}</Label>
        <div className="space-y-2">
          {ALL_COLUMNS.map((c) => (
            <div key={c.key} className="flex items-center justify-between text-xs">
              <span>{t(c.labelKey as never, c.label)}</span>
              <Switch checked={!hiddenCols.includes(c.key)} onCheckedChange={() => onToggle(c.key)} />
            </div>
          ))}
        </div>
      </PopoverContent>
    </Popover>
  );
}
