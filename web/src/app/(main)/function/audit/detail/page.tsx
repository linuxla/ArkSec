"use client";

// 代码审计 · 分析项目详情（设计稿 #view-audit-project 对齐实现）：
// 头部卡（项目名 + 扫描状态 + 最近 Commit / 总耗时 / 漏洞总数 / 扫描引擎 +
// 分享 / 下载报告 / 触发扫描）→ 页签：威胁建模 / 组件清单 (SCA) / 扫描历史 / 仓库配置。

import * as React from "react";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";

import {
  ArrowLeftIcon,
  CheckIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  CopyIcon,
  DownloadIcon,
  Loader2Icon,
  PauseIcon,
  PlayIcon,
  RefreshCwIcon,
  SendHorizontalIcon,
  Share2Icon,
  SquareIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { DetailStat, engineLabel, fmtDuration, fmtTime, ScanStatusBadge, VulnCountChips } from "@/components/audit-ui";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Field, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Progress } from "@/components/ui/progress";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import type { AuditChatMessage, AuditComponent, AuditCoverageUnit, AuditProject, AuditRunMetadata, AuditScan, AuditSCAVuln, AuditThreatModel, LLMRecordDetail, LLMRecordItem } from "@/lib/types";
import { cn } from "@/lib/utils";

// useSearchParams must sit under a Suspense boundary for static export.
export default function AuditProjectDetailPage() {
  return (
    <React.Suspense
      fallback={<div className="flex h-64 items-center justify-center text-sm text-muted-foreground">加载中…</div>}
    >
      <ProjectDetail />
    </React.Suspense>
  );
}

function ProjectDetail() {
  const router = useRouter();
  const sp = useSearchParams();
  const id = Number(sp.get("id") ?? 0);
  const [project, setProject] = React.useState<AuditProject | null>(null);
  const [scans, setScans] = React.useState<AuditScan[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [scanning, setScanning] = React.useState(false);
  // 下载报告导出中（hooks 必须全部位于提前 return 之前）。
  const [exporting, setExporting] = React.useState(false);
  // SCA 组件全量行（API 拉取）与正在反编译的组件 id。
  const [deps, setDeps] = React.useState<Awaited<ReturnType<typeof api.auditComponents>>["components"]>([]);
  const [matId, setMatId] = React.useState<number | null>(null);
  // SCA CVE 命中明细（OSV 数据源），按 component_id 分组给组件行打徽标。
  const [scaVulns, setScaVulns] = React.useState<AuditSCAVuln[]>([]);
  const [scaModeInfo, setScaModeInfo] = React.useState<{ mode: string; data_date: string; note?: string } | null>(null);
  // 实时扫描进度（scan-state 轮询），running 时每 2s 拉取一次。
  const [prog, setProg] = React.useState<{
    status: string;
    phase?: string;
    intent_done?: number;
    intent_total?: number;
    elapsed_ms?: number;
    error?: string;
  } | null>(null);

  const load = React.useCallback(() => {
    if (!id) return;
    setLoading(true);
    api
      .auditProject(id)
      .then((r) => {
        setProject(r.project);
        setScans(r.scans ?? []);
      })
      .catch((e) => toast.error("加载项目失败：" + (e as Error).message))
      .finally(() => setLoading(false));
    // SCA 组件清单（全量行，供反编译操作）；独立拉取，失败不阻塞详情。
    api
      .auditComponents(id)
      .then((r) => setDeps(r.components ?? []))
      .catch(() => setDeps([]));
    // SCA CVE 命中明细（OSV）；独立拉取，失败不阻塞详情。
    api
      .auditSCAVulns(id)
      .then((r) => {
        setScaVulns(r.vulns ?? []);
        setScaModeInfo({ mode: r.mode, data_date: r.data_date, note: r.note });
      })
      .catch(() => {
        setScaVulns([]);
        setScaModeInfo(null);
      });
  }, [id]);

  React.useEffect(load, [load]);

  // CVE 命中按组件分组（渲染徽标用）。
  const cveByComp = React.useMemo(() => {
    const m = new Map<number, AuditSCAVuln[]>();
    for (const v of scaVulns) {
      const arr = m.get(v.component_id) ?? [];
      arr.push(v);
      m.set(v.component_id, arr);
    }
    return m;
  }, [scaVulns]);

  // 按需反编译一个组件 jar（javadeps Materialize：sources jar 优先，其次反编译器）。
  const materialize = async (cid: number) => {
    if (!project) return;
    setMatId(cid);
    try {
      const r = await api.auditMaterializeComponent(project.id, cid);
      if (r.state === "cached") {
        toast.info(`源码已存在（${r.files} 个 .java），位于 deps/ 目录`);
      } else {
        toast.success(`反编译完成：${r.files} 个 .java（${r.decompiler ?? "decompiler"}）`);
      }
      setDeps((prev) => prev.map((d) => (d.id === cid ? { ...d, materialized: true } : d)));
    } catch (e) {
      toast.error("反编译失败：" + (e as Error).message);
    } finally {
      setMatId(null);
    }
  };

  // 扫描进行中：轮询进度；结束后刷新一次详情（统计/概览由扫描落库）。
  React.useEffect(() => {
    if (project?.scan_status !== "running") {
      setProg(null);
      return;
    }
    let alive = true;
    const tick = async () => {
      try {
        const st = await api.auditScanState(project!.id);
        if (!alive) return;
        setProg(st);
        if (st.status === "done" || st.status === "failed" || st.status === "stopped") {
          load();
        }
      } catch {
        // 轮询失败静默，下一轮重试
      }
    };
    void tick();
    const timer = setInterval(tick, 2000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [project?.scan_status, project?.id, load]);

  // ── 验证靶场（POC 验证阶段懒拉起）───────────────────────────────
  // 任务流程不再预构建/预启动 WEB 源码镜像：靶场目标在漏洞闭环验证阶段由
  // 后端按需「构建镜像 → 拉起靶标」（ensureProjectTarget），此处无构建状态
  // 展示与手动构建入口；靶场目标与执行证据见漏洞详情页沙箱验证面板。

  const triggerScan = async () => {
    if (!project) return;
    setScanning(true);
    try {
      await api.auditTriggerScan(project.id);
      toast.success("扫描已开始，可在下方查看实时进度");
      load();
    } catch (e) {
      toast.error("触发失败：" + (e as Error).message);
    } finally {
      setScanning(false);
    }
  };

  // 停止任务：对进行中/停止中的扫描发出停止指令（引擎当前批次跑完落 stopped）。
  const [stoppingScan, setStoppingScan] = React.useState(false);
  // 暂停/继续：批次边界协作式挂起与恢复（引擎当前批次跑完落 paused，
  // 恢复时按暂停时长折算剩余预算）。
  const [togglingPause, setTogglingPause] = React.useState(false);
  const runningScan = scans.find((sc) => sc.status === "running" || sc.status === "stopping");
  const pausedScan = scans.find((sc) => sc.status === "paused" || sc.status === "pausing");
  const activeScan = runningScan ?? pausedScan;
  const togglePause = async () => {
    const sc = pausedScan ?? runningScan;
    if (!sc) return;
    setTogglingPause(true);
    try {
      if (pausedScan) {
        await api.auditResumeScan(sc.id);
        toast.success("继续指令已发送");
      } else {
        await api.auditPauseScan(sc.id);
        toast.success("暂停指令已发送，当前批次完成后挂起");
      }
      load();
    } catch (e) {
      toast.error("操作失败：" + (e as Error).message);
    } finally {
      setTogglingPause(false);
    }
  };
  const stopScan = async () => {
    if (!activeScan) return;
    setStoppingScan(true);
    try {
      await api.auditStopScan(activeScan.id);
      toast.success("停止指令已发送，当前批次完成后停止");
      load();
    } catch (e) {
      toast.error("停止失败：" + (e as Error).message);
    } finally {
      setStoppingScan(false);
    }
  };

  if (loading && !project) {
    return (
      <div className="flex h-64 items-center justify-center gap-2 text-sm text-muted-foreground">
        <Spinner className="size-4" /> 加载中…
      </div>
    );
  }
  if (!project) {
    return <div className="pt-16 text-center text-sm text-muted-foreground">项目不存在或已被删除。</div>;
  }

  const tm: AuditThreatModel = project.threat_model ?? {};
  const sca = project.sca_stats ?? {};
  const comps: AuditComponent[] = project.components ?? [];

  // 分享：复制当前详情页真实地址到剪贴板。
  const shareLink = async () => {
    try {
      await navigator.clipboard.writeText(window.location.href);
      toast.success("分享链接已复制到剪贴板");
    } catch {
      toast.error("复制失败，请手动复制浏览器地址栏链接");
    }
  };
  // 下载报告：导出本项目漏洞工单 CSV（真实后端接口）。
  const exportReport = async () => {
    setExporting(true);
    try {
      await api.auditExportVulns(project.id);
      toast.success("报告已生成并开始下载");
    } catch (e) {
      toast.error(`报告导出失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setExporting(false);
    }
  };

  return (
    <div className="flex flex-col gap-4 pb-8">
      {/* 返回 + 头部卡 */}
      <Button
        variant="ghost"
        size="sm"
        className="-mb-3 w-fit px-2 text-xs text-muted-foreground"
        onClick={() => router.push("/function/audit")}
      >
        <ArrowLeftIcon className="size-3.5" /> 返回分析项目
      </Button>
      <div className="rounded-xl border bg-card p-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-center gap-3">
            <h1 className="text-2xl font-bold tracking-tight">{project.name}</h1>
            <ScanStatusBadge status={project.scan_status} />
          </div>
          <div className="flex items-center gap-2">
            <Button variant="outline" size="sm" onClick={shareLink}>
              <Share2Icon className="size-3.5" /> 分享
            </Button>
            <Button variant="outline" size="sm" onClick={exportReport} disabled={exporting}>
              {exporting ? <Spinner className="size-3.5" /> : <DownloadIcon className="size-3.5" />} 下载报告
            </Button>
            <Button
              size="sm"
              onClick={triggerScan}
              disabled={scanning || project.scan_status === "running" || project.scan_status === "stopping"}
            >
              {scanning || project.scan_status === "running" || project.scan_status === "stopping" ? (
                <Spinner className="size-3.5" />
              ) : (
                <RefreshCwIcon className="size-3.5" />
              )}
              触发扫描
            </Button>
            {activeScan && (
              <>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={togglePause}
                  disabled={togglingPause || activeScan.status === "pausing" || activeScan.status === "stopping"}
                >
                  {togglingPause ? (
                    <Spinner className="size-3.5" />
                  ) : activeScan.status === "paused" || activeScan.status === "pausing" ? (
                    <PlayIcon className="size-3.5" />
                  ) : (
                    <PauseIcon className="size-3.5" />
                  )}
                  {activeScan.status === "paused"
                    ? "继续扫描"
                    : activeScan.status === "pausing"
                      ? "暂停确认中…"
                      : "暂停任务"}
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={stopScan}
                  disabled={stoppingScan || activeScan.status === "stopping"}
                >
                  <SquareIcon className="size-3.5" />
                  {activeScan.status === "stopping" ? "停止中…" : "停止任务"}
                </Button>
              </>
            )}
          </div>
        </div>
        <div className="mt-4 grid grid-cols-2 gap-x-8 gap-y-3 md:grid-cols-4">
          <DetailStat
            label="最近 Commit"
            value={
              <span className="font-mono text-sm font-normal text-emerald-600 dark:text-emerald-400">
                {project.commit_sha || "—"}
              </span>
            }
            foot={project.commit_msg || undefined}
          />
          <DetailStat label="总耗时" value={fmtDuration(project.last_scan_duration_ms)} />
          <DetailStat
            label="漏洞总数"
            value={<span className="text-red-600 dark:text-red-400">{project.vuln_total}</span>}
            foot={`严重${project.vuln_critical} / 高危${project.vuln_high} / 中危${project.vuln_medium} / 低危${project.vuln_low}`}
          />
          <DetailStat
            label="扫描引擎"
            value={
              project.engines.length > 0 ? (
                <span className="flex flex-wrap gap-1">
                  {project.engines.map((e) => (
                    <Badge key={e} variant="secondary" className="font-mono text-[11px]" title={e}>
                      {engineLabel(e)}
                    </Badge>
                  ))}
                </span>
              ) : (
                "—"
              )
            }
            foot={
              project.engines.includes("LogicAgent")
                ? "逐批 LLM 审计 · 文件:行号证据"
                : project.engines.length > 1
                  ? `${project.engines.length} 个 · 全量并发`
                  : undefined
            }
          />
        </div>

        {/* 实时扫描进度（running）：phase + 批次进度条 + 已耗时。 */}
        {project.scan_status === "running" && prog?.status === "running" && (
          <div className="mt-4 space-y-1.5 rounded-lg border border-blue-500/30 bg-blue-500/5 p-3">
            <div className="flex items-center justify-between text-xs">
              <span className="flex items-center gap-2 font-medium text-blue-600 dark:text-blue-400">
                <Spinner className="size-3.5" />
                {prog.phase || "扫描中"}
              </span>
              <span className="text-muted-foreground">
                {prog.intent_total != null && prog.intent_total > 0 && (
                  <>
                    批次 {prog.intent_done}/{prog.intent_total} ·{" "}
                  </>
                )}
                已耗时 {fmtDuration(prog.elapsed_ms ?? 0)}
              </span>
            </div>
            <Progress
              value={
                prog.intent_total && prog.intent_total > 0
                  ? Math.round(((prog.intent_done ?? 0) / prog.intent_total) * 100)
                  : 8
              }
            />
          </div>
        )}

        {/* 扫描失败横幅：显式展示原因（不再静默标 done）。 */}
        {project.scan_status === "failed" && prog?.status === "failed" && (
          <div className="mt-4 rounded-lg border border-red-500/30 bg-red-500/5 p-3 text-xs text-red-600 dark:text-red-400">
            <span className="font-medium">最近扫描失败：</span>
            {prog.error || "未知原因，请检查 LLM 配置后重新触发扫描。"}
          </div>
        )}
      </div>

      <Tabs defaultValue="threat" className="flex flex-col gap-3">
        <TabsList>
          <TabsTrigger value="threat">威胁建模</TabsTrigger>
          <TabsTrigger value="sessions">AI 会话</TabsTrigger>
          <TabsTrigger value="coverage">覆盖账本</TabsTrigger>
          <TabsTrigger value="sca">组件清单 (SCA)</TabsTrigger>
          <TabsTrigger value="history">扫描历史</TabsTrigger>
          <TabsTrigger value="repo">仓库配置</TabsTrigger>
        </TabsList>

        {/* ── 威胁建模 ── */}
        <TabsContent value="threat" className="mt-0 flex flex-col gap-4">
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm">
                项目概览 <span className="font-normal text-muted-foreground">由引擎 / AST 分析自动生成</span>
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-3">
              <p className="text-sm leading-relaxed">
                {project.overview || "尚未生成概览：触发一次扫描后，由 AST 分析自动产出。"}
              </p>
              <div className="divide-y rounded-lg border text-sm">
                <MetaRow
                  label="开发语言"
                  value={(project.languages ?? []).map((l) => `${l.name} (${l.pct}%)`).join(" · ") || "—"}
                  mono
                />
                <MetaRow label="项目类型" value={project.project_type || "—"} mono />
                <MetaRow label="构建系统" value={project.build_system || "—"} mono />
                <MetaRow label="源码目录" value={project.source_dir || "—"} mono />
                <MetaRow
                  label="依赖组件"
                  value={
                    sca.total
                      ? `直接 ${sca.direct} · 传递 ${sca.transitive} · 其中含已知漏洞组件 ${sca.vuln_components ?? 0} 个`
                      : "—"
                  }
                />
              </div>
            </CardContent>
          </Card>

          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm">
                  安全边界 <span className="font-normal text-muted-foreground">信任域划分</span>
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-2">
                {(tm.boundaries ?? []).length === 0 && <EmptyNote text="暂无边界数据，扫描后生成。" />}
                {(tm.boundaries ?? []).map((b, i) => (
                  <div key={i} className="rounded-lg border-l-2 border-l-blue-500/70 bg-muted/30 p-3">
                    <div className="flex items-center gap-2 text-xs">
                      <span
                        className={cn(
                          "inline-flex items-center rounded px-1.5 py-0.5 font-medium text-[11px] text-white",
                          boundaryTone(b.level),
                        )}
                      >
                        <span className="mr-1 size-1 rounded-full bg-white" />
                        {boundaryLabel(b.level)}
                      </span>
                      <span className="font-semibold">{b.label}</span>
                    </div>
                    <div className="mt-1.5 font-mono text-xs text-emerald-600 dark:text-emerald-400">{b.location}</div>
                    <div className="mt-1 text-xs text-muted-foreground">{b.note}</div>
                  </div>
                ))}
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm">
                  不可信输入 <span className="font-normal text-muted-foreground">外部输入点</span>
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-2">
                {(tm.untrusted ?? []).length === 0 && <EmptyNote text="暂无输入点数据，扫描后生成。" />}
                {(tm.untrusted ?? []).map((u, i) => (
                  <div key={i} className="rounded-lg border bg-muted/30 p-3">
                    <div className="flex items-center gap-2 text-xs">
                      <span className="inline-flex items-center rounded bg-red-500/90 px-1.5 py-0.5 text-[11px] font-medium text-white">
                        {u.type}
                      </span>
                      <span className="font-semibold">{u.title}</span>
                    </div>
                    <div className="mt-1.5 font-mono text-xs text-emerald-600 dark:text-emerald-400">{u.location}</div>
                    <div className="mt-1 text-xs text-muted-foreground">{u.note}</div>
                  </div>
                ))}
              </CardContent>
            </Card>
          </div>

          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm">
                攻击面 <span className="font-normal text-muted-foreground">按模块分类的风险域</span>
              </CardTitle>
            </CardHeader>
            <CardContent>
              {(tm.attacks ?? []).length === 0 && <EmptyNote text="暂无攻击面数据，扫描后生成。" />}
              <div className="grid gap-3 md:grid-cols-2">
                {(tm.attacks ?? []).map((a, i) => (
                  <div key={i} className="rounded-lg border p-3">
                    <div className="flex items-center justify-between">
                      <span className="text-sm font-semibold">{a.module}</span>
                      <span className="rounded-md bg-red-500/15 px-2 py-0.5 font-mono text-xs tabular-nums text-red-600 dark:text-red-400">
                        {a.items.length}
                      </span>
                    </div>
                    <div className="mt-2 space-y-1.5">
                      {a.items.map((it, j) => (
                        <div key={j} className="text-xs">
                          <span className="font-mono text-emerald-600 dark:text-emerald-400">{it.file}</span>
                          <span className="ml-2 text-muted-foreground">{it.note}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* ── 组件清单 (SCA) ── */}
        {/* ── AI 会话：审计链路 LLM 调用录制回放（批次分段 / 富化 / 证伪 / POC） ── */}
        <TabsContent value="sessions" className="mt-0">
          <SessionsTab projectId={project?.id ?? 0} scans={scans} />
        </TabsContent>

        <TabsContent value="coverage" className="mt-0">
          <CoverageTab projectId={project?.id ?? 0} />
        </TabsContent>

        <TabsContent value="sca" className="mt-0 flex flex-col gap-4">
          <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
            <ScaCard
              label="组件总数"
              value={sca.total ?? 0}
              foot={`直接 ${sca.direct ?? 0} · 传递 ${sca.transitive ?? 0} · pom 声明 ${sca.declared_pom ?? 0}`}
              tone="green"
            />
            <ScaCard label="已索引类" value={sca.class_indexed ?? 0} foot="jar 中央目录扫描" tone="green" />
            <ScaCard
              label="漏洞组件"
              value={sca.vuln_components ?? 0}
              foot={
                scaModeInfo?.mode === "off" || scaModeInfo?.mode === "offline"
                  ? "SCA 数据源未启用（ARTEX_SCA_MODE）"
                  : scaModeInfo?.data_date
                    ? `OSV 匹配于 ${scaModeInfo.data_date}`
                    : "尚未执行 CVE 匹配"
              }
              tone="red"
            />
            <ScaCard
              label="损坏 jar"
              value={deps.filter((d) => d.corrupt).length}
              foot="上传包内的不可读条目"
              tone="orange"
            />
          </div>
          <Card>
            <CardHeader className="pb-2">
              <div className="flex items-center justify-between">
                <CardTitle className="text-sm">
                  组件清单 <span className="font-normal text-muted-foreground">GAV 排序 · jar 索引与 pom 声明</span>
                </CardTitle>
                <Button
                  variant="outline"
                  size="sm"
                  className="h-7 text-xs"
                  onClick={() =>
                    api.auditSCAVulnReport(id).catch(() => toast.error("组件漏洞报告下载失败"))
                  }
                >
                  下载组件漏洞报告
                </Button>
              </div>
            </CardHeader>
            <CardContent className="px-0">
              <Table className="table-fixed min-w-[56rem] [&_th]:h-9 [&_td]:py-1.5">
                <TableHeader>
                  <TableRow className="hover:bg-transparent">
                    <TableHead>组件坐标</TableHead>
                    <TableHead className="w-[9%]">版本</TableHead>
                    <TableHead className="w-[13%]">来源</TableHead>
                    <TableHead className="w-[22%]">CVE</TableHead>
                    <TableHead className="w-[13%]">类索引</TableHead>
                    <TableHead className="w-[9%]">源码</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {deps.length === 0 && comps.length === 0 && (
                    <TableRow>
                      <TableCell colSpan={6} className="h-20 text-center text-sm text-muted-foreground">
                        暂无 SCA 组件数据（未发现 jar/pom.xml、bin 程序集/packages.config/csproj、package.json/go.mod/requirements.txt、composer/Gemfile.lock 等组件清单）。
                      </TableCell>
                    </TableRow>
                  )}
                  {deps.map((d) => {
                    const hits = cveByComp.get(d.id) ?? [];
                    const gav = [d.group_id, d.artifact_id].filter(Boolean).join(":") || "未知坐标";
                    return (
                    <TableRow key={d.id}>
                      <TableCell>
                        <div className="truncate font-mono text-xs font-semibold" title={gav}>
                          {gav}
                        </div>
                        {(d.scope || d.classifier || d.err) && (
                          <div className="mt-0.5 truncate text-xs text-muted-foreground">
                            {[
                              d.classifier,
                              d.scope && d.scope !== "compile" ? `scope=${d.scope}` : "",
                              !d.resolved ? "版本未解析" : "",
                              d.err ? `损坏：${d.err}` : "",
                            ]
                              .filter(Boolean)
                              .join(" · ")}
                          </div>
                        )}
                      </TableCell>
                      <TableCell>
                        <span
                          className={cn("block truncate font-mono text-xs", d.version ? "" : "text-muted-foreground")}
                          title={d.version || undefined}
                        >
                          {d.version || "—"}
                        </span>
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center gap-1.5 whitespace-nowrap">
                          <Badge
                            variant="secondary"
                            className={cn(
                              "px-1.5 text-[11px]",
                              d.source === "pom" && "bg-sky-500/15 text-sky-600 dark:text-sky-400",
                              (d.source === "package-lock" || d.source === "requirements.txt" || d.source === "poetry.lock") &&
                                "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400",
                            )}
                          >
                            {d.source === "pom"
                              ? "pom 声明"
                              : d.source === "sources_jar"
                                ? "sources jar"
                                : d.source === "package-lock"
                                  ? "npm 锁定"
                                  : d.source === "package.json"
                                    ? "npm 声明"
                                    : d.source === "go.mod"
                                      ? "go 声明"
                                      : d.source === "requirements.txt"
                                        ? "pypi 钉版"
                                        : d.source === "poetry.lock"
                                          ? "pypi 锁定"
                                          : "jar 索引"}
                          </Badge>
                          {/* 多生态：maven 默认不重复展示（jar/pom 徽标已隐含） */}
                          {d.ecosystem && d.ecosystem !== "maven" && (
                            <Badge variant="outline" className="px-1.5 text-[10px] uppercase text-muted-foreground">
                              {d.ecosystem}
                            </Badge>
                          )}
                        </div>
                      </TableCell>
                      <TableCell>
                        {hits.length > 0 ? (
                          <div className="flex flex-wrap items-center gap-1">
                            {/* 每条命中完整展示官方 CVE 编号（cve_id 为空时从 aliases 取，再回退 OSV id） */}
                            {hits.map((h) => {
                              const cve =
                                h.cve_id ||
                                h.aliases?.find((a) => a.startsWith("CVE-")) ||
                                h.vuln_id;
                              return (
                                <Badge
                                  key={h.id}
                                  className="bg-red-500/15 px-1.5 text-red-600 dark:text-red-400 font-mono text-[11px]"
                                  title={h.summary}
                                >
                                  {cve}
                                  {h.severity === "CRITICAL" ? " · 严重" : h.severity === "HIGH" ? " · 高危" : ""}
                                </Badge>
                              );
                            })}
                            {d.cve_state === "review" && (
                              <Badge variant="outline" className="text-[10px] text-amber-600 dark:text-amber-400">
                                需复核
                              </Badge>
                            )}
                          </div>
                        ) : d.cve_state === "review" ? (
                          <Badge variant="outline" className="text-[10px] text-amber-600 dark:text-amber-400">
                            需复核
                          </Badge>
                        ) : d.cve_state === "none" ? (
                          <Badge
                            variant="outline"
                            className="text-[10px] text-muted-foreground"
                            title="已通过 OSV 在线匹配全部公开漏洞库，当前无已收录的 CVE 记录；DLL 提取的版本号可能存在偏差"
                          >
                            已检查 · 无已知 CVE
                          </Badge>
                        ) : (
                          <span className="text-xs text-muted-foreground">—</span>
                        )}
                      </TableCell>
                      <TableCell>
                        <span className="font-mono text-xs">
                          {d.class_count > 0 ? `${d.class_count} 类 / ${d.package_count} 包` : "—"}
                        </span>
                      </TableCell>
                      <TableCell>
                        {d.jar_relpath ? (
                          d.materialized ? (
                            <Badge variant="outline" className="text-[11px] text-emerald-600">
                              已反编译
                            </Badge>
                          ) : (
                              <Button
                                variant="outline"
                                size="sm"
                                className="h-6 px-1.5 text-[11px]"
                                disabled={d.corrupt || matId === d.id}
                                onClick={() => void materialize(d.id)}
                              >
                              {matId === d.id && <Spinner className="size-3" />}
                              {d.corrupt ? "损坏" : "反编译"}
                            </Button>
                          )
                        ) : (
                          <span className="text-xs text-muted-foreground">无 jar</span>
                        )}
                      </TableCell>
                    </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>

        {/* ── 扫描历史 ── */}
        <TabsContent value="history" className="mt-0">
          <Card className="px-0 py-0">
            <CardContent className="px-0 pb-0">
              <Table>
                <TableHeader>
                  <TableRow className="hover:bg-transparent">
                    <TableHead>开始时间</TableHead>
                    <TableHead>模式</TableHead>
                    <TableHead>状态</TableHead>
                    <TableHead>Commit</TableHead>
                    <TableHead>耗时</TableHead>
                    <TableHead>漏洞数</TableHead>
                    <TableHead />
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {scans.length === 0 && (
                    <TableRow>
                      <TableCell colSpan={7} className="h-20 text-center text-sm text-muted-foreground">
                        还没有扫描记录，点右上角「触发扫描」开始第一次扫描。
                      </TableCell>
                    </TableRow>
                  )}
                  {scans.map((sc) => (
                    <TableRow key={sc.id}>
                      <TableCell className="whitespace-nowrap font-mono text-xs">{fmtTime(sc.created_at)}</TableCell>
                      <TableCell>
                        <div className="flex items-center gap-1.5">
                          <Badge variant="secondary" className="text-[11px]">
                            {sc.mode}
                          </Badge>
                          <span className="text-xs text-muted-foreground">{sc.trigger}</span>
                        </div>
                      </TableCell>
                      <TableCell>
                        <ScanStatusBadge status={sc.status === "running" ? "running" : sc.status} />
                      </TableCell>
                      <TableCell>
                        <span className="font-mono text-xs text-emerald-600 dark:text-emerald-400">
                          {sc.commit_sha || "—"}
                        </span>
                      </TableCell>
                      <TableCell className="text-xs tabular-nums">{fmtDuration(sc.duration_ms)}</TableCell>
                      <TableCell>
                        {sc.status === "failed" ? (
                          <span className="text-xs text-muted-foreground">{sc.error || "失败"}</span>
                        ) : (
                          <VulnCountChips counts={[sc.vuln_critical, sc.vuln_high, sc.vuln_medium, sc.vuln_low]} />
                        )}
                      </TableCell>
                      <TableCell className="text-right text-xs">
                        <Link
                          href={`/function/audit/vulns?project_id=${project.id}`}
                          className="text-muted-foreground hover:text-foreground"
                        >
                          任务详情 ›
                        </Link>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>

        {/* ── 仓库配置 ── */}
        <TabsContent value="repo" className="mt-0">
          <RepoConfigTab project={project} onSaved={load} />
        </TabsContent>
      </Tabs>
    </div>
  );
}

function MetaRow({ label, value, mono }: { label: string; value: React.ReactNode; mono?: boolean }) {
  return (
    <div className="flex items-center gap-6 px-3 py-2">
      <span className="w-20 shrink-0 text-xs text-muted-foreground">{label}</span>
      <span className={cn("text-xs", mono ? "font-mono font-medium" : "")}>{value}</span>
    </div>
  );
}

function EmptyNote({ text }: { text: string }) {
  return (
    <div className="rounded-lg border border-dashed px-3 py-4 text-center text-xs text-muted-foreground">{text}</div>
  );
}

function boundaryTone(level: string): string {
  switch (level) {
    case "network":
      return "bg-blue-500/90";
    case "authz":
      return "bg-blue-600/90";
    case "data":
      return "bg-red-500/90";
    default:
      return "bg-slate-500/90";
  }
}

function boundaryLabel(level: string): string {
  switch (level) {
    case "network":
      return "网络边界";
    case "authz":
      return "权限边界";
    case "data":
      return "数据边界";
    default:
      return "边界";
  }
}

function ScaCard({
  label,
  value,
  foot,
  tone,
}: {
  label: string;
  value: number;
  foot: string;
  tone: "green" | "red" | "orange";
}) {
  const cls =
    tone === "green"
      ? "text-emerald-600 dark:text-emerald-400"
      : tone === "red"
        ? "text-red-600 dark:text-red-400"
        : "text-orange-600 dark:text-orange-400";
  return (
    <div className="rounded-lg border bg-card p-4">
      <div className="text-xs text-muted-foreground">{label}</div>
      <div className={cn("mt-1 text-2xl font-bold tabular-nums", cls)}>{value.toLocaleString()}</div>
      <div className="mt-1 text-[11px] text-muted-foreground">{foot}</div>
    </div>
  );
}

// 仓库配置：只读仓库信息 + 可编辑的 WebHook 通知。
function RepoConfigTab({ project, onSaved }: { project: AuditProject; onSaved: () => void }) {
  const [enabled, setEnabled] = React.useState(!!project.webhook?.enabled);
  const [url, setUrl] = React.useState(project.webhook?.url ?? "");
  const [onSuccess, setOnSuccess] = React.useState(project.webhook?.on_success ?? true);
  const [onFailure, setOnFailure] = React.useState(project.webhook?.on_failure ?? true);
  const [onCritical, setOnCritical] = React.useState(project.webhook?.on_critical ?? false);
  const [busy, setBusy] = React.useState(false);

  const save = async (
    next: Partial<{ enabled: boolean; url: string; on_success: boolean; on_failure: boolean; on_critical: boolean }>,
  ) => {
    setBusy(true);
    try {
      await api.auditPatchProject(project.id, {
        enabled: next.enabled ?? enabled,
        url: next.url ?? url,
        on_success: next.on_success ?? onSuccess,
        on_failure: next.on_failure ?? onFailure,
        on_critical: next.on_critical ?? onCritical,
      });
      onSaved();
    } catch (e) {
      toast.error("保存失败：" + (e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm">
            仓库信息 <span className="font-normal text-muted-foreground">只读</span>
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3 text-sm">
          <Row label="代码来源" value={<span className="font-mono text-xs">{project.repo_url || "未登记"}</span>} />
          <Row label="默认分支" value={<span className="font-mono text-xs">{project.branch}</span>} />
          <Row label="创建时间" value={<span className="font-mono text-xs">{fmtTime(project.created_at)}</span>} />
          <Row
            label="创建者"
            value={
              <span className="inline-flex items-center gap-1.5">
                <span className="text-xs">{project.creator || "—"}</span>
                <Badge variant="secondary" className="text-[10px]">
                  SSO
                </Badge>
              </span>
            }
          />
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm">WebHook 通知</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="flex items-center justify-between">
            <div>
              <Label className="text-sm">启用 WebHook</Label>
              <div className="text-xs text-muted-foreground">扫描完成后向指定地址推送 JSON 通知</div>
            </div>
            <Switch
              checked={enabled}
              onCheckedChange={(v) => {
                setEnabled(v);
                void save({ enabled: v });
              }}
              disabled={busy}
            />
          </div>
          <Field>
            <FieldLabel>通知地址</FieldLabel>
            <Input
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              onBlur={() => save({ url })}
              placeholder="https://open.feishu.cn/open-apis/bot/v2/hook/..."
              className="font-mono text-xs"
              disabled={busy}
            />
          </Field>
          <div className="flex flex-wrap gap-x-4 gap-y-2 pt-1">
            <CheckOpt
              label="扫描成功时发送"
              checked={onSuccess}
              onChange={(v) => {
                setOnSuccess(v);
                void save({ on_success: v });
              }}
              disabled={busy}
            />
            <CheckOpt
              label="扫描失败时发送"
              checked={onFailure}
              onChange={(v) => {
                setOnFailure(v);
                void save({ on_failure: v });
              }}
              disabled={busy}
            />
            <CheckOpt
              label="发现严重漏洞时发送"
              checked={onCritical}
              onChange={(v) => {
                setOnCritical(v);
                void save({ on_critical: v });
              }}
              disabled={busy}
            />
          </div>
          <div className="text-xs text-muted-foreground">推送失败自动重试 3 次（间隔 30s / 2m / 10m）</div>
        </CardContent>
      </Card>
    </div>
  );
}

function Row({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-4">
      <span className="text-xs text-muted-foreground">{label}</span>
      {value}
    </div>
  );
}

function CheckOpt({
  label,
  checked,
  onChange,
  disabled,
}: {
  label: string;
  checked: boolean;
  onChange: (v: boolean) => void;
  disabled?: boolean;
}) {
  const optId = React.useId();
  return (
    <label htmlFor={optId} className="inline-flex cursor-pointer items-center gap-2 text-xs">
      <Checkbox id={optId} checked={checked} onCheckedChange={(v) => onChange(v === true)} disabled={disabled} />
      {label}
    </label>
  );
}

// ── AI 会话页签：审计链路 LLM 调用录制回放 ──────────────────────────────
// 数据源 = llm_records（session_id 前缀 audit-s<scan>）。后端把批次审计 /
// 富化 / 证伪 / POC / 威胁建模的每次 LLM 调用都打了会话标签，录制开关
// （LLM 录制页 / settings.llm_record）开启后这里可以完整回放 AI 的分段与推理。

function sessionsStageOf(sessionId: string, worker: string): { label: string; cls: string } {
  const m = /-b(\d+)$/.exec(sessionId);
  if (m) return { label: `批次审计 #${m[1]}`, cls: "text-blue-600 dark:text-blue-400" };
  if (/-tm$/.test(sessionId)) return { label: "威胁建模", cls: "text-violet-600 dark:text-violet-400" };
  if (/-c\d+$/.test(sessionId)) return { label: "覆盖 Critic", cls: "text-fuchsia-600 dark:text-fuchsia-400" };
  if (/-h\d+$/.test(sessionId)) return { label: "补充 Hunter", cls: "text-orange-600 dark:text-orange-400" };
  if (/-v\d+-f$/.test(sessionId)) return { label: "证伪链", cls: "text-amber-600 dark:text-amber-400" };
  if (/-v\d+-fr$/.test(sessionId)) return { label: "独立终核", cls: "text-rose-600 dark:text-rose-400" };
  if (/-v\d+-e$/.test(sessionId)) return { label: "富化复核", cls: "text-emerald-600 dark:text-emerald-400" };
  if (/-v\d+-p$/.test(sessionId)) return { label: "POC 生成", cls: "text-cyan-600 dark:text-cyan-400" };
  return { label: worker || "审计", cls: "" };
}

function tryPrettyJSON(s: string): string {
  try {
    return JSON.stringify(JSON.parse(s), null, 2);
  } catch {
    return s;
  }
}


// ── AI 会话页签（聊天式）────────────────────────────────────────────────
// 左列会话列表（批次审计 / 证伪链 / 富化复核 / POC / 威胁建模 / 人工追问），
// 右列对话气泡回放 + 底部输入框直接和审计 AI 追问（audit-chat-p<id> 会话）。

type SessionTurn = {
  rec: LLMRecordItem;
  system: string;
  userTurns: string[];
  reply: string;
};

type SessionEntry = {
  sid: string; // "chat" 为人工追问虚拟会话
  label: string;
  cls: string;
  group: string;
  records: LLMRecordItem[];
  tokens: number;
  lastTs: string;
};

function sessionBlocksToText(content: unknown): string {
  if (typeof content === "string") return content;
  if (Array.isArray(content)) {
    return content
      .map((b) =>
        typeof b === "string" ? b : typeof b === "object" && b !== null && b.type === "text" ? String(b.text ?? "") : "",
      )
      .filter(Boolean)
      .join("\n");
  }
  return "";
}

function parseSessionTurn(rec: LLMRecordItem, reqBody?: string, respBody?: string): SessionTurn {
  const t: SessionTurn = { rec, system: "", userTurns: [], reply: "" };
  try {
    const req = JSON.parse(reqBody || "{}");
    t.system = sessionBlocksToText(req.system);
    for (const m of req.messages ?? []) {
      const text = sessionBlocksToText(m?.content);
      if (text) t.userTurns.push(text);
    }
  } catch {
    /* 忽略解析失败 */
  }
  try {
    const resp = JSON.parse(respBody || "{}");
    t.reply = sessionBlocksToText(resp.content ?? resp.text ?? "");
  } catch {
    /* 忽略解析失败 */
  }
  if (!t.reply && rec.status !== "ok") t.reply = rec.error || "（调用失败，无输出）";
  return t;
}

// 每个会话最多回放的轮数（批次可能上百轮，超出部分提示去 LLM 录制页看）。
const SESSION_MAX_TURNS = 16;

function SessionsTab({ projectId, scans }: { projectId: number; scans: AuditScan[] }) {
  const [scanId, setScanId] = React.useState<string>("");
  const [scanRecords, setScanRecords] = React.useState<LLMRecordItem[]>([]);
  const [projRecords, setProjRecords] = React.useState<LLMRecordItem[]>([]);
  const [total, setTotal] = React.useState(0);
  const [loading, setLoading] = React.useState(false);
  const [recOn, setRecOn] = React.useState<boolean | null>(null);
  const [active, setActive] = React.useState<string>("chat");
  const [turns, setTurns] = React.useState<SessionTurn[]>([]);
  const [turnsLoading, setTurnsLoading] = React.useState(false);
  const [turnsTruncated, setTurnsTruncated] = React.useState(0);
  const [rawTurn, setRawTurn] = React.useState<number | null>(null);
  const [rawDetail, setRawDetail] = React.useState<LLMRecordDetail | null>(null);
  const [rawLoading, setRawLoading] = React.useState(false);
  const [chatMsgs, setChatMsgs] = React.useState<AuditChatMessage[]>([]);
  const [chatInput, setChatInput] = React.useState("");
  const [sending, setSending] = React.useState(false);
  const scrollerRef = React.useRef<HTMLDivElement | null>(null);

  React.useEffect(() => {
    if (scanId || scans.length === 0) return;
    const latest = [...scans].sort((a, b) => b.id - a.id)[0];
    if (latest) setScanId(String(latest.id));
  }, [scans, scanId]);

  React.useEffect(() => {
    let alive = true;
    api.settings().then((s) => { if (alive) setRecOn(!!s.llm_record); }).catch(() => {});
    return () => { alive = false; };
  }, []);

  // 扫描域录制（audit-s<id>-*）+ 项目域录制（威胁建模 audit-p<id>-tm、追问 audit-chat-p<id>）。
  React.useEffect(() => {
    if (!scanId || !projectId) return;
    let alive = true;
    setLoading(true);
    Promise.all([
      api.llmRecords({ session: `audit-s${scanId}-`, page: 0, size: 300 }),
      api.llmRecords({ session: `audit-p${projectId}`, page: 0, size: 60 }),
    ])
      .then(([a, b]) => {
        if (!alive) return;
        setScanRecords(a.records ?? []);
        setTotal(a.total ?? 0);
        setProjRecords(b.records ?? []);
      })
      .catch(() => {})
      .finally(() => alive && setLoading(false));
    return () => { alive = false; };
  }, [scanId, projectId]);

  const refreshChat = React.useCallback(() => {
    if (!projectId) return;
    api.auditChatHistory(projectId).then((r) => setChatMsgs(r.messages ?? [])).catch(() => {});
  }, [projectId]);

  React.useEffect(() => { refreshChat(); }, [refreshChat]);

  // 会话列表：按 session_id 分组 + 人工追问虚拟会话，按流水线阶段排序。
  const sessions = React.useMemo<SessionEntry[]>(() => {
    const all = [...scanRecords, ...projRecords];
    const map = new Map<string, SessionEntry>();
    for (const rec of all) {
      const sid = rec.session_id || "unknown";
      let e = map.get(sid);
      if (!e) {
        const st = sessionsStageOf(sid, rec.worker);
        const group = /-b\d+$/.test(sid) ? "main" : /-f$/.test(sid) ? "falsify" : /-e$/.test(sid) ? "enrich" : /-p$/.test(sid) ? "poc" : /-tm$/.test(sid) ? "tm" : "other";
        e = { sid, label: st.label, cls: st.cls, group, records: [], tokens: 0, lastTs: rec.ts };
        map.set(sid, e);
      }
      e.records.push(rec);
      e.tokens += rec.input_tokens + rec.output_tokens;
      if (rec.ts > e.lastTs) e.lastTs = rec.ts;
    }
    const groupOrder: Record<string, number> = { main: 0, falsify: 1, enrich: 2, poc: 3, tm: 4, other: 5 };
    const list = [...map.values()].sort((x, y) => (groupOrder[x.group] ?? 9) - (groupOrder[y.group] ?? 9) || (x.lastTs < y.lastTs ? 1 : -1));
    // 人工追问固定在最后（置顶交互入口）。
    const chatRecords = all.filter((r) => (r.session_id || "").startsWith(`audit-chat-p${projectId}`));
    list.push({
      sid: "chat",
      label: "人工追问",
      cls: "text-primary",
      group: "chat",
      records: chatRecords,
      tokens: chatRecords.reduce((n, r) => n + r.input_tokens + r.output_tokens, 0),
      lastTs: chatRecords.map((r) => r.ts).sort().at(-1) ?? "",
    });
    return list;
  }, [scanRecords, projRecords, projectId]);

  // 选中会话 → 拉取该会话最近 N 轮的完整报文并解析成气泡。
  React.useEffect(() => {
    setRawTurn(null);
    setRawDetail(null);
    if (active === "chat") {
      setTurns([]);
      setTurnsTruncated(0);
      return;
    }
    const entry = sessions.find((s) => s.sid === active);
    if (!entry) {
      setTurns([]);
      return;
    }
    const sorted = [...entry.records].sort((a, b) => (a.ts < b.ts ? -1 : 1));
    const take = sorted.slice(-SESSION_MAX_TURNS);
    setTurnsTruncated(sorted.length - take.length);
    let alive = true;
    setTurnsLoading(true);
    Promise.all(take.map((r) => api.llmRecordDetail(r.id).catch(() => null)))
      .then((details) => {
        if (!alive) return;
        setTurns(
          take.map((r, i) => {
            const d = details[i];
            return parseSessionTurn(r, d?.request_body, d?.response_body);
          }),
        );
      })
      .finally(() => alive && setTurnsLoading(false));
    return () => { alive = false; };
  }, [active, sessions]);

  // 对话区自动滚到底部。
  React.useEffect(() => {
    const el = scrollerRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [turns, chatMsgs, sending]);

  const sendChat = async () => {
    const text = chatInput.trim();
    if (!text || sending || !projectId) return;
    setChatInput("");
    setSending(true);
    setActive("chat");
    const optimistic: AuditChatMessage = {
      id: -Date.now(),
      project_id: projectId,
      vuln_id: 0,
      role: "user",
      content: text,
      session_id: `audit-chat-p${projectId}`,
      created_at: new Date().toISOString(),
    };
    setChatMsgs((m) => [...m, optimistic, { ...optimistic, id: -Date.now() - 1, role: "assistant", content: "…" }]);
    try {
      const r = await api.auditChatSend(projectId, text);
      setChatMsgs((m) => [...m.slice(0, -2), optimistic, { ...optimistic, id: -Date.now() - 1, role: "assistant", content: r.reply }]);
    } catch (e) {
      setChatMsgs((m) => m.slice(0, -1));
      toast.error(e instanceof Error ? e.message : "AI 追问失败");
    } finally {
      setSending(false);
      refreshChat();
    }
  };

  const toggleRaw = (id: number) => {
    if (rawTurn === id) {
      setRawTurn(null);
      setRawDetail(null);
      return;
    }
    setRawTurn(id);
    setRawDetail(null);
    setRawLoading(true);
    api.llmRecordDetail(id).then((d) => setRawDetail(d)).catch(() => {}).finally(() => setRawLoading(false));
  };

  if (recOn === false) {
    return (
      <Card>
        <CardContent className="py-8 text-center text-sm text-muted-foreground">
          <p>AI 会话录制当前处于 <span className="font-medium text-foreground">关闭</span> 状态，无法回放审计过程的对话。</p>
          <p className="mt-2 text-xs">
            请前往 <Link href="/function/llm-records" className="underline">LLM 录制</Link> 页打开录制开关，
            之后触发的扫描/富化/证伪调用都会被记录到这里。
          </p>
        </CardContent>
      </Card>
    );
  }

  const activeEntry = sessions.find((s) => s.sid === active);
  const modelBadge = (activeEntry?.records[0]?.model || scanRecords[0]?.model || projRecords[0]?.model || "").trim();

  return (
    <div className="flex h-[calc(100vh-260px)] min-h-[520px] flex-col gap-3">
      {/* 顶栏：扫描选择 + 模型 + 录制状态 */}
      <div className="flex flex-wrap items-center gap-2">
        <Select value={scanId} onValueChange={setScanId}>
          <SelectTrigger size="sm" className="w-56">
            <SelectValue placeholder="选择扫描…" />
          </SelectTrigger>
          <SelectContent>
            {[...scans].sort((a, b) => b.id - a.id).map((sc) => (
              <SelectItem key={sc.id} value={String(sc.id)}>
                <span className="font-mono">扫描 #{sc.id}</span>
                <span className="ml-2 text-muted-foreground">{sc.status}</span>
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        {modelBadge && <Badge variant="outline" className="font-mono text-xs">{modelBadge}</Badge>}
        <Badge variant={recOn ? "secondary" : "outline"} className={cn("text-xs", recOn && "text-emerald-600")}>
          {recOn ? "● 录制中" : "录制未开启"}
        </Badge>
        <Badge variant="secondary" className="text-xs">{total} 次调用</Badge>
        <span className="text-xs text-muted-foreground">回放 AI 的分段与推理；底部输入框可直接向审计 AI 追问。</span>
      </div>

      <div className="grid min-h-0 flex-1 grid-cols-[240px_1fr] overflow-hidden rounded-lg border bg-card">
        {/* 左列：会话列表 */}
        <div className="min-h-0 overflow-auto border-r">
          {loading && sessions.length <= 1 ? (
            <div className="flex items-center justify-center py-10">
              <Loader2Icon className="size-4 animate-spin text-muted-foreground" />
            </div>
          ) : sessions.length === 0 ? (
            <div className="p-4 text-xs text-muted-foreground">暂无录制会话</div>
          ) : (
            sessions.map((s) => (
              <button
                key={s.sid}
                onClick={() => setActive(s.sid)}
                className={cn(
                  "flex w-full flex-col items-start gap-0.5 border-b px-3 py-2 text-left transition-colors hover:bg-accent",
                  active === s.sid && "bg-accent",
                )}
              >
                <span className={cn("text-xs font-medium", s.cls)}>{s.label}</span>
                <span className="truncate font-mono text-[10px] text-muted-foreground" title={s.sid}>
                  {s.sid}
                </span>
                <span className="text-[10px] text-muted-foreground tabular-nums">
                  {s.sid === "chat" ? `${chatMsgs.filter((m) => m.role === "user").length} 轮追问` : `${s.records.length} 次调用`} · {s.tokens > 1024 ? `${(s.tokens / 1024).toFixed(1)}k` : s.tokens} tok
                </span>
              </button>
            ))
          )}
        </div>

        {/* 右列：对话流 + 输入框 */}
        <div className="flex min-h-0 min-w-0 flex-col">
          {/* 对话头 */}
          <div className="flex items-center gap-2 border-b px-3 py-2">
            <span className="text-sm font-medium">{activeEntry?.label ?? "会话"}</span>
            {activeEntry && activeEntry.sid !== "chat" && (
              <span className="font-mono text-[10px] text-muted-foreground">{activeEntry.sid}</span>
            )}
            {activeEntry && activeEntry.sid !== "chat" && (
              <Badge variant="outline" className="text-[10px]">{activeEntry.records.length} 次调用</Badge>
            )}
            {turnsTruncated > 0 && (
              <span className="text-[10px] text-muted-foreground">仅回放最近 {SESSION_MAX_TURNS} 轮（前 {turnsTruncated} 轮见 LLM 录制页）</span>
            )}
          </div>

          {/* 对话流 */}
          <div ref={scrollerRef} className="min-h-0 flex-1 space-y-3 overflow-auto px-3 py-3">
            {turnsLoading ? (
              <div className="flex items-center justify-center py-10">
                <Loader2Icon className="size-4 animate-spin text-muted-foreground" />
              </div>
            ) : active === "chat" ? (
              chatMsgs.length === 0 ? (
                <div className="py-10 text-center text-xs text-muted-foreground">
                  还没有追问记录。在下方输入框提问，例如「#2815 这个漏洞怎么验证？」「把高危漏洞按利用难度排个序」。
                </div>
              ) : (
                chatMsgs.map((m) => (
                  <div key={m.id} className={cn("flex flex-col", m.role === "user" ? "items-end" : "items-start")}>
                    <div className="mb-0.5 flex items-center gap-1.5 text-[10px] text-muted-foreground">
                      <span>{m.role === "user" ? "工程师" : "审计 AI"}</span>
                      <span>{fmtTime(m.created_at)}</span>
                      {m.vuln_id > 0 && <Badge variant="outline" className="text-[10px]">聚焦漏洞 #{m.vuln_id}</Badge>}
                    </div>
                    <div
                      className={cn(
                        "max-w-[85%] whitespace-pre-wrap rounded-lg px-3 py-2 text-xs leading-relaxed",
                        m.role === "user" ? "border bg-primary/10" : "bg-muted",
                      )}
                    >
                      {m.content}
                    </div>
                  </div>
                ))
              )
            ) : turns.length === 0 ? (
              <div className="py-10 text-center text-xs text-muted-foreground">该会话没有录制记录</div>
            ) : (
              turns.map((t) => (
                <div key={t.rec.id} className="space-y-2">
                  {t.system && (
                    <details className="rounded-lg border bg-muted/40 px-3 py-1.5">
                      <summary className="cursor-pointer text-[10px] font-medium text-muted-foreground">系统提示词（{t.system.length} 字）</summary>
                      <pre className="mt-1 max-h-48 overflow-auto whitespace-pre-wrap font-mono text-[10px] leading-relaxed">{t.system}</pre>
                    </details>
                  )}
                  {t.userTurns.map((u, i) => (
                    <div key={i} className="flex flex-col items-end">
                      <div className="mb-0.5 text-[10px] text-muted-foreground">{fmtTime(t.rec.ts)} · 流水线输入</div>
                      <div className="max-h-72 max-w-[85%] overflow-auto whitespace-pre-wrap rounded-lg border bg-primary/10 px-3 py-2 font-mono text-[11px] leading-relaxed">
                        {u.length > 6000 ? u.slice(0, 6000) + "\n…（超长截断，完整内容见原始报文）" : u}
                      </div>
                    </div>
                  ))}
                  <div className="flex flex-col items-start">
                    <div className="mb-0.5 text-[10px] text-muted-foreground">审计 AI · {t.rec.latency_ms >= 1000 ? `${(t.rec.latency_ms / 1000).toFixed(1)}s` : `${t.rec.latency_ms}ms`} · {t.rec.input_tokens}/{t.rec.output_tokens} tok</div>
                    <div
                      className={cn(
                        "max-h-96 max-w-[85%] overflow-auto whitespace-pre-wrap rounded-lg bg-muted px-3 py-2 font-mono text-[11px] leading-relaxed",
                        t.rec.status !== "ok" && "text-red-600 dark:text-red-400",
                      )}
                    >
                      {t.reply || "（空）"}
                    </div>
                  </div>
                  <div>
                    <button
                      onClick={() => toggleRaw(t.rec.id)}
                      className="text-[10px] text-muted-foreground underline hover:text-foreground"
                    >
                      {rawTurn === t.rec.id ? "收起原始报文" : "查看原始报文"}
                    </button>
                    {rawTurn === t.rec.id && (
                      <pre className="mt-1 max-h-64 overflow-auto whitespace-pre-wrap rounded-lg border bg-muted/40 p-2 font-mono text-[10px] leading-relaxed">
                        {rawLoading ? "加载…" : rawDetail ? tryPrettyJSON(rawDetail.request_body || "") + "\n\n---- response ----\n" + tryPrettyJSON(rawDetail.response_body || "") : "（无报文）"}
                      </pre>
                    )}
                  </div>
                </div>
              ))
            )}
          </div>

          {/* 输入框：人工追问 */}
          <div className="border-t px-3 py-2">
            <div className="flex items-end gap-2">
              <textarea
                value={chatInput}
                onChange={(e) => setChatInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !e.shiftKey) {
                    e.preventDefault();
                    void sendChat();
                  }
                }}
                rows={2}
                placeholder="给审计 AI 发消息：追问漏洞依据、要求复现思路、聚焦某条漏洞深入分析…（Enter 发送，Shift+Enter 换行）"
                className="max-h-32 min-h-[44px] flex-1 resize-y rounded-md border bg-transparent px-3 py-2 text-xs outline-none placeholder:text-muted-foreground focus-visible:ring-1 focus-visible:ring-ring"
                disabled={sending}
              />
              <Button size="sm" onClick={() => void sendChat()} disabled={sending || !chatInput.trim()}>
                {sending ? <Loader2Icon className="size-4 animate-spin" /> : <SendHorizontalIcon className="size-4" />}
                发送
              </Button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

// ── 覆盖账本：surface × boundary × attack_class 的覆盖状态与缺口 ──────────
function CoverageTab({ projectId }: { projectId: number }) {
  const [data, setData] = React.useState<{
    scan_id: number;
    units: AuditCoverageUnit[];
    run: AuditRunMetadata | null;
    summary: Record<string, number>;
  } | null>(null);
  const [loading, setLoading] = React.useState(false);

  React.useEffect(() => {
    if (!projectId) return;
    let alive = true;
    setLoading(true);
    api
      .auditCoverage(projectId)
      .then((res) => {
        if (alive) setData(res);
      })
      .catch(() => {
        if (alive) setData(null);
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [projectId]);

  if (loading) {
    return <div className="flex h-40 items-center justify-center gap-2 text-xs text-muted-foreground"><Spinner className="size-4" />加载覆盖账本…</div>;
  }
  if (!data || data.units.length === 0) {
    return <Card><CardContent className="py-10 text-center text-xs text-muted-foreground">本次扫描暂无覆盖账本（旧版本扫描或无源码文件）</CardContent></Card>;
  }

  const stateClass = (state: string) =>
    state === "covered"
      ? "text-emerald-600 dark:text-emerald-400"
      : state === "candidate"
        ? "text-amber-600 dark:text-amber-400"
        : state === "deferred" || state === "out_of_scope"
          ? "text-muted-foreground"
          : "text-blue-600 dark:text-blue-400";

  return (
    <div className="flex flex-col gap-3">
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm">
            覆盖摘要 <span className="font-normal text-muted-foreground">scan #{data.scan_id}</span>
          </CardTitle>
        </CardHeader>
        <CardContent className="flex flex-wrap gap-2 text-xs">
          <Badge variant="outline">总计 {data.summary.total ?? 0}</Badge>
          <Badge variant="outline" className="text-emerald-600 dark:text-emerald-400">已覆盖 {data.summary.covered ?? 0}</Badge>
          <Badge variant="outline" className="text-amber-600 dark:text-amber-400">候选 {data.summary.candidate ?? 0}</Badge>
          <Badge variant="outline">阻塞 {data.summary.blocked ?? 0}</Badge>
          <Badge variant="outline">延期 {data.summary.deferred ?? 0}</Badge>
          <Badge variant="outline">{data.run?.run_status ?? "running"}</Badge>
          <span className="ml-auto text-muted-foreground">
            {data.run?.incomplete_reason ? `不完整原因：${data.run.incomplete_reason}` : `profile=${data.run?.profile ?? "standard"} · agent 调用=${data.run?.agents_spent ?? 0}`}
          </span>
        </CardContent>
      </Card>

      <Card>
        <CardContent className="p-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>覆盖单元</TableHead>
                <TableHead>边界 / 攻击类</TableHead>
                <TableHead>状态</TableHead>
                <TableHead>已审路径</TableHead>
                <TableHead>原因</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {data.units.map((u) => {
                // 旧版服务端可能对未审单元返回 null（而非 []），直接调方法会崩。
                const paths = u.reviewed_paths ?? [];
                return (
                <TableRow key={u.coverage_id}>
                  <TableCell className="font-mono text-[11px]">{u.coverage_id}</TableCell>
                  <TableCell className="text-xs">{u.boundary || "—"} / {u.attack_class || "—"}</TableCell>
                  <TableCell className={cn("text-xs", stateClass(u.state))}>{u.state}</TableCell>
                  <TableCell className="max-w-[280px] truncate text-[11px] text-muted-foreground" title={paths.join("\n")}>
                    {paths.length ? paths.slice(0, 3).join(", ") : "—"}
                  </TableCell>
                  <TableCell className="max-w-[240px] truncate text-[11px] text-muted-foreground" title={u.reason}>{u.reason || "—"}</TableCell>
                </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}
