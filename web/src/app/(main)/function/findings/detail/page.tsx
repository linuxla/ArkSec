"use client";

// 漏洞完整报告详情页（布局对齐交付级报告设计稿）：
// 漏洞详情（字段区 + 漏洞描述）→ 风险分析 → 修复建议 → CVSS 3.1 评分 →
// 测试过程（结构化复现 + 步骤截图插入/粘贴）→ 绑定流量证据（自动绑定）→
// 复测 / 证据原文 / 详细报告。右上角「导出完整报告 docx」一键生成下载。

import * as React from "react";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { ArrowLeftIcon, ArrowUpRightIcon, DownloadIcon, ShieldAlertIcon, SparklesIcon } from "lucide-react";
import { toast } from "sonner";

import { FindingRetestPanel } from "@/components/finding-retest-panel";
import { FindingStepImages } from "@/components/finding-step-images";
import { FindingTrafficPanel } from "@/components/finding-traffic-panel";
import { Markdown } from "@/components/markdown";
import { StatusBadge } from "@/components/status-badge";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import { statusMeta } from "@/lib/status";
import type { Finding, FindingEnrichment, FindingProcBlock, FindingStatus, Severity } from "@/lib/types";

import { FindingLineageView } from "./lineage";

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];
const FINDING_STATUSES: FindingStatus[] = [
  "pending",
  "in_progress",
  "confirmed",
  "resolved",
  "fixed",
  "false_positive",
  "ignored",
  "duplicate",
  "risk_accepted",
];

function fmtTime(ts: string) {
  return new Date(ts).toLocaleString("zh-CN");
}

const SEVERITY_TEXT: Record<string, string> = {
  critical: "严重 Critical",
  high: "高危 High",
  medium: "中危 Medium",
  low: "低危 Low",
  info: "信息 Info",
};

// CVSS 指标缩写 → 中文（截图样式：AV N 网络 / AC L 低 / …）。
const _CVSS_METRIC_LABELS: Record<string, string> = {
  AV: "攻击向量",
  AC: "攻击复杂度",
  PR: "权限要求",
  UI: "用户交互",
  S: "影响范围",
  C: "机密性",
  I: "完整性",
  A: "可用性",
};
const CVSS_VALUE_LABELS: Record<string, string> = {
  N: "网络",
  L: "低",
  H: "高",
  R: "需要",
  U: "不变",
  C: "改变",
  M: "中",
  A: "任何",
  X: "未知",
  P: "物理",
  S: "简单",
};
const CVSS_ORDER = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"];

function cvssValueLabel(_key: string, value: string) {
  return CVSS_VALUE_LABELS[value] ?? value;
}

/** 解析富化 test_process：把【来源】/【入口点】/【前置条件】与 步骤 N 分组。 */
type ReproStepGroup = {
  no: number;
  headText: string; // "步骤 N — 预期：…｜证明：…"
  extraText: string[]; // 后续说明文本
  requestCodes: string[];
  responseCodes: string[];
};
type ReproParsed = {
  meta: FindingProcBlock[]; // 来源/入口/前置条件块
  steps: ReproStepGroup[];
};

function parseTestProcess(blocks: FindingProcBlock[]): ReproParsed {
  const meta: FindingProcBlock[] = [];
  const steps: ReproStepGroup[] = [];
  let cur: ReproStepGroup | null = null;
  for (const blk of blocks) {
    const text = (blk.content ?? "").trim();
    if (blk.type === "code") {
      if (cur) {
        cur.requestCodes.push(text);
      }
      continue;
    }
    if (/^步骤\s*\d+/.test(text)) {
      cur = { no: steps.length + 1, headText: text, extraText: [], requestCodes: [], responseCodes: [] };
      steps.push(cur);
      continue;
    }
    if (text.startsWith("响应：")) {
      continue; // 响应标签本身不渲染，其后 code 由响应分支归组
    }
    if (text.startsWith("【复现步骤】")) {
      continue;
    }
    if (cur) {
      cur.extraText.push(text);
    } else {
      meta.push(blk);
    }
  }
  return { meta, steps };
}

function FindingDetailInner() {
  const searchParams = useSearchParams();
  const id = searchParams.get("id") ?? "";
  const contextTaskId = searchParams.get("context_task") ?? "";
  const [finding, setFinding] = React.useState<Finding | null>(null);
  const [enrichment, setEnrichment] = React.useState<FindingEnrichment | null>(null);
  const [imagesVersion, setImagesVersion] = React.useState(0);
  const [enrichBusy, setEnrichBusy] = React.useState(false);
  const [exportBusy, setExportBusy] = React.useState(false);
  const [loaded, setLoaded] = React.useState(false);
  const [tab, setTab] = React.useState("overview");

  const load = React.useCallback(() => {
    if (!id) {
      setLoaded(true);
      return;
    }
    api
      .getFindingDetail(id, contextTaskId || undefined)
      .then((r) => {
        setFinding(r.finding);
        setEnrichment(r.enrichment ?? null);
      })
      .catch(() => {
        // 富化详情接口不可用时退回基础接口，页面仍可展示。
        return api
          .getFinding(id, contextTaskId || undefined)
          .then((f) => {
            setFinding(f);
            setEnrichment(null);
          })
          .catch(() => setFinding(null));
      })
      .finally(() => setLoaded(true));
  }, [contextTaskId, id]);
  React.useEffect(() => {
    load();
  }, [load]);

  const changeSeverity = React.useCallback(
    async (next: Severity) => {
      if (!finding || finding.inherited || next === finding.severity) return;
      const prev = finding.severity;
      setFinding({ ...finding, severity: next });
      try {
        const updated = await api.setFindingSeverity(id, next);
        setFinding(updated);
        toast.success(`严重等级已改为「${statusMeta("severity", next).label}」`);
      } catch (e) {
        setFinding((cur) => (cur ? { ...cur, severity: prev } : cur));
        toast.error(`更新失败：${(e as Error).message}`);
      }
    },
    [finding, id],
  );

  const changeStatus = React.useCallback(
    async (next: FindingStatus) => {
      if (!finding || finding.inherited || next === finding.status) return;
      const prev = finding.status;
      setFinding({ ...finding, status: next });
      try {
        const updated = await api.setFindingStatus(id, next);
        setFinding(updated);
        toast.success(`处理状态已改为「${statusMeta("finding", next).label}」`);
      } catch (e) {
        setFinding((cur) => (cur ? { ...cur, status: prev } : cur));
        toast.error(`更新失败：${(e as Error).message}`);
      }
    },
    [finding, id],
  );

  const runEnrich = React.useCallback(async () => {
    if (!id) return;
    setEnrichBusy(true);
    try {
      await api.startFindingEnrich(id);
      toast.success("AI 富化已启动，完成后自动刷新");
      // 轮询直到完成（上限 90s）。
      for (let i = 0; i < 45; i++) {
        await new Promise((r) => setTimeout(r, 2000));
        const st = await api.findingEnrichStatus(id);
        if (st.status === "done") {
          load();
          toast.success("AI 富化完成");
          break;
        }
        if (st.status === "failed") {
          toast.error(`富化失败：${st.error ?? "未知原因"}`);
          break;
        }
      }
    } catch (e) {
      toast.error(`启动富化失败：${(e as Error).message}`);
    } finally {
      setEnrichBusy(false);
    }
  }, [id, load]);

  const exportDocx = React.useCallback(async () => {
    if (!finding) return;
    setExportBusy(true);
    try {
      await api.exportFindingDocx(
        id,
        finding.name || finding.vulnclass || String(finding.id),
        contextTaskId || undefined,
      );
      toast.success("完整报告 docx 已生成并下载（含截图与流量证据）");
    } catch (e) {
      toast.error(`导出失败：${(e as Error).message}`);
    } finally {
      setExportBusy(false);
    }
  }, [contextTaskId, finding, id]);

  if (!finding) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 p-10 text-center">
        <p className="text-muted-foreground">{loaded ? `未找到发现 ${id}` : "加载中…"}</p>
        {loaded && (
          <Button asChild variant="outline">
            <Link href="/function/findings">
              <ArrowLeftIcon /> 返回发现列表
            </Link>
          </Button>
        )}
      </div>
    );
  }

  const title = enrichment?.name || finding.name || finding.vulnclass || "未分类";
  const parsed = enrichment ? parseTestProcess(enrichment.test_process ?? []) : { meta: [], steps: [] };
  const cvssKeys = enrichment ? CVSS_ORDER.filter((k) => enrichment.cvss_metrics?.[k]) : [];

  return (
    <Tabs value={tab} onValueChange={setTab} className="flex flex-1 flex-col gap-0">
      {/* Sticky header */}
      <header className="sticky top-0 z-10 flex flex-col gap-2 border-b bg-background/95 px-4 py-2.5 backdrop-blur lg:px-6">
        <div className="flex flex-wrap items-center gap-2">
          <SidebarTrigger className="-ml-1" />
          <Button asChild variant="ghost" size="icon" className="size-7">
            <Link href="/function/findings">
              <ArrowLeftIcon />
            </Link>
          </Button>
          <ShieldAlertIcon className="size-4 text-muted-foreground" />
          <h1 className="max-w-md truncate font-semibold text-sm" title={title}>
            {title}
          </h1>
          <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-muted-foreground text-xs">#{finding.id}</code>
          <Separator orientation="vertical" className="mx-1 h-4" />
          <StatusBadge domain="severity" value={finding.severity} dot />
          <StatusBadge domain="finding" value={finding.status} dot />
          {finding.inherited && finding.source_task_id && (
            <Badge variant="outline">来源任务 #{finding.source_task_id} · 只读</Badge>
          )}
          <div className="ml-auto">
            <Button size="sm" disabled={exportBusy} onClick={() => void exportDocx()}>
              <DownloadIcon data-icon="inline-start" />
              {exportBusy ? "生成中…" : "导出完整报告 docx"}
            </Button>
          </div>
        </div>
        <TabsList>
          <TabsTrigger value="overview">概览</TabsTrigger>
          <TabsTrigger value="lineage">链路图</TabsTrigger>
        </TabsList>
      </header>

      {/* Tab content */}
      <div className="flex-1 p-4 lg:p-6">
        <TabsContent value="overview" className="mt-0">
          <div className="flex flex-col gap-4">
            {/* 漏洞详情：字段区 + 漏洞描述 */}
            <Card>
              <CardHeader className="flex-row items-start justify-between gap-2">
                <CardTitle className="text-sm">漏洞详情</CardTitle>
                <div className="flex items-center gap-2">
                  <span className="text-[11px] text-muted-foreground">
                    AI 富化（prose-only）· 复现过程由真实证据确定性生成，不编造
                  </span>
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={enrichBusy || finding.inherited}
                    onClick={() => void runEnrich()}
                  >
                    <SparklesIcon data-icon="inline-start" />
                    {enrichment ? "重新富化" : "AI 富化"}
                  </Button>
                </div>
              </CardHeader>
              <CardContent className="flex flex-col gap-4">
                <div className="flex flex-col divide-y">
                  {/* 漏洞名称 */}
                  <div className="flex items-start gap-4 py-2.5">
                    <span className="w-24 shrink-0 pt-0.5 text-muted-foreground text-xs">漏洞名称</span>
                    <span className="font-bold text-sm">{title}</span>
                  </div>
                  {/* 严重等级（可改） */}
                  <div className="flex items-center gap-4 py-2.5">
                    <span className="w-24 shrink-0 text-muted-foreground text-xs">严重等级</span>
                    {finding.inherited ? (
                      <span className="flex items-center gap-2 text-sm">
                        <StatusBadge domain="severity" value={finding.severity} dot />
                        {SEVERITY_TEXT[finding.severity] ?? finding.severity}
                      </span>
                    ) : (
                      <Select value={finding.severity} onValueChange={(v) => void changeSeverity(v as Severity)}>
                        <SelectTrigger
                          size="sm"
                          className="h-7 w-auto border-none px-1 shadow-none focus-visible:ring-0"
                        >
                          <span className="flex items-center gap-2 text-sm">
                            <StatusBadge domain="severity" value={finding.severity} dot />
                            {SEVERITY_TEXT[finding.severity] ?? finding.severity}
                          </span>
                        </SelectTrigger>
                        <SelectContent position="popper" align="start">
                          <SelectGroup>
                            {SEVERITIES.map((sv) => (
                              <SelectItem key={sv} value={sv}>
                                {statusMeta("severity", sv).label}
                              </SelectItem>
                            ))}
                          </SelectGroup>
                        </SelectContent>
                      </Select>
                    )}
                  </div>
                  {/* 类别 */}
                  <div className="flex items-start gap-4 py-2.5">
                    <span className="w-24 shrink-0 pt-0.5 text-muted-foreground text-xs">类别</span>
                    <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">
                      vulnclass={finding.vulnclass || "—"}
                    </code>
                  </div>
                  {/* 受影响目标 */}
                  <div className="flex items-start gap-4 py-2.5">
                    <span className="w-24 shrink-0 pt-0.5 text-muted-foreground text-xs">受影响目标</span>
                    {enrichment?.target ? (
                      <code className="break-all font-mono text-xs">{enrichment.target}</code>
                    ) : (
                      <span className="text-muted-foreground text-xs">—（运行 AI 富化后自动提取）</span>
                    )}
                  </div>
                  {/* 功能模块 */}
                  <div className="flex items-start gap-4 py-2.5">
                    <span className="w-24 shrink-0 pt-0.5 text-muted-foreground text-xs">功能模块</span>
                    <span className="text-sm">{enrichment?.module || "—"}</span>
                  </div>
                  {/* 发现时间 */}
                  <div className="flex items-start gap-4 py-2.5">
                    <span className="w-24 shrink-0 pt-0.5 text-muted-foreground text-xs">发现时间</span>
                    <span className="text-sm tabular-nums">{fmtTime(finding.ts)}</span>
                  </div>
                  {/* 修复状态（可改） */}
                  <div className="flex items-center gap-4 py-2.5">
                    <span className="w-24 shrink-0 text-muted-foreground text-xs">修复状态</span>
                    {finding.inherited ? (
                      <StatusBadge domain="finding" value={finding.status} dot />
                    ) : (
                      <Select value={finding.status} onValueChange={(v) => void changeStatus(v as FindingStatus)}>
                        <SelectTrigger
                          size="sm"
                          className="h-7 w-auto border-none px-1 shadow-none focus-visible:ring-0"
                        >
                          <StatusBadge domain="finding" value={finding.status} dot />
                        </SelectTrigger>
                        <SelectContent position="popper" align="start">
                          <SelectGroup>
                            {FINDING_STATUSES.map((st) => (
                              <SelectItem key={st} value={st}>
                                {statusMeta("finding", st).label}
                              </SelectItem>
                            ))}
                          </SelectGroup>
                        </SelectContent>
                      </Select>
                    )}
                    {!finding.inherited && finding.status === "pending" && (
                      <span className="text-muted-foreground text-xs">（确认后自动从代理历史回流流量证据）</span>
                    )}
                  </div>
                  {/* 涉及资产 */}
                  <div className="flex items-start gap-4 py-2.5">
                    <span className="w-24 shrink-0 pt-0.5 text-muted-foreground text-xs">涉及资产</span>
                    {finding.assets && finding.assets.length > 0 ? (
                      <div className="flex flex-wrap gap-1">
                        {finding.assets.map((a) => (
                          <code
                            key={a.id}
                            className="max-w-[20rem] truncate rounded bg-muted px-1.5 py-0.5 font-mono text-xs"
                            title={`${a.type} · ${a.label}`}
                          >
                            {a.label}
                          </code>
                        ))}
                      </div>
                    ) : (
                      <span className="text-muted-foreground text-xs">—</span>
                    )}
                  </div>
                  {/* 所属任务 */}
                  <div className="flex items-start gap-4 py-2.5">
                    <span className="w-24 shrink-0 pt-0.5 text-muted-foreground text-xs">所属任务</span>
                    {finding.task_id ? (
                      <Link
                        href={`/function/tasks/detail?id=${finding.task_id}`}
                        className="inline-flex max-w-[24rem] items-center gap-1 text-primary hover:underline"
                        title={finding.task_description}
                      >
                        <span className="truncate text-sm">{finding.task_description || `#${finding.task_id}`}</span>
                        <ArrowUpRightIcon className="size-3 shrink-0" />
                      </Link>
                    ) : (
                      <span className="text-muted-foreground text-xs">—（任务已删除）</span>
                    )}
                  </div>
                </div>
                <Separator />
                {/* 漏洞描述 */}
                <div>
                  <p className="mb-1.5 font-bold text-sm">漏洞描述：</p>
                  {enrichment?.description && enrichment.description.length > 0 ? (
                    enrichment.description.map((p, i) => (
                      <p key={p} className="text-sm leading-relaxed">
                        {p}
                      </p>
                    ))
                  ) : (
                    <p className="whitespace-pre-wrap text-sm leading-relaxed">{finding.summary || "（无描述）"}</p>
                  )}
                </div>
              </CardContent>
            </Card>

            {/* CVSS 3.1 评分 */}
            {enrichment && enrichment.cvss_score > 0 && (
              <Card>
                <CardHeader className="flex-row items-center justify-between">
                  <CardTitle className="text-sm">CVSS 3.1 评分</CardTitle>
                  <span className="font-mono text-muted-foreground text-xs">向量：{enrichment.cvss_vector || "—"}</span>
                </CardHeader>
                <CardContent className="flex flex-wrap items-center gap-6">
                  <div className="flex flex-col items-start">
                    <span className="font-bold text-4xl text-red-600 tabular-nums dark:text-red-400">
                      {enrichment.cvss_score.toFixed(1)}
                    </span>
                    <span className="text-muted-foreground text-xs">{SEVERITY_TEXT[finding.severity] ?? ""}</span>
                  </div>
                  <div className="grid flex-1 grid-cols-2 gap-x-8 gap-y-2 sm:grid-cols-4">
                    {cvssKeys.map((k) => (
                      <div key={k} className="flex items-baseline gap-1.5">
                        <span className="font-mono font-semibold text-muted-foreground text-xs">{k}</span>
                        <span className="font-medium text-sm">{enrichment.cvss_metrics[k]}</span>
                        <span className="text-muted-foreground text-xs">
                          {cvssValueLabel(k, enrichment.cvss_metrics[k])}
                        </span>
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>
            )}

            {/* 风险分析 */}
            <Card>
              <CardHeader>
                <CardTitle className="text-sm">风险分析</CardTitle>
                <CardDescription>每条针对本目标本漏洞的具体后果，依据真实工作转录，不得编造</CardDescription>
              </CardHeader>
              <CardContent>
                {enrichment?.risk_analysis && enrichment.risk_analysis.length > 0 ? (
                  <ol className="flex flex-col gap-1.5">
                    {enrichment.risk_analysis.map((p, i) => (
                      <li key={p} className="text-sm leading-relaxed">
                        {i + 1}. {p}
                      </li>
                    ))}
                  </ol>
                ) : (
                  <p className="text-muted-foreground text-sm">（未生成风险分析，可点击上方「AI 富化」生成）</p>
                )}
              </CardContent>
            </Card>

            {/* 修复建议 */}
            <Card>
              <CardHeader>
                <CardTitle className="text-sm">修复建议</CardTitle>
                <CardDescription>具体可落地：改哪个点、怎么改、校验什么</CardDescription>
              </CardHeader>
              <CardContent>
                {enrichment?.remediation && enrichment.remediation.length > 0 ? (
                  <ol className="flex flex-col gap-1.5">
                    {enrichment.remediation.map((p, i) => (
                      <li key={p} className="text-sm leading-relaxed">
                        {i + 1}. {p}
                      </li>
                    ))}
                  </ol>
                ) : (
                  <p className="text-muted-foreground text-sm">（未生成修复建议，可点击上方「AI 富化」生成）</p>
                )}
              </CardContent>
            </Card>

            {/* 测试过程（结构化复现） */}
            <Card>
              <CardHeader>
                <CardTitle className="text-sm">测试过程（结构化复现）</CardTitle>
                <CardDescription>Agent 漏洞时实地记录 · 原文真实不编造 · 证据截图按步骤穿插</CardDescription>
              </CardHeader>
              <CardContent className="flex flex-col gap-3">
                {parsed.meta.length > 0 || parsed.steps.length > 0 ? (
                  <>
                    {parsed.meta.map((blk, i) =>
                      blk.type === "code" ? (
                        <pre
                          key={blk.content ?? String(i)}
                          className="max-h-40 overflow-auto whitespace-pre-wrap rounded-md bg-muted px-3 py-2 font-mono text-xs"
                        >
                          {blk.content}
                        </pre>
                      ) : (
                        <p
                          key={blk.content ?? String(i)}
                          className="whitespace-pre-wrap font-medium text-sm leading-relaxed"
                        >
                          {blk.content}
                        </p>
                      ),
                    )}
                    {parsed.steps.map((step) => (
                      <div key={step.no} className="flex flex-col gap-2 rounded-lg border p-3">
                        <div className="flex items-center gap-2">
                          <Badge variant="secondary">步骤 {step.no}</Badge>
                          <span className="font-medium text-sm">
                            {step.headText.replace(/^步骤\s*\d+\s*[—-]?\s*/, "")}
                          </span>
                        </div>
                        {step.extraText.map((t, i) => (
                          <p key={t} className="whitespace-pre-wrap text-muted-foreground text-sm leading-relaxed">
                            {t}
                          </p>
                        ))}
                        {step.requestCodes.length > 0 && (
                          <div className="flex flex-col gap-1">
                            {step.requestCodes.map((code, i) => (
                              <pre
                                key={code}
                                className="max-h-48 overflow-auto whitespace-pre-wrap rounded-md bg-muted px-3 py-2 font-mono text-xs"
                              >
                                {code}
                              </pre>
                            ))}
                          </div>
                        )}
                        <FindingStepImages
                          findingId={id}
                          step={step.no}
                          readOnly={finding.inherited}
                          onChanged={() => setImagesVersion((n) => n + 1)}
                        />
                      </div>
                    ))}
                    <div className="flex flex-col gap-2 rounded-lg border border-dashed p-3">
                      <p className="font-medium text-muted-foreground text-xs">概览级截图（不归属具体步骤）</p>
                      <FindingStepImages
                        findingId={id}
                        step={0}
                        readOnly={finding.inherited}
                        onChanged={() => setImagesVersion((n) => n + 1)}
                      />
                    </div>
                  </>
                ) : (
                  <div className="flex flex-col gap-2">
                    {finding.evidence ? (
                      <pre className="max-h-72 overflow-auto whitespace-pre-wrap rounded-md bg-muted px-3 py-2 font-mono text-xs">
                        {finding.evidence}
                      </pre>
                    ) : (
                      <p className="text-muted-foreground text-sm">（无结构化复现过程；AI 富化后可依据真实证据生成）</p>
                    )}
                    <FindingStepImages
                      findingId={id}
                      step={0}
                      readOnly={finding.inherited}
                      onChanged={() => setImagesVersion((n) => n + 1)}
                    />
                  </div>
                )}
              </CardContent>
            </Card>

            {/* 绑定流量证据（自动绑定 + 手动绑定 + 查看/排序/解绑） */}
            <FindingTrafficPanel
              key={`traffic-${id}-${imagesVersion}`}
              findingId={id}
              contextTask={contextTaskId || undefined}
              readOnly={finding.inherited}
              onChanged={load}
            />

            {/* 复测面板 */}
            <FindingRetestPanel key={`retest-${id}`} findingId={id} readOnly={finding.inherited} onCompleted={load} />

            {/* 证据 / PoC 原文 */}
            <Card>
              <CardHeader>
                <CardTitle className="text-sm">证据 / PoC 原文</CardTitle>
              </CardHeader>
              <CardContent>
                {finding.evidence ? (
                  <pre className="max-h-[46vh] overflow-auto whitespace-pre-wrap rounded-md bg-muted px-3 py-2 font-mono text-xs">
                    {finding.evidence}
                  </pre>
                ) : (
                  <p className="text-muted-foreground text-sm">（无证据）</p>
                )}
              </CardContent>
            </Card>

            {/* 详细报告（Markdown） */}
            <Card>
              <CardHeader>
                <CardTitle className="text-sm">详细报告（Markdown）</CardTitle>
              </CardHeader>
              <CardContent>
                {finding.report_stale ? (
                  <Alert>
                    <AlertDescription>流量证据已变更，详细报告待更新。</AlertDescription>
                  </Alert>
                ) : null}
                {finding.report ? (
                  <Markdown text={finding.report} />
                ) : (
                  <p className="text-muted-foreground text-sm">暂无详细报告。</p>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* 链路图：从任务初始节点回溯到本漏洞节点的攻击链路 */}
        <TabsContent value="lineage" className="mt-0">
          <FindingLineageView findingId={finding.id} />
        </TabsContent>
      </div>
    </Tabs>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function FindingDetailPage() {
  return (
    <React.Suspense fallback={null}>
      <FindingDetailInner />
    </React.Suspense>
  );
}
