"use client";

// 代码审计 · 漏洞详情（设计稿 #view-audit-vuln 对齐实现）：
// 头部（标题 + 严重/状态/发现方式/分类 CWE/项目/引擎/文件行号 徽章行 + 分享）
// → 页签：漏洞证据 / 审计链路图 / 自动化复核 / 静态动态验证 / 补丁 / 漏洞描述 /
//   影响分析 / 利用分析 / 漏洞状态 / 生成POC
// → 底部审核表单（审核状态 + 审核说明 → 提交审核，写 audit_events 留痕）。

import * as React from "react";

import { useRouter, useSearchParams } from "next/navigation";

import { ArrowLeftIcon, BotIcon, CheckIcon, ChevronLeftIcon, ChevronRightIcon, CopyIcon, EyeIcon, EyeOffIcon, FileDiffIcon, ListIcon, PlayIcon, RefreshCwIcon, SearchIcon, Share2Icon, ShieldCheckIcon, TerminalIcon, WrapTextIcon, ZapIcon } from "lucide-react";
import { toast } from "sonner";

import { engineLabel, EngineBadge, SeverityBadge, VerifyBadge, VulnStatusBadge } from "@/components/audit-ui";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type {
  AuditCodeLine,
  AuditCodeView,
  AuditEvidenceStep,
  AuditExploit,
  AuditImpact,
  AuditKvRow,
  AuditPatchData,
  AuditPOC,
  AuditRecheckItem,
  AuditTraceGraph,
  AuditVerifyData,
  AuditVuln,
} from "@/lib/types";
import { cn } from "@/lib/utils";

export default function AuditVulnDetailPage() {
  return (
    <React.Suspense
      fallback={<div className="flex h-64 items-center justify-center text-sm text-muted-foreground">加载中…</div>}
    >
      <VulnDetail />
    </React.Suspense>
  );
}

function VulnDetail() {
  const router = useRouter();
  const sp = useSearchParams();
  const id = Number(sp.get("id") ?? 0);
  const [vuln, setVuln] = React.useState<AuditVuln | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [reviewStatus, setReviewStatus] = React.useState("processing");
  const [reviewNote, setReviewNote] = React.useState("");
  const [submitting, setSubmitting] = React.useState(false);

  const load = React.useCallback(() => {
    if (!id) return;
    setLoading(true);
    api
      .auditVuln(id)
      .then((r) => setVuln(r.vuln))
      .catch((e) => toast.error("加载漏洞失败：" + (e as Error).message))
      .finally(() => setLoading(false));
  }, [id]);

  React.useEffect(load, [load]);

  const submitReview = async () => {
    if (!vuln) return;
    setSubmitting(true);
    try {
      // 审核状态与工单状态联动流转；说明留痕进 audit_events + 漏洞时间线。
      await api.auditVulnStatus(vuln.id, reviewStatus, reviewNote);
      toast.success("审核已提交");
      setReviewNote("");
      load();
    } catch (e) {
      toast.error("提交失败：" + (e as Error).message);
    } finally {
      setSubmitting(false);
    }
  };

  if (loading && !vuln) {
    return (
      <div className="flex h-64 items-center justify-center gap-2 text-sm text-muted-foreground">
        <Spinner className="size-4" /> 加载中…
      </div>
    );
  }
  if (!vuln) {
    return <div className="pt-16 text-center text-sm text-muted-foreground">漏洞不存在或已被删除。</div>;
  }

  const fileLoc = `${vuln.file_path}${vuln.line_no ? `:${vuln.line_no}` : ""}`;

  return (
    <div className="flex flex-col gap-4 pb-8">
      <Button
        variant="ghost"
        size="sm"
        className="-mb-3 w-fit px-2 text-xs text-muted-foreground"
        onClick={() => router.back()}
      >
        <ArrowLeftIcon className="size-3.5" /> 返回
      </Button>

      {/* 头部 */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h1 className="text-xl font-bold tracking-tight">{vuln.title}</h1>
          <div className="mt-2 flex flex-wrap items-center gap-1.5 text-xs">
            <SeverityBadge severity={vuln.severity} />
            <VulnStatusBadge status={vuln.status} />
            <EvidenceLevelBadge level={vuln.evidence_level} />
            <Badge variant="secondary" className="text-[11px]">
              {vuln.source} 发现
            </Badge>
            {vuln.agent_verified && (
              <Badge className="border-emerald-500/30 bg-emerald-500/15 text-[11px] text-emerald-600 dark:text-emerald-400">
                渗透 Agent 证实
              </Badge>
            )}
            <Badge variant="secondary" className="text-[11px]">
              分类: {vuln.category}
              {vuln.cwe ? ` · ${vuln.cwe}` : ""}
            </Badge>
            <Badge variant="secondary" className="text-[11px]">
              项目: <span className="font-semibold">{vuln.project_name}</span>
            </Badge>
            <Badge variant="secondary" className="text-[11px]">
              引擎: {vuln.engines.map((e) => engineLabel(e)).join(" + ") || "—"}
            </Badge>
            <span className="font-mono text-emerald-600 dark:text-emerald-400">{fileLoc}</span>
          </div>
        </div>
        <Button
          variant="outline"
          size="sm"
          onClick={async () => {
            // 分享：复制当前漏洞详情页真实地址到剪贴板。
            try {
              await navigator.clipboard.writeText(window.location.href);
              toast.success("分享链接已复制到剪贴板");
            } catch {
              toast.error("复制失败，请手动复制浏览器地址栏链接");
            }
          }}
        >
          <Share2Icon className="size-3.5" /> 分享
        </Button>
      </div>

      {/* 页签 */}
      <Tabs defaultValue="evidence" className="flex flex-col gap-3">
        <TabsList className="flex-wrap">
          <TabsTrigger value="evidence">漏洞证据</TabsTrigger>
          <TabsTrigger value="graph">审计链路图</TabsTrigger>
          <TabsTrigger value="recheck">自动化复核</TabsTrigger>
          <TabsTrigger value="verify">静态 / 动态验证</TabsTrigger>
          <TabsTrigger value="patch">补丁</TabsTrigger>
          <TabsTrigger value="desc">漏洞描述</TabsTrigger>
          <TabsTrigger value="impact">影响分析</TabsTrigger>
          <TabsTrigger value="exploit">利用分析</TabsTrigger>
          <TabsTrigger value="status">漏洞状态</TabsTrigger>
          <TabsTrigger value="poc">生成POC</TabsTrigger>
        </TabsList>

        <TabsContent value="evidence" className="mt-0">
          <EvidenceTab evidence={vuln.evidence ?? []} codeView={vuln.code_view} />
        </TabsContent>
        <TabsContent value="graph" className="mt-0">
          <GraphTab graph={vuln.trace_graph} />
        </TabsContent>
        <TabsContent value="recheck" className="mt-0">
          <RecheckTab items={vuln.recheck ?? []} vuln={vuln} />
        </TabsContent>
        <TabsContent value="verify" className="mt-0">
          <VerifyTab data={vuln.verify} vulnId={vuln.id} reload={load} />
        </TabsContent>
        <TabsContent value="patch" className="mt-0">
          <PatchTab data={vuln.patch} vuln={vuln} />
        </TabsContent>
        <TabsContent value="desc" className="mt-0">
          <DescriptionTab vuln={vuln} />
        </TabsContent>
        <TabsContent value="impact" className="mt-0">
          <ImpactTab data={vuln.impact} />
        </TabsContent>
        <TabsContent value="exploit" className="mt-0">
          <ExploitTab data={vuln.exploit} />
        </TabsContent>
        <TabsContent value="status" className="mt-0">
          <StatusTab vuln={vuln} />
        </TabsContent>
        <TabsContent value="poc" className="mt-0">
          <PocTab poc={vuln.poc} vuln={vuln} reload={load} />
        </TabsContent>
      </Tabs>

      {/* 底部审核表单 */}
      <ReviewForm
        status={reviewStatus}
        onStatus={setReviewStatus}
        note={reviewNote}
        onNote={setReviewNote}
        onSubmit={submitReview}
        submitting={submitting}
      />
    </div>
  );
}

// ---- 漏洞证据：左 攻击路径 / 右 代码视图 ---------------------------------------

function EvidenceTab({
  evidence,
  codeView,
}: {
  evidence: AuditEvidenceStep[] | Record<string, unknown> | null;
  codeView: AuditVuln["code_view"];
}) {
  // 真实引擎早期把 evidence 存成 {by, snippet} 对象（JSONB），?? 只能兜 null；
  // 此处按运行时形态归一：数组直接用，对象降级为单步 SINK 攻击路径，其余置空。
  const steps: AuditEvidenceStep[] = Array.isArray(evidence)
    ? evidence
    : evidence &&
        typeof evidence === "object" &&
        typeof (evidence as Record<string, unknown>).by === "string"
      ? [
          {
            phase: "SINK",
            type: "llm",
            title: "LLM 审计确认",
            location: String((evidence as Record<string, unknown>).by ?? ""),
            note: String((evidence as Record<string, unknown>).snippet ?? ""),
          },
        ]
      : [];
  // 后端 JSONB 空值可能是 {}（非 null），?? 只能兜 null/undefined，必须校验 lines 数组。
  const cv: AuditCodeView =
    codeView && Array.isArray(codeView.lines)
      ? codeView
      : { file: "", language: "", size: "", lines: [], highlight: [] };
  return (
    <div className="grid gap-4 lg:grid-cols-[380px_minmax(0,1fr)]">
      <Card className="self-start">
        <CardHeader className="pb-2">
          <CardTitle className="text-sm">
            攻击路径 <span className="font-normal text-muted-foreground">输入源 → 传播 → 触发点</span>
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-1">
          {steps.length === 0 && (
            <div className="py-4 text-center text-xs text-muted-foreground">暂无攻击路径数据。</div>
          )}
          {steps.map((step, i) => {
            const isSink = step.phase === "SINK";
            const isSource = step.phase === "SOURCE";
            return (
              <div key={i}>
                <div
                  className={cn(
                    "rounded-lg border bg-muted/30 p-3",
                    isSource && "border-blue-500/50",
                    isSink && "border-red-500/50",
                    !isSource && !isSink && "border-border",
                  )}
                >
                  <div className="flex items-center gap-2 text-xs">
                    <span
                      className={cn(
                        "rounded px-1.5 py-0.5 font-mono text-[10px] font-bold text-white",
                        isSource ? "bg-blue-500" : isSink ? "bg-red-500" : "bg-slate-400",
                      )}
                    >
                      {step.phase}
                    </span>
                    <span className="text-[10px] text-muted-foreground">{step.type}</span>
                    <span className="font-semibold">{step.title}</span>
                  </div>
                  <div className="mt-1.5 font-mono text-xs text-emerald-600 dark:text-emerald-400">{step.location}</div>
                  {step.note && <div className="mt-1 text-xs text-muted-foreground">{step.note}</div>}
                </div>
                {!isSink && steps[i + 1] && (
                  <div className="flex justify-center py-1">
                    <span className="text-muted-foreground">↓</span>
                  </div>
                )}
              </div>
            );
          })}
        </CardContent>
      </Card>

      <Card className="overflow-hidden">
        <CardHeader className="pb-2">
          <CardTitle className="text-sm">
            代码视图 <span className="font-normal text-muted-foreground">点击左侧节点定位 · 深色标注为漏洞行</span>
          </CardTitle>
        </CardHeader>
        <CardContent className="px-0 pb-0">
          {cv.lines.length === 0 ? (
            <div className="py-8 text-center text-xs text-muted-foreground">
              暂无代码视图数据（扫描引擎接入后生成）。
            </div>
          ) : (
            <div className="rounded-lg bg-zinc-950 text-zinc-200">
              <div className="flex items-center justify-between border-b border-zinc-800 px-3 py-2 text-xs">
                <span className="font-mono text-zinc-400">
                  <span className="mr-2 inline-flex gap-1.5 align-middle">
                    <i className="size-2.5 rounded-full bg-red-500/80 not-italic" />
                    <i className="size-2.5 rounded-full bg-amber-400/80 not-italic" />
                    <i className="size-2.5 rounded-full bg-emerald-500/80 not-italic" />
                  </span>
                  {cv.file} · {vulnFileProject(cv)}
                </span>
                <span className="font-mono text-zinc-500">
                  {cv.language} · {cv.size}
                </span>
              </div>
              <div className="overflow-x-auto p-3 pb-4 font-mono text-xs leading-6">
                {cv.lines.map((ln) => {
                  const danger = ln.mark === "danger" || cv.highlight?.includes(ln.no);
                  return (
                    <div key={ln.no} className={cn("flex gap-3 rounded px-1", danger && "bg-red-500/15 text-red-300")}>
                      <span className="w-7 shrink-0 text-right text-zinc-600 select-none">{ln.no}</span>
                      <span className="whitespace-pre">{highlightCode(ln.code)}</span>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

function vulnFileProject(_cv: unknown): string {
  return "";
}

// highlightCode 给注解（@GetMapping 等）上一点语法色，保持轻量不做真解析。
function highlightCode(code: string): React.ReactNode {
  if (code.trimStart().startsWith("@")) {
    return <span className="text-purple-400">{code}</span>;
  }
  if (code.trimStart().startsWith("//")) {
    return <span className="text-zinc-500">{code}</span>;
  }
  const parts = code.split(/(public|return|if|private|static|final|String|int|void)/g);
  if (parts.length === 1) return code;
  return parts.map((p, i) =>
    /^(public|return|if|private|static|final|String|int|void)$/.test(p) ? (
      <span key={i} className="text-purple-400">
        {p}
      </span>
    ) : (
      <React.Fragment key={i}>{p}</React.Fragment>
    ),
  );
}

// ---- 审计链路图 ---------------------------------------------------------------

function GraphTab({ graph }: { graph: AuditTraceGraph }) {
  const g = graph ?? { nodes: [], edges: [] };
  if (!g.nodes?.length) {
    return (
      <Card>
        <CardContent className="space-y-1 py-10 text-center text-sm text-muted-foreground">
          <div>暂无审计链路图数据。</div>
          <div className="text-xs text-muted-foreground/70">
            显示条件：漏洞需含污点调用链（AI 审计的 sink_chain 字段）。当前漏洞的审计结论未包含污点链
            （多为存量数据或该类漏洞无明确传播路径），故无法确定性构建链路图。
          </div>
        </CardContent>
      </Card>
    );
  }
  // 简化布局：按最长路径分层，从左到右排列；漏洞节点靠右成列。
  const depth = new Map<string, number>();
  const incoming = new Map<string, string[]>();
  for (const n of g.nodes) incoming.set(n.id, []);
  for (const e of g.edges) incoming.get(e.to)?.push(e.from);
  const nodeById = new Map(g.nodes.map((n) => [n.id, n]));
  const depthOf = (id: string, seen = new Set<string>()): number => {
    if (depth.has(id)) return depth.get(id)!;
    if (seen.has(id)) return 0;
    seen.add(id);
    const parents = incoming.get(id) ?? [];
    const d = parents.length === 0 ? 0 : Math.max(...parents.map((p) => depthOf(p, seen) + 1));
    depth.set(id, d);
    return d;
  };
  for (const n of g.nodes) depthOf(n.id);
  const maxDepth = Math.max(...depth.values());
  const colW = 190;
  const rowH = 74;
  const lanes = new Map<number, string[]>();
  for (const n of g.nodes) {
    const d = depth.get(n.id) ?? 0;
    if (!lanes.has(d)) lanes.set(d, []);
    lanes.get(d)!.push(n.id);
  }
  const pos = new Map<string, { x: number; y: number }>();
  for (const [d, ids] of lanes) {
    ids.forEach((id, i) => {
      pos.set(id, { x: 30 + d * colW, y: 46 + i * rowH });
    });
  }
  const width = 30 + (maxDepth + 1) * colW + 60;
  const maxLaneRows = Math.max(...[...lanes.values()].map((v) => v.length));
  const height = 46 + maxLaneRows * rowH + 20;

  const nodeFill = (kind: string) =>
    kind === "vuln"
      ? "fill-red-500/15 stroke-red-500"
      : kind === "safe"
        ? "fill-emerald-500/15 stroke-emerald-500"
        : kind === "source"
          ? "fill-blue-500/15 stroke-blue-500"
          : "fill-card stroke-border";

  return (
    <Card>
      <CardHeader className="flex-row items-center justify-between pb-2">
        <CardTitle className="text-sm">
          代码审计链路图{" "}
          {g.project && (
            <Badge variant="secondary" className="ml-2 font-mono text-[10px]">
              {g.project}
            </Badge>
          )}
          <span className="ml-2 font-normal text-muted-foreground">
            {g.summary} · 数据来源：AI 审计污点调用链（sink_chain），确定性生成
          </span>
        </CardTitle>
        <div className="flex items-center gap-3 text-xs text-muted-foreground">
          <span className="inline-flex items-center gap-1">
            <i className="size-2.5 rounded-sm bg-emerald-500/40 not-italic" /> 安全分支
          </span>
          <span className="inline-flex items-center gap-1">
            <i className="size-2.5 rounded-sm bg-red-500/40 not-italic" /> 到达等值汇聚
          </span>
          <span className="inline-flex items-center gap-1">
            <i className="size-2.5 rounded-sm border not-italic" /> 漏洞节点
          </span>
        </div>
      </CardHeader>
      <CardContent>
        <div className="overflow-x-auto rounded-lg bg-muted/20">
          <svg
            viewBox={`0 0 ${width} ${height}`}
            width={width}
            height={height}
            className="min-w-full"
            role="img"
            aria-label="代码审计链路图"
          >
            <title>代码审计链路图</title>
            <defs>
              <marker id="arrow-red" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
                <path d="M0,0 L6,3 L0,6 Z" className="fill-red-500" />
              </marker>
              <marker id="arrow-green" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
                <path d="M0,0 L6,3 L0,6 Z" className="fill-emerald-500" />
              </marker>
              <marker id="arrow-gray" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
                <path d="M0,0 L6,3 L0,6 Z" className="fill-slate-400" />
              </marker>
            </defs>
            {g.edges.map((e, i) => {
              const a = pos.get(e.from);
              const b = pos.get(e.to);
              if (!a || !b) return null as never;
              const x1 = a.x + 150;
              const y1 = a.y + 20;
              const x2 = b.x;
              const y2 = b.y + 20;
              const mid = (x1 + x2) / 2;
              const stroke =
                e.kind === "vuln" ? "stroke-red-500" : e.kind === "safe" ? "stroke-emerald-500" : "stroke-slate-400";
              const marker =
                e.kind === "vuln" ? "url(#arrow-red)" : e.kind === "safe" ? "url(#arrow-green)" : "url(#arrow-gray)";
              return (
                <g key={i}>
                  <path
                    d={`M ${x1} ${y1} C ${mid} ${y1}, ${mid} ${y2}, ${x2} ${y2}`}
                    className={cn(stroke, "fill-none")}
                    strokeWidth={1.4}
                    markerEnd={marker}
                  />
                  {e.label && (
                    <text
                      x={mid}
                      y={(y1 + y2) / 2 - 4}
                      textAnchor="middle"
                      className="fill-red-500 font-mono text-[9px]"
                    >
                      {e.label}
                    </text>
                  )}
                </g>
              );
            })}
            {g.nodes.map((n) => {
              const p = pos.get(n.id);
              if (!p) return null;
              return (
                <g key={n.id} transform={`translate(${p.x}, ${p.y})`}>
                  <rect width={150} height={40} rx={8} className={cn(nodeFill(n.kind), "stroke-1.5")} />
                  <text x={10} y={17} className="fill-foreground text-[10px] font-semibold">
                    {n.label.length > 19 ? n.label.slice(0, 18) + "…" : n.label}
                  </text>
                  <text x={10} y={31} className="fill-muted-foreground text-[8px]">
                    {n.sub.length > 26 ? n.sub.slice(0, 25) + "…" : n.sub}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>
        {g.note && (
          <div className="mt-3 rounded-lg border bg-muted/30 px-3 py-2 text-xs text-muted-foreground">{g.note}</div>
        )}
      </CardContent>
    </Card>
  );
}

// ---- 证据强度（E0-E3）---------------------------------------------------------
// E2 沙箱命中不是目标端已确认；只有 E3 才允许视为「已确认可利用」。

const EVIDENCE_META: Record<string, { label: string; summary: string; hint: string; tone: string }> = {
  E0: {
    label: "E0 静态命中",
    summary: "仅静态分析发现，尚无运行证据",
    hint: "需人工确认代码路径与触发条件",
    tone: "border-slate-500/30 bg-slate-500/15 text-slate-500 dark:text-slate-400",
  },
  E1: {
    label: "E1 代码可达",
    summary: "白盒推演或独立复核确认 sink 可达，未执行运行时验证",
    hint: "代码路径成立，仍需运行时验证",
    tone: "border-sky-500/30 bg-sky-500/15 text-sky-600 dark:text-sky-400",
  },
  E2: {
    label: "E2 沙箱命中",
    summary: "通用沙箱内 harness 执行并命中输出特征，非目标镜像端到端复现",
    hint: "沙箱命中，需人工确认真实可利用性",
    tone: "border-amber-500/30 bg-amber-500/15 text-amber-600 dark:text-amber-400",
  },
  E3: {
    label: "E3 目标端复现",
    summary: "真实目标服务上特征命中且与基线存在差异",
    hint: "已在目标端复现，可进入人工终审",
    tone: "border-emerald-500/30 bg-emerald-500/15 text-emerald-600 dark:text-emerald-400",
  },
};

function evidenceMeta(level?: string) {
  return EVIDENCE_META[level ?? ""] ?? EVIDENCE_META.E0;
}

function EvidenceLevelBadge({ level }: { level?: string }) {
  const meta = evidenceMeta(level);
  return (
    <Badge className={cn("text-[11px]", meta.tone)} title={`${meta.summary} · ${meta.hint}`}>
      {meta.label}
    </Badge>
  );
}

function EvidenceStrengthCard({ vuln }: { vuln: AuditVuln }) {
  const meta = evidenceMeta(vuln.evidence_level);
  const detail = vuln.evidence_detail ?? {};
  return (
    <Card>
      <CardContent className="flex flex-col gap-2 p-4">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs font-semibold">证据强度</span>
          <Badge className={cn("text-[10px]", meta.tone)}>{meta.label}</Badge>
          {detail.source && (
            <span className="font-mono text-[10px] text-muted-foreground">来源: {detail.source}</span>
          )}
          {detail.at && <span className="text-[10px] text-muted-foreground">{detail.at}</span>}
        </div>
        <p className="text-xs leading-relaxed text-muted-foreground">{meta.summary}</p>
        {detail.reason && (
          <p className="text-xs leading-relaxed text-foreground/80">{detail.reason}</p>
        )}
        {(detail.signals ?? []).length > 0 && (
          <div className="flex flex-wrap gap-1">
            {(detail.signals ?? []).map((s, i) => (
              <Badge key={i} variant="outline" className="font-mono text-[10px]">{s}</Badge>
            ))}
          </div>
        )}
        <p className="text-[11px] text-amber-600 dark:text-amber-400">升级条件：{meta.hint}</p>
        {vuln.evidence_level === "E2" && (
          <p className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-700 dark:text-amber-300">
            注意：沙箱命中只说明攻击脚本在隔离环境里跑出了预期特征，不代表目标 CMS/DB/鉴权环境下一定可利用。
            只有对真实目标服务的动态验证（带基线差异）才会升级为 E3。
          </p>
        )}
      </CardContent>
    </Card>
  );
}

// ---- 自动化复核 ---------------------------------------------------------------

function RecheckTab({ items, vuln }: { items: AuditRecheckItem[]; vuln: AuditVuln }) {
  const verdict = vuln.ai_verdict || "";
  const verdictTone = verdict === "confirmed"
    ? "border-emerald-500/30 bg-emerald-500/15 text-emerald-600 dark:text-emerald-400"
    : verdict === "needs_validation"
      ? "border-amber-500/30 bg-amber-500/15 text-amber-600 dark:text-amber-400"
      : verdict === "rejected"
        ? "border-red-500/30 bg-red-500/15 text-red-600 dark:text-red-400"
        : "";
  return (
    <div className="flex flex-col gap-3">
      <Card className="py-3">
        <CardTitle className="px-4 text-sm">
          自动化复核结论 <span className="font-normal text-muted-foreground">引擎交叉验证 · 自动执行</span>
        </CardTitle>
      </Card>
      <EvidenceStrengthCard vuln={vuln} />
      {verdict && (
        <Card>
          <CardContent className="flex flex-col gap-2 p-4">
            <div className="flex flex-wrap items-center gap-2">
              <Badge className={cn("text-[10px]", verdictTone)}>AI 三态：{verdict}</Badge>
              <span className="font-mono text-[10px] text-muted-foreground">{vuln.ai_fingerprint}</span>
            </div>
            {vuln.ai_blocker && (
              <p className="text-xs leading-relaxed text-muted-foreground">
                {verdict === "rejected" ? "证伪理由" : "未决事实"}：{vuln.ai_blocker}
              </p>
            )}
            {(vuln.ai_validation_plan ?? []).length > 0 && (
              <ul className="ml-4 list-disc text-xs text-muted-foreground">
                {(vuln.ai_validation_plan ?? []).map((p, i) => <li key={i}>{p}</li>)}
              </ul>
            )}
          </CardContent>
        </Card>
      )}
      {items.length === 0 && (
        <Card>
          <CardContent className="py-8 text-center text-sm text-muted-foreground">暂无复核记录。</CardContent>
        </Card>
      )}
      {items.map((r, i) => (
        <Card key={i}>
          <CardContent className="flex gap-3 p-4">
            <div
              className={cn(
                "flex size-9 shrink-0 items-center justify-center rounded-lg",
                r.tone === "ok"
                  ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400"
                  : "bg-amber-500/15 text-amber-600 dark:text-amber-400",
              )}
            >
              <BotIcon className="size-4" />
            </div>
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-sm font-semibold">{r.engine}</span>
                <Badge
                  className={cn(
                    "text-[10px]",
                    r.tone === "ok"
                      ? "border-emerald-500/30 bg-emerald-500/15 text-emerald-600 dark:text-emerald-400"
                      : "border-amber-500/30 bg-amber-500/15 text-amber-600 dark:text-amber-400",
                  )}
                >
                  {r.verdict}
                </Badge>
                {r.confidence && (
                  <span className="text-xs font-medium text-emerald-600 dark:text-emerald-400">{r.confidence}</span>
                )}
                <span className="ml-auto font-mono text-[10px] text-muted-foreground">
                  耗时: {(r.ms / 1000).toFixed(1)}s
                </span>
              </div>
              <p className="mt-1.5 text-xs leading-relaxed text-muted-foreground">{r.detail}</p>
            </div>
          </CardContent>
        </Card>
      ))}
      {items.some((r) => r.tone === "ok") && (
        <div className="rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-3 text-sm">
          <span className="font-semibold text-red-600 dark:text-red-400">综合结论：确认，漏洞。</span>
          <span className="ml-2 text-muted-foreground">
            两引擎交叉确认 + 沙箱时序验证通过，建议按「补丁」页给出的参数化白名单方案修复。
          </span>
        </div>
      )}
    </div>
  );
}

// ---- 静态 / 动态验证 ------------------------------------------------------------

function VerifyTab({
  data,
  vulnId,
  reload,
}: {
  data: AuditVerifyData;
  vulnId: number;
  reload: () => void;
}) {
  const d = data ?? {};
  const st = d.static ?? {};
  const dy = d.dynamic ?? {};
  // 真实执行：输入内网靶场地址 → 触发后端沙箱执行器重放 POC；running 态
  // 每 3s 轮询刷新（父组件 load），结果/日志/错误全部来自真实响应。
  const [target, setTarget] = React.useState("");
  const [starting, setStarting] = React.useState(false);
  const running = dy.status === "running";
  React.useEffect(() => {
    if (!running) return;
    const t = setInterval(reload, 3000);
    return () => clearInterval(t);
  }, [running, reload]);
  const run = async () => {
    if (!target.trim()) {
      toast.error("请先填写内网靶场地址（http(s)://内网IP:端口）");
      return;
    }
    setStarting(true);
    try {
      await api.auditRunVerify(vulnId, target.trim());
      toast.success("验证任务已启动（沙箱执行中）");
      reload();
    } catch (e) {
      toast.error("启动失败：" + (e as Error).message);
    } finally {
      setStarting(false);
    }
  };
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm">
            静态验证{" "}
            <span className="font-normal text-muted-foreground">
              {st.applicable === false ? "该漏洞类型不适用" : ""}
            </span>
          </CardTitle>
        </CardHeader>
        <CardContent className={cn(st.applicable === false && "opacity-50")}>
          <p className="text-xs leading-relaxed text-muted-foreground">{st.note ?? "暂无静态验证数据。"}</p>
        </CardContent>
      </Card>
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="flex items-center gap-2 text-sm">
            动态 PoC 验证
            {running ? (
              <Badge className="border-amber-500/30 bg-amber-500/15 text-[10px] text-amber-600 dark:text-amber-400">
                沙箱执行中…
              </Badge>
            ) : (
              dy.verdict && (
                <Badge className="border-emerald-500/30 bg-emerald-500/15 text-[10px] text-emerald-600 dark:text-emerald-400">
                  {dy.verdict}
                </Badge>
              )
            )}
            {dy.executed_at && (
              <span className="ml-auto font-mono text-[10px] text-muted-foreground">
                {dy.executed_at} · {(dy.duration_ms ?? 0) / 1000}s
              </span>
            )}
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div>
            <div className="mb-1 text-xs text-muted-foreground">验证目标</div>
            <div className="rounded-md border bg-muted/40 px-3 py-2 font-mono text-xs">{dy.target ?? "—"}</div>
          </div>
          <div>
            <div className="mb-1 text-xs text-muted-foreground">PoC 载荷</div>
            <div className="rounded-md border bg-muted/40 px-3 py-2 font-mono text-xs">{dy.payload ?? "—"}</div>
          </div>
          <div>
            <div className="mb-1 text-xs text-muted-foreground">靶场地址（仅限内网，执行器安全约束）</div>
            <div className="flex gap-2">
              <input
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                placeholder="http://192.168.60.10:8080"
                disabled={running || starting}
                className="h-9 w-full rounded-md border bg-transparent px-3 font-mono text-xs outline-none focus:ring-1 focus:ring-ring"
              />
              <Button size="sm" className="shrink-0 text-white" onClick={run} disabled={running || starting}>
                {running || starting ? <Spinner className="size-3.5" /> : <ZapIcon className="size-3.5" />}
                执行验证
              </Button>
            </div>
          </div>
          {(dy.log ?? []).length > 0 && (
            <div className="max-h-64 overflow-y-auto rounded-md bg-zinc-950 p-3 font-mono text-[11px] leading-5 text-zinc-300">
              {(dy.log ?? []).map((l, i) => (
                <div key={i}>{l}</div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

// ---- 补丁 ---------------------------------------------------------------------

function PatchTab({ data, vuln }: { data: AuditPatchData; vuln: AuditVuln }) {
  const p = data;
  if (!p?.summary) {
    return (
      <Card>
        <CardContent className="py-8 text-center text-sm text-muted-foreground">
          暂无补丁建议（AI 修复引擎接入后生成）。
        </CardContent>
      </Card>
    );
  }
  // 修改原因：优先 AI 富化的 reason 字段；存量漏洞按既有字段确定性推导
  // （成因 → 问题背景 / 复核结论 → 修复依据 / 修复摘要 → 预期效果），不编造数据。
  const recheckDetail = (vuln.recheck ?? [])[0]?.detail ?? "";
  const hasNativeReason = Boolean(p.reason?.background || p.reason?.basis || p.reason?.effect);
  const reason = {
    background: p.reason?.background?.trim() || vuln.cause?.trim() || vuln.description?.trim() || "",
    basis: p.reason?.basis?.trim() || recheckDetail,
    effect: p.reason?.effect?.trim() || (p.summary?.trim() ? `按上述方案修复后：${p.summary.trim()}` : ""),
  };
  // 行级差异高亮：LLM 已标注 mark 时尊重原数据，否则本地 LCS 推导补 del/add。
  const marked = diffCodeLines(p.before ?? [], p.after ?? []);
  const delCount = marked.before.filter((l) => l.mark === "del").length;
  const addCount = marked.after.filter((l) => l.mark === "add").length;
  return (
    <div className="flex flex-col gap-4">
      {/* AI 生成补丁摘要 */}
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="flex flex-wrap items-center gap-2 text-sm">
            <FileDiffIcon className="size-4 text-violet-500" />
            AI 生成补丁摘要
            <Badge variant="secondary" className="text-[10px]">
              待人工审核
            </Badge>
            <span className="ml-auto text-[10px] font-normal text-muted-foreground">
              LogicAgent 富化产出 · 审核确认后方可实施
            </span>
          </CardTitle>
        </CardHeader>
        <CardContent>
          <p className="rounded-lg border bg-muted/30 px-3 py-2.5 text-sm leading-relaxed">{p.summary}</p>
        </CardContent>
      </Card>

      {/* 修改原因：问题背景 / 修复依据 / 预期效果 */}
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm">
            修改原因
            <span className="ml-2 font-normal text-muted-foreground">为什么改 · 依据什么 · 改后效果</span>
          </CardTitle>
        </CardHeader>
        <CardContent className="grid gap-2.5 md:grid-cols-3">
          <ReasonBlock tone="blue" label="问题背景" text={reason.background} />
          <ReasonBlock tone="violet" label="修复依据" text={reason.basis} />
          <ReasonBlock tone="emerald" label="预期效果" text={reason.effect} />
        </CardContent>
        {!hasNativeReason && (
          <CardContent className="pt-0">
            <p className="text-[10px] leading-relaxed text-muted-foreground/70">
              注：当前修改原因由漏洞既有信息（成因 / 复核结论 / 修复摘要）推导生成；点击下方「重新生成」由 AI
              重新富化后将以原生字段输出。
            </p>
          </CardContent>
        )}
      </Card>

      {/* 修改内容：修复前后 diff（变更行高亮） */}
      <div className="flex flex-col gap-2">
        <div className="flex flex-wrap items-center gap-2 px-1">
          <span className="text-sm font-semibold">修改内容</span>
          <Badge variant="secondary" className="font-mono text-[10px] text-red-600 dark:text-red-400">
            −{delCount} 行
          </Badge>
          <Badge variant="secondary" className="font-mono text-[10px] text-emerald-600 dark:text-emerald-400">
            +{addCount} 行
          </Badge>
          <span className="text-[10px] text-muted-foreground">红 / 绿高亮为变更行，灰色为未变更上下文</span>
        </div>
        <div className="grid gap-0 overflow-hidden rounded-lg border lg:grid-cols-2">
          <DiffPane title={`${p.file || "patch"} · 修复前`} lines={marked.before} kind="before" />
          <DiffPane title={`${p.file || "patch"} · 修复后`} lines={marked.after} kind="after" />
        </div>
      </div>
    </div>
  );
}

// ReasonBlock 修改原因三分区卡片（问题背景 / 修复依据 / 预期效果）。
function ReasonBlock({ tone, label, text }: { tone: "blue" | "violet" | "emerald"; label: string; text: string }) {
  const box = { blue: "border-blue-500/40 bg-blue-500/5", violet: "border-violet-500/40 bg-violet-500/5", emerald: "border-emerald-500/40 bg-emerald-500/5" }[tone];
  const dot = { blue: "bg-blue-500", violet: "bg-violet-500", emerald: "bg-emerald-500" }[tone];
  return (
    <div className={cn("rounded-lg border p-3", box)}>
      <div className="flex items-center gap-1.5 text-xs font-semibold">
        <span className={cn("size-2 rounded-full", dot)} /> {label}
      </div>
      <p className="mt-1.5 text-xs leading-relaxed text-muted-foreground">{text || "—"}</p>
    </div>
  );
}

// diffCodeLines 修复前后代码的行级 LCS 差异推导：LLM 未标注 mark 时本地补
// del / add 标记（已标注时原样保留），用于高亮具体修改内容。规模护栏：超过
// 200×200 行不做推导（提示词约束 3~6 行，此为异常兜底）。
function diffCodeLines(before: AuditCodeLine[], after: AuditCodeLine[]) {
  const hasMark = before.some((l) => l.mark) || after.some((l) => l.mark);
  if (hasMark || before.length * after.length > 200 * 200) return { before, after };
  const a = before.map((l) => l.code);
  const b = after.map((l) => l.code);
  const n = a.length;
  const m = b.length;
  const dp: number[][] = Array.from({ length: n + 1 }, () => new Array(m + 1).fill(0));
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      dp[i][j] = a[i] === b[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
    }
  }
  const mb = before.map((l) => ({ ...l, mark: "del" }));
  const ma = after.map((l) => ({ ...l, mark: "add" }));
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) {
      mb[i].mark = "";
      ma[j].mark = "";
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      i++;
    } else {
      j++;
    }
  }
  return { before: mb, after: ma };
}

function DiffPane({
  title,
  lines,
  kind,
}: {
  title: string;
  lines: AuditVuln["patch"]["before"];
  kind: "before" | "after";
}) {
  return (
    <div className={cn("min-w-0", kind === "after" && "border-l")}>
      <div
        className={cn(
          "flex items-center gap-2 border-b px-3 py-2 text-xs",
          kind === "before" ? "bg-red-500/5" : "bg-emerald-500/5",
        )}
      >
        <span className={cn("size-2 shrink-0 rounded-sm", kind === "before" ? "bg-red-500" : "bg-emerald-500")} />
        <span className="truncate font-mono" title={title}>
          {title}
        </span>
      </div>
      <div className="overflow-x-auto bg-zinc-950 p-3 font-mono text-[11px] leading-5 text-zinc-300">
        {lines.map((ln, i) => {
          const del = ln.mark === "del";
          const add = ln.mark === "add";
          return (
            <div
              key={i}
              className={cn(
                "flex gap-2 whitespace-pre rounded-sm",
                del && "border-l-2 border-red-500 bg-red-500/15 pl-1.5 font-semibold text-red-300",
                add && "border-l-2 border-emerald-500 bg-emerald-500/15 pl-1.5 font-semibold text-emerald-300",
                !del && !add && "pl-1.5 opacity-55",
              )}
            >
              <span
                className={cn(
                  "w-3 shrink-0 font-bold select-none",
                  del ? "text-red-400" : add ? "text-emerald-400" : "text-zinc-600",
                )}
              >
                {del ? "−" : add ? "+" : " "}
              </span>
              {ln.no > 0 && <span className="w-8 shrink-0 text-right text-zinc-600 select-none">{ln.no}</span>}
              <span>{ln.code || " "}</span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

// ---- 漏洞描述 -------------------------------------------------------------------

function DescriptionTab({ vuln }: { vuln: AuditVuln }) {
  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="flex items-center justify-between text-sm">
          漏洞描述
          <span className="font-normal text-muted-foreground">AI 生成 · 依据引擎与渗透记录，可编辑</span>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-3">
        <p className="text-sm leading-relaxed">{vuln.description || "暂无描述。"}</p>
        <div className="divide-y rounded-lg border text-sm">
          <KvBlock label="漏洞原因" value={vuln.cause} />
          <KvBlock label="触发条件" value={vuln.trigger_cond} />
          <KvBlock label="污点调用链" value={vuln.sink_chain} mono />
        </div>
      </CardContent>
    </Card>
  );
}

function KvBlock({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="flex gap-4 px-3 py-2">
      <span className="w-24 shrink-0 text-xs text-muted-foreground">{label}</span>
      <span className={cn("text-xs", mono && "font-mono text-emerald-600 dark:text-emerald-400")}>{value || "—"}</span>
    </div>
  );
}

// ---- 影响 / 利用 -----------------------------------------------------------------

function ImpactTab({ data }: { data: AuditImpact }) {
  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="flex items-center justify-between text-sm">
          影响分析
          {data?.cvss && <span className="font-mono text-xs text-red-600 dark:text-red-400">{data.cvss}</span>}
        </CardTitle>
      </CardHeader>
      <CardContent className="px-0">
        <div className="divide-y">
          {(data?.rows ?? []).map((r, i) => (
            <KvRow key={i} row={r} />
          ))}
        </div>
      </CardContent>
    </Card>
  );
}

function ExploitTab({ data }: { data: AuditExploit }) {
  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="flex items-center justify-between text-sm">
          利用分析
          {data?.time && <span className="text-xs text-muted-foreground">{data.time}</span>}
        </CardTitle>
      </CardHeader>
      <CardContent className="px-0">
        <div className="divide-y">
          {(data?.rows ?? []).map((r, i) => (
            <KvRow key={i} row={r} />
          ))}
        </div>
      </CardContent>
    </Card>
  );
}

function KvRow({ row }: { row: AuditKvRow }) {
  return (
    <div className="flex gap-4 px-3 py-2">
      <span className="w-28 shrink-0 text-xs text-muted-foreground">{row.k}</span>
      <span className={cn("text-xs", row.tone === "danger" ? "font-medium text-red-600 dark:text-red-400" : "")}>
        {row.v}
      </span>
    </div>
  );
}

// ---- 漏洞状态（时间线） -----------------------------------------------------------

function StatusTab({ vuln }: { vuln: AuditVuln }) {
  const tl = vuln.timeline ?? [];
  return (
    <Card>
      <CardHeader className="flex-row items-center justify-between pb-2">
        <CardTitle className="flex items-center gap-2 text-sm">
          漏洞状态 <VulnStatusBadge status={vuln.status} />
        </CardTitle>
        <span className="text-xs text-muted-foreground">全部流转时间线 · 状态由系统事件自动推进</span>
      </CardHeader>
      <CardContent>
        {tl.length === 0 ? (
          <div className="py-6 text-center text-xs text-muted-foreground">暂无流转记录。</div>
        ) : (
          <div className="relative space-y-0 pl-6">
            <span className="absolute top-2 bottom-2 left-[9px] w-px bg-border" />
            {tl.map((t, i) => {
              const last = i === tl.length - 1;
              const done = t.state !== "复核验证（待执行）";
              return (
                <div key={i} className="relative py-3">
                  <span
                    className={cn(
                      "absolute top-4 -left-[21px] size-2.5 rounded-full ring-4 ring-card",
                      done ? "bg-emerald-500" : "bg-slate-400",
                    )}
                  />
                  <div className="flex flex-wrap items-center gap-2 text-sm">
                    <span className="font-semibold">{t.state}</span>
                    <span className="font-mono text-xs text-muted-foreground">{t.ts}</span>
                    {t.actor && (
                      <span className="text-xs font-medium text-emerald-600 dark:text-emerald-400">{t.actor}</span>
                    )}
                  </div>
                  {t.note && <div className="mt-1 text-xs text-muted-foreground">{t.note}</div>}
                  {last && <div className="pt-1 text-[10px] text-muted-foreground/60">待执行</div>}
                </div>
              );
            })}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

// ---- 生成 POC -------------------------------------------------------------------

function PocTab({ poc, vuln, reload }: { poc: AuditPOC; vuln: AuditVuln; reload: () => void }) {
  const p = poc;
  // 重放验证复用动态验证真实执行器（沙箱安全约束：仅内网靶场）：
  // running 态每 3s 轮询刷新，结论 / 日志与「静态 / 动态验证」页签同源。
  const dy = vuln.verify?.dynamic ?? {};
  const replayRunning = dy.status === "running";
  const [replayOpen, setReplayOpen] = React.useState(false);
  const [target, setTarget] = React.useState("");
  const [starting, setStarting] = React.useState(false);
  // 沙箱脚本执行（Phase B）：Docker 沙箱跑 PoC 脚本，EXPLOIT_CONFIRMED 机器判定。
  const sb = vuln.verify?.sandbox ?? {};
  const sbRunning = sb.status === "running";
  const [sbOpen, setSbOpen] = React.useState(false);
  const [sbScript, setSbScript] = React.useState("");
  const [sbNetwork, setSbNetwork] = React.useState<"none" | "intranet">("none");
  const [sbTarget, setSbTarget] = React.useState("");
  const [sbNode, setSbNode] = React.useState<Awaited<ReturnType<typeof api.auditSandboxStatus>> | null>(null);
  const [sbStarting, setSbStarting] = React.useState(false);
  // AI 生成脚本 + 一键闭环（Phase A）与自动靶场（Phase C）。
  const [genBusy, setGenBusy] = React.useState(false);
  const [rgImage, setRgImage] = React.useState("");
  const [rgPort, setRgPort] = React.useState("");
  const [rgBusy, setRgBusy] = React.useState(false);
  const [rgImages, setRgImages] = React.useState<{ name: string; ports: number[] }[]>([]);
  const [ranges, setRanges] = React.useState<{ name: string; image: string; status: string; target: string }[]>([]);
  // 源码构建拉起（Phase C 增量）：上传源码包 → 自动构建镜像 → 拉起靶场。
  const [srcFile, setSrcFile] = React.useState<File | null>(null);
  const [srcTag, setSrcTag] = React.useState("");
  const [srcBusy, setSrcBusy] = React.useState(false);
  const [srcJob, setSrcJob] = React.useState<{
    id: string;
    state: string;
    log: string[];
    image: string;
    target: string;
    error: string;
  } | null>(null);
  const srcPoll = React.useRef<number | null>(null);
  // 重新生成：异步富化任务，完成信号 = POC meta 或漏洞 updated_at 变化
  // （富化落库任一成功都会触碰 updated_at）；2 分钟超时兜底防卡死。
  const [regen, setRegen] = React.useState(false);
  const sig0 = React.useRef("");
  const regenStart = React.useRef(0);
  const regenSig = `${vuln.poc?.meta ?? ""}|${vuln.updated_at ?? ""}`;

  React.useEffect(() => {
    if (!replayRunning) return;
    const t = setInterval(reload, 3000);
    return () => clearInterval(t);
  }, [replayRunning, reload]);

  // 沙箱执行中轮询；面板展开时探测节点可用性（模式/docker/镜像/网络）。
  React.useEffect(() => {
    if (!sbRunning && sb.gen_status !== "running") return;
    const t = setInterval(reload, 3000);
    return () => clearInterval(t);
  }, [sbRunning, sb.gen_status, reload]);

  const loadRanges = React.useCallback(() => {
    api.auditRangeList().then((d) => setRanges(d.ranges ?? [])).catch(() => setRanges([]));
    // 同步探测本地可用靶场镜像（自动匹配候选 + EXPOSE 端口提示）。传项目 id
    // 启用隔离视图：只看本项目构建/引用的镜像与通用镜像，其他项目构建的
    // artex-src-* 镜像不出现（防止跨任务误选靶标）。
    api.auditRangeImages(vuln.project_id).then((d) => setRgImages(d.images ?? [])).catch(() => setRgImages([]));
  }, [vuln.project_id]);

  React.useEffect(() => {
    if (!sbOpen) return;
    api.auditSandboxStatus().then(setSbNode).catch(() => setSbNode(null));
    loadRanges();
  }, [sbOpen, loadRanges]);

  // 源码构建轮询定时器：组件卸载时清理，防泄漏。
  React.useEffect(() => {
    return () => {
      if (srcPoll.current) window.clearInterval(srcPoll.current);
    };
  }, []);

  React.useEffect(() => {
    if (!regen) return;
    const t = setInterval(reload, 3000);
    return () => clearInterval(t);
  }, [regen, reload]);

  React.useEffect(() => {
    if (!regen) return;
    if (regenSig !== sig0.current) {
      setRegen(false);
      toast.success("重新生成完成，富化数据已更新");
    } else if (Date.now() - regenStart.current > 120_000) {
      setRegen(false);
      toast.info("重新生成仍在后台执行，请稍后刷新页面查看结果");
    }
  }, [regen, regenSig]);

  // 白盒脚本生成：请求型 POC 不适用时在页签内就地调用（与主渲染的生成按钮
  // 共用同一端点 auditGenScript，脚本写入 verify.sandbox 由沙箱页签消费）。
  const genScriptPoc = async () => {
    setGenBusy(true);
    try {
      await api.auditGenScript(vuln.id);
      toast.success("已提交脚本生成任务（AI 白盒推演中，完成后自动填入）");
      reload();
    } catch (e) {
      toast.error("提交失败：" + (e as Error).message);
    } finally {
      setGenBusy(false);
    }
  };

  if (!p?.request?.raw) {
    // 不适用（请求型 POC 无法验证）≠ 没有信息：给出结构化验证思路 +
    // 就地生成白盒验证脚本入口，避免用户点到详情页只见一句拒绝文案。
    const verifyTips = [
      vuln.trigger_cond ? { k: "触发条件", v: vuln.trigger_cond } : null,
      vuln.sink_chain ? { k: "利用路径", v: vuln.sink_chain } : null,
      vuln.cause ? { k: "漏洞成因", v: vuln.cause } : null,
    ].filter(Boolean) as { k: string; v: string }[];
    return (
      <Card>
        <CardContent className="flex flex-col gap-3 py-6">
          <div className="flex items-center gap-2 text-sm">
            <ShieldCheckIcon className="size-4 text-muted-foreground" />
            <span className="font-medium">
              {p?.applicable === false
                ? `该漏洞不适合生成请求型 POC：${p.reason || "漏洞类型无法用单个请求验证"}`
                : "暂无 POC 数据。动态验证完成或触发「生成 POC」后自动生成。"}
            </span>
          </div>
          {verifyTips.length > 0 && (
            <div className="rounded-md border bg-muted/20 p-3">
              <p className="mb-2 text-xs font-semibold text-muted-foreground">验证思路（基于审计上下文推导）</p>
              <div className="space-y-1.5">
                {verifyTips.map((t) => (
                  <div key={t.k} className="flex gap-2 text-xs">
                    <span className="w-14 shrink-0 text-muted-foreground">{t.k}</span>
                    <span className="min-w-0 break-words">{t.v}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
          <div className="flex items-center gap-2">
            <Button size="sm" variant="outline" className="h-7 gap-1.5 text-xs" onClick={genScriptPoc} disabled={genBusy}>
              {genBusy && <Spinner className="size-3" />}
              生成白盒验证脚本
            </Button>
            <span className="text-xs text-muted-foreground">AI 基于漏洞行上下文推演沙箱验证脚本，完成后在「沙箱验证」页签查看执行。</span>
          </div>
        </CardContent>
      </Card>
    );
  }

  // 漏洞真实性判断：汇总 AI 复核结论 / 动态验证结论 / 渗透 Agent 证实三类证据。
  const recheck0 = (vuln.recheck ?? [])[0];
  const chips: { label: string; tone: "ok" | "warn" | "muted" }[] = [];
  if (recheck0?.verdict) {
    chips.push({
      label: `AI 复核：${recheck0.verdict}${recheck0.confidence ? `（置信度 ${recheck0.confidence}）` : ""}`,
      tone: recheck0.tone === "ok" ? "ok" : "warn",
    });
  }
  if (dy.verdict) {
    chips.push({ label: `动态验证：${dy.verdict}`, tone: dy.verdict.includes("确认") ? "ok" : "warn" });
  } else {
    chips.push({ label: "动态验证：未执行", tone: "muted" });
  }
  if (sb.verdict) {
    chips.push({ label: `沙箱验证：${sb.verdict}`, tone: sb.confirmed ? "ok" : "warn" });
  } else {
    chips.push({ label: "沙箱验证：未执行", tone: "muted" });
  }
  if (vuln.agent_verified) chips.push({ label: "渗透 Agent 证实", tone: "ok" });
  const chipCls = (tone: string) =>
    tone === "ok"
      ? "border-emerald-500/30 bg-emerald-500/15 text-emerald-600 dark:text-emerald-400"
      : tone === "warn"
        ? "border-amber-500/30 bg-amber-500/15 text-amber-600 dark:text-amber-400"
        : "border-border bg-muted/40 text-muted-foreground";

  // 判定特征与载荷回显探针（与后端 dvEvalVerdict 同口径）：expect 为 |
  // 分隔的真实响应特征标记；probe 为载荷中 ≥8 位字母数字注入探针串。
  const hitMarkers = (dy.expect ?? "")
    .split("|")
    .map((t) => t.trim())
    .filter(Boolean);
  const probeToken = extractProbe(dy.payload);

  const copyRaw = async () => {
    try {
      await navigator.clipboard.writeText(p.request.raw || "");
      toast.success("POC 请求报文已复制到剪贴板");
    } catch {
      toast.error("复制失败，请手动选择文本复制");
    }
  };
  const replay = async () => {
    if (!target.trim()) {
      toast.error("请先填写内网靶场地址（http(s)://内网IP:端口）");
      return;
    }
    setStarting(true);
    try {
      await api.auditRunVerify(vuln.id, target.trim());
      toast.success("重放任务已启动（沙箱执行中），结论将实时刷新");
      setReplayOpen(false);
      reload();
    } catch (e) {
      toast.error("启动失败：" + (e as Error).message);
    } finally {
      setStarting(false);
    }
  };
  // 沙箱 PoC 脚本执行：默认模板引导「攻击成功/失败」机器判定约定。
  const sbSubmit = async () => {
    const script = (sbScript || sb.script || SB_TEMPLATE).trim();
    if (!script) {
      toast.error("请先填写沙箱 PoC 脚本");
      return;
    }
    if (sbNetwork === "intranet" && !sbTarget.trim()) {
      toast.error("intranet 模式需填写靶场地址（http(s)://内网IP:端口）");
      return;
    }
    setSbStarting(true);
    try {
      await api.auditSandboxRun(vuln.id, {
        language: "python",
        script,
        network: sbNetwork,
        target: sbNetwork === "intranet" ? sbTarget.trim() : undefined,
      });
      toast.success("沙箱任务已提交（Docker 隔离执行，60s 超时），结果将实时刷新");
      reload();
    } catch (e) {
      toast.error("提交失败：" + (e as Error).message);
    } finally {
      setSbStarting(false);
    }
  };
  // AI 白盒推演生成沙箱脚本（完成后 reload，脚本自动预填进编辑器）。
  // 与不适用分支的 genScriptPoc 共用同一实现。
  const genScript = genScriptPoc;
  // 一键闭环：目标就绪（intranet 未填地址时由后端在验证阶段懒拉起真实靶场：
  // 构建源码镜像 → 启动靶场容器）→ 生成 → 沙箱对真实目标执行 → 未复现带反馈
  // 自我修正（≤3 轮）→ 六档终认。闭环验证原则：只有对真实目标实际触发并
  // 留存可复核证据才算确认。
  const autoVerify = async () => {
    if (sbNetwork === "intranet" && sbTarget.trim() === "") {
      toast.info("未填写靶场地址：将在验证阶段自动构建源码镜像并拉起靶场（耗时数分钟）");
    }
    setSbStarting(true);
    try {
      await api.auditAutoVerify(vuln.id, {
        network: sbNetwork,
        target: sbNetwork === "intranet" ? sbTarget.trim() : undefined,
      });
      toast.success("一键闭环已启动（自动拉靶场 → AI 生成 → 沙箱真实执行 → 未复现自动修正，≤3 轮）");
      reload();
    } catch (e) {
      toast.error("提交失败：" + (e as Error).message);
    } finally {
      setSbStarting(false);
    }
  };
  // 自动靶场：本地镜像拉起隔离容器作为验证目标。镜像/端口留空时自动匹配——
  // 唯一候选自动选用；多候选提示点选；端口按镜像 EXPOSE 自动识别（后端逐一探测）。
  const rangeUp = async () => {
    setRgBusy(true);
    try {
      let image = rgImage.trim();
      if (!image) {
        if (rgImages.length === 0) {
          toast.error("本地未检测到可用靶场镜像：请先 docker load 导入，或手动填写镜像名");
          return;
        }
        if (rgImages.length > 1) {
          toast.info("检测到多个本地镜像，请点选下方镜像列表后再拉起");
          return;
        }
        image = rgImages[0].name;
        setRgImage(image);
      }
      const port = parseInt(rgPort, 10);
      const r = await api.auditRangeUp({
        vuln_id: vuln.id,
        image,
        port: Number.isFinite(port) && port > 0 ? port : 0,
      });
      toast.success("靶场已就绪：" + r.target + "（已填入目标）");
      setSbNetwork("intranet");
      setSbTarget(r.target);
      loadRanges();
      reload();
    } catch (e) {
      toast.error("靶场拉起失败：" + (e as Error).message);
    } finally {
      setRgBusy(false);
    }
  };
  const rangeDown = async (name: string) => {
    try {
      await api.auditRangeDown(name);
      toast.success("靶场已销毁：" + name);
      loadRanges();
    } catch (e) {
      toast.error("销毁失败：" + (e as Error).message);
    }
  };
  // 源码构建拉起：multipart 上传 → 轮询构建进度（3s）→ 完成回填验证目标。
  // 构建含 pip/npm/maven 安装，可能持续数分钟，以 job 状态机为准。
  const srcBuild = async () => {
    if (!srcFile) {
      toast.error("请选择源码包（.tar / .tar.gz / .tgz / .zip，≤200MB）");
      return;
    }
    setSrcBusy(true);
    try {
      const form = new FormData();
      form.append("file", srcFile);
      form.append("vuln_id", String(vuln.id));
      if (srcTag.trim()) form.append("tag", srcTag.trim());
      const r = await api.auditRangeSourceBuild(form);
      setSrcJob({ id: r.id, state: r.state, log: [], image: "", target: "", error: "" });
      toast.info("源码已受理：检测语言 → 生成 Dockerfile → 构建镜像（依赖安装可能需要几分钟）");
      if (srcPoll.current) window.clearInterval(srcPoll.current);
      srcPoll.current = window.setInterval(async () => {
        try {
          const st = await api.auditRangeSourceStatus(r.id);
          setSrcJob(st);
          if (st.state === "done" || st.state === "failed") {
            window.clearInterval(srcPoll.current!);
            srcPoll.current = null;
            if (st.state === "done" && st.target) {
              setSbNetwork("intranet");
              setSbTarget(st.target);
              loadRanges();
              reload();
              toast.success("源码靶场就绪：" + st.target + "（已填入目标）");
            } else if (st.state === "failed") {
              toast.error("源码构建失败：" + (st.error || "详见下方构建日志"));
            }
          }
        } catch {
          // 网络抖动，下次轮询重试
        }
      }, 3000);
    } catch (e) {
      toast.error("源码构建提交失败：" + (e as Error).message);
    } finally {
      setSrcBusy(false);
    }
  };
  const regenerate = async () => {
    setRegen(true);
    sig0.current = `${vuln.poc?.meta ?? ""}|${vuln.updated_at ?? ""}`;
    regenStart.current = Date.now();
    try {
      await api.auditRegenerateVuln(vuln.id);
      toast.success("已提交重新生成任务（AI 富化中，完成后自动刷新）");
    } catch (e) {
      setRegen(false);
      toast.error("提交失败：" + (e as Error).message);
    }
  };

  const copyResponse = async () => {
    try {
      await navigator.clipboard.writeText(p.response.raw || "");
      toast.success("POC 响应报文已复制到剪贴板");
    } catch {
      toast.error("复制失败，请手动选择文本复制");
    }
  };

  return (
    <Card className="overflow-hidden">
      <CardHeader className="flex flex-wrap items-center gap-2 border-b bg-muted/25 px-4 py-3">
        <span className="flex size-7 shrink-0 items-center justify-center rounded-md bg-amber-500/15">
          <ZapIcon className="size-4 text-amber-500" />
        </span>
        <CardTitle className="text-sm">POC</CardTitle>
        <Badge variant="secondary" className="font-mono text-[10px]">{p.type}</Badge>
        <Badge variant="secondary" className="font-mono text-[10px]">{p.method}</Badge>
        <span className="ml-auto text-[10px] font-normal text-muted-foreground">
          静态审计 + 动态验证成功后自动生成 · 可直接重放 · 仅限授权测试
        </span>
      </CardHeader>

      {/* 真实性判断证据条 */}
      <div className="flex flex-wrap items-center gap-2 border-b bg-background px-4 py-2.5">
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold">
          <ShieldCheckIcon className="size-3.5 text-emerald-500" /> 真实性判断
        </span>
        <span className="h-3.5 w-px bg-border" />
        {chips.map((c, i) => (
          <Badge key={i} variant="outline" className={cn("text-[10px]", chipCls(c.tone))}>
            {c.label}
          </Badge>
        ))}
      </div>

      <CardContent className="px-0">
        {/* 报文查看器：左右双栏对齐，仿抓包工具 Request / Response */}
        <div className="grid gap-px border-b bg-border lg:grid-cols-2">
          <div className="min-w-0 bg-background">
            <MessagePane
              title="Request"
              side="request"
              raw={p.request.raw || ""}
              status={p.request.status}
              onCopy={copyRaw}
            />
          </div>
          <div className="min-w-0 bg-background">
            <MessagePane
              title="Response"
              side="response"
              raw={p.response.raw || ""}
              status={p.response.status}
              markers={hitMarkers}
              probe={probeToken}
              onCopy={copyResponse}
            />
          </div>
        </div>

        {/* 判定特征 / 证据信息：命中（绿）即证实漏洞，未命中为待验证特征 */}
        {(hitMarkers.length > 0 || probeToken) && (
          <div className="flex flex-wrap items-center gap-1.5 border-b bg-muted/20 px-4 py-2">
            <span className="text-[10px] font-semibold text-muted-foreground">判定特征 · 命中即证实：</span>
            {[...hitMarkers, ...(probeToken ? [probeToken] : [])].map((mk, i) => {
              const found = (p.response.raw || "").toLowerCase().includes(mk.toLowerCase());
              return (
                <Badge
                  key={i}
                  variant="outline"
                  className={cn(
                    "font-mono text-[10px]",
                    found
                      ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-600 dark:text-emerald-400"
                      : "border-border bg-muted/40 text-muted-foreground",
                  )}
                >
                  {found ? "✓ " : "◦ "}
                  {mk}
                </Badge>
              );
            })}
          </div>
        )}

        {/* 高亮图例 */}
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 border-b bg-muted/10 px-4 py-1.5 text-[10px] text-muted-foreground">
          <span className="font-semibold">高亮说明</span>
          <span><span className="font-semibold text-red-500 dark:text-red-400">红 = 注入载荷语法</span>（引号 / 注释 / 关键词 / 恒真式 / 探针）</span>
          <span><span className="font-semibold text-amber-500 dark:text-amber-400">黄 = TARGET 主机占位符</span></span>
          <span><span className="font-semibold text-emerald-500 dark:text-emerald-400">绿 = 判定特征命中与证据回显</span></span>
        </div>

        {/* 验证操作区 */}
        <div className="flex flex-wrap items-center gap-2 border-b bg-background px-4 py-2.5">
          <span className="text-[11px] font-semibold text-muted-foreground">验证操作</span>
          <Button
            size="sm"
            variant="outline"
            className="h-8 gap-1.5 text-xs"
            onClick={() => setReplayOpen((v) => !v)}
            disabled={replayRunning || starting}
          >
            <PlayIcon className="size-3" /> {replayOpen ? "收起重放" : "重放验证"}
          </Button>
          <Button
            size="sm"
            variant="outline"
            className="h-8 gap-1.5 text-xs"
            onClick={() => setSbOpen((v) => !v)}
            disabled={sbRunning || sbStarting}
          >
            <TerminalIcon className="size-3" /> {sbOpen ? "收起沙箱" : "沙箱脚本执行"}
          </Button>
          <span className="ml-auto text-xs text-muted-foreground">{p.notes}</span>
        </div>

        {/* 重放验证：展开内网靶场输入，复用沙箱执行器真实重放 */}
        {replayOpen && (
          <div className="flex flex-wrap items-center gap-2 border-b bg-muted/15 px-4 py-2.5">
            <label className="text-[11px] font-semibold text-muted-foreground">内网靶场</label>
            <input
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="http://192.168.60.10:8080（内网靶场）"
              disabled={starting || replayRunning}
              className="h-8 min-w-56 flex-1 rounded-md border bg-background px-2.5 font-mono text-xs outline-none focus:ring-1 focus:ring-ring"
            />
            <Button size="sm" className="h-8 shrink-0 text-white" onClick={replay} disabled={starting || replayRunning}>
              {starting || replayRunning ? <Spinner className="size-3.5" /> : <ZapIcon className="size-3.5" />}
              执行重放
            </Button>
            {replayRunning && <span className="text-xs text-amber-600 dark:text-amber-400">沙箱执行中…</span>}
          </div>
        )}
        {replayRunning && (dy.log ?? []).length > 0 && (
          <div className="max-h-40 overflow-y-auto border-b bg-muted/30 px-4 py-2 font-mono text-[11px] leading-5 text-foreground/80">
            {(dy.log ?? []).slice(-10).map((l, i) => (
              <div key={i}>{l}</div>
            ))}
          </div>
        )}

        {/* 沙箱脚本执行 / 自动靶场 / 源码构建 */}
        {sbOpen && (
          <div className="flex flex-col gap-3 border-b bg-muted/10 px-4 py-3">
            {/* 节点可用性提示：off / docker 缺位 / 镜像缺失时给出明确降级说明 */}
            {sbNode && sbNode.mode !== "sandbox" && (
              <div className="rounded-md border border-amber-500/30 bg-amber-500/10 px-2 py-1.5 text-[11px] text-amber-600 dark:text-amber-400">
                当前验证模式为 <span className="font-semibold">{sbNode.mode}</span>
                ：沙箱脚本执行不可用，请设置环境变量 ARTEX_VERIFY_MODE=sandbox 并重启服务。
              </div>
            )}
            {sbNode?.mode === "sandbox" && sbNode.docker === false && (
              <div className="rounded-md border border-amber-500/30 bg-amber-500/10 px-2 py-1.5 text-[11px] text-amber-600 dark:text-amber-400">
                宿主 Docker 守护进程不可用，沙箱已自动降级：仅可使用「重放验证」。
              </div>
            )}
            {sbNode?.mode === "sandbox" && sbNode.docker === true && sbNode.image === false && (
              <div className="rounded-md border border-amber-500/30 bg-amber-500/10 px-2 py-1.5 text-[11px] text-amber-600 dark:text-amber-400">
                沙箱镜像 {`artex-sandbox:1.0`} 未构建：请在宿主执行 docker build /opt/artex-sandbox。
              </div>
            )}

            <section className="space-y-2">
              <div className="text-[11px] font-semibold text-muted-foreground">PoC 脚本 · python 3.11</div>
              <textarea
                value={sbScript || sb.script || SB_TEMPLATE}
                onChange={(e) => setSbScript(e.target.value)}
                disabled={sbRunning || sbStarting}
                spellCheck={false}
                rows={10}
                className="w-full resize-y rounded-md border bg-background px-2.5 py-2 font-mono text-[11px] leading-5 text-foreground/90 outline-none focus:ring-1 focus:ring-ring"
              />
              <div className="flex flex-wrap items-center gap-2">
                <select
                  value={sbNetwork}
                  onChange={(e) => setSbNetwork(e.target.value as "none" | "intranet")}
                  disabled={sbRunning || sbStarting}
                  className="h-8 rounded-md border bg-background px-2 text-xs outline-none focus:ring-1 focus:ring-ring"
                >
                  <option value="none">网络隔离（none，推荐）</option>
                  <option value="intranet">内网靶场（intranet）</option>
                </select>
                {sbNetwork === "intranet" && (
                  <input
                    value={sbTarget}
                    onChange={(e) => setSbTarget(e.target.value)}
                    placeholder="留空=验证阶段自动拉起源码靶场；或填 http://内网IP:8080"
                    disabled={sbRunning || sbStarting}
                    className="h-8 min-w-56 flex-1 rounded-md border bg-background px-2.5 font-mono text-xs outline-none focus:ring-1 focus:ring-ring"
                  />
                )}
                <Button size="sm" className="h-8 shrink-0 text-white" onClick={sbSubmit} disabled={sbRunning || sbStarting}>
                  {sbStarting || sbRunning ? <Spinner className="size-3.5" /> : <ZapIcon className="size-3.5" />}
                  沙箱执行
                </Button>
                {sbNode?.mode === "sandbox" && (
                  <span className="text-[10px] text-muted-foreground">
                    限额 512MB / 1 核 / 60s · 并发 1 · 非 root · {sbNetwork === "none" ? "无网络" : "仅内网出联"}
                  </span>
                )}
              </div>
              {/* none 模式不注入 SB_TARGET（容器无网络，注入无意义）——给出明确前置提示 */}
              {sbNetwork === "none" && (
                <div className="rounded-md border border-amber-500/30 bg-amber-500/10 px-2 py-1.5 text-[11px] text-amber-600 dark:text-amber-400">
                  当前为 <span className="font-semibold">none 无网络模式</span>
                  ：不会注入 SB_TARGET，脚本无法访问任何目标（仅适合纯本地逻辑测试）。需打靶请切换「内网靶场（intranet）」并填写目标，或先用「自动靶场」拉起。
                </div>
              )}
              {/* AI 白盒推演生成脚本 / 一键闭环（生成→执行→自我修正） */}
              <div className="flex flex-wrap items-center gap-2">
                <Button size="sm" variant="outline" className="h-8 gap-1.5 text-xs" onClick={genScript} disabled={genBusy || sbRunning || sb.gen_status === "running"}>
                  {genBusy || sb.gen_status === "running" ? <Spinner className="size-3.5" /> : <BotIcon className="size-3.5" />}
                  {sb.gen_status === "running" ? "AI 推演中…" : "AI 生成脚本"}
                </Button>
                <Button size="sm" className="h-8 gap-1.5 text-xs" onClick={autoVerify} disabled={sbRunning || sbStarting || genBusy || sb.gen_status === "running"}>
                  {sbRunning || sbStarting ? <Spinner className="size-3.5" /> : <ZapIcon className="size-3.5" />}
                  {sbRunning ? "闭环执行中…" : "一键闭环验证"}
                </Button>
                <span className="text-[10px] text-muted-foreground">
                  闭环 = 自动拉靶场（未填地址时构建源码镜像并启动）→ AI 白盒推演生成脚本 → 沙箱对真实目标实打 → 未复现带反馈自我修正（≤3 轮）→ 六档终认（实际触发并留存证据才算确认）
                </span>
              </div>
              {sb.gen_error && (
                <div className="rounded-md border border-red-500/30 bg-red-500/10 px-2 py-1.5 text-[11px] text-red-500">{sb.gen_error}</div>
              )}
            </section>

            {/* 自动靶场（零配置：留空自动检测镜像与端口，也可手动指定） */}
            <section className="space-y-2 border-t pt-3">
              <div className="text-[11px] font-semibold text-muted-foreground">自动靶场</div>
              <div className="flex flex-wrap items-center gap-2">
                <input
                  value={rgImage}
                  onChange={(e) => setRgImage(e.target.value)}
                  placeholder="留空自动检测本地镜像（也可手动填写，如 vulapps/dvwa:latest）"
                  disabled={rgBusy || sbRunning}
                  className="h-8 min-w-44 flex-1 rounded-md border bg-background px-2.5 font-mono text-xs outline-none focus:ring-1 focus:ring-ring"
                />
                <input
                  value={rgPort}
                  onChange={(e) => setRgPort(e.target.value.replace(/\D/g, ""))}
                  placeholder="端口（留空自动识别）"
                  disabled={rgBusy || sbRunning}
                  className="h-8 w-36 rounded-md border bg-background px-2.5 font-mono text-xs outline-none focus:ring-1 focus:ring-ring"
                />
                <Button size="sm" variant="outline" className="h-8 gap-1.5 text-xs" onClick={rangeUp} disabled={rgBusy || sbRunning}>
                  {rgBusy ? <Spinner className="size-3.5" /> : <PlayIcon className="size-3" />} 自动拉起
                </Button>
              </div>
              {/* 镜像候选：无镜像 / 多镜像的明确提示与点选回填 */}
              {rgImages.length === 0 ? (
                <div className="rounded-md border border-amber-500/30 bg-amber-500/10 px-2 py-1.5 text-[11px] text-amber-600 dark:text-amber-400">
                  本地未检测到可用靶场镜像：请先导入（docker load -i 靶场镜像.tar），
                  默认禁止公网拉取（如需开放设 ARTEX_RANGE_ALLOW_PULL=1）。
                </div>
              ) : (
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-[10px] text-muted-foreground">
                    检测到 {rgImages.length} 个本地镜像：留空直接「自动拉起」将自动选用唯一镜像；多个时点选下方镜像
                  </span>
                  {rgImages.slice(0, 12).map((im) => (
                    <button
                      key={im.name}
                      type="button"
                      disabled={rgBusy || sbRunning}
                      onClick={() => {
                        setRgImage(im.name);
                        setRgPort(im.ports.length === 1 ? String(im.ports[0]) : "");
                        toast.success("已填入镜像：" + im.name + (im.ports.length === 1 ? "（端口 " + im.ports[0] + "）" : ""));
                      }}
                      className={cn(
                        "max-w-56 truncate rounded-full border px-2 py-0.5 font-mono text-[10px] transition-colors hover:border-ring",
                        rgImage === im.name
                          ? "border-ring bg-muted font-semibold"
                          : "border-border text-muted-foreground",
                      )}
                      title={im.name + (im.ports.length ? "（EXPOSE: " + im.ports.join(", ") + "）" : "（未声明 EXPOSE）")}
                    >
                      {im.name}
                      {im.ports.length > 0 && <span className="ml-1 text-emerald-600 dark:text-emerald-400">:{im.ports[0]}</span>}
                    </button>
                  ))}
                  {rgImages.length > 12 && (
                    <span className="text-[10px] text-muted-foreground">…共 {rgImages.length} 个，更多请手动填写</span>
                  )}
                </div>
              )}
            </section>

            {/* 源码构建拉起：无需提前准备镜像，上传源码自动构建并拉起 */}
            <section className="space-y-2 border-t pt-3">
              <div className="text-[11px] font-semibold text-muted-foreground">源码构建拉起</div>
              <div className="flex flex-wrap items-center gap-2">
                <input
                  type="file"
                  accept=".tar,.tar.gz,.tgz,.zip"
                  disabled={srcBusy || sbRunning}
                  onChange={(e) => setSrcFile(e.target.files?.[0] ?? null)}
                  className="h-8 max-w-64 text-xs file:mr-2 file:rounded-md file:border file:px-2 file:py-0.5 file:text-[10px]"
                />
                <input
                  value={srcTag}
                  onChange={(e) => setSrcTag(e.target.value)}
                  placeholder="镜像名（留空自动命名）"
                  disabled={srcBusy || sbRunning}
                  className="h-8 w-44 rounded-md border bg-background px-2.5 font-mono text-xs outline-none focus:ring-1 focus:ring-ring"
                />
                <Button size="sm" variant="outline" className="h-8 gap-1.5 text-xs" onClick={srcBuild} disabled={srcBusy || sbRunning}>
                  {srcBusy ? <Spinner className="size-3.5" /> : <TerminalIcon className="size-3" />} 上传并构建拉起
                </Button>
                <span className="text-[10px] text-muted-foreground">
                  支持 requirements.txt / package.json / go.mod / pom.xml / composer.json；自带 Dockerfile 原样使用
                </span>
              </div>
              {srcJob && (
                <div className="rounded-md border bg-background px-2 py-1.5 font-mono text-[10px] leading-4">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={cn(
                        "font-semibold",
                        srcJob.state === "failed"
                          ? "text-red-500"
                          : srcJob.state === "done"
                            ? "text-emerald-600 dark:text-emerald-400"
                            : "text-amber-600 dark:text-amber-400",
                      )}
                    >
                      {srcJob.state}
                    </span>
                    {srcJob.image && <span className="text-muted-foreground">{srcJob.image}</span>}
                    {srcJob.target && (
                      <span className="text-emerald-600 dark:text-emerald-400">{srcJob.target}</span>
                    )}
                    {srcJob.error && <span className="text-red-500">{srcJob.error}</span>}
                  </div>
                  {srcJob.log.length > 0 && (
                    <div className="mt-1 max-h-24 overflow-y-auto whitespace-pre-wrap text-muted-foreground">
                      {srcJob.log.slice(-8).join("\n")}
                    </div>
                  )}
                </div>
              )}
            </section>

            {/* 运行中的靶场实例 */}
            {ranges.length > 0 && (
              <section className="space-y-2 border-t pt-3">
                <div className="text-[11px] font-semibold text-muted-foreground">运行中的靶场</div>
                <div className="flex flex-col gap-1">
                  {ranges.map((rg) => (
                    <div key={rg.name} className="flex flex-wrap items-center gap-2 rounded-md border bg-background px-2 py-1 text-[11px]">
                      <span className="font-mono text-muted-foreground">{rg.image}</span>
                      <span className="text-muted-foreground">{rg.status}</span>
                      {rg.target && <span className="font-mono text-emerald-600 dark:text-emerald-400">{rg.target}</span>}
                      <div className="ml-auto flex gap-1">
                        {rg.target && (
                          <Button
                            size="sm" variant="outline" className="h-6 px-2 text-[11px]"
                            onClick={() => { setSbNetwork("intranet"); setSbTarget(rg.target); toast.success("已填入验证目标：" + rg.target); }}
                          >
                            用作目标
                          </Button>
                        )}
                        <Button size="sm" variant="outline" className="h-6 px-2 text-[11px] text-red-500" onClick={() => rangeDown(rg.name)}>
                          销毁
                        </Button>
                      </div>
                    </div>
                  ))}
                </div>
              </section>
            )}
            <div className="text-[10px] leading-4 text-muted-foreground">
              判定约定：脚本输出 <code className="font-mono text-emerald-600 dark:text-emerald-400">EXPLOIT_CONFIRMED: 证据</code>
              {" "}即坐实攻击成功（仅对真实靶场目标执行时才终认 confirmed，未连接目标的 harness 命中不作确认依据）；
              <code className="font-mono">EXPLOIT_FAILED: 原因</code> 为明确未复现；环境 python 3.11 + requests。
            </div>
          </div>
        )}

        {/* 上次沙箱结果 */}
        {sb.status === "done" && (
          <div className="space-y-2 border-b bg-background px-4 py-3">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="font-semibold">上次沙箱结果</span>
              <span
                className={
                  sb.confirmed
                    ? "rounded-full border border-emerald-500/30 bg-emerald-500/15 px-2 py-0.5 text-[11px] font-semibold text-emerald-600 dark:text-emerald-400"
                    : "rounded-full border border-amber-500/30 bg-amber-500/15 px-2 py-0.5 text-[11px] font-semibold text-amber-600 dark:text-amber-400"
                }
              >
                {sb.verdict}
              </span>
              {sb.evidence && <span className="font-mono text-[11px] text-muted-foreground">{sb.evidence}</span>}
              {sb.auto && (sb.rounds_done ?? 0) > 1 && (
                <span className="rounded-full border border-blue-500/30 bg-blue-500/10 px-2 py-0.5 text-[10px] text-blue-600 dark:text-blue-400">
                  自我修正 {sb.rounds_done}/{sb.rounds_max} 轮
                </span>
              )}
              <span className="ml-auto text-[10px] text-muted-foreground">
                {sb.executed_at}
                {sb.duration_ms != null && ` · ${sb.duration_ms}ms`} · 网络 {sb.network || "-"}
              </span>
            </div>
            {(sb.attempts ?? []).length > 1 && (
              <div className="flex flex-wrap gap-1.5">
                {(sb.attempts ?? []).map((a, i) => (
                  <span
                    key={i}
                    className={
                      a.ok
                        ? "rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 text-[10px] text-emerald-600 dark:text-emerald-400"
                        : "rounded border border-border bg-muted/40 px-1.5 py-0.5 text-[10px] text-muted-foreground"
                    }
                    title={a.verdict || a.error || ""}
                  >
                    第 {a.round} 轮：{a.ok ? "攻击成功" : (a.verdict || a.error || "失败")}
                    {a.duration_ms != null && ` · ${a.duration_ms}ms`}
                  </span>
                ))}
              </div>
            )}
            {sbRunning && (sb.log ?? []).length > 0 && (
              <div className="max-h-40 overflow-y-auto rounded-md bg-muted/40 px-3 py-2 font-mono text-[11px] leading-5 text-foreground/80">
                {(sb.log ?? []).slice(-10).map((l, i) => (
                  <div key={i}>{l}</div>
                ))}
              </div>
            )}
            {!sbRunning && (sb.stdout || sb.stderr) && (
              <div className="max-h-48 overflow-y-auto rounded-md bg-muted/40 px-3 py-2 font-mono text-[11px] leading-5 text-foreground/80">
                {(sb.stdout ?? "").split("\n").slice(-15).map((l, i) => (
                  <div key={`o${i}`}>{l}</div>
                ))}
                {sb.stderr && <div className="mt-1 text-red-500">stderr: {sb.stderr.slice(-400)}</div>}
              </div>
            )}
          </div>
        )}

        {/* 底部操作 */}
        <div className="flex flex-wrap items-center gap-2 bg-background px-4 py-2.5">
          <Button size="sm" variant="outline" className="h-8 gap-1.5 text-xs" onClick={regenerate} disabled={regen}>
            {regen ? <Spinner className="size-3" /> : <RefreshCwIcon className="size-3" />}
            {regen ? "重新生成中…" : "重新生成"}
          </Button>
          <Button size="sm" variant="outline" className="h-8 gap-1.5 text-xs" onClick={copyRaw}>
            <CopyIcon className="size-3" /> 复制请求报文
          </Button>
          <span className="ml-auto text-[10px] text-muted-foreground">
            {p.footer}
            {p.footer && p.meta ? " · " : ""}
            {p.meta}
          </span>
        </div>
      </CardContent>
    </Card>
  );
}

// ---- POC 报文高亮渲染 -------------------------------------------------------------
// 请求：方法/路径/查询参数/表单体分色，注入载荷语法（引号、SQL 注释、关键词、
// 恒真式、脚本探针）红色高亮，TARGET 占位符黄色高亮；
// 响应：状态行/头部/JSON 分色，判定特征标记与载荷回显探针绿色高亮。
// 全部为轻量正则渲染，不做真实协议解析。

// PAYLOAD_RE 注入载荷语法分词（大小写不敏感，guard 防回溯失控）。
const PAYLOAD_RE =
  /'(?:[^']*)'?|"(?:[^"]*)"?|--[^\n]*|#[^\n]*|\/\*[\s\S]*?(?:\*\/|$)|\b(?:union|select|insert|update|delete|drop|alter|sleep|benchmark|waitfor|exec|declare|or|and|not|like)\b|\b\d+\s*=\s*\d+\b|<script[\s\S]*?(?:<\/script>|$)|<\/script>|on\w+\s*=|\{\{[\s\S]*?\}\}/gi;

// SB_TEMPLATE 沙箱 PoC 脚本默认模板：内置 send 助手 + 基线比对方法论 +
// 判定证据写法示例；使用者只需替换两处 TODO（验证载荷 / 预期特征）。
// 注意：模板内容处于 JS 模板字面量内，python 代码不得使用反引号与 ${。
const SB_TEMPLATE = `# 沙箱 PoC 脚本（python 3.11 + requests；只读文件系统，仅 /tmp 可写）
# 判定约定（后端机器判定，只认输出标记行）：
#   攻击成功 → print("EXPLOIT_CONFIRMED: <可读证据>")
#   未复现   → print("EXPLOIT_FAILED: <原因>")
# 网络：none 模式无任何出联；intranet 模式目标由环境变量 SB_TARGET 注入。
import os
import urllib3
import requests

urllib3.disable_warnings()                        # 靶场自签证书放行
TARGET = os.environ.get("SB_TARGET", "")          # intranet 模式自动注入
TIMEOUT = 8

def send(method, path, data=None, headers=None):
    """发送单个请求，返回 (状态码, 响应体文本)；异常返回 (0, 原因)。"""
    if not TARGET:
        return 0, "SB_TARGET 未注入：请选 intranet 模式并用「自动靶场」拉起目标"
    try:
        r = requests.request(method, TARGET.rstrip("/") + path, data=data,
                             headers=headers or {}, timeout=TIMEOUT,
                             allow_redirects=False, verify=False)
        return r.status_code, r.text
    except Exception as e:
        return 0, "请求失败: " + str(e)

try:
    # 1) 基线请求：先探测目标正常行为（与后端基线比对同一方法论）
    code0, body0 = send("GET", "/")
    if code0 == 0:
        print("EXPLOIT_FAILED: " + body0)
    else:
        # 2) 攻击请求：换成该漏洞的验证载荷（可参考 POC 页签请求报文）
        payload = "1' AND '1'='1"                 # TODO: 替换为本漏洞载荷
        code1, body1 = send("GET", "/?id=" + requests.utils.quote(payload))
        # 3) 结果判定：证据必须机器可验证（状态差异 / 特征回显）
        hit = "'1'='1" in body1                   # TODO: 替换为本漏洞预期特征
        if code1 != code0 or hit:
            print("EXPLOIT_CONFIRMED: status " + str(code0) + "->" + str(code1)
                  + ("; 特征命中" if hit else "; 响应差异"))
        else:
            print("EXPLOIT_FAILED: 无响应差异且特征未命中（status " + str(code1) + "）")
except Exception as e:
    print("EXPLOIT_FAILED: 异常 " + str(e))
`;

const PAYLOAD_HIT_CLS =
  "rounded bg-red-500/15 px-0.5 font-semibold text-red-600 dark:bg-red-400/15 dark:text-red-300";

// tokenize 抽出 PAYLOAD_RE 命中片段；plain 交由 fallback 渲染。
function payloadSpans(s: string, plainCls = "text-foreground/90"): React.ReactNode[] {
  const out: React.ReactNode[] = [];
  let last = 0;
  PAYLOAD_RE.lastIndex = 0;
  for (let m: RegExpExecArray | null, guard = 0; (m = PAYLOAD_RE.exec(s)) !== null && guard < 200; guard++) {
    if (m.index > last) out.push(<span className={plainCls}>{s.slice(last, m.index)}</span>);
    out.push(
      <span key={`h${guard}`} className={PAYLOAD_HIT_CLS}>
        {m[0]}
      </span>,
    );
    last = m.index + m[0].length;
    if (m[0].length === 0) PAYLOAD_RE.lastIndex++;
  }
  if (last < s.length) out.push(<span className={plainCls}>{s.slice(last)}</span>);
  return out;
}

// targetSpans TARGET 主机占位符黄色高亮（重放前需替换为授权测试目标）。
function targetSpans(s: string): React.ReactNode[] {
  const parts = s.split("TARGET");
  if (parts.length === 1) return [<span key="t" className="text-foreground/90">{s}</span>];
  return parts.map((seg, i) => (
    <React.Fragment key={i}>
      {seg && <span className="text-foreground/90">{seg}</span>}
      {i < parts.length - 1 && (
        <span className="rounded bg-amber-500/20 px-0.5 font-bold text-amber-700 dark:text-amber-300">TARGET</span>
      )}
    </React.Fragment>
  ));
}

// bodyParamSpans 表单体 / JSON 体参数分色：key 天蓝、值做载荷高亮。
function bodyParamSpans(ln: string): React.ReactNode {
  const kvs = ln.split("&");
  if (kvs.length === 1 && !ln.includes("=")) {
    return payloadSpans(ln);
  }
  return kvs.map((kv, i) => {
    const eq = kv.indexOf("=");
    if (eq < 0) return <span key={i}>{payloadSpans(kv)}</span>;
    return (
      <span key={i}>
        {i > 0 && <span className="text-muted-foreground">&</span>}
        <span className="text-sky-600 dark:text-sky-300">{kv.slice(0, eq)}</span>
        <span className="text-muted-foreground">=</span>
        {payloadSpans(kv.slice(eq + 1))}
      </span>
    );
  });
}

// RequestLines 请求报文逐行渲染：请求行 / 头部 / 空行 / 载荷体。
function RequestLines(raw: string): React.ReactNode[] {
  return raw.replace(/\r\n/g, "\n").split("\n").map((ln, i) => {
    const req = ln.match(/^([A-Za-z]+)\s+(\S+)\s+(HTTP\/[\d.]+)\s*$/);
    if (req) {
      const qi = req[2].indexOf("?");
      const base = qi >= 0 ? req[2].slice(0, qi) : req[2];
      const query = qi >= 0 ? req[2].slice(qi + 1) : "";
      return (
        <React.Fragment key={i}>
          <span className="font-bold text-primary">{req[1]}</span>{" "}
          <span className="text-foreground">{base}</span>
          {query && (
            <>
              <span className="text-muted-foreground">?</span>
              {bodyParamSpans(query)}
            </>
          )}{" "}
          <span className="text-muted-foreground">{req[3]}</span>
        </React.Fragment>
      );
    }
    const hdr = ln.match(/^([\w-]+):\s*(.*)$/);
    if (hdr && i > 0 && i < 20) {
      return (
        <React.Fragment key={i}>
          <span className="text-muted-foreground">{hdr[1]}: </span>
          {targetSpans(hdr[2])}
        </React.Fragment>
      );
    }
    if (ln.trim() === "") return <React.Fragment key={i}>{"\u00a0"}</React.Fragment>;
    return <React.Fragment key={i}>{bodyParamSpans(ln)}</React.Fragment>;
  });
}

// extractProbe 载荷回显探针：与后端 dvEvalVerdict 同口径（≥8 位字母数字串）。
function extractProbe(payload?: string): string {
  if (!payload) return "";
  for (const tok of payload.split(/[^a-zA-Z0-9_]+/)) {
    if (tok.length >= 8) return tok;
  }
  return "";
}

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

// jsonSpans JSON 体分色：键天蓝、字符串值米白、数字琥珀、布尔紫；
// 命中片段（判定特征 / 探针）优先以绿色徽标覆盖。
const JSON_RE = /"((?:[^"\\]|\\.)*)"\s*:|"((?:[^"\\]|\\.)*)"|(-?\d+(?:\.\d+)?)|\b(true|false|null)\b/g;

function jsonSpans(s: string, hitRe: RegExp | null): React.ReactNode[] {
  if (!hitRe) return jsonPlainSpans(s);
  // 先按命中特征切分，命中段绿标，其余段再做 JSON 分色。
  const out: React.ReactNode[] = [];
  hitRe.lastIndex = 0;
  let last = 0;
  for (let m: RegExpExecArray | null, g = 0; (m = hitRe.exec(s)) !== null && g < 200; g++) {
    if (m.index > last) out.push(...jsonPlainSpans(s.slice(last, m.index), `p${g}-`));
    out.push(
      <span key={`hit${g}`} className="rounded bg-emerald-500/20 px-0.5 font-bold text-emerald-700 dark:text-emerald-300">
        {m[0]}
      </span>,
    );
    last = m.index + m[0].length;
    if (m[0].length === 0) hitRe.lastIndex++;
  }
  if (last < s.length) out.push(...jsonPlainSpans(s.slice(last), "pt-"));
  return out;
}

function jsonPlainSpans(s: string, keyPrefix = ""): React.ReactNode[] {
  if (!s) return [];
  const out: React.ReactNode[] = [];
  JSON_RE.lastIndex = 0;
  let last = 0;
  for (let m: RegExpExecArray | null, g = 0; (m = JSON_RE.exec(s)) !== null && g < 400; g++) {
    if (m.index > last) out.push(<span key={`${keyPrefix}${g}t`}>{s.slice(last, m.index)}</span>);
    if (m[1] !== undefined) {
      out.push(
        <span key={`${keyPrefix}${g}k`}>
          <span className="text-muted-foreground">"</span>
          <span className="text-sky-600 dark:text-sky-300">{m[1]}</span>
          <span className="text-muted-foreground">"</span>
          <span className="text-muted-foreground">:</span>
        </span>,
      );
    } else if (m[2] !== undefined) {
      out.push(
        <span key={`${keyPrefix}${g}s`} className="text-emerald-700 dark:text-emerald-300">
          "{m[2]}"
        </span>,
      );
    } else if (m[3] !== undefined) {
      out.push(
        <span key={`${keyPrefix}${g}n`} className="text-amber-700 dark:text-amber-300">
          {m[3]}
        </span>,
      );
    } else {
      out.push(
        <span key={`${keyPrefix}${g}b`} className="text-purple-600 dark:text-purple-300">
          {m[4]}
        </span>,
      );
    }
    last = m.index + m[0].length;
  }
  if (last < s.length) out.push(<span key={`${keyPrefix}tail`}>{s.slice(last)}</span>);
  return out;
}

// ResponseLines 响应报文逐行渲染：状态行 / 头部 / JSON 体 + 命中特征绿标。
function ResponseLines(raw: string, markers: string[], probe: string): React.ReactNode[] {
  const hits = [...markers, ...(probe ? [probe] : [])].filter(Boolean);
  const hitRe = hits.length > 0 ? new RegExp(hits.map(escapeRe).join("|"), "gi") : null;
  return raw.replace(/\r\n/g, "\n").split("\n").map((ln, i) => {
    const st = ln.match(/^(HTTP\/[\d.]+)\s+(\d{3})\s*(.*)$/);
    if (st) {
      const codeCls = st[2].startsWith("2")
        ? "text-emerald-600 dark:text-emerald-400"
        : st[2].startsWith("4") || st[2].startsWith("5")
          ? "text-red-500 dark:text-red-400"
          : "text-amber-600 dark:text-amber-400";
      return (
        <React.Fragment key={i}>
          <span className="text-muted-foreground">{st[1]}</span> <span className={cn("font-bold", codeCls)}>{st[2]}</span>{" "}
          <span className="text-foreground">{st[3]}</span>
        </React.Fragment>
      );
    }
    const hdr = ln.match(/^([\w-]+):\s*(.*)$/);
    if (hdr && i > 0 && i < 20) {
      return (
        <React.Fragment key={i}>
          <span className="text-muted-foreground">{hdr[1]}: </span>
          {jsonSpans(hdr[2], hitRe)}
        </React.Fragment>
      );
    }
    if (ln.trim() === "") return <React.Fragment key={i}>{"\u00a0"}</React.Fragment>;
    return <React.Fragment key={i}>{jsonSpans(ln, hitRe)}</React.Fragment>;
  });
}

// ---- 报文查看器 -----------------------------------------------------------------
// 仿抓包工具的 Request / Response 双栏：视图切换（Pretty / Raw / Hex / Render）、
// 行号、自动换行、语法高亮开关、复制、搜索与命中跳转。仅改变呈现，不改报文内容。
type PocViewMode = "pretty" | "raw" | "hex" | "render";

function MessagePane({
  title,
  side,
  raw,
  status,
  markers = [],
  probe = "",
  onCopy,
}: {
  title: string;
  side: "request" | "response";
  raw: string;
  status?: string;
  markers?: string[];
  probe?: string;
  onCopy: () => void | Promise<void>;
}) {
  const [mode, setMode] = React.useState<PocViewMode>("pretty");
  const [wrap, setWrap] = React.useState(true);
  const [highlight, setHighlight] = React.useState(true);
  const [showLines, setShowLines] = React.useState(true);
  const [query, setQuery] = React.useState("");
  const [active, setActive] = React.useState(0);
  const [copied, setCopied] = React.useState(false);
  const scrollRef = React.useRef<HTMLDivElement>(null);

  const tabs: { key: PocViewMode; label: string }[] =
    side === "request"
      ? [{ key: "pretty", label: "Pretty" }, { key: "raw", label: "Raw" }, { key: "hex", label: "Hex" }]
      : [
          { key: "pretty", label: "Pretty" },
          { key: "raw", label: "Raw" },
          { key: "hex", label: "Hex" },
          { key: "render", label: "Render" },
        ];

  const lines = React.useMemo(() => raw.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n"), [raw]);
  const matched = React.useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return [];
    return lines.map((l, i) => (l.toLowerCase().includes(q) ? i : -1)).filter((i) => i >= 0);
  }, [lines, query]);
  React.useEffect(() => setActive(0), [query]);
  const bytes = React.useMemo(() => new TextEncoder().encode(raw).length, [raw]);

  const jump = (dir: -1 | 1) => {
    if (matched.length === 0) return;
    const next = (active + dir + matched.length) % matched.length;
    setActive(next);
    scrollRef.current?.querySelector(`[data-line="${matched[next] + 1}"]`)?.scrollIntoView({ block: "center" });
  };

  const nodes = React.useMemo<React.ReactNode[]>(() => {
    if (mode === "hex") {
      const out: React.ReactNode[] = [];
      const bytes0 = new TextEncoder().encode(lines.join("\n"));
      for (let i = 0; i < bytes0.length && out.length < 512; i += 16) {
        const chunk = bytes0.slice(i, i + 16);
        const hex = Array.from(chunk, (b) => b.toString(16).padStart(2, "0")).join(" ").padEnd(47, " ");
        const ascii = Array.from(chunk, (b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : ".")).join("");
        out.push(
          <span key={i}>
            {i.toString(16).padStart(8, "0")}  {hex}  |{ascii}|
          </span>,
        );
      }
      return out;
    }
    if (mode === "render" && side === "response") {
      const sep = lines.findIndex((l) => l.trim() === "");
      if (sep >= 0) {
        try {
          const pretty = JSON.stringify(JSON.parse(lines.slice(sep + 1).join("\n")), null, 2).split("\n");
          return [...lines.slice(0, sep + 1), ...pretty].map((l, i) => (
            <React.Fragment key={i}>
              {i <= sep ? (
                <span className="text-muted-foreground">{l || "\u00a0"}</span>
              ) : (
                <span className="text-emerald-700 dark:text-emerald-300">{l}</span>
              )}
            </React.Fragment>
          ));
        } catch {
          // JSON 解析失败时按 Raw 呈现
        }
      }
    }
    if (mode === "raw" || !highlight) {
      return lines.map((l, i) => <React.Fragment key={i}>{l || "\u00a0"}</React.Fragment>);
    }
    return side === "request" ? RequestLines(raw) : ResponseLines(raw, markers, probe);
  }, [mode, highlight, side, raw, lines, markers, probe]);

  const onCopyClick = async () => {
    try {
      await onCopy();
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      // 复制失败提示由调用方给出
    }
  };

  const iconBtn =
    "rounded p-1 text-muted-foreground transition-colors hover:bg-muted hover:text-foreground";

  return (
    <div className="flex min-h-0 flex-col">
      {/* 面板标题栏 */}
      <div className="flex flex-wrap items-center gap-2 border-b bg-muted/25 px-3 py-2">
        <span className="text-xs font-semibold">{title}</span>
        <div className="flex items-center gap-0.5">
          {tabs.map((t) => (
            <button
              key={t.key}
              type="button"
              onClick={() => setMode(t.key)}
              className={cn(
                "rounded px-2 py-0.5 text-[11px] transition-colors",
                mode === t.key
                  ? "bg-background font-semibold text-foreground shadow-xs"
                  : "text-muted-foreground hover:text-foreground",
              )}
            >
              {t.label}
            </button>
          ))}
        </div>
        <div className="ml-auto flex items-center gap-0.5">
          <button
            type="button"
            title={highlight ? "关闭语法高亮" : "开启语法高亮"}
            aria-label={highlight ? "关闭语法高亮" : "开启语法高亮"}
            aria-pressed={highlight}
            onClick={() => setHighlight((v) => !v)}
            className={cn(iconBtn, !highlight && "text-foreground")}
          >
            {highlight ? <EyeIcon className="size-3.5" /> : <EyeOffIcon className="size-3.5" />}
          </button>
          <button
            type="button"
            title={wrap ? "关闭自动换行" : "开启自动换行"}
            aria-label={wrap ? "关闭自动换行" : "开启自动换行"}
            aria-pressed={wrap}
            onClick={() => setWrap((v) => !v)}
            className={cn(iconBtn, !wrap && "text-foreground")}
          >
            <WrapTextIcon className="size-3.5" />
          </button>
          <button
            type="button"
            title={showLines ? "隐藏行号" : "显示行号"}
            aria-label={showLines ? "隐藏行号" : "显示行号"}
            aria-pressed={showLines}
            onClick={() => setShowLines((v) => !v)}
            className={cn(iconBtn, !showLines && "text-foreground")}
          >
            <ListIcon className="size-3.5" />
          </button>
          <button type="button" title="复制报文" aria-label="复制报文" onClick={() => void onCopyClick()} className={iconBtn}>
            {copied ? <CheckIcon className="size-3.5 text-emerald-500" /> : <CopyIcon className="size-3.5" />}
          </button>
          {status && (
            <span className="ml-1 rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">{status}</span>
          )}
        </div>
      </div>

      {/* 报文正文 */}
      <div
        ref={scrollRef}
        className="max-h-[420px] min-h-[240px] overflow-auto bg-background font-mono text-[11px] leading-[1.55]"
      >
        {nodes.map((node, i) => {
          const isMatch = matched.includes(i);
          const isActive = isMatch && matched[active] === i;
          return (
            <div
              key={i}
              data-line={i + 1}
              className={cn(
                "grid min-w-0 grid-cols-[2.5rem_minmax(0,1fr)]",
                showLines
                  ? "before:sticky before:left-0 before:z-10 before:border-r before:bg-muted/30 before:px-1 before:text-right before:text-muted-foreground/70 before:content-[attr(data-line)]"
                  : "before:hidden",
                isMatch && "bg-amber-500/15",
                isActive && "bg-amber-500/30",
              )}
            >
              <code
                className={cn(
                  "min-h-[1.55em] pr-3 pl-1.5 [tab-size:4]",
                  wrap ? "break-words whitespace-pre-wrap" : "whitespace-pre",
                  !showLines && "col-span-2",
                )}
              >
                {node}
              </code>
            </div>
          );
        })}
      </div>

      {/* 搜索栏 */}
      <div className="flex items-center gap-2 border-t bg-muted/15 px-3 py-1.5">
        <SearchIcon className="size-3 shrink-0 text-muted-foreground" />
        <input
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="在报文中搜索"
          aria-label="在报文中搜索"
          className="h-6 min-w-0 flex-1 bg-transparent text-[11px] outline-none placeholder:text-muted-foreground/60"
        />
        <button type="button" title="上一个匹配" aria-label="上一个匹配" onClick={() => jump(-1)} className={iconBtn}>
          <ChevronLeftIcon className="size-3.5" />
        </button>
        <button type="button" title="下一个匹配" aria-label="下一个匹配" onClick={() => jump(1)} className={iconBtn}>
          <ChevronRightIcon className="size-3.5" />
        </button>
        <span className="shrink-0 font-mono text-[10px] text-muted-foreground">
          {query.trim() ? `${matched.length} highlights` : `${bytes} 字节 · ${lines.length} 行`}
        </span>
      </div>
    </div>
  );
}


// ---- 审核表单 -------------------------------------------------------------------

function ReviewForm({
  status,
  onStatus,
  note,
  onNote,
  onSubmit,
  submitting,
}: {
  status: string;
  onStatus: (v: string) => void;
  note: string;
  onNote: (v: string) => void;
  onSubmit: () => void;
  submitting: boolean;
}) {
  return (
    <Card>
      <CardContent className="flex flex-wrap items-end gap-3 p-4">
        <div className="w-44">
          <div className="mb-1.5 text-xs text-muted-foreground">审核状态</div>
          <Select value={status} onValueChange={onStatus}>
            <SelectTrigger size="sm" className="h-9 w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectGroup>
                <SelectItem value="pending">待处理</SelectItem>
                <SelectItem value="processing">处理中</SelectItem>
                <SelectItem value="fixed">已修复</SelectItem>
                <SelectItem value="whitelisted">已加白</SelectItem>
                <SelectItem value="false_positive">误报</SelectItem>
              </SelectGroup>
            </SelectContent>
          </Select>
        </div>
        <div className="min-w-64 flex-1">
          <div className="mb-1.5 text-xs text-muted-foreground">审核说明</div>
          <Textarea
            value={note}
            onChange={(e) => onNote(e.target.value)}
            placeholder="记录修复方式、验证结果或表明理由…（提交后写入工单时间线）"
            className="min-h-9 text-xs"
            rows={2}
          />
        </div>
        <Button onClick={onSubmit} disabled={submitting}>
          {submitting && <Spinner className="size-3.5" />} 提交审核
        </Button>
      </CardContent>
    </Card>
  );
}
