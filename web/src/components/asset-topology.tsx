"use client";

import * as React from "react";

import {
  Background,
  BackgroundVariant,
  Controls,
  MarkerType,
  MiniMap,
  type NodeProps,
  Panel,
  ReactFlow,
  ReactFlowProvider,
  type Edge as RFEdge,
  type Node as RFNode,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";

import { AppWindow, Building2, Globe, Link2, Network, Server, Smartphone, Waypoints } from "lucide-react";

import type { CompanyGraphEdge, CompanyGraphNode } from "@/lib/types";
import { cn } from "@/lib/utils";

// =====================================================================
// 企业资产拓扑图
//
// 层级固定为 企业 → 根域名/应用 → 子域名/IP → 服务 → 接口（后端 depth 字段给出），
// 因此用「按层分列」的确定性布局，而不是力导向：同一类资产总落在同一列，方便横向
// 比较"这家企业有几个根域名、每个根域名下挂了多少子域"。
//
// 规模保护：单列超过 MAX_PER_COLUMN 个节点时折叠成一个占位节点，避免几千个节点
// 把画布拖死；被折叠的部分在清单视图仍可完整查看。
// =====================================================================

const MAX_PER_COLUMN = 60;
const COL_WIDTH = 248;
const NODE_WIDTH = 196;
const NODE_HEIGHT = 46;
const ROW_GAP = 58;

type TopoNodeData = {
  kind: CompanyGraphNode["kind"] | "fold";
  label: string;
  childCount: number;
  risk?: CompanyGraphNode["risk"];
  tags?: string[];
  port?: number;
  statusCode?: number;
  province?: string;
  folded?: number;
};

const KIND_META: Record<
  string,
  { label: string; icon: React.ElementType; fill: string; stroke: string; text: string }
> = {
  company: { label: "企业", icon: Building2, fill: "#e1f5ee", stroke: "#0f6e56", text: "#085041" },
  root_domain: { label: "根域名", icon: Globe, fill: "#e6f1fb", stroke: "#185fa5", text: "#0c447c" },
  app: { label: "应用", icon: Smartphone, fill: "#fbeaf0", stroke: "#993556", text: "#72243e" },
  subdomain: { label: "子域名", icon: Waypoints, fill: "#eef2ff", stroke: "#4f46e5", text: "#312e81" },
  ip: { label: "IP", icon: Network, fill: "#f1efea", stroke: "#5f5e5a", text: "#2c2c2a" },
  service: { label: "服务", icon: Server, fill: "#faeeda", stroke: "#854f0b", text: "#633806" },
  endpoint: { label: "接口", icon: Link2, fill: "#eaf3de", stroke: "#3b6d11", text: "#27500a" },
  fold: { label: "折叠", icon: AppWindow, fill: "#f8fafc", stroke: "#94a3b8", text: "#475569" },
};

const RISK_STROKE: Record<string, string> = { high: "#dc2626", medium: "#d97706", low: "#64748b" };

function AssetNode({ data }: NodeProps) {
  const d = data as unknown as TopoNodeData;
  const meta = KIND_META[d.kind] ?? KIND_META.fold;
  const Icon = meta.icon;
  const stroke = d.risk ? RISK_STROKE[d.risk] : meta.stroke;
  return (
    <div
      className={cn(
        "flex h-full w-full items-center gap-2 rounded-lg border px-2.5 py-1.5 text-left",
        d.folded != null && "border-dashed opacity-80",
      )}
      style={{ background: meta.fill, borderColor: stroke, borderWidth: d.risk ? 1.6 : 1 }}
    >
      <Icon className="size-4 shrink-0" style={{ color: meta.text }} />
      <div className="min-w-0 flex-1">
        <div className="truncate text-[12px] font-medium leading-tight" style={{ color: meta.text }} title={d.label}>
          {d.label}
        </div>
        <div className="mt-0.5 flex items-center gap-1.5 text-[10px] leading-tight text-muted-foreground">
          <span>{meta.label}</span>
          {d.port ? <span className="font-mono">:{d.port}</span> : null}
          {d.childCount > 0 ? <span>· {d.childCount} 项下游</span> : null}
          {d.folded != null ? <span>· 另有 {d.folded} 个</span> : null}
        </div>
      </div>
      {d.risk && (
        <span
          className="shrink-0 rounded px-1 py-0.5 text-[9px] font-semibold leading-none text-white"
          style={{ background: RISK_STROKE[d.risk] }}
        >
          {d.risk === "high" ? "高" : d.risk === "medium" ? "中" : "低"}
        </span>
      )}
    </div>
  );
}

const nodeTypes = { asset: AssetNode };

function layout(
  nodes: CompanyGraphNode[],
  edges: CompanyGraphEdge[],
  maxDepth: number,
): { rfNodes: RFNode[]; rfEdges: RFEdge[]; hidden: number } {
  const visibleByDepth = new Map<number, CompanyGraphNode[]>();
  const kept = new Set<string>();
  let hidden = 0;

  for (const n of nodes) {
    if (n.depth > maxDepth) {
      hidden++;
      continue;
    }
    const bucket = visibleByDepth.get(n.depth) ?? [];
    bucket.push(n);
    visibleByDepth.set(n.depth, bucket);
  }

  const rank: Record<string, number> = { high: 0, medium: 1, low: 2 };
  for (const [depth, bucket] of visibleByDepth) {
    bucket.sort((a, b) => {
      const ra = a.risk ? (rank[a.risk] ?? 3) : 3;
      const rb = b.risk ? (rank[b.risk] ?? 3) : 3;
      if (ra !== rb) return ra - rb;
      if (a.child_count !== b.child_count) return b.child_count - a.child_count;
      return a.label.localeCompare(b.label);
    });
    const overflow = Math.max(0, bucket.length - MAX_PER_COLUMN);
    const shown = overflow > 0 ? bucket.slice(0, MAX_PER_COLUMN) : bucket;
    visibleByDepth.set(depth, shown);
    for (const n of shown) kept.add(n.key);
    hidden += overflow;
  }

  const maxRows = Math.max(...[...visibleByDepth.values()].map((b) => b.length), 1);
  const canvasHeight = maxRows * ROW_GAP;

  const rfNodes: RFNode[] = [];
  for (const [depth, bucket] of visibleByDepth) {
    const colHeight = bucket.length * ROW_GAP;
    const startY = (canvasHeight - colHeight) / 2;
    bucket.forEach((n, i) => {
      rfNodes.push({
        id: n.key,
        type: "asset",
        position: { x: depth * COL_WIDTH, y: startY + i * ROW_GAP },
        data: {
          kind: n.kind,
          label: n.label,
          childCount: n.child_count,
          risk: n.risk,
          tags: n.tags,
          port: n.port,
          statusCode: n.status_code,
          province: n.province,
        } satisfies TopoNodeData,
        style: { width: NODE_WIDTH, height: NODE_HEIGHT },
        draggable: true,
      });
    });
  }

  for (const [depth, bucket] of visibleByDepth) {
    const total = nodes.filter((n) => n.depth === depth).length;
    if (bucket.length >= MAX_PER_COLUMN && total > bucket.length) {
      const colHeight = bucket.length * ROW_GAP;
      const startY = (canvasHeight - colHeight) / 2;
      rfNodes.push({
        id: `fold:${depth}`,
        type: "asset",
        position: { x: depth * COL_WIDTH, y: startY + bucket.length * ROW_GAP },
        data: {
          kind: "fold",
          label: `还有 ${total - bucket.length} 个${KIND_META[CompanyGraphNodeKind(depth)]?.label ?? ""}`,
          childCount: 0,
          folded: total - bucket.length,
        } satisfies TopoNodeData,
        style: { width: NODE_WIDTH, height: NODE_HEIGHT },
        draggable: false,
        selectable: false,
      });
    }
  }

  const rfEdges: RFEdge[] = [];
  for (const e of edges) {
    if (!kept.has(e.src) || !kept.has(e.dst)) continue;
    const resolves = e.rel === "resolves";
    rfEdges.push({
      id: `${e.src}->${e.dst}:${e.rel}`,
      source: e.src,
      target: e.dst,
      type: "smoothstep",
      animated: false,
      style: {
        stroke: resolves ? "#94a3b8" : "#cbd5e1",
        strokeWidth: resolves ? 1 : 1.2,
        strokeDasharray: resolves ? "4 3" : undefined,
      },
      markerEnd: { type: MarkerType.ArrowClosed, width: 12, height: 12, color: resolves ? "#94a3b8" : "#cbd5e1" },
    });
  }

  return { rfNodes, rfEdges, hidden };
}

function CompanyGraphNodeKind(depth: number): string {
  switch (depth) {
    case 0:
      return "company";
    case 1:
      return "root_domain";
    case 2:
      return "subdomain";
    case 3:
      return "service";
    default:
      return "endpoint";
  }
}

export function AssetTopology({
  nodes,
  edges,
  onSelectAsset,
  className,
}: {
  nodes: CompanyGraphNode[];
  edges: CompanyGraphEdge[];
  onSelectAsset?: (assetId: number) => void;
  className?: string;
}) {
  // maxDepth=4 表示画到接口层；用户可切到 2（只到 IP/子域名）看主干。
  const [maxDepth, setMaxDepth] = React.useState(4);
  const { rfNodes, rfEdges, hidden } = React.useMemo(() => layout(nodes, edges, maxDepth), [nodes, edges, maxDepth]);

  const handleNodeClick = React.useCallback(
    (_: React.MouseEvent, node: RFNode) => {
      const d = node.data as unknown as TopoNodeData;
      if (d.folded != null) return;
      const assetId = nodes.find((n) => n.key === node.id)?.asset_id;
      if (assetId) onSelectAsset?.(assetId);
    },
    [nodes, onSelectAsset],
  );

  return (
    <div className={cn("h-full min-h-0 w-full overflow-hidden rounded-lg border bg-background", className)}>
      <ReactFlowProvider>
        <ReactFlow
          nodes={rfNodes}
          edges={rfEdges}
          nodeTypes={nodeTypes}
          onNodeClick={handleNodeClick}
          fitView
          minZoom={0.1}
          maxZoom={1.6}
          proOptions={{ hideAttribution: true }}
          nodesConnectable={false}
          edgesFocusable={false}
          nodesDraggable
        >
          <Background variant={BackgroundVariant.Dots} gap={18} size={1} color="#e2e8f0" />
          <Controls showInteractive={false} />
          <MiniMap pannable zoomable nodeStrokeWidth={2} className="hidden md:block" />
          <Panel position="top-left" className="flex flex-wrap items-center gap-1.5">
            <div className="flex items-center gap-0.5 rounded-md border bg-background/95 p-0.5 shadow-sm">
              {[
                { v: 1, label: "域名层" },
                { v: 2, label: "到 IP" },
                { v: 3, label: "到服务" },
                { v: 4, label: "全部" },
              ].map((o) => (
                <button
                  key={o.v}
                  type="button"
                  onClick={() => setMaxDepth(o.v)}
                  className={cn(
                    "rounded px-2 py-1 text-[11px] transition-colors",
                    maxDepth === o.v ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:bg-muted",
                  )}
                >
                  {o.label}
                </button>
              ))}
            </div>
            {(hidden > 0 || nodes.length > rfNodes.length) && (
              <span className="rounded border bg-background/95 px-2 py-1 text-[10px] text-muted-foreground shadow-sm">
                已折叠 {Math.max(hidden, nodes.length - rfNodes.length)} 个节点，完整明细见清单视图
              </span>
            )}
          </Panel>
          <Panel position="bottom-left" className="flex flex-wrap items-center gap-2 text-[10px] text-muted-foreground">
            {(["company", "root_domain", "subdomain", "ip", "service", "endpoint"] as const).map((k) => (
              <span key={k} className="inline-flex items-center gap-1">
                <span
                  className="inline-block size-2 rounded-sm border"
                  style={{ background: KIND_META[k].fill, borderColor: KIND_META[k].stroke }}
                />
                {KIND_META[k].label}
              </span>
            ))}
            <span className="inline-flex items-center gap-1">
              <span className="inline-block h-0 w-4 border-t border-dashed border-slate-400" />
              解析关系
            </span>
          </Panel>
        </ReactFlow>
      </ReactFlowProvider>
    </div>
  );
}
