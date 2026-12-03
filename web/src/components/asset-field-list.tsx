"use client";

import type * as React from "react";

import { Badge } from "@/components/ui/badge";
import type { Asset } from "@/lib/types";
import { cn } from "@/lib/utils";

// =====================================================================
// 资产字段渲染
//
// 六类资产字段差异很大，这里统一收敛成「字段名 → 值」的行列表，清单视图只管排版。
// 字段来源严格对应 assets 表列（见 db/schema.sql:40），不臆造不存在的字段。
// =====================================================================

export type FieldRow = { label: string; value: React.ReactNode; mono?: boolean; span?: boolean };

const TECH_BUCKETS: { key: string; label: string; words: string[] }[] = [
  {
    key: "framework",
    label: "框架",
    words: [
      "spring",
      "django",
      "flask",
      "laravel",
      "thinkphp",
      "express",
      "next.js",
      "nuxt",
      "react",
      "vue",
      "angular",
      "rails",
      "struts",
      "asp.net",
      "gin",
      "fastapi",
      "koa",
    ],
  },
  {
    key: "middleware",
    label: "中间件",
    words: [
      "nginx",
      "apache",
      "tomcat",
      "iis",
      "jetty",
      "openresty",
      "caddy",
      "haproxy",
      "weblogic",
      "jboss",
      "wildfly",
      "undertow",
      "envoy",
      "tengine",
      "kestrel",
    ],
  },
  {
    key: "cms",
    label: "CMS",
    words: ["wordpress", "drupal", "joomla", "dedecms", "discuz", "phpcms", "zblog", "typecho", "帝国", "phpwind"],
  },
  {
    key: "oa",
    label: "OA/协同",
    words: ["seeyon", "致远", "泛微", "weaver", "ecology", "通达", "tongda", "蓝凌", "金和", "用友", "金蝶"],
  },
];

// classifyTech 把指纹归到 框架/中间件/CMS/OA，剩下的归"其他"。
export function classifyTech(techs: string[]): { label: string; items: string[] }[] {
  const buckets = TECH_BUCKETS.map((b) => ({ label: b.label, items: [] as string[] }));
  const other: string[] = [];
  for (const raw of techs) {
    const t = String(raw).trim();
    if (!t) continue;
    const lower = t.toLowerCase();
    const idx = TECH_BUCKETS.findIndex((b) => b.words.some((w) => lower.includes(w)));
    if (idx >= 0) buckets[idx].items.push(t);
    else other.push(t);
  }
  const out = buckets.filter((b) => b.items.length > 0);
  if (other.length > 0) out.push({ label: "其他", items: other });
  return out;
}

// filingText 把空备案号显示成"未备案"，避免空白让人误以为是漏渲染。
function filingText(v?: string): string {
  const s = (v ?? "").trim();
  return s ? s : "未备案";
}

function firstNonEmpty(...vals: (string | undefined)[]): string {
  for (const v of vals) {
    const s = (v ?? "").trim();
    if (s) return s;
  }
  return "";
}

function asList(v: unknown): string[] {
  if (Array.isArray(v)) return v.map((x) => String(x)).filter(Boolean);
  if (typeof v === "string" && v.trim()) return [v.trim()];
  return [];
}

function Chips({ items, tone = "secondary" }: { items: string[]; tone?: "secondary" | "outline" }) {
  if (items.length === 0) return null;
  return (
    <span className="flex flex-wrap gap-1">
      {items.map((it) => (
        <Badge key={it} variant={tone} className="max-w-[240px] truncate font-mono text-[10px] font-normal">
          {it}
        </Badge>
      ))}
    </span>
  );
}

function openPortText(ports: Asset["open_ports"]): string {
  if (!ports || ports.length === 0) return "";
  return ports
    .map((p) => {
      const svc = p.service ? `/${p.service}` : "";
      return `${p.port}${svc}`;
    })
    .join("、");
}

function authText(auth: Asset["auth"]): string {
  if (!auth || auth.length === 0) return "";
  return auth
    .map((a) => {
      const t = typeof a.type === "string" ? a.type : "";
      const u = typeof a.url === "string" ? a.url : "";
      const n = typeof a.name === "string" ? a.name : "";
      return [t, n, u].filter(Boolean).join(" ") || JSON.stringify(a);
    })
    .join("、");
}

function paramText(params: Asset["params"]): string {
  if (!params || params.length === 0) return "";
  return params
    .slice(0, 12)
    .map((p) => {
      const loc = typeof p.location === "string" ? p.location : "";
      const name = typeof p.name === "string" ? p.name : "";
      return [loc, name].filter(Boolean).join(":") || JSON.stringify(p);
    })
    .join("、");
}

// assetFields 按资产类型产出展示字段，覆盖需求里列出的全部信息项。
export function assetFields(a: Asset): FieldRow[] {
  const rows: FieldRow[] = [];
  const push = (label: string, value: React.ReactNode, opts?: { mono?: boolean; span?: boolean }) => {
    if (value === undefined || value === null || value === "") return;
    rows.push({ label, value, ...opts });
  };

  switch (a.type) {
    case "root_domain":
      push("根域名", a.domain, { mono: true });
      push("ICP 备案", filingText(a.icp), { mono: true });
      break;
    case "subdomain":
      push("子域名", a.domain, { mono: true });
      push("根域名", a.root_domain, { mono: true });
      push("解析类型", a.record_type, { mono: true });
      push("解析值", asList(a.record_value).join("、"), { mono: true, span: true });
      push("ICP 备案", filingText(a.icp), { mono: true });
      break;
    case "ip":
      push("IP", a.ip, { mono: true });
      push("C 段", a.c_segment, { mono: true });
      push("开放端口", openPortText(a.open_ports), { mono: true, span: true });
      push("绑定域名", asList(a.bound_domains).join("、"), { mono: true, span: true });
      break;
    case "app":
      push("应用名称", a.app_name);
      push("Bundle ID", a.bundle_id, { mono: true });
      push("分类", a.category);
      push("ICP 备案", filingText(a.app_icp), { mono: true });
      push("应用描述", a.app_description, { span: true });
      break;
    case "service": {
      push("域名 / IP", firstNonEmpty(a.domain, a.ip), { mono: true });
      push("端口", a.port != null ? String(a.port) : "", { mono: true });
      push("服务类型", a.service_type, { mono: true });
      push("服务名称", a.service_name);
      push("状态码", a.status_code != null ? String(a.status_code) : "", { mono: true });
      push("页面标题", a.page_title, { span: true });
      push("完整地址", a.url, { mono: true, span: true });
      push("内容长度", a.content_length != null ? `${a.content_length} B` : "", { mono: true });
      push("favicon", a.favicon_mmh3, { mono: true });
      if (a.auth && a.auth.length > 0) push("认证", authText(a.auth), { span: true });
      const buckets = classifyTech(a.technologies ?? []);
      if (buckets.length > 0) {
        push(
          "网站指纹",
          <span className="flex flex-col gap-1">
            {buckets.map((b) => (
              <span key={b.label} className="flex flex-wrap items-center gap-1">
                <span className="w-14 shrink-0 text-[10px] text-muted-foreground">{b.label}</span>
                <Chips items={b.items} />
              </span>
            ))}
          </span>,
          { span: true },
        );
      }
      break;
    }
    case "endpoint":
      push("方法", a.method?.toUpperCase(), { mono: true });
      push("状态码", a.status_code != null ? String(a.status_code) : "", { mono: true });
      push("完整地址", a.url, { mono: true, span: true });
      push("参数", paramText(a.params), { mono: true, span: true });
      break;
  }

  return rows;
}

export function AssetFieldGrid({ asset, className }: { asset: Asset; className?: string }) {
  const rows = assetFields(asset);
  if (rows.length === 0) return null;
  return (
    <dl className={cn("grid grid-cols-1 gap-x-5 gap-y-1.5 sm:grid-cols-2", className)}>
      {rows.map((r) => (
        <div key={r.label} className={cn("flex min-w-0 items-start gap-2", r.span && "sm:col-span-2")}>
          <dt className="w-20 shrink-0 pt-0.5 text-[11px] text-muted-foreground">{r.label}</dt>
          <dd className={cn("min-w-0 flex-1 break-all text-[11px] leading-relaxed", r.mono && "font-mono")}>
            {r.value || "—"}
          </dd>
        </div>
      ))}
    </dl>
  );
}
