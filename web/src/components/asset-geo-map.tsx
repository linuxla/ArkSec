"use client";

import * as React from "react";

import { geoMercator, geoPath } from "d3-geo";

import type { CompanyGeoPoint } from "@/lib/types";
import { cn } from "@/lib/utils";

// =====================================================================
// 企业资产地理分布图
//
// 边界数据是构建期落在 public/geo/china-provinces.json 的省级 GeoJSON（离线可用，
// 不请求任何在线地图服务）。资产本身没有经纬度，因此点位来源分三级：
//   · 真实经纬度 —— assets.extra.geo（sources.geo）
//   · 备案省份   —— ICP 备案号（sources.icp）
//   · IP 归属库  —— 离线内嵌的 IPv4→省表（sources.ipdb），只到省级
// 拿不到省份的资产不画点，由调用方以「未定位」单独提示，避免伪造位置。
// =====================================================================

type ProvinceFeature = {
  type: "Feature";
  properties: {
    name: string;
    center?: [number, number];
    centroid?: [number, number];
  };
  geometry: { type: string; coordinates: unknown };
};

type GeoCollection = { type: "FeatureCollection"; features: ProvinceFeature[] };

// 省名归一化：GeoJSON 用「广东省 / 广西壮族自治区」，后端用「广东 / 广西」，
// 港澳台在归属库里是「中国香港」这种带前缀的写法。
function normalizeProvince(name: string): string {
  return name
    .replace(/^中国/, "")
    .replace(/壮族|回族|维吾尔/g, "")
    .replace(/特别行政区|自治区|自治州|省|市/g, "")
    .trim();
}

// 定位依据的中文名，避免悬浮框里冒出裸的 source key。
const SOURCE_LABEL: Record<string, string> = {
  geo: "经纬度",
  icp: "ICP 备案",
  ipdb: "IP 归属库",
};

const RISK_RANK: Record<string, number> = { high: 3, medium: 2, low: 1 };

function pointTone(p: CompanyGeoPoint): { fill: string; stroke: string } {
  const ratio = p.count > 0 ? p.risk / p.count : 0;
  if (ratio >= 0.5) return { fill: "rgba(190, 24, 45, 0.55)", stroke: "#a32d2d" };
  if (ratio >= 0.2) return { fill: "rgba(216, 90, 48, 0.45)", stroke: "#993c1d" };
  return { fill: "rgba(24, 95, 165, 0.45)", stroke: "#185fa5" };
}

export function AssetGeoMap({
  points,
  className,
  onSelectProvince,
  selectedProvince,
}: {
  points: CompanyGeoPoint[];
  className?: string;
  onSelectProvince?: (province: string | null) => void;
  selectedProvince?: string | null;
}) {
  const [features, setFeatures] = React.useState<ProvinceFeature[]>([]);
  const [failed, setFailed] = React.useState(false);
  const [hover, setHover] = React.useState<{ x: number; y: number; point: CompanyGeoPoint } | null>(null);
  const [loaded, setLoaded] = React.useState(false);

  React.useEffect(() => {
    let alive = true;
    fetch("/geo/china-provinces.json")
      .then((r) => {
        if (!r.ok) throw new Error(String(r.status));
        return r.json() as Promise<GeoCollection>;
      })
      .then((data) => {
        if (!alive) return;
        setFeatures(data.features ?? []);
        setLoaded(true);
      })
      .catch(() => {
        if (alive) setFailed(true);
      });
    return () => {
      alive = false;
    };
  }, []);

  const byProvince = React.useMemo(() => {
    const m = new Map<string, CompanyGeoPoint>();
    for (const p of points) m.set(normalizeProvince(p.province), p);
    return m;
  }, [points]);

  const maxCount = React.useMemo(() => points.reduce((n, p) => Math.max(n, p.count), 0), [points]);

  const { paths, bubbles } = React.useMemo(() => {
    if (!features.length) return { paths: [], bubbles: [] as { x: number; y: number; point: CompanyGeoPoint }[] };
    const projection = geoMercator().fitExtent(
      [
        [16, 12],
        [704, 496],
      ],
      { type: "FeatureCollection", features } as never,
    );
    const toPath = geoPath(projection);

    const paths = features.map((f) => {
      const name = normalizeProvince(f.properties.name);
      const point = byProvince.get(name);
      return {
        name,
        fullName: f.properties.name,
        d: toPath(f as never) ?? "",
        point,
      };
    });

    const bubbles: { x: number; y: number; point: CompanyGeoPoint }[] = [];
    for (const f of features) {
      const name = normalizeProvince(f.properties.name);
      const point = byProvince.get(name);
      if (!point) continue;
      // 有真实经纬度优先用它，否则落在省级质心。
      const coord = point.lat && point.lng ? ([point.lng, point.lat] as [number, number]) : undefined;
      const fallback = f.properties.centroid ?? f.properties.center;
      const xy = coord ? projection(coord) : fallback ? projection(fallback) : null;
      if (xy) bubbles.push({ x: xy[0], y: xy[1], point });
    }
    bubbles.sort((a, b) => a.point.count - b.point.count);
    return { paths, bubbles };
  }, [features, byProvince]);

  const radiusOf = (count: number) => {
    if (maxCount <= 1) return 9;
    return 6 + Math.sqrt(count / maxCount) * 20;
  };

  if (failed) {
    return (
      <div
        className={cn("flex h-full items-center justify-center rounded-lg border bg-muted/20 p-8 text-sm", className)}
      >
        <div className="max-w-sm text-center text-muted-foreground">
          <p className="font-medium text-foreground">地图底图未加载</p>
          <p className="mt-1 leading-relaxed">
            未能读取 <code className="rounded bg-muted px-1 py-0.5 text-[11px]">/geo/china-provinces.json</code>
            。该文件随构建产物一起发布；若被裁剪，请从发布包恢复后再试。资产清单与拓扑视图不受影响。
          </p>
        </div>
      </div>
    );
  }

  return (
    <div className={cn("relative h-full min-h-0 w-full", className)}>
      <svg viewBox="0 0 720 508" className="h-full w-full" role="img" aria-label="企业资产省级分布">
        <g>
          {paths.map((p) => {
            const active = p.point && (selectedProvince == null || selectedProvince === p.point.province);
            const dim = p.point && selectedProvince != null && selectedProvince !== p.point.province;
            const clickable = Boolean(p.point && onSelectProvince);
            const toggle = () => {
              if (!p.point || !onSelectProvince) return;
              onSelectProvince(selectedProvince === p.point.province ? null : p.point.province);
            };
            return (
              // biome-ignore lint/a11y/noStaticElementInteractions: 省份是 SVG 图元，交互只能挂在 path 上。
              <path
                key={p.name}
                d={p.d}
                fill={p.point ? "rgba(24, 95, 165, 0.08)" : "rgba(148, 163, 184, 0.10)"}
                stroke={active ? "#94a3b8" : "#cbd5e1"}
                strokeWidth={p.point ? 0.9 : 0.5}
                opacity={dim ? 0.45 : 1}
                className={clickable ? "cursor-pointer" : undefined}
                role={clickable ? "button" : undefined}
                tabIndex={clickable ? 0 : undefined}
                aria-label={p.point ? `${p.fullName}，${p.point.count} 个资产` : undefined}
                onClick={clickable ? toggle : undefined}
                onKeyDown={(e) => {
                  if (!clickable) return;
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    toggle();
                  }
                }}
              >
                <title>{p.point ? `${p.fullName}：${p.point.count} 个资产` : p.fullName}</title>
              </path>
            );
          })}
        </g>
        <g>
          {bubbles.map((b) => {
            const tone = pointTone(b.point);
            const r = radiusOf(b.point.count);
            const isSel = selectedProvince === b.point.province;
            return (
              // biome-ignore lint/a11y/useSemanticElements: SVG 气泡不能用 <button>，靠 role/tabIndex/键盘处理保证可访问。
              <g
                key={b.point.province}
                role="button"
                tabIndex={0}
                aria-label={`${b.point.province}，${b.point.count} 个资产`}
                className="cursor-pointer"
                onClick={() => onSelectProvince?.(isSel ? null : b.point.province)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    onSelectProvince?.(isSel ? null : b.point.province);
                  }
                }}
                onMouseEnter={(e) => {
                  const rect = e.currentTarget.ownerSVGElement?.getBoundingClientRect();
                  setHover({
                    x: rect ? e.clientX - rect.left : 0,
                    y: rect ? e.clientY - rect.top : 0,
                    point: b.point,
                  });
                }}
                onMouseLeave={() => setHover(null)}
              >
                <circle
                  cx={b.x}
                  cy={b.y}
                  r={r}
                  fill={tone.fill}
                  stroke={isSel ? "#0f172a" : tone.stroke}
                  strokeWidth={isSel ? 2 : 1}
                />
                <text
                  x={b.x}
                  y={b.y}
                  textAnchor="middle"
                  dominantBaseline="central"
                  fontSize={Math.min(12, Math.max(9, r * 0.75))}
                  fontWeight={500}
                  fill="#ffffff"
                  pointerEvents="none"
                >
                  {b.point.count}
                </text>
              </g>
            );
          })}
        </g>
      </svg>

      {hover && (
        <div
          className="pointer-events-none absolute z-20 min-w-40 rounded-md border bg-popover px-2.5 py-2 text-xs shadow-md"
          style={{ left: hover.x + 12, top: hover.y + 12 }}
        >
          <div className="font-medium">{hover.point.province}</div>
          <div className="mt-1 text-muted-foreground">
            资产 {hover.point.count} · 命中暴露面 {hover.point.risk}
          </div>
          <div className="mt-0.5 text-[11px] text-muted-foreground">
            {Object.entries(hover.point.types)
              .map(([k, v]) => `${TYPE_LABEL[k] ?? k} ${v}`)
              .join(" · ")}
          </div>
          <div className="mt-1 text-[10px] text-muted-foreground">
            定位依据：
            {Object.keys(hover.point.sources)
              .map((k) => SOURCE_LABEL[k] ?? k)
              .join(" / ")}
          </div>
        </div>
      )}

      {!loaded && (
        <div className="absolute inset-0 flex items-center justify-center text-sm text-muted-foreground">
          加载底图中…
        </div>
      )}
      {loaded && points.length === 0 && (
        <div className="absolute inset-x-0 bottom-2 text-center text-xs text-muted-foreground">
          该企业资产暂无可定位信号
        </div>
      )}
    </div>
  );
}

const TYPE_LABEL: Record<string, string> = {
  root_domain: "根域名",
  subdomain: "子域名",
  ip: "IP",
  app: "应用",
  service: "服务",
  endpoint: "接口",
};

export { normalizeProvince, RISK_RANK };
