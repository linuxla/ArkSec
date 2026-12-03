"use client";

import { guessRootDomain } from "@/lib/domain";
import type { Asset, ScopeRow } from "@/lib/types";

// =====================================================================
// 资产之间的"派生关系"
//
// 单看一条资产只能看到它自己的列；企业视角真正有用的是「这个根域名下面挂了
// 多少子域名、关联了多少 IP、开了哪些端口」。这些数字 assets 表里没有现成列，
// 但可以由同一批资产两两推导出来，不需要后端额外查询。
//
// 原则：只做可验证的推导（域名后缀、A/AAAA 记录、service.ip），
// 推不出来就不显示，绝不猜"应用属于哪个域名"这种没有字段支撑的关系。
// =====================================================================

const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const IPV6 = /^[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,}$/i;

export function isIPAddress(s: string): boolean {
  const t = s.trim();
  return IPV4.test(t) || IPV6.test(t);
}

function asList(v: unknown): string[] {
  if (Array.isArray(v)) return v.map((x) => String(x).trim()).filter(Boolean);
  if (typeof v === "string" && v.trim()) return [v.trim()];
  return [];
}

/** 子域名 A/AAAA 记录里的 IP（CNAME 等别名不算地址，不参与推导）。 */
export function recordIPs(a: Asset): string[] {
  if (a.type !== "subdomain") return [];
  return asList(a.record_value).filter(isIPAddress);
}

export interface RelationIndex {
  subdomainsByRoot: Map<string, Asset[]>;
  servicesByRoot: Map<string, Asset[]>;
  ipsByRoot: Map<string, Set<string>>;
  domainsByIP: Map<string, Set<string>>;
  servicesByIP: Map<string, Asset[]>;
}

/** 资产归属的根域名：优先用后端给的 root_domain，缺失时按后缀推断。 */
export function rootKeyOf(a: Asset): string {
  const direct = (a.root_domain ?? "").trim().toLowerCase();
  if (direct) return direct;
  const host = (a.domain ?? "").trim().toLowerCase();
  return host ? guessRootDomain(host) : "";
}

function pushMap<K, V>(m: Map<K, V[]>, key: K, value: V): void {
  if (!key) return;
  const arr = m.get(key);
  if (arr) arr.push(value);
  else m.set(key, [value]);
}

function addSet(m: Map<string, Set<string>>, key: string, value: string): void {
  if (!key || !value) return;
  const set = m.get(key);
  if (set) set.add(value);
  else m.set(key, new Set([value]));
}

export function buildRelations(assets: Asset[]): RelationIndex {
  const idx: RelationIndex = {
    subdomainsByRoot: new Map(),
    servicesByRoot: new Map(),
    ipsByRoot: new Map(),
    domainsByIP: new Map(),
    servicesByIP: new Map(),
  };

  for (const a of assets) {
    const root = rootKeyOf(a);
    if (a.type === "subdomain") {
      pushMap(idx.subdomainsByRoot, root, a);
      for (const ip of recordIPs(a)) addSet(idx.ipsByRoot, root, ip);
    } else if (a.type === "service") {
      pushMap(idx.servicesByRoot, root, a);
      if (a.ip) pushMap(idx.servicesByIP, a.ip, a);
    } else if (a.type === "ip") {
      for (const d of asList(a.bound_domains)) addSet(idx.domainsByIP, a.ip ?? "", d);
    }
  }

  // 第二遍：子域名的 A 记录也说明"这个 IP 上承载了该域名"。
  for (const [root, subs] of idx.subdomainsByRoot) {
    for (const sd of subs) {
      for (const ip of recordIPs(sd)) {
        if (sd.domain) addSet(idx.domainsByIP, ip, sd.domain);
        addSet(idx.ipsByRoot, root, ip);
      }
    }
  }

  return idx;
}

export interface RelationRow {
  label: string;
  value: string;
}

/** 单条资产的派生关系行；没有可推导内容时返回空数组，卡片不留空白。 */
export function relationsOf(a: Asset, idx: RelationIndex): RelationRow[] {
  const rows: RelationRow[] = [];
  const root = rootKeyOf(a);

  switch (a.type) {
    case "root_domain": {
      const subs = idx.subdomainsByRoot.get(root) ?? [];
      const ips = idx.ipsByRoot.get(root) ?? new Set<string>();
      const svcs = idx.servicesByRoot.get(root) ?? [];
      if (subs.length > 0) rows.push({ label: "子域名", value: String(subs.length) });
      if (ips.size > 0) rows.push({ label: "关联 IP", value: String(ips.size) });
      if (svcs.length > 0) rows.push({ label: "服务", value: String(svcs.length) });
      const ports = new Set<number>();
      for (const s of svcs) if (s.port) ports.add(s.port);
      if (ports.size > 0) {
        rows.push({
          label: "开放端口",
          value: [...ports]
            .sort((x, y) => x - y)
            .slice(0, 8)
            .join("、"),
        });
      }
      break;
    }
    case "subdomain": {
      const ips = recordIPs(a);
      if (ips.length > 0) rows.push({ label: "解析 IP", value: ips.join("、") });
      const svcs = (idx.servicesByRoot.get(root) ?? []).filter((s) => s.domain === a.domain);
      if (svcs.length > 0) rows.push({ label: "服务", value: String(svcs.length) });
      break;
    }
    case "ip": {
      const domains = new Set<string>(asList(a.bound_domains));
      for (const d of idx.domainsByIP.get(a.ip ?? "") ?? []) domains.add(d);
      if (domains.size > 0) rows.push({ label: "承载域名", value: String(domains.size) });
      const svcs = idx.servicesByIP.get(a.ip ?? "") ?? [];
      if (svcs.length > 0) rows.push({ label: "服务", value: String(svcs.length) });
      break;
    }
    case "service": {
      const subs = (idx.subdomainsByRoot.get(root) ?? []).filter((s) => s.domain === a.domain);
      if (subs.length > 0) rows.push({ label: "解析记录", value: subs.map((s) => s.record_type ?? "—").join("/") });
      break;
    }
    default:
      break;
  }

  return rows;
}

// ---- 资产范围覆盖：企业登记的每条范围，当前已纳管多少条资产 -----------------
// 语义与后端归属规则对齐：域名按后缀、IP 精确、C 段按掩码、ICP 按包含匹配。
// keyword 只作 Agent 提示，不产生资产归属，返回 -1 由界面单独说明。

function ipToInt(ip: string): number | null {
  if (!IPV4.test(ip)) return null;
  const parts = ip.split(".").map((p) => Number.parseInt(p, 10));
  if (parts.some((n) => !Number.isFinite(n) || n < 0 || n > 255)) return null;
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

function inCIDR(ip: string, cidr: string): boolean {
  const [base, bitsRaw] = cidr.trim().split("/");
  const bits = Number.parseInt(bitsRaw ?? "", 10);
  const ipInt = ipToInt(ip);
  const baseInt = ipToInt(base ?? "");
  if (ipInt === null || baseInt === null || !Number.isFinite(bits) || bits < 0 || bits > 32) return false;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return (ipInt & mask) === (baseInt & mask);
}

export function scopeCoverage(scope: ScopeRow, assets: Asset[]): number {
  const value = (scope.value ?? scope.domain ?? scope.net ?? "").trim().toLowerCase();
  if (!value || scope.kind === "keyword") return -1;

  let n = 0;
  for (const a of assets) {
    switch (scope.kind) {
      case "domain": {
        const host = (a.domain ?? "").toLowerCase();
        const root = (a.root_domain ?? "").toLowerCase();
        if (host === value || root === value || host.endsWith(`.${value}`)) n++;
        break;
      }
      case "ip": {
        if ((a.ip ?? "").trim() === value) n++;
        else if (recordIPs(a).includes(value)) n++;
        break;
      }
      case "cidr": {
        if (a.ip && inCIDR(a.ip, value)) n++;
        break;
      }
      case "icp": {
        const v = value.replace(/\s+/g, "");
        const hay = `${a.icp ?? ""}${a.app_icp ?? ""}`.replace(/\s+/g, "").toLowerCase();
        if (hay.includes(v)) n++;
        break;
      }
      default:
        break;
    }
  }
  return n;
}
