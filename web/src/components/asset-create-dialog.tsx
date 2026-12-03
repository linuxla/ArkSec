"use client";

import * as React from "react";

import { PlusIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
  SheetTrigger,
} from "@/components/ui/sheet";
import { api } from "@/lib/api";
import { guessRootDomain } from "@/lib/domain";
import type { Company } from "@/lib/types";
import { cn } from "@/lib/utils";

/** 企业下拉里代表"不归属企业"的哨兵值（Radix Select 不接受空字符串）。 */
const NO_COMPANY = "none";

export type AssetKind = "root_domain" | "subdomain" | "ip" | "app" | "service" | "endpoint";

const KINDS: { key: AssetKind; label: string; valueLabel: string; placeholder: string }[] = [
  { key: "root_domain", label: "根域名", valueLabel: "根域名", placeholder: "example.com" },
  { key: "subdomain", label: "子域名", valueLabel: "子域名", placeholder: "www.example.com" },
  { key: "ip", label: "IP", valueLabel: "IP 地址", placeholder: "1.2.3.4" },
  { key: "app", label: "应用", valueLabel: "应用名称", placeholder: "如 萤石云" },
  { key: "service", label: "服务", valueLabel: "完整地址", placeholder: "https://example.com/" },
  { key: "endpoint", label: "接口", valueLabel: "完整地址", placeholder: "https://example.com/api/login" },
];

// 常见二级后缀：用于把 www.a.example.com.cn 收敛到 example.com.cn。
// 权威口径见 lib/domain.ts，这里只为输入框做即时预览。

/** "80, 443, 3306/mysql" → [{port:80},{port:443},{port:3306,service:"mysql"}]。 */
export function parsePorts(text: string): { port: number; service?: string }[] {
  const out: { port: number; service?: string }[] = [];
  for (const raw of text.split(/[,，\s]+/)) {
    const item = raw.trim();
    if (!item) continue;
    const [portText, service] = item.split("/");
    const port = Number.parseInt(portText, 10);
    if (!Number.isFinite(port) || port < 1 || port > 65535) continue;
    if (service?.trim()) out.push({ port, service: service.trim() });
    else out.push({ port });
  }
  return out;
}

function splitList(text: string): string[] {
  return text
    .split(/[,，\s]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export function AssetCreateDialog({
  companies,
  onSaved,
  defaultCompanyId,
}: {
  companies: Company[];
  onSaved: () => void;
  defaultCompanyId?: number;
}) {
  const [open, setOpen] = React.useState(false);
  const [kind, setKind] = React.useState<AssetKind>("root_domain");
  const [value, setValue] = React.useState("");
  const [icp, setIcp] = React.useState("");
  const [recordType, setRecordType] = React.useState("A");
  const [recordValue, setRecordValue] = React.useState("");
  const [ports, setPorts] = React.useState("");
  const [bundleId, setBundleId] = React.useState("");
  const [category, setCategory] = React.useState("");
  const [title, setTitle] = React.useState("");
  const [statusCode, setStatusCode] = React.useState("");
  const [method, setMethod] = React.useState("GET");
  const [companyId, setCompanyId] = React.useState(NO_COMPANY);
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    if (!open) return;
    setKind("root_domain");
    setValue("");
    setIcp("");
    setRecordType("A");
    setRecordValue("");
    setPorts("");
    setBundleId("");
    setCategory("");
    setTitle("");
    setStatusCode("");
    setMethod("GET");
    setCompanyId(defaultCompanyId ? String(defaultCompanyId) : NO_COMPANY);
  }, [open, defaultCompanyId]);

  const active = KINDS.find((k) => k.key === kind) ?? KINDS[0];
  const rootPreview = kind === "subdomain" && value.trim() ? guessRootDomain(value) : "";

  const submit = async (keepOpen = false) => {
    const trimmed = value.trim();
    if (!trimmed) {
      toast.error(`请填写${active.valueLabel}`);
      return;
    }
    const payload: Record<string, unknown> = { type: kind };
    if (companyId !== NO_COMPANY) payload.company_id = Number(companyId);

    switch (kind) {
      case "root_domain":
        payload.domain = trimmed;
        if (icp.trim()) payload.icp = icp.trim();
        break;
      case "subdomain":
        payload.domain = trimmed;
        payload.record_type = recordType.trim().toUpperCase();
        if (recordValue.trim()) payload.record_value = splitList(recordValue);
        if (icp.trim()) payload.icp = icp.trim();
        break;
      case "ip": {
        payload.ip = trimmed;
        const parsed = parsePorts(ports);
        if (parsed.length > 0) payload.open_ports = parsed;
        break;
      }
      case "app":
        payload.app_name = trimmed;
        if (bundleId.trim()) payload.bundle_id = bundleId.trim();
        if (category.trim()) payload.category = category.trim();
        if (icp.trim()) payload.app_icp = icp.trim();
        break;
      case "service":
        payload.url = trimmed;
        if (title.trim()) payload.page_title = title.trim();
        if (statusCode.trim()) payload.status_code = Number.parseInt(statusCode, 10);
        break;
      case "endpoint":
        payload.url = trimmed;
        payload.method = method.trim().toUpperCase();
        break;
    }

    setBusy(true);
    try {
      const res = await api.createAssets([payload]);
      const firstErr = res?.errors?.[0]?.error;
      if (firstErr) {
        toast.error(`登记失败：${firstErr}`);
        return;
      }
      const n = res?.results?.length ?? 0;
      toast.success(n > 0 ? `已登记 ${active.label}：${trimmed}` : "已提交");
      onSaved();
      if (keepOpen) {
        setValue("");
      } else {
        setOpen(false);
      }
    } catch (e) {
      toast.error(`登记失败：${String((e as Error)?.message ?? e)}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Sheet open={open} onOpenChange={setOpen}>
      <SheetTrigger asChild>
        <Button variant="outline" size="sm">
          <PlusIcon data-icon="inline-start" /> 录入资产
        </Button>
      </SheetTrigger>
      <SheetContent className="w-full! max-w-none! gap-0 p-0 sm:w-[560px]! sm:max-w-[560px]!">
        <SheetHeader className="border-b p-6">
          <SheetTitle>录入资产</SheetTitle>
          <SheetDescription>
            手工登记会按类型去重（同域名/IP/URL
            重复提交只更新，不新增）。资产范围不等于已发现资产，这里登记后才出现在列表中。
          </SheetDescription>
        </SheetHeader>

        <div className="flex-1 overflow-y-auto p-6">
          <div className="mb-4 flex flex-wrap gap-1.5">
            {KINDS.map((k) => (
              <button
                key={k.key}
                type="button"
                onClick={() => setKind(k.key)}
                className={cn(
                  "rounded-md border px-2.5 py-1 text-xs transition-colors",
                  kind === k.key
                    ? "border-primary bg-primary/10 text-primary"
                    : "border-border text-muted-foreground hover:bg-muted",
                )}
              >
                {k.label}
              </button>
            ))}
          </div>

          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="ac-value">{active.valueLabel}</FieldLabel>
              <Input
                id="ac-value"
                className="font-mono text-xs"
                placeholder={active.placeholder}
                value={value}
                onChange={(e) => setValue(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !busy) void submit(false);
                }}
              />
              {rootPreview && (
                <p className="mt-1 text-[11px] text-muted-foreground">
                  根域名将记为 <span className="font-mono">{rootPreview}</span>
                </p>
              )}
            </Field>

            {(kind === "root_domain" || kind === "subdomain" || kind === "app") && (
              <Field>
                <FieldLabel htmlFor="ac-icp">ICP 备案号</FieldLabel>
                <Input
                  id="ac-icp"
                  className="font-mono text-xs"
                  placeholder="如 京ICP备2023012345号-1（不确定可留空）"
                  value={icp}
                  onChange={(e) => setIcp(e.target.value)}
                />
              </Field>
            )}

            {kind === "subdomain" && (
              <div className="grid grid-cols-2 gap-3">
                <Field>
                  <FieldLabel htmlFor="ac-rtype">解析类型</FieldLabel>
                  <Input
                    id="ac-rtype"
                    className="font-mono text-xs"
                    placeholder="A / AAAA / CNAME / MX / TXT"
                    value={recordType}
                    onChange={(e) => setRecordType(e.target.value)}
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="ac-rvalue">解析值</FieldLabel>
                  <Input
                    id="ac-rvalue"
                    className="font-mono text-xs"
                    placeholder="1.2.3.4 或多个用逗号分隔"
                    value={recordValue}
                    onChange={(e) => setRecordValue(e.target.value)}
                  />
                </Field>
              </div>
            )}

            {kind === "ip" && (
              <Field>
                <FieldLabel htmlFor="ac-ports">开放端口</FieldLabel>
                <Input
                  id="ac-ports"
                  className="font-mono text-xs"
                  placeholder="80, 443, 3306/mysql（服务名可省略）"
                  value={ports}
                  onChange={(e) => setPorts(e.target.value)}
                />
              </Field>
            )}

            {kind === "app" && (
              <div className="grid grid-cols-2 gap-3">
                <Field>
                  <FieldLabel htmlFor="ac-bundle">Bundle ID</FieldLabel>
                  <Input
                    id="ac-bundle"
                    className="font-mono text-xs"
                    placeholder="com.example.app"
                    value={bundleId}
                    onChange={(e) => setBundleId(e.target.value)}
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="ac-category">分类</FieldLabel>
                  <Input
                    id="ac-category"
                    placeholder="如 工具 / 生活"
                    value={category}
                    onChange={(e) => setCategory(e.target.value)}
                  />
                </Field>
              </div>
            )}

            {kind === "service" && (
              <div className="grid grid-cols-3 gap-3">
                <div className="col-span-2">
                  <Field>
                    <FieldLabel htmlFor="ac-title">页面标题</FieldLabel>
                    <Input id="ac-title" placeholder="可选" value={title} onChange={(e) => setTitle(e.target.value)} />
                  </Field>
                </div>
                <Field>
                  <FieldLabel htmlFor="ac-status">状态码</FieldLabel>
                  <Input
                    id="ac-status"
                    className="font-mono text-xs"
                    placeholder="200"
                    value={statusCode}
                    onChange={(e) => setStatusCode(e.target.value)}
                  />
                </Field>
              </div>
            )}

            {kind === "endpoint" && (
              <Field>
                <FieldLabel htmlFor="ac-method">请求方法</FieldLabel>
                <Input
                  id="ac-method"
                  className="font-mono text-xs"
                  placeholder="GET / POST / PUT / DELETE"
                  value={method}
                  onChange={(e) => setMethod(e.target.value)}
                />
              </Field>
            )}

            <Field>
              <FieldLabel>归属企业</FieldLabel>
              <Select value={companyId} onValueChange={setCompanyId}>
                <SelectTrigger>
                  <SelectValue placeholder="不归属企业" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value={NO_COMPANY}>不归属企业</SelectItem>
                  {companies.map((c) => (
                    <SelectItem key={c.id} value={String(c.id)}>
                      {c.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <p className="mt-1 text-[11px] text-muted-foreground">
                选中后该资产会显式归属到企业，并在企业资产汇总里出现。
              </p>
            </Field>
          </FieldGroup>
        </div>

        <SheetFooter className="flex-row justify-end gap-2 border-t p-4">
          <Button variant="outline" onClick={() => setOpen(false)} disabled={busy}>
            取消
          </Button>
          <Button variant="secondary" onClick={() => submit(true)} disabled={busy || !value.trim()}>
            {busy ? "保存中…" : "保存并继续"}
          </Button>
          <Button onClick={() => submit(false)} disabled={busy || !value.trim()}>
            {busy ? "保存中…" : "保存"}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  );
}
