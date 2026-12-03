"use client";

// 代码审计 · 分析项目列表（设计稿 #view-audit-projects 对齐实现）：
// 页头（标题 + 副标题 + 导入报告 / 创建分析项目）→ 筛选条（搜索 / 扫描状态 /
// 严重程度 / 最近同步）→ 项目表格（名称·分支·最近扫描·漏洞统计·引擎·操作）→ 分页。

import * as React from "react";

import Link from "next/link";
import { useRouter } from "next/navigation";

import {
  ChevronLeftIcon,
  ChevronRightIcon,
  DownloadIcon,
  FilePlus2Icon,
  FolderKanbanIcon,
  GitBranchIcon,
  RefreshCwIcon,
  Trash2Icon,
  UploadIcon,
} from "lucide-react";
import { toast } from "sonner";

import { EngineBadge, fmtDuration, fmtTime, relTime, ScanStatusBadge, VulnCountChips } from "@/components/audit-ui";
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
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Field, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Progress } from "@/components/ui/progress";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import { useT } from "@/lib/i18n";
import type { AuditProject } from "@/lib/types";
import { cn } from "@/lib/utils";

const PAGE_SIZE = 10;

export default function AuditProjectsPage() {
  const router = useRouter();
  const t = useT();
  const [projects, setProjects] = React.useState<AuditProject[]>([]);
  const [total, setTotal] = React.useState(0);
  const [page, setPage] = React.useState(0);
  const [q, setQ] = React.useState("");
  const [status, setStatus] = React.useState("all");
  const [severity, setSeverity] = React.useState("all");
  const [loading, setLoading] = React.useState(true);
  const [createOpen, setCreateOpen] = React.useState(false);
  const [deleteTarget, setDeleteTarget] = React.useState<AuditProject | null>(null);
  const [deleteWithImages, setDeleteWithImages] = React.useState(false);
  // 项目名 / Git 地址输入防抖 400ms 再查，避免每敲一个字符打一次库。
  const [debouncedQ, setDebouncedQ] = React.useState("");
  const reqRef = React.useRef(0);
  const [lastSync, setLastSync] = React.useState("");

  React.useEffect(() => {
    const t = setTimeout(() => {
      setDebouncedQ(q);
      setPage(0);
    }, 400);
    return () => clearTimeout(t);
  }, [q]);

  const load = React.useCallback(() => {
    const req = ++reqRef.current;
    setLoading(true);
    api
      .auditProjects({
        q: debouncedQ,
        status: status === "all" ? "" : status,
        severity: severity === "all" ? "" : severity,
        limit: PAGE_SIZE,
        offset: page * PAGE_SIZE,
      })
      .then((r) => {
        if (reqRef.current !== req) return;
        setProjects(r.projects ?? []);
        setTotal(r.total);
        setLastSync(new Date().toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit" }));
      })
      .catch((e) => {
        if (reqRef.current !== req) return;
        toast.error(t("audit.errLoad", "加载分析项目失败：{msg}", { msg: (e as Error).message }));
      })
      .finally(() => {
        if (reqRef.current === req) setLoading(false);
      });
  }, [debouncedQ, status, severity, page]);

  React.useEffect(load, [load]);

  // 存在活跃扫描（running/pausing/paused）时每 5s 自动刷新，让行内
  // 暂停/继续/停止按钮组与状态徽标保持实时。
  const hasActive = projects.some((p) =>
    ["running", "pausing", "paused", "stopping"].includes(p.scan_status),
  );
  React.useEffect(() => {
    if (!hasActive) return;
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, [hasActive, load]);

  const rescan = async (p: AuditProject) => {
    try {
      await api.auditTriggerScan(p.id);
      toast.success(t("audit.rescanOk", "已触发 {name} 的重新扫描", { name: p.name }));
      setTimeout(load, 2600);
    } catch (e) {
      toast.error(t("audit.errRescan", "触发扫描失败：{msg}", { msg: (e as Error).message }));
    }
  };

  // pauseOrResume / stopScan：列表页直接控制活跃扫描（批次边界协作式暂停，
  // 不打断进行中的 LLM 调用；停止沿用既有 stopping→stopped 状态机）。
  const pauseOrResume = async (p: AuditProject) => {
    if (!p.running_scan_id) return;
    try {
      if (p.scan_status === "paused" || p.scan_status === "pausing") {
        await api.auditResumeScan(p.running_scan_id);
        toast.success("扫描已请求继续");
      } else {
        await api.auditPauseScan(p.running_scan_id);
        toast.success("暂停请求已提交（当前批次完成后挂起）");
      }
      setTimeout(load, 2000);
    } catch (e) {
      toast.error((e as Error).message);
    }
  };
  const stopScan = async (p: AuditProject) => {
    if (!p.running_scan_id) return;
    try {
      await api.auditStopScan(p.running_scan_id);
      toast.success("停止请求已提交");
      setTimeout(load, 2000);
    } catch (e) {
      toast.error((e as Error).message);
    }
  };

  const lastPage = Math.max(0, Math.ceil(total / PAGE_SIZE) - 1);

  return (
    <div className="flex flex-col gap-4 pb-8">
      {/* 页头 */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">{t("audit.title", "分析项目")}</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            {t("audit.subtitle", "资产与调度 · 共 {n} 个项目 · 多引擎全程自动调度", { n: total })}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            onClick={() => toast.info(t("audit.importHint", "选择一份扫描报告文件（JSON / SARIF）导入为历史结果"))}
          >
            <DownloadIcon className="size-4" /> {t("audit.importReport", "导入报告")}
          </Button>
          <Button size="sm" onClick={() => setCreateOpen(true)}>
            <FilePlus2Icon className="size-4" /> {t("audit.create", "创建分析项目")}
          </Button>
        </div>
      </div>

      {/* 筛选条 */}
      <div className="flex flex-wrap items-center gap-2">
        <Input
          value={q}
          onChange={(e) => setQ(e.target.value)}
          placeholder={t("audit.searchPlaceholder", "搜索项目名称 / Git 地址...")}
          className="h-8 w-56 text-xs"
        />
        <Select
          value={status}
          onValueChange={(v) => {
            setStatus(v);
            setPage(0);
          }}
        >
          <SelectTrigger size="sm" className="h-8 w-36">
            <SelectValue placeholder={t("audit.scanStatus", "扫描状态")} />
          </SelectTrigger>
          <SelectContent>
            <SelectGroup>
              <SelectItem value="all">{t("audit.allScan", "扫描状态: 全部")}</SelectItem>
              <SelectItem value="running">{t("audit.scanRunning", "进行中")}</SelectItem>
              <SelectItem value="done">{t("audit.scanDone", "已完成")}</SelectItem>
              <SelectItem value="failed">{t("audit.scanFailed", "失败")}</SelectItem>
              <SelectItem value="idle">{t("audit.scanIdle", "待扫描")}</SelectItem>
            </SelectGroup>
          </SelectContent>
        </Select>
        <Select
          value={severity}
          onValueChange={(v) => {
            setSeverity(v);
            setPage(0);
          }}
        >
          <SelectTrigger size="sm" className="h-8 w-36">
            <SelectValue placeholder={t("audit.severityFilter", "严重程度")} />
          </SelectTrigger>
          <SelectContent>
            <SelectGroup>
              <SelectItem value="all">{t("audit.allSev", "严重程度: 全部")}</SelectItem>
              <SelectItem value="critical">{t("audit.hasCritical", "存在严重")}</SelectItem>
              <SelectItem value="high">{t("audit.hasHigh", "存在高危")}</SelectItem>
              <SelectItem value="medium">{t("audit.hasMedium", "存在中危")}</SelectItem>
              <SelectItem value="low">{t("audit.hasLow", "存在低危")}</SelectItem>
            </SelectGroup>
          </SelectContent>
        </Select>
        <Button variant="ghost" size="sm" className="h-8" onClick={load} disabled={loading}>
          {loading ? <Spinner className="size-3.5" /> : <RefreshCwIcon className="size-3.5" />}
          {t("common.refresh", "刷新")}
        </Button>
        <span className="ml-auto text-xs text-muted-foreground">
          {t("audit.syncAt", "最近同步: {t}", { t: lastSync || "—" })}
        </span>
      </div>

      {/* 项目表格 */}
      <div className="rounded-lg border bg-card">
        <Table>
          <TableHeader>
            <TableRow className="hover:bg-transparent">
              <TableHead>{t("audit.colProject", "项目名称")}</TableHead>
              <TableHead>{t("audit.colBranch", "分支 / Commit")}</TableHead>
              <TableHead>{t("audit.colLastScan", "最近扫描")}</TableHead>
              <TableHead>{t("audit.colVulnStats", "漏洞统计")}</TableHead>
              <TableHead>{t("audit.colEngine", "引擎")}</TableHead>
              <TableHead className="text-right">{t("common.actions", "操作")}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {loading && projects.length === 0 && (
              <TableRow>
                <TableCell colSpan={6} className="h-28 text-center text-sm text-muted-foreground">
                  <Spinner className="mr-2 inline size-4" /> {t("common.loading", "加载中…")}
                </TableCell>
              </TableRow>
            )}
            {!loading && projects.length === 0 && (
              <TableRow>
                <TableCell colSpan={6} className="h-28 text-center text-sm text-muted-foreground">
                  {t("audit.noMatch", "没有匹配的分析项目。点右上角「创建分析项目」登记第一个代码仓库。")}
                </TableCell>
              </TableRow>
            )}
            {projects.map((p) => (
              <TableRow key={p.id}>
                <TableCell>
                  <Link
                    href={`/function/audit/detail?id=${p.id}`}
                    className="font-semibold text-foreground hover:underline"
                  >
                    {p.name}
                  </Link>
                  <div className="mt-0.5 text-xs text-muted-foreground">{p.description}</div>
                </TableCell>
                <TableCell>
                  <span className="font-mono text-xs font-medium text-emerald-600 dark:text-emerald-400">
                    {p.branch} ({p.commit_sha || "-"})
                  </span>
                </TableCell>
                <TableCell>
                  <div className="flex items-center gap-2">
                    {p.upload_state === "failed" ? (
                      // 解压失败的历史遗留行：红色徽标 + 悬浮提示真实原因
                      //（新版服务端已自动回滚这类项目，这里兼容存量数据）。
                      <span
                        className="inline-flex items-center rounded-full bg-red-100 px-2 py-0.5 text-xs font-medium text-red-700 dark:bg-red-950/60 dark:text-red-400"
                        title={p.upload_error || t("audit.uploadFailedBadge", "上传失败")}
                      >
                        {t("audit.uploadFailedBadge", "上传失败")}
                      </span>
                    ) : (
                      <ScanStatusBadge status={p.scan_status} />
                    )}
                    {p.scan_status === "done" && (
                      <span className="text-xs text-muted-foreground">
                        {fmtDuration(p.last_scan_duration_ms)} {p.scan_source}
                      </span>
                    )}
                    {p.scan_status === "failed" && (
                      <span className="text-xs text-muted-foreground">
                        {relTime(p.last_scan_at)} {p.scan_source}
                      </span>
                    )}
                    {p.scan_status === "running" && (
                      <span className="text-xs text-muted-foreground">{t("audit.scanning", "扫描中…")}</span>
                    )}
                    {p.scan_status === "pausing" && (
                      <span className="text-xs text-muted-foreground">暂停确认中…</span>
                    )}
                    {p.scan_status === "paused" && (
                      <span className="text-xs text-muted-foreground">已暂停（可继续）</span>
                    )}
                    {p.scan_status === "idle" && (
                      <span className="text-xs text-muted-foreground">{t("audit.notScanned", "尚未扫描")}</span>
                    )}
                  </div>
                </TableCell>
                <TableCell>
                  <VulnCountChips counts={[p.vuln_critical, p.vuln_high, p.vuln_medium, p.vuln_low]} />
                </TableCell>
                <TableCell>
                  <div className="flex flex-wrap items-center gap-1">
                    {p.engines.length > 0 ? (
                      <>
                        <EngineBadge name={p.engines[0]} />
                        {p.engines.length > 1 && (
                          <span className="text-xs text-muted-foreground">+{p.engines.length - 1}</span>
                        )}
                      </>
                    ) : (
                      <span className="text-xs text-muted-foreground">—</span>
                    )}
                  </div>
                </TableCell>
                <TableCell className="text-right">
                  <div className="inline-flex items-center gap-1 text-xs">
                    {/* 活跃扫描行操作：running/pausing → 暂停+停止；paused → 继续+停止；
                        其余状态维持「重新扫描」。操作后 2s 刷新行状态。 */}
                    {(p.scan_status === "running" ||
                      p.scan_status === "pausing" ||
                      p.scan_status === "paused") &&
                      p.running_scan_id > 0 && (
                        <>
                          <Button
                            variant="ghost"
                            size="sm"
                            className="h-7 px-2 text-xs"
                            onClick={() => pauseOrResume(p)}
                            disabled={p.scan_status === "pausing"}
                          >
                            {p.scan_status === "paused" ? "继续" : "暂停"}
                          </Button>
                          <Button
                            variant="ghost"
                            size="sm"
                            className="h-7 px-2 text-xs text-muted-foreground hover:text-destructive"
                            onClick={() => stopScan(p)}
                            disabled={p.scan_status === "pausing"}
                          >
                            停止
                          </Button>
                        </>
                      )}
                    {(p.scan_status === "idle" ||
                      p.scan_status === "done" ||
                      p.scan_status === "failed" ||
                      p.scan_status === "stopped") &&
                      // 解压失败行没有源码，重扫必然失败——隐藏重扫，只留详情/删除。
                      p.upload_state !== "failed" && (
                      <Button
                        variant="ghost"
                        size="sm"
                        className="h-7 px-2 text-xs"
                        onClick={() => rescan(p)}
                      >
                        {t("audit.rescan", "重新扫描")}
                      </Button>
                    )}
                    <Button
                      variant="ghost"
                      size="sm"
                      className="h-7 px-2 text-xs"
                      onClick={() => router.push(`/function/audit/detail?id=${p.id}`)}
                    >
                      {t("common.details", "详情")}
                    </Button>
                    <Button
                      variant="ghost"
                      size="sm"
                      className="h-7 px-2 text-xs text-muted-foreground hover:text-destructive"
                      onClick={() => setDeleteTarget(p)}
                    >
                      {t("common.delete", "删除")}
                    </Button>
                  </div>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
        <div className="flex items-center justify-between border-t px-3 py-2">
          <span className="text-xs text-muted-foreground">{t("common.totalN", "共 {n} 条", { n: total })}</span>
          <div className="flex items-center gap-1">
            <Button
              variant="outline"
              size="icon"
              className="size-7"
              disabled={page <= 0}
              onClick={() => setPage((v) => Math.max(0, v - 1))}
            >
              <ChevronLeftIcon className="size-3.5" />
            </Button>
            <span className="min-w-8 rounded-md border bg-muted/50 px-2 py-0.5 text-center text-xs tabular-nums">
              {page + 1}
            </span>
            <Button
              variant="outline"
              size="icon"
              className="size-7"
              disabled={page >= lastPage}
              onClick={() => setPage((v) => v + 1)}
            >
              <ChevronRightIcon className="size-3.5" />
            </Button>
          </div>
        </div>
      </div>

      {/* 创建分析项目 */}
      <CreateDialog open={createOpen} onOpenChange={setCreateOpen} onCreated={() => load()} />

      {/* 删除确认 */}
      <AlertDialog open={deleteTarget != null} onOpenChange={(v) => !v && setDeleteTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("audit.deleteConfirm", "删除分析项目 {name}？", { name: deleteTarget?.name ?? "" })}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("audit.deleteWarn", "将同时删除其全部扫描历史与漏洞工单（含已修复/已加白记录）及已上传的源码目录，该操作不可恢复。")}
              <label className="mt-3 flex cursor-pointer items-center gap-2 text-xs font-medium">
                <input
                  type="checkbox"
                  className="size-3.5 accent-destructive"
                  checked={deleteWithImages}
                  onChange={(e) => setDeleteWithImages(e.target.checked)}
                />
                同时删除关联镜像（仅删除无其他项目/漏洞引用的源码构建镜像，被引用的自动保留）
              </label>
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("common.cancel", "取消")}</AlertDialogCancel>
            <AlertDialogAction
              className={cn("bg-destructive text-white hover:bg-destructive/90")}
              onClick={async () => {
                if (!deleteTarget) return;
                try {
                  const res = await api.auditDeleteProject(deleteTarget.id, deleteWithImages);
                  const parts: string[] = [];
                  if (res.removed_images?.length) parts.push(`已删镜像 ${res.removed_images.length}`);
                  if (res.skipped_images?.length) parts.push(`保留镜像 ${res.skipped_images.length}（被引用）`);
                  if (res.dir_removed) parts.push(`源码目录已清理${res.dir_bytes ? `（${fmtFileSize(res.dir_bytes)}）` : ""}`);
                  toast.success(t("audit.deleted", "已删除") + (parts.length ? "：" + parts.join("，") : ""));
                  if (res.dir_error) {
                    toast.warning(`源码目录清理未完成（任务已删除）：${res.dir_error}`);
                  }
                  setDeleteTarget(null);
                  setDeleteWithImages(false);
                  load();
                } catch (e) {
                  toast.error(t("audit.errDelete", "删除失败：{msg}", { msg: (e as Error).message }));
                }
              }}
            >
              {t("audit.confirmDelete", "确认删除")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

const UPLOAD_ACCEPT = ".zip,.tar.gz,.tgz";
// 压缩包上传上限 1 GiB（与后端 maxAuditFile 对齐，不得超过）。
const MAX_UPLOAD_BYTES = 1024 * 1024 * 1024;

function fmtFileSize(bytes: number): string {
  if (bytes >= 1024 * 1024) return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
  return `${Math.max(1, Math.round(bytes / 1024))} KB`;
}

// fmtEta 剩余时间人性化：<60s 显示秒，否则 m+s。
function fmtEta(sec: number): string {
  if (sec < 60) return `${sec}s`;
  return `${Math.floor(sec / 60)}m${sec % 60}s`;
}

function CreateDialog({
  open,
  onOpenChange,
  onCreated,
}: {
  open: boolean;
  onOpenChange: (v: boolean) => void;
  onCreated: () => void;
}) {
  const [name, setName] = React.useState("");
  const [desc, setDesc] = React.useState("");
  const [repo, setRepo] = React.useState("");
  const [branch, setBranch] = React.useState("main");
  const [file, setFile] = React.useState<File | null>(null);
  // 上传四态状态机：idle → uploading（XHR 进度）→ extracting（轮询服务端）→
  // ready（关闭弹窗）/ failed（展示原因，可重试）。
  const [phase, setPhase] = React.useState<"idle" | "uploading" | "extracting" | "failed">("idle");
  const [progress, setProgress] = React.useState({ pct: 0, loaded: 0, total: 0 });
  const [etaSec, setEtaSec] = React.useState(0);
  const [speedBps, setSpeedBps] = React.useState(0);
  const speedRef = React.useRef<{ t: number; loaded: number; ema: number }>({ t: 0, loaded: 0, ema: 0 });
  const [uploadErr, setUploadErr] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  // 来源模式：两个独立页签，各自承载 Git 登记 / 压缩包上传，状态与校验互不干扰。
  const [mode, setMode] = React.useState<"git" | "upload">("git");
  const fileInputRef = React.useRef<HTMLInputElement>(null);
  const t = useT();

  const reset = () => {
    setName("");
    setDesc("");
    setRepo("");
    setFile(null);
    setPhase("idle");
    setProgress({ pct: 0, loaded: 0, total: 0 });
    setEtaSec(0);
    setSpeedBps(0);
    setUploadErr("");
    if (fileInputRef.current) fileInputRef.current.value = "";
  };

  const pickFile = (f: File | null) => {
    if (!f) return;
    const ok = /\.(zip|tar\.gz|tgz)$/i.test(f.name);
    if (!ok) {
      toast.error(t("audit.errZip", "仅支持 .zip / .tar.gz / .tgz 压缩包"));
      return;
    }
    if (f.size > MAX_UPLOAD_BYTES) {
      toast.error(t("audit.errTooLarge", "压缩包过大：上限 1 GB，请拆分后分别上传"));
      return;
    }
    setFile(f);
  };

  const submit = async () => {
    if (!name.trim()) {
      toast.error(t("audit.errName", "项目名称不能为空"));
      return;
    }
    // 仅按当前激活页签校验对应来源，另一页签的内容不参与。
    if (mode === "upload" && !file) {
      toast.error(t("audit.errPkg", "请选择代码压缩包（.zip / .tar.gz / .tgz）"));
      return;
    }
    if (mode === "git" && !repo.trim()) {
      toast.error(t("audit.errGit", "请填写 Git 仓库地址"));
      return;
    }
    // 上传模式走四态状态机（uploading → extracting → ready/failed）；
    // Git 模式沿用一次性提交。
    if (mode === "upload") {
      setPhase("uploading");
      setUploadErr("");
      speedRef.current = { t: 0, loaded: 0, ema: 0 };
      let projectId = 0;
      try {
        const r = await api.auditUploadProject(
          { name: name.trim(), description: desc.trim(), file: file! },
          ({ pct, loaded, total }) => {
            setProgress({ pct, loaded, total });
            // 剩余时间：瞬时速度经 0.6/0.4 EMA 平滑，避免抖动；速度为 0 时不显示。
            const now = Date.now();
            const sp = speedRef.current;
            if (sp.t && now > sp.t && loaded > sp.loaded) {
              const inst = ((loaded - sp.loaded) / (now - sp.t)) * 1000;
              sp.ema = sp.ema ? sp.ema * 0.6 + inst * 0.4 : inst;
              setSpeedBps(sp.ema);
              setEtaSec(sp.ema > 0 ? Math.round((total - loaded) / sp.ema) : 0);
            }
            sp.t = now;
            sp.loaded = loaded;
          },
        );
        projectId = r.project_id;
        setPhase("extracting");
        // 服务端解压轮询：1s 间隔，10 分钟超时兜底。
        const deadline = Date.now() + 10 * 60 * 1000;
        for (;;) {
          if (Date.now() > deadline) throw new Error("解压超时，请稍后在项目列表查看状态");
          await new Promise((s) => setTimeout(s, 1000));
          const st = await api.auditUploadState(projectId);
          if (st.state === "ready") break;
          if (st.state === "failed") throw new Error(st.error || "解压失败");
        }
        toast.success(t("audit.createdReady", "项目已就绪，审计扫描已自动开始"));
        onOpenChange(false);
        reset();
        setPhase("idle");
        onCreated();
      } catch (e) {
        setUploadErr((e as Error).message);
        setPhase("failed");
      }
      return;
    }
    setBusy(true);
    try {
      const r = await api.auditCreateProject({
        name: name.trim(),
        description: desc.trim(),
        repo_url: repo.trim(),
        branch: branch.trim() || "main",
      });
      toast.success(t("audit.created", "已创建 {name}", { name: r.project.name }));
      onOpenChange(false);
      reset();
      onCreated();
    } catch (e) {
      toast.error(t("audit.errCreate", "创建失败：{msg}", { msg: (e as Error).message }));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <FolderKanbanIcon className="size-4 text-emerald-600 dark:text-emerald-400" />{" "}
            {t("audit.createTitle", "创建分析项目")}
          </DialogTitle>
          <DialogDescription>
            {t("audit.createDesc", "上传代码压缩包或登记 Git 仓库，保存后自动触发代码审计。")}
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-3">
          <Field>
            <FieldLabel>{t("audit.fieldName", "项目名称 *")}</FieldLabel>
            <Input
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={t("audit.namePlaceholder", "如 mall-admin-service")}
            />
          </Field>
          <Field>
            <FieldLabel>{t("audit.fieldDesc", "简介")}</FieldLabel>
            <Input
              value={desc}
              onChange={(e) => setDesc(e.target.value)}
              placeholder={t("audit.descPlaceholder", "如 Java · Spring Boot 电商后台")}
            />
          </Field>
          <Tabs value={mode} onValueChange={(v) => setMode(v === "upload" ? "upload" : "git")}>
            <TabsList className="grid w-full grid-cols-2">
              <TabsTrigger value="git" className="gap-1.5">
                <GitBranchIcon className="size-3.5" /> {t("audit.tabGit", "Git 仓库")}
              </TabsTrigger>
              <TabsTrigger value="upload" className="gap-1.5">
                <UploadIcon className="size-3.5" /> {t("audit.tabUpload", "压缩包上传")}
              </TabsTrigger>
            </TabsList>
            <TabsContent value="git" className="space-y-3 pt-1">
              <Field>
                <FieldLabel>{t("audit.fieldGit", "Git 地址 *")}</FieldLabel>
                <Input
                  value={repo}
                  onChange={(e) => setRepo(e.target.value)}
                  placeholder="git@github.com:org/repo.git 或 https://..."
                />
              </Field>
              <Field>
                <FieldLabel>{t("audit.fieldBranch", "默认分支")}</FieldLabel>
                <Input value={branch} onChange={(e) => setBranch(e.target.value)} placeholder="main" />
              </Field>
              <p className="text-xs text-muted-foreground">
                {t("audit.gitHint", "保存项目登记，代码由扫描时从 Git 仓库拉取。")}
              </p>
            </TabsContent>
            <TabsContent value="upload" className="space-y-3 pt-1">
              <Field>
                <FieldLabel htmlFor="audit-upload-pkg">{t("audit.fieldPkg", "代码压缩包 *")}</FieldLabel>
                <div className="flex items-center gap-2">
                  <Input
                    id="audit-upload-pkg"
                    ref={fileInputRef}
                    type="file"
                    accept={UPLOAD_ACCEPT}
                    className="hidden"
                    onChange={(e) => pickFile(e.target.files?.[0] ?? null)}
                  />
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-9 flex-1 justify-start font-normal text-muted-foreground"
                    onClick={() => fileInputRef.current?.click()}
                  >
                    <UploadIcon className="size-3.5" />
                    {file ? file.name : t("audit.choosePkg", "选择 .zip / .tar.gz / .tgz 压缩包（≤1GB）")}
                  </Button>
                  {file && <span className="shrink-0 text-xs text-muted-foreground">{fmtFileSize(file.size)}</span>}
                  {file && (
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      className="h-8 px-2 text-muted-foreground"
                      onClick={() => {
                        setFile(null);
                        if (fileInputRef.current) fileInputRef.current.value = "";
                      }}
                    >
                      {t("audit.remove", "移除")}
                    </Button>
                  )}
                </div>
                <p className="text-xs text-muted-foreground">
                  {t(
                    "audit.uploadHint",
                    "上传后安全解压到服务端项目目录并自动触发代码审计；与本页签外的 Git 信息互不影响。",
                  )}
                </p>
              </Field>
            </TabsContent>
          </Tabs>
        </div>
        {/* 上传进度区：uploading 显示进度条/速度/剩余时间，extracting 轮询提示，
            failed 显示服务端原因（保留在弹窗内供重试）。 */}
        {mode === "upload" && phase === "uploading" && (
          <div className="space-y-1.5">
            <Progress value={progress.pct} />
            <div className="flex items-center justify-between text-xs text-muted-foreground">
              <span>
                {progress.pct}% · {fmtFileSize(progress.loaded)} / {fmtFileSize(progress.total)}
                {speedBps > 0 && <> · {fmtFileSize(speedBps)}/s</>}
              </span>
              {etaSec > 0 && <span>{t("audit.etaLeft", "剩余约 {s}", { s: fmtEta(etaSec) })}</span>}
            </div>
          </div>
        )}
        {mode === "upload" && phase === "extracting" && (
          <div className="flex items-center gap-2 text-xs text-muted-foreground">
            <Spinner className="size-3.5" />
            {t("audit.extracting", "服务端解压中，完成后将自动开始代码审计…")}
          </div>
        )}
        {mode === "upload" && phase === "failed" && (
          <p className="text-xs text-red-600 dark:text-red-400">
            {t("audit.uploadFailed", "上传/解压失败：{msg}", { msg: uploadErr })}
          </p>
        )}
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={phase === "uploading" || phase === "extracting"}>
            {t("common.cancel", "取消")}
          </Button>
          <Button onClick={submit} disabled={phase === "uploading" || phase === "extracting"}>
            {(busy || phase === "uploading" || phase === "extracting") && <Spinner className="size-3.5" />}
            {phase === "uploading"
              ? t("audit.uploadingPct", "上传中 {pct}%", { pct: progress.pct })
              : phase === "extracting"
                ? t("audit.extractingBtn", "解压中…")
                : phase === "failed"
                  ? t("audit.retry", "重试")
                  : busy
                    ? t("audit.creating", "创建中…")
                    : t("audit.btnCreate", "创建")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
