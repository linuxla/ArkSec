"use client";

// 复现步骤证据截图：点击选择 / Ctrl+V 粘贴上传，缩略图按 position 排序展示，
// 支持删除与左右调序。无图时显示引导占位（导出报告自动省略该步截图）。

import * as React from "react";

import { ImagePlusIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";
import type { FindingImage } from "@/lib/types";

const MAX_SIZE = 10 * 1024 * 1024;
const ACCEPT = ".png,.jpg,.jpeg,.gif,.webp,.bmp";

export function FindingStepImages({
  findingId,
  step,
  readOnly,
  onChanged,
}: {
  findingId: string;
  step: number;
  readOnly?: boolean;
  onChanged?: () => void;
}) {
  const [images, setImages] = React.useState<FindingImage[]>([]);
  const [busy, setBusy] = React.useState(false);
  const inputRef = React.useRef<HTMLInputElement>(null);

  const load = React.useCallback(() => {
    let active = true;
    api
      .findingImages(findingId)
      .then((r) => {
        // 防御：旧版服务端对无截图漏洞返回 {"images":null}，null.filter 会整页崩溃。
        if (active) setImages(r.images ?? []);
      })
      .catch(() => undefined);
    return () => {
      active = false;
    };
  }, [findingId]);

  React.useEffect(() => {
    const cleanup = load();
    return cleanup;
  }, [load]);

  const mine = images.filter((img) => img.step === step);

  const upload = React.useCallback(
    async (files: File[]) => {
      if (files.length === 0) return;
      setBusy(true);
      try {
        for (const f of files) {
          const ok = /\.(png|jpe?g|gif|webp|bmp)$/i.test(f.name) || f.type.startsWith("image/");
          if (!ok) {
            toast.error(`仅支持图片文件：${f.name}`);
            continue;
          }
          if (f.size > MAX_SIZE) {
            toast.error(`截图过大（单张上限 10 MiB）：${f.name}`);
            continue;
          }
          const r = await api.uploadFindingImage(findingId, f, step);
          setImages((cur) => [...cur, r.image]);
        }
        toast.success("截图已上传");
        onChanged?.();
      } catch (e) {
        toast.error(`上传失败：${(e as Error).message}`);
      } finally {
        setBusy(false);
      }
    },
    [findingId, onChanged, step],
  );

  // Ctrl+V 粘贴截图：监听粘贴事件，剪贴板里的图片直接上传到当前步骤。
  React.useEffect(() => {
    const onPaste = (e: ClipboardEvent) => {
      if (readOnly || busy) return;
      const target = e.target as HTMLElement | null;
      if (target && (target.tagName === "INPUT" || target.tagName === "TEXTAREA")) return;
      const files: File[] = [];
      for (const item of Array.from(e.clipboardData?.items ?? [])) {
        if (item.kind === "file" && item.type.startsWith("image/")) {
          const f = item.getAsFile();
          if (f) {
            files.push(f.name ? f : new File([f], `paste-${Date.now()}.png`, { type: f.type }));
          }
        }
      }
      if (files.length > 0) {
        e.preventDefault();
        void upload(files);
      }
    };
    document.addEventListener("paste", onPaste);
    return () => document.removeEventListener("paste", onPaste);
  }, [busy, readOnly, upload]);

  const remove = async (img: FindingImage) => {
    try {
      await api.deleteFindingImage(findingId, img.id);
      setImages((cur) => cur.filter((x) => x.id !== img.id));
      onChanged?.();
    } catch (e) {
      toast.error(`删除失败：${(e as Error).message}`);
    }
  };

  const move = async (index: number, delta: number) => {
    const ids = mine.map((img) => img.id);
    if (index + delta < 0 || index + delta >= ids.length) return;
    [ids[index], ids[index + delta]] = [ids[index + delta], ids[index]];
    // 乐观更新 + 逐个落库 position。
    const reordered = [...mine];
    [reordered[index], reordered[index + delta]] = [reordered[index + delta], reordered[index]];
    setImages((cur) => [...cur.filter((x) => x.step !== step), ...reordered]);
    try {
      await Promise.all(reordered.map((img, i) => api.moveImagePosition(findingId, img.id, i + 1)));
      onChanged?.();
    } catch (e) {
      toast.error(`排序失败：${(e as Error).message}`);
      load();
    }
  };

  return (
    <div className="flex flex-wrap items-start gap-2">
      {mine.map((img, i) => (
        <div key={img.id} className="group relative">
          <a href={img.url ?? "#"} target="_blank" rel="noreferrer" className="block">
            {/* 证明材料：用户上传的漏洞复现截图（动态 blob，无需 next/image） */}
            {/* biome-ignore lint/performance/noImgElement: 漏洞证据缩略图为用户上传的任意图片，走认证接口动态加载 */}
            <img
              src={img.url}
              alt={img.caption || `步骤 ${step} 截图 ${i + 1}`}
              className="h-24 max-w-[240px] rounded-md border object-cover"
            />
          </a>
          {!readOnly && (
            <div className="absolute inset-x-0 bottom-0 hidden justify-center gap-1 rounded-b-md bg-black/60 p-1 group-hover:flex">
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="h-5 px-1 text-[10px] text-white hover:text-white"
                aria-label="左移截图"
                disabled={i === 0}
                onClick={() => void move(i, -1)}
              >
                ←
              </Button>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="h-5 px-1 text-[10px] text-white hover:text-white"
                aria-label="删除截图"
                onClick={() => void remove(img)}
              >
                <Trash2Icon className="size-3" />
              </Button>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="h-5 px-1 text-[10px] text-white hover:text-white"
                aria-label="右移截图"
                disabled={i === mine.length - 1}
                onClick={() => void move(i, 1)}
              >
                →
              </Button>
            </div>
          )}
        </div>
      ))}
      {!readOnly && (
        <>
          <input
            ref={inputRef}
            type="file"
            accept={ACCEPT}
            multiple
            className="hidden"
            onChange={(e) => {
              void upload(Array.from(e.target.files ?? []));
              e.target.value = "";
            }}
          />
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="h-24 w-36 flex-col gap-1 border-dashed text-muted-foreground text-xs"
            disabled={busy}
            onClick={() => inputRef.current?.click()}
          >
            <ImagePlusIcon className="size-4" />
            {busy ? "上传中…" : "插入截图"}
          </Button>
        </>
      )}
      {mine.length === 0 && !readOnly && (
        <p className="self-center text-muted-foreground text-xs">支持 Ctrl+V 粘贴，可添加多张并保持顺序</p>
      )}
      {mine.length === 0 && readOnly && <p className="self-center text-muted-foreground text-xs">（无截图）</p>}
    </div>
  );
}
