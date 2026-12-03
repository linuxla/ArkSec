"use client";

import * as React from "react";

import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";
import { useT } from "@/lib/i18n";

export function ChangePasswordDialog({
  open,
  onOpenChange,
}: {
  readonly open: boolean;
  readonly onOpenChange: (open: boolean) => void;
}) {
  const [oldPassword, setOldPassword] = React.useState("");
  const [newPassword, setNewPassword] = React.useState("");
  const [confirmPassword, setConfirmPassword] = React.useState("");
  const [saving, setSaving] = React.useState(false);
  const t = useT();

  // reset fields whenever the dialog closes
  React.useEffect(() => {
    if (!open) {
      setOldPassword("");
      setNewPassword("");
      setConfirmPassword("");
    }
  }, [open]);

  function submit(e: React.FormEvent) {
    e.preventDefault();
    if (!oldPassword || !newPassword) {
      toast.error(t("pw.errFill", "请填写当前密码和新密码"));
      return;
    }
    if (newPassword !== confirmPassword) {
      toast.error(t("pw.errMismatch", "两次输入的新密码不一致"));
      return;
    }
    setSaving(true);
    api
      .changePassword(oldPassword, newPassword)
      .then((resp) => {
        // 后端在修改密码后轮换 jwt.key，旧 token 全部失效；若响应携带新 token 则
        // 立即替换本地凭据，否则当前会话会被登出。
        if (resp.token) auth.setToken(resp.token);
        toast.success(resp.token ? t("pw.okAll", "密码已修改，旧会话已全部失效") : t("pw.ok", "密码已修改"));
        onOpenChange(false);
      })
      .catch((err) => toast.error(t("pw.failed", "修改失败：{msg}", { msg: (err as Error).message })))
      .finally(() => setSaving(false));
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        <form onSubmit={submit}>
          <DialogHeader>
            <DialogTitle>{t("pw.title", "修改密码")}</DialogTitle>
            <DialogDescription>
              {t(
                "pw.desc",
                "用户名固定为 ARTEX。需先输入当前密码验证；修改后所有旧登录会话立即失效（当前浏览器自动续签）。",
              )}
            </DialogDescription>
          </DialogHeader>
          <div className="flex flex-col gap-3 py-4">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="cp-old">{t("pw.current", "当前密码")}</Label>
              <Input
                id="cp-old"
                type="password"
                autoComplete="current-password"
                value={oldPassword}
                disabled={saving}
                onChange={(e) => setOldPassword(e.target.value)}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="cp-new">{t("pw.new", "新密码")}</Label>
              <Input
                id="cp-new"
                type="password"
                autoComplete="new-password"
                value={newPassword}
                disabled={saving}
                onChange={(e) => setNewPassword(e.target.value)}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="cp-confirm">{t("pw.confirm", "确认新密码")}</Label>
              <Input
                id="cp-confirm"
                type="password"
                autoComplete="new-password"
                value={confirmPassword}
                disabled={saving}
                onChange={(e) => setConfirmPassword(e.target.value)}
              />
            </div>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)} disabled={saving}>
              {t("common.cancel", "取消")}
            </Button>
            <Button type="submit" disabled={saving}>
              {saving ? t("pw.submitting", "修改中…") : t("pw.submit", "确认修改")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
