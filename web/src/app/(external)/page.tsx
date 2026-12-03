"use client";

import { useEffect } from "react";

export default function Home() {
  useEffect(() => {
    // 根路径统一进入新版 UI；未登录时 (main)/layout 的守卫会自动跳 /login。
    window.location.replace("/dashboard");
  }, []);
  return null;
}
