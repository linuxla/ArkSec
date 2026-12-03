package server

// 源码构建 builder 分派层：统一「生成 Dockerfile」的入口。
//
// 评估文档（docs/任意源码构建回退体系评估.md）对应的实施：
//
//	P0 固化标记：所有引擎生成的 Dockerfile 头部带统一标记
//	    # ARTEX-AUTO-GENERATED generator=<builtin|nixpacks|llm> v=<N>
//	  检测逻辑据此区分「用户手写」（原样使用，永不覆盖）与「引擎生成」：
//	    - builtin / nixpacks：幂等产物，下次构建刷新为最新模板；
//	    - llm（自愈产物）：项目相关的修正结果，视为固化，下次直接复用。
//	  兼容旧版 aspnetTemplateMarker（同前缀），旧文件也会被正确刷新。
//
//	P1 分派层：优先尝试外部 builder（Nixpacks），缺位或失败自动降级到
//	  内置指纹模板——零依赖时行为与旧版完全一致（单二进制底线不破坏）。
//
//	P2 产物后处理：生成物统一注入公共 ENV / EXPOSE 约定；基础镜像 digest
//	  尽力固定（docker manifest inspect 可用时），与《镜像内依赖自举与
//	  管理方案》§1.3 的供应链要求对齐。运行期非 root 化等完整 runtime 层
//	  依赖 entrypoint.sh 基建（文档 §2），此处不做 USER 注入以免破坏运行。

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// srcAutoMarkerPrefix 固化标记前缀：任何以此开头的注释行都视为本系统生成物
// （覆盖旧版 "# ARTEX-AUTO-GENERATED-ASPNET"）。
const srcAutoMarkerPrefix = "# ARTEX-AUTO-GENERATED"

// srcGenVersion 生成器版本：版本提升会让 refresh 类生成物在下次构建时刷新。
const srcGenVersion = 2

// srcDockerfilePolicy 对已存在的 Dockerfile 给出处置策略：
//
//	user    用户手写，原样使用，永不覆盖；
//	refresh 引擎幂等生成物（builtin/nixpacks），刷新为最新模板；
//	keep    自愈固化产物（llm），项目相关修正结果，直接复用。
func srcDockerfilePolicy(data string) string {
	for _, line := range strings.SplitN(data, "\n", 8) {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, srcAutoMarkerPrefix) {
			continue
		}
		if strings.Contains(line, "generator=llm") {
			return "keep"
		}
		return "refresh"
	}
	// 旧版启发式：无标记但含旧模板特征的文件（兼容无标记的历史生成物）。
	if strings.Contains(data, "find /app -mindepth 1 -maxdepth 1 -type d") {
		return "refresh"
	}
	return "user"
}

// srcAutoMarkerLine 生成固化标记行。
func srcAutoMarkerLine(generator string) string {
	return fmt.Sprintf("%s generator=%s v=%d", srcAutoMarkerPrefix, generator, srcGenVersion)
}

// ---------- P1 分派层 ----------

// srcExternalBuilderEnabled 外部 builder 开关（ARTEX_EXTERNAL_BUILDER，默认开）。
func srcExternalBuilderEnabled() bool {
	return os.Getenv("ARTEX_EXTERNAL_BUILDER") != "0"
}

// srcGenerateDockerfile 统一生成入口（分派层）：
//  1. Nixpacks 可用 → 生成计划 Dockerfile（覆盖面远超内置 5 类模板）；
//  2. 任何失败 → 降级内置指纹模板（零依赖底线，行为与旧版一致）。
//
// 产物一律经过 srcPostProcessDockerfile 后处理（P0 标记 + P2 公共约定）。
func srcGenerateDockerfile(root string, job *srcBuildJob) (string, error) {
	if srcExternalBuilderEnabled() && srcHasNixpacks() {
		df, err := srcNixpacksGenerate(root, job)
		if err == nil && strings.TrimSpace(df) != "" {
			job.logf("使用外部 builder nixpacks 生成 Dockerfile")
			return srcPostProcessDockerfile(df, "nixpacks"), nil
		}
		job.logf("nixpacks 生成失败（%v），降级内置模板", err)
	} else if srcExternalBuilderEnabled() {
		job.logf("外部 builder nixpacks 不在 PATH，使用内置指纹模板")
	}
	df, err := srcGenDockerfile(root, job)
	if err != nil {
		return "", err
	}
	return srcPostProcessDockerfile(df, "builtin"), nil
}

// srcHasNixpacks 探测 nixpacks CLI 是否可用。
func srcHasNixpacks() bool {
	_, err := exec.LookPath("nixpacks")
	return err == nil
}

// srcNixpacksGenerate 调用 nixpacks generate 产出计划 Dockerfile。
// 输出目录放在系统临时目录（绝不写入构建上下文/持久源码树，防止 COPY . .
// 把生成计划一起打进镜像）。
func srcNixpacksGenerate(root string, job *srcBuildJob) (string, error) {
	out, err := os.MkdirTemp("", "artex-npk-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(out)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	job.logf("nixpacks generate（%s）…", root)
	cmd := exec.CommandContext(ctx, "nixpacks", "generate", root, "--out", out)
	if outBytes, err := cmd.CombinedOutput(); err != nil {
		tail := string(outBytes)
		if len(tail) > 400 {
			tail = tail[len(tail)-400:]
		}
		if ctx.Err() == context.DeadlineExceeded {
			return "", fmt.Errorf("nixpacks generate 超时（5m）：%s", tail)
		}
		return "", fmt.Errorf("nixpacks generate 失败：%s", tail)
	}
	b, err := os.ReadFile(filepath.Join(out, "Dockerfile"))
	if err != nil {
		return "", fmt.Errorf("nixpacks 未产出 Dockerfile：%v", err)
	}
	return string(b), nil
}

// ---------- P2 产物后处理 ----------

// srcPostProcessDockerfile 对引擎生成物做统一后处理：
//   - 头部写固化标记（P0）；
//   - 补公共 ENV（LANG/LC_ALL/PYTHONUNBUFFERED）与 EXPOSE 8080（缺省时）；
//   - 基础镜像 digest 尽力固定（P2，可选，ARTEX_PIN_DIGEST=0 关闭）。
func srcPostProcessDockerfile(df, generator string) string {
	// 剥离旧标记，避免叠加。
	var lines []string
	for _, line := range strings.Split(strings.TrimRight(df, "\n"), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), srcAutoMarkerPrefix) {
			continue
		}
		lines = append(lines, line)
	}
	body := strings.Join(lines, "\n")

	if os.Getenv("ARTEX_PIN_DIGEST") != "0" {
		body = srcPinBaseImage(body)
	}
	if !srcHasDirective(body, "EXPOSE") {
		body += "\nEXPOSE 8080"
	}
	if !strings.Contains(body, "LC_ALL=") {
		body += "\nENV LANG=C.UTF-8 LC_ALL=C.UTF-8 PYTHONUNBUFFERED=1"
	}
	return srcAutoMarkerLine(generator) + "\n" + body + "\n"
}

// srcHasDirective 判断 Dockerfile 是否已含指定指令（忽略注释行）。
func srcHasDirective(df, directive string) bool {
	for _, line := range strings.Split(df, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "#") {
			continue
		}
		if strings.HasPrefix(strings.ToUpper(t), directive+" ") ||
			strings.EqualFold(strings.ToUpper(t), directive) {
			return true
		}
	}
	return false
}

// srcPinBaseImage 尽力把 `FROM <image>` 固定为 `FROM <image>@sha256:<digest>`，
// 并追加 LABEL artex.base.digest（对齐自举方案 §1.3）。
// docker manifest inspect 不可用/失败时原样返回——供应链固定是尽力而为，
// 不能反过来阻断构建。
func srcPinBaseImage(df string) string {
	out := df
	var labels []string
	for _, line := range strings.Split(df, "\n") {
		t := strings.TrimSpace(line)
		if !strings.HasPrefix(strings.ToUpper(t), "FROM ") {
			continue
		}
		fields := strings.Fields(t)
		if len(fields) < 2 {
			continue
		}
		image := fields[1]
		if image == "" || strings.Contains(image, "@") || image == "scratch" ||
			strings.HasPrefix(image, "$") {
			continue
		}
		digest := srcImageDigest(image)
		if digest == "" {
			continue
		}
		pinned := image + "@" + digest
		out = strings.Replace(out, t, strings.Replace(t, image, pinned, 1), 1)
		labels = append(labels, fmt.Sprintf("LABEL artex.base.digest=%s image=%s", digest, image))
	}
	if len(labels) > 0 {
		out += "\n" + strings.Join(labels, "\n")
	}
	return out
}

// srcImageDigest 通过 docker manifest inspect 解析镜像 digest（15s 超时，
// 失败返回空串）。宿主无 docker 或离线时静默降级。
func srcImageDigest(image string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", "manifest", "inspect", image)
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	var m struct {
		Manifests []struct {
			Digest string `json:"digest"`
		} `json:"manifests"`
		Config struct {
			Digest string `json:"digest"`
		} `json:"config"`
	}
	if json.Unmarshal(out, &m) != nil {
		return ""
	}
	if len(m.Manifests) > 0 && m.Manifests[0].Digest != "" {
		return m.Manifests[0].Digest
	}
	return m.Config.Digest
}
