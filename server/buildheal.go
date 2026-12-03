package server

// P3 构建日志回灌 LLM 自愈回路（docs/任意源码构建回退体系评估.md 路线三）。
//
// 复用 runAutoVerify 的「生成→执行→读日志→反馈→修正」同构模式：docker build
// 失败后，把环形日志尾部 + 当前 Dockerfile 喂给 LLM，产出修正版完整
// Dockerfile，重写后重试构建，≤3 轮封顶。失败仍走原失败出口（build_state=
// failed），不因自愈改变任何终态语义。
//
// 约束：
//   - 开关 ARTEX_BUILD_HEAL（默认开，"0" 关闭）；轮次 ARTEX_BUILD_HEAL_ROUNDS
//     （默认 3，上限 5）；LLM 未激活时直接跳过，构建行为与旧版一致；
//   - 修正产物带 generator=llm 固化标记，成功后下次构建直接复用（P0 语义）；
//   - 会话录制：build-<jobid>-h<round>（llm-records 页可查；不进 audit- 前缀
//     的 AI 会话页签，因其不属于审计扫描域）。

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/transcript"
)

const (
	healMaxTokens    = 2048 // 单轮输出预算（完整 Dockerfile + JSON 开销）
	healLogTailLines = 100  // 回灌给 LLM 的构建日志尾部行数
	healMaxDfSize    = 64 << 10
)

// buildHealEnabled 自愈开关（需 LLM 激活才实际生效）。
func buildHealEnabled() bool {
	return os.Getenv("ARTEX_BUILD_HEAL") != "0"
}

// buildHealRounds 自愈轮次上限。
func buildHealRounds() int {
	if n, err := strconv.Atoi(strings.TrimSpace(os.Getenv("ARTEX_BUILD_HEAL_ROUNDS"))); err == nil {
		if n > 5 {
			return 5
		}
		if n > 0 {
			return n
		}
	}
	return 3
}

// srcBuildWithHeal 带自愈的构建：先常规构建；失败且开关开启时进入
// 「读日志→LLM 修正→重写→重试」循环。
func (s *Server) srcBuildWithHeal(image, ctxRoot string, job *srcBuildJob) error {
	err := srcDockerBuild(image, ctxRoot, job)
	if err == nil || !buildHealEnabled() {
		return err
	}
	s.cfgMu.Lock()
	prov, on := s.llmProv, s.llmOn
	s.cfgMu.Unlock()
	if !on || prov == nil {
		return err
	}
	dockerfile := filepath.Join(ctxRoot, "Dockerfile")
	rounds := buildHealRounds()
	for round := 1; round <= rounds; round++ {
		job.logf("构建自愈第 %d/%d 轮：构建日志回灌 LLM 修正 Dockerfile", round, rounds)
		fixed, herr := s.buildHealFix(job.id, round, dockerfile, err.Error())
		if herr != nil {
			job.logf("自愈第 %d 轮修正失败：%v，终止自愈", round, herr)
			return err
		}
		if err := os.WriteFile(dockerfile, []byte(fixed), 0o644); err != nil {
			job.logf("自愈修正 Dockerfile 写入失败：%v", err)
			return err
		}
		job.logf("已写入 LLM 修正 Dockerfile，重试构建…")
		if err2 := srcDockerBuild(image, ctxRoot, job); err2 == nil {
			job.logf("构建自愈成功（第 %d 轮），产物已固化为 generator=llm", round)
			log.Printf("[build-heal] job=%s 第 %d 轮自愈成功", job.id, round)
			return nil
		} else {
			err = err2
		}
	}
	return err
}

// buildHealFix 单轮修正：拼 prompt → LLM → 解析 Dockerfile → 后处理。
func (s *Server) buildHealFix(jobID string, round int, dockerfile, buildErr string) (string, error) {
	cur, err := os.ReadFile(dockerfile)
	if err != nil {
		return "", fmt.Errorf("读取当前 Dockerfile 失败：%v", err)
	}
	if len(cur) > healMaxDfSize {
		cur = cur[:healMaxDfSize]
	}
	logs := jobLogTail(jobID, healLogTailLines)
	if len(logs) > healMaxDfSize {
		logs = logs[len(logs)-healMaxDfSize:]
	}

	s.cfgMu.Lock()
	prov, on := s.llmProv, s.llmOn
	s.cfgMu.Unlock()
	if !on || prov == nil {
		return "", fmt.Errorf("LLM 未激活")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	ctx = transcript.WithSessionID(ctx, fmt.Sprintf("build-%s-h%d", jobID, round))
	ctx = llmrec.WithWorker(ctx, "build-heal")

	system := "你是 Dockerfile 修复专家。用户给出一次失败的 docker build 的 Dockerfile 与错误日志。" +
		"分析根因（依赖源不可达、包名错误、入口文件不存在、编译错误等），输出修正后的完整 Dockerfile。" +
		"只输出一个 JSON 对象：{\"dockerfile\": \"...完整修正后的 Dockerfile...\", \"explanation\": \"一句话根因\"}。" +
		"硬性要求：保留原 EXPOSE 与启动命令语义；容器内监听地址必须为 0.0.0.0 或 127.0.0.1；" +
		"不得引用构建上下文之外的文件；不得使用网络代理或挂载。" +
		"错误日志里如出现镜像源超时，优先换国内镜像源（pip -i https://pypi.tuna.tsinghua.edu.cn/simple，" +
		"npm --registry=https://registry.npmmirror.com，apt 用 mirrors.tuna.tsinghua.edu.cn）。"
	user := fmt.Sprintf("# 当前 Dockerfile\n```dockerfile\n%s```\n\n# 构建错误日志（尾部）\n```\n%s```\n\n请输出修正后的完整 Dockerfile（JSON）。", cur, logs)

	out, cerr := streamCollectTextBudget(ctx, prov, system, user, healMaxTokens)
	if cerr != nil {
		return "", fmt.Errorf("LLM 调用失败：%v", cerr)
	}
	df, perr := buildHealParseDockerfile(out)
	if perr != nil {
		return "", perr
	}
	if !strings.Contains(strings.ToUpper(df), "FROM ") {
		return "", fmt.Errorf("修正产物缺少 FROM 指令")
	}
	if len(df) > healMaxDfSize {
		return "", fmt.Errorf("修正产物过大（%d 字节）", len(df))
	}
	// 后处理统一走 P2（固化标记 generator=llm / ENV / EXPOSE / digest 尽力固定）。
	return srcPostProcessDockerfile(df, "llm"), nil
}

// buildHealParseDockerfile 从 LLM 输出中解析修正 Dockerfile：
// 兼容纯 JSON、```json 围栏、以及裸文本三种形态。
func buildHealParseDockerfile(out string) (string, error) {
	out = strings.TrimSpace(out)
	// 1) 尝试整体按 JSON 解析。
	if df, ok := buildHealTryJSON(out); ok {
		return df, nil
	}
	// 2) 剥掉代码围栏后重试。
	if i := strings.Index(out, "```"); i >= 0 {
		rest := out[i+3:]
		rest = strings.TrimPrefix(rest, "json")
		rest = strings.TrimPrefix(rest, "jsonc")
		if j := strings.LastIndex(rest, "```"); j >= 0 {
			inner := strings.TrimSpace(rest[:j])
			if df, ok := buildHealTryJSON(inner); ok {
				return df, nil
			}
			// 围栏里直接是 Dockerfile 文本。
			if strings.Contains(strings.ToUpper(inner), "FROM ") {
				return inner, nil
			}
		}
	}
	// 3) 裸文本兜底：找第一个 JSON 对象。
	if i := strings.Index(out, "{"); i >= 0 {
		if j := strings.LastIndex(out, "}"); j > i {
			if df, ok := buildHealTryJSON(out[i : j+1]); ok {
				return df, nil
			}
		}
	}
	return "", fmt.Errorf("无法从 LLM 输出解析 Dockerfile")
}

// buildHealTryJSON 尝试按 {"dockerfile": ...} 解析。
func buildHealTryJSON(s string) (string, bool) {
	var m struct {
		Dockerfile  string `json:"dockerfile"`
		DockerFile2 string `json:"docker_file"`
	}
	if json.Unmarshal([]byte(s), &m) != nil {
		return "", false
	}
	df := m.Dockerfile
	if df == "" {
		df = m.DockerFile2
	}
	if df == "" {
		return "", false
	}
	return strings.TrimSpace(df), true
}

// jobLogTail 读取构建 job 环形日志尾部（buildheal 专用，避免触碰 job.mu 死锁——
// 调用点都在 job 独占 goroutine 内，快照读取安全）。
func jobLogTail(jobID string, lines int) string {
	srcJobsMu.Lock()
	j := srcJobs[jobID]
	srcJobsMu.Unlock()
	if j == nil {
		return ""
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	n := len(j.logs)
	if lines < n {
		n = lines
	}
	return strings.Join(j.logs[len(j.logs)-n:], "\n") + "\n"
}
