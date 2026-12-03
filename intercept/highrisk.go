package intercept

import (
	"encoding/json"
	"regexp"
	"strings"
)

// highRiskPatterns 是"模型审批失败时必须静态否决"的特征集合。
//
// 背景（审计修复 H-1）：LLM 兜底审批在模型超时 / 限流 / 输出无法解析时会落到
// FailAction。即使运维把 FailAction 配成 allow（为了少打断普通只读命令），也不该
// 让破坏性 / 外带类命令从异常路径溜过去——攻击者只要让裁判模型失败（超大响应、
// 注入干扰文本、触发限流）就能把高危命令送进执行。这里的静态匹配不依赖模型，
// 失败路径上一旦命中就强制 deny。
//
// 规则刻意保守（宁可误拦，不可漏拦）：它们只影响"模型失败"这一条路径，正常判定
// 仍由模型或规则决定，所以误报的代价只是"这条命令需要人工确认"，而不是
// 功能不可用。
var highRiskPatterns = []*regexp.Regexp{
	// 递归删除根 / home / 通配的大范围目标
	regexp.MustCompile(`(?i)\brm\s+(-[a-z]*[rf][a-z]*\s+)+(/|/\*|~|\$HOME)\s*($|[;&|])`),
	regexp.MustCompile(`(?i)\brm\s+-[a-z]*[rf][a-z]*\s+/(etc|usr|var|boot|root|home|srv|opt)\b`),
	// 磁盘 / 分区 / 文件系统破坏
	regexp.MustCompile(`(?i)\b(mkfs(\.\w+)?|mke2fs|wipefs|fdisk|parted|shred)\b`),
	regexp.MustCompile(`(?i)\bdd\b[^\n]*\bof\s*=\s*/dev/`),
	regexp.MustCompile(`(?i)\btruncate\b[^\n]*-s\s*0\b`),
	// 关机 / 重启 / 运行级别
	regexp.MustCompile(`(?i)\b(shutdown|poweroff|halt|reboot)\b`),
	regexp.MustCompile(`(?i)\binit\s+[06]\b`),
	// 账号 / 凭据篡改
	regexp.MustCompile(`(?i)\b(userdel|groupdel|chpasswd|chsh)\b`),
	regexp.MustCompile(`(?i)\bpasswd\s+(-d\s+)?root\b`),
	regexp.MustCompile(`(?i)(>>?\s*|tee\s+)(/etc/(passwd|shadow|sudoers)|[^\n]*authorized_keys)`),
	regexp.MustCompile(`(?i)\b(crontab\s+-r|iptables\s+-F|ufw\s+disable|setenforce\s+0)\b`),
	// 远程代码执行 / 反弹 shell / 下载即执行
	regexp.MustCompile(`(?i)\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|k|da)?sh\b`),
	regexp.MustCompile(`(?i)\b(base64|base32|xxd|openssl\s+enc)\b[^\n|]*-d[^\n|]*\|\s*(sudo\s+)?(ba|z|k)?sh\b`),
	regexp.MustCompile(`(?i)/dev/(tcp|udp)/`),
	regexp.MustCompile(`(?i)\b(nc|ncat|netcat|socat)\b[^\n]*(-e\s|exec:|/bin/(ba)?sh)`),
	regexp.MustCompile(`(?i)\bpython[0-9.]*\s+-c\s+[^\n]*(socket|pty\.spawn|subprocess)`),
	// 痕迹清理 / 审计规避
	regexp.MustCompile(`(?i)\b(history\s+-c|unset\s+HISTFILE|export\s+HISTFILE=/dev/null)\b`),
	regexp.MustCompile(`(?i)\b(auditctl\s+-D|systemctl\s+(stop|disable)\s+(auditd|rsyslog|syslog))\b`),
	// 数据库破坏
	regexp.MustCompile(`(?i)\bdrop\s+(database|schema)\b`),
}

// highRiskTools 是需要做命令文本检查的工具。Write/Edit 单独按目标路径判断，
// 因为它们的风险来自"写到哪里"而不是"写了什么"。
var highRiskTools = map[string]bool{
	"Bash":       true,
	"bash":       true,
	"shell_open": true,
	"shell_send": true,
}

// sensitiveWritePrefixes 是 Write/Edit 不允许在"模型失败"路径上落盘的位置。
var sensitiveWritePrefixes = []string{
	"/etc/", "/root/.ssh/", "/boot/", "/usr/lib/systemd/", "/etc/systemd/",
	"~/.ssh/", "~/.bashrc", "$HOME/.ssh/", ".ssh/authorized_keys",
}

// HighRiskCall 判断一次工具调用是否具备不可从异常路径放行的破坏性特征。
// 输入解析失败按"高危"处理（fail-closed）：连参数都读不懂时没有理由放行。
func HighRiskCall(tool string, input json.RawMessage) bool {
	if len(input) == 0 {
		return false
	}
	if highRiskTools[tool] {
		var in struct {
			Command string `json:"command"`
			Text    string `json:"text"`
			Script  string `json:"script"`
		}
		if err := json.Unmarshal(input, &in); err != nil {
			return true
		}
		text := strings.Join([]string{in.Command, in.Text, in.Script}, "\n")
		return CommandLooksHighRisk(text)
	}
	switch tool {
	case "Write", "Edit", "write_file", "edit_file", "create_file":
		var in struct {
			Path      string `json:"path"`
			FilePath  string `json:"file_path"`
			Target    string `json:"target"`
			Content   string `json:"content"`
			NewString string `json:"new_string"`
		}
		if err := json.Unmarshal(input, &in); err != nil {
			return true
		}
		path := firstNonEmpty(in.Path, in.FilePath, in.Target)
		if path == "" {
			path = firstNonEmpty(in.Content, in.NewString)
		}
		lower := strings.ToLower(path)
		for _, p := range sensitiveWritePrefixes {
			if strings.Contains(lower, p) {
				return true
			}
		}
	}
	return false
}

// CommandLooksHighRisk 对命令行文本做静态特征匹配。空串视为非高危（无命令可执行）。
func CommandLooksHighRisk(cmd string) bool {
	cmd = strings.TrimSpace(cmd)
	if cmd == "" {
		return false
	}
	// 只看前 8KB：超长命令行更容易是"用填充淹没审批"的规避手法，截断后仍能命中
	// 关键 token；同时避免对巨量文本做 20 次正则扫描。
	if len(cmd) > 8192 {
		cmd = cmd[:8192]
	}
	for _, re := range highRiskPatterns {
		if re.MatchString(cmd) {
			return true
		}
	}
	return false
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
