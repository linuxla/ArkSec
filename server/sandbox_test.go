package server

// 沙箱节点回归测试：脚本静态审查、docker 参数构造、机器判定解析、模式解析。

import (
	"strings"
	"testing"
)

func TestSBAuditScript(t *testing.T) {
	clean := "import requests\nresp = requests.get('http://10.0.0.5/x')\nprint('EXPLOIT_CONFIRMED: reflected')\n"
	if v := sbAuditScript(clean); len(v) != 0 {
		t.Fatalf("正常脚本不应有违规: %v", v)
	}
	for _, tc := range []struct {
		name   string
		script string
		want   string
	}{
		{"空脚本", "", "脚本为空"},
		{"rm-rf", "import os\nos.system('rm -rf /tmp/x')", "rm -rf"},
		{"fork-bomb", ":(){ :|:& };:", ":(){"},
		{"os.fork", "import os\nos.fork()", "os.fork"},
		{"sudo", "import subprocess\nsubprocess.run('sudo id')", "sudo"},
		{"mkfs", "mkfs.ext4 /dev/sda", "mkfs"},
		{"proc-sys", "open('/proc/sys/kernel/x','w')", "/proc/sys"},
	} {
		v := sbAuditScript(tc.script)
		if len(v) == 0 || !strings.Contains(strings.Join(v, ";"), tc.want) {
			t.Fatalf("%s 应被拒绝且命中 %q: %v", tc.name, tc.want, v)
		}
	}
	// 超长脚本
	if v := sbAuditScript(strings.Repeat("#", sbScriptMax+1)); len(v) == 0 {
		t.Fatal("超长脚本应被拒绝")
	}
	// 控制字符
	if v := sbAuditScript("print(1)\x00"); len(v) == 0 {
		t.Fatal("含控制字符脚本应被拒绝")
	}
}

func TestSBDockerArgs(t *testing.T) {
	args := sbDockerArgs("artex-sb-1", "/tmp/x", "none", "")
	joined := strings.Join(args, " ")
	for _, must := range []string{
		"--memory=512m", "--cpus=1", "--pids-limit=64", "--read-only",
		"--cap-drop=ALL", "no-new-privileges", "--user 65534",
		"--network none", "/tmp/x:/task:ro", sbImage, "/task/poc.py",
	} {
		if !strings.Contains(joined, must) {
			t.Fatalf("缺少安全参数 %q: %s", must, joined)
		}
	}
	if strings.Contains(joined, "--env") {
		t.Fatal("none 模式不应注入目标环境变量")
	}
	// 脚本内容绝不进 argv（只走挂载文件）
	if strings.Contains(joined, "print") || strings.Contains(joined, "import") {
		t.Fatal("脚本内容不允许出现在 argv")
	}
	args2 := sbDockerArgs("artex-sb-2", "/tmp/y", "intranet", "http://10.0.0.5:8080")
	joined2 := strings.Join(args2, " ")
	if !strings.Contains(joined2, "--network intranet") || !strings.Contains(joined2, sbTargetEnvName+"=http://10.0.0.5:8080") {
		t.Fatalf("intranet 模式应带专用网络与目标环境变量: %s", joined2)
	}
}

func TestSBVerdictFromOutput(t *testing.T) {
	if c, v, e := sbVerdictFromOutput("probe sent\nEXPLOIT_CONFIRMED: row dumped admin@x\n", "", 0); !c || v == "" || e != "row dumped admin@x" {
		t.Fatalf("确认标记应判定成功: %v %v %v", c, v, e)
	}
	if c, v, _ := sbVerdictFromOutput("EXPLOIT_FAILED: 403 forbidden", "", 0); c || !strings.Contains(v, "未复现") {
		t.Fatalf("失败标记应判定未复现: %v %v", c, v)
	}
	if c, v, _ := sbVerdictFromOutput("just logs, no marker", "", 0); c || !strings.Contains(v, "未判定") {
		t.Fatalf("无标记退出 0 应为未判定: %v %v", c, v)
	}
	if _, v, e := sbVerdictFromOutput("", "Traceback ...", 1); !strings.Contains(v, "执行失败") || e == "" {
		t.Fatalf("非零退出应判定执行失败且带 stderr 首行: %v %v", v, e)
	}
}

func TestVerifyMode(t *testing.T) {
	cases := map[string]string{
		"":        "replay",
		"replay":  "replay",
		"REPLAY":  "replay",
		"sandbox": "sandbox",
		" off ":   "off",
		"bogus":   "replay",
	}
	for in, want := range cases {
		t.Setenv("ARTEX_VERIFY_MODE", in)
		if got := verifyMode(); got != want {
			t.Fatalf("ARTEX_VERIFY_MODE=%q → %s, want %s", in, got, want)
		}
	}
}
