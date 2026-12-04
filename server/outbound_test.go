package server

// V-02 / V-01 / V-04 加固的纯函数单测：出网网段校验、沙箱工具参数构造、
// 沙箱网络归一化。不依赖数据库与 Docker。

import (
	"strings"
	"testing"
)

func TestGuardOutboundURL(t *testing.T) {
	cases := []struct {
		url    string
		scope  outboundScope
		wantEB bool
	}{
		{"https://api.example.com/v1", outboundScopeMetadataOnly, false},
		{"http://10.0.0.5:8000/", outboundScopeMetadataOnly, false},   // RFC1918 放行
		{"http://192.168.1.10/", outboundScopeMetadataOnly, false},    // RFC1918 放行
		{"http://172.30.0.3:8080/", outboundScopeMetadataOnly, false}, // RFC1918 放行
		{"http://127.0.0.1:11434/", outboundScopeMetadataOnly, false}, // 本机 ollama 放行（LLM 面）
		{"http://127.0.0.1:11434/", outboundScopeNoLoopback, true},    // 自定义工具面拦回环
		{"http://localhost:9000/", outboundScopeNoLoopback, true},
		{"http://foo.localhost/", outboundScopeNoLoopback, true},
		{"http://metadata.google.internal/computeMetadata/", outboundScopeMetadataOnly, true},
		{"http://169.254.169.254/latest/meta-data/", outboundScopeMetadataOnly, true},
		{"http://[fd00:ec2::254]/latest/meta-data/", outboundScopeMetadataOnly, true}, // AWS IMDS IPv6
		{"http://[fe80::1]/", outboundScopeMetadataOnly, true},
		{"http://[::ffff:169.254.169.254]/", outboundScopeMetadataOnly, true}, // IPv4-mapped
		{"not a url", outboundScopeMetadataOnly, true},
		{"", outboundScopeMetadataOnly, true},
	}
	for _, c := range cases {
		err := guardOutboundURL(c.url, c.scope)
		if (err != nil) != c.wantEB {
			t.Fatalf("guardOutboundURL(%q, scope=%d) err=%v, wantErr=%v", c.url, c.scope, err, c.wantEB)
		}
	}
}

func TestSandboxToolArgs(t *testing.T) {
	args := sandboxToolArgs("artex-tool-1", "/tmp/x", "none", []string{
		"HTTP_PROXY=http://127.0.0.1:8788", "TOOL_TARGET=10.0.0.1", "BARE_NO_EQ", "",
	})
	joined := strings.Join(args, "\x00")
	for _, want := range []string{
		"--user", "65534", "--read-only", "--cap-drop=ALL", "no-new-privileges",
		"--network", "none", "-i", "/tmp/x:/task:ro",
		"HTTP_PROXY=http://127.0.0.1:8788", "TOOL_TARGET=10.0.0.1",
		sbImage, "python", "/task/tool.py",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("sandboxToolArgs missing %q in %v", want, args)
		}
	}
	if strings.Contains(joined, "BARE_NO_EQ") {
		t.Fatalf("bare env entry must be dropped (docker 裸名=透传宿主变量): %v", args)
	}
	// 尾部三个参数固定：镜像 → python → 脚本路径。
	n := len(args)
	if args[n-3] != sbImage || args[n-2] != "python" || args[n-1] != "/task/tool.py" {
		t.Fatalf("unexpected tail argv: %v", args[n-3:])
	}
}

func TestNormalizeSandboxNetwork(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", "none"},
		{"none", "none"},
		{"intranet", sbNetwork},
		{" INTRANET ", sbNetwork},
		{"junk", "none"},
		{"host", "none"},
	}
	for _, c := range cases {
		if got := normalizeSandboxNetwork(c.in); got != c.want {
			t.Fatalf("normalizeSandboxNetwork(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestCustomToolHostExecAllowed(t *testing.T) {
	t.Setenv(envCustomToolHostExec, "1")
	if !customToolHostExecAllowed() {
		t.Fatalf("ARTEX_CUSTOM_TOOL_HOST_EXEC=1 should opt in host exec")
	}
	t.Setenv(envCustomToolHostExec, "")
	if customToolHostExecAllowed() {
		t.Fatalf("default must be sandbox (host exec opt-in only)")
	}
}
