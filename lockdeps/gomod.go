// Go 生态：go.mod require 块解析。诚实化边界——go.mod 版本是 MVS
// （最小版本选择）的**下界**，实际构建版本可能更高，因此 Trusted=false
//（CVE 命中标 review 人工复核，不自动确认）。go.sum 存在多版本哈希，
// 同样无法定位实际解析版本，本批不解析（后续如需精确解析走 go list -m）。
package lockdeps

import (
	"bufio"
	"strings"
)

// ParseGoMod 解析 go.mod 的 require 块（单行与块两种形态）。
// replace/exclude/retract/go/tool 指令忽略；版本去 v 前缀存放。
func ParseGoMod(data []byte, rel string) ([]*Dep, error) {
	deps := make([]*Dep, 0, 32)
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	inBlock := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if i := strings.Index(line, "//"); i >= 0 {
			line = strings.TrimSpace(line[:i]) // 去注释（含 // indirect 标记）
		}
		if line == "" {
			continue
		}
		// 块开始/结束
		if strings.HasPrefix(line, "require") {
			rest := strings.TrimSpace(strings.TrimPrefix(line, "require"))
			if rest == "(" {
				inBlock = true
				continue
			}
			if d := parseGoRequire(rest, rel); d != nil {
				deps = append(deps, d)
			}
			continue
		}
		if inBlock {
			if line == ")" {
				inBlock = false
				continue
			}
			if d := parseGoRequire(line, rel); d != nil {
				deps = append(deps, d)
			}
		}
	}
	return deps, sc.Err()
}

// parseGoRequire "module/path v1.2.3" 一行。
func parseGoRequire(line, rel string) *Dep {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return nil
	}
	name, rawVer := fields[0], fields[1]
	if name == "" || rawVer == "" || strings.HasPrefix(rawVer, "v0.0.0-00010101") {
		return nil
	}
	if !goVersionExact(rawVer) {
		return nil // 分支名/SHA 引用等：诚实跳过
	}
	return &Dep{
		Name: name, Version: strings.TrimPrefix(rawVer, "v"), RawVersion: rawVer,
		Ecosystem: EcoGo, Resolved: true, Trusted: false,
		Source: "go.mod", RelPath: rel,
	}
}

// goVersionExact 精确语义版本（v1.2.3 / v0.0.0-20200101000000-abcdef12）。
func goVersionExact(v string) bool {
	if !strings.HasPrefix(v, "v") || len(v) < 4 || v[1] < '0' || v[1] > '9' {
		return false
	}
	// 去掉 v 后首段必须是数字
	rest := v[1:]
	dot := strings.IndexByte(rest, '.')
	if dot <= 0 {
		return false
	}
	for _, c := range rest[:dot] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
