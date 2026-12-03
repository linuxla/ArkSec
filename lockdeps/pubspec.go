// Dart 生态：pubspec.lock（pub 包管理器的锁定清单，YAML）。只解析
// source: hosted 且 version 为精确语义版本的包；git/path 依赖跳过
// （非已发布产物，命中 CVE 会误报）。手写最小缩进 YAML 解析，无第三方依赖。
package lockdeps

import (
	"bufio"
	"strings"
)

// EcoPub Dart 生态常量（OSV 生态名 Pub 映射在 server 侧做）。
const EcoPub = "pub"

// ParsePubspecLock 解析 pubspec.lock：
//
//	packages:
//	  http:
//	    dependency: "direct main"
//	    source: hosted
//	    version: "0.13.3"
func ParsePubspecLock(data []byte, rel string) ([]*Dep, error) {
	deps := make([]*Dep, 0, 64)
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(make([]byte, 0, 256*1024), 8*1024*1024)
	inPackages := false
	var name, version, source string
	flush := func() {
		if name != "" && version != "" && source == "hosted" && pubVersionExact(version) {
			deps = append(deps, &Dep{
				Name: name, Version: version, RawVersion: version,
				Ecosystem: EcoPub, Resolved: true, Trusted: true,
				Source: "pubspec.lock", RelPath: rel,
			})
		}
		name, version, source = "", "", ""
	}
	for sc.Scan() {
		raw := sc.Text()
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(raw) - len(strings.TrimLeft(raw, " "))
		if indent == 0 && trimmed == "packages:" {
			inPackages = true
			continue
		}
		if !inPackages {
			continue
		}
		if indent == 0 { // 离开 packages 段
			break
		}
		if indent == 2 && strings.HasSuffix(trimmed, ":") {
			flush() // 新包开始
			name = strings.TrimSuffix(strings.TrimSpace(trimmed), ":")
			name = strings.Trim(name, "\"'")
			continue
		}
		if indent >= 4 {
			switch {
			case strings.HasPrefix(trimmed, "source:"):
				source = strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "source:")), "\"'")
			case strings.HasPrefix(trimmed, "version:"):
				version = strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "version:")), "\"'")
			}
		}
		if len(deps) >= maxDepsPerFile {
			break
		}
	}
	flush()
	return deps, sc.Err()
}

// pubVersionExact 精确语义版本（pub.dev 版本形如 0.13.3 / 1.0.0+7）。
func pubVersionExact(v string) bool {
	if v == "" {
		return false
	}
	if strings.ContainsAny(v, "<>=~*^,") || strings.ContainsAny(v, " \t") {
		return false
	}
	c := v[0]
	return c >= '0' && c <= '9'
}
