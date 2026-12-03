// Rust 生态：Cargo.lock 的 [[package]] 段。只接收来自 crates.io registry
// 的包（source 含 crates.io-index）；path/git 依赖跳过——它们不是已发布
// 的 registry 产物，命中 CVE 会误报。版本来自 lock 的 version 键，精确锁定。
package lockdeps

import (
	"bufio"
	"strings"
)

// EcoCargo Rust 生态常量（OSV 生态名 crates.io 映射在 server 侧做）。
const EcoCargo = "cargo"

var cargoRegistryMarkers = []string{"crates.io-index", "registry+"}

// ParseCargoLock 解析 Cargo.lock 的 [[package]] 段。
// 形如：
//
//	[[package]]
//	name = "serde"
//	version = "1.0.152"
//	source = "registry+https://github.com/rust-lang/crates.io-index"
func ParseCargoLock(data []byte, rel string) ([]*Dep, error) {
	deps := make([]*Dep, 0, 64)
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(make([]byte, 0, 256*1024), 8*1024*1024)
	inPkg := false
	var name, version, source string
	flush := func() {
		if !inPkg || name == "" || version == "" {
			name, version, source = "", "", ""
			return
		}
		registry := false
		for _, m := range cargoRegistryMarkers {
			if strings.Contains(source, m) {
				registry = true
				break
			}
		}
		// source 为空 = 本地 path 或 workspace 成员，跳过；非 registry 也跳过。
		if registry && cargoVersionExact(version) {
			deps = append(deps, &Dep{
				Name: name, Version: version, RawVersion: version,
				Ecosystem: EcoCargo, Resolved: true, Trusted: true,
				Source: "Cargo.lock", RelPath: rel,
			})
		}
		name, version, source = "", "", ""
	}
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasPrefix(line, "[[package]]"):
			flush()
			inPkg = true
		case strings.HasPrefix(line, "["):
			flush()
			inPkg = false
		case inPkg && strings.HasPrefix(line, "name"):
			if v := tomlStringValue(line); v != "" {
				name = v
			}
		case inPkg && strings.HasPrefix(line, "version"):
			if v := tomlStringValue(line); v != "" {
				version = v
			}
		case inPkg && strings.HasPrefix(line, "source"):
			source = tomlStringValue(line)
		}
		if len(deps) >= maxDepsPerFile {
			break
		}
	}
	flush()
	return deps, sc.Err()
}

// cargoVersionExact 粗略判定版本是精确发布号（数字段开头、无比较运算符）。
// Cargo.lock 版本形如 1.0.152 / 0.2.0-alpha.1，不涉及范围语法。
func cargoVersionExact(v string) bool {
	if v == "" {
		return false
	}
	if strings.ContainsAny(v, "<>=~*,") || strings.ContainsAny(v, " \t") {
		return false
	}
	c := v[0]
	return c >= '0' && c <= '9'
}
