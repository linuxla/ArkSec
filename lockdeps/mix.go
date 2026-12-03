// Elixir 生态：mix.lock 的 Hex 依赖（顶层 `"name": {:hex, :name, "version"`）。
// Hex 是 Elixir 官方包仓库，OSV 生态名 Hex。只取顶层 hex tuple，跳过
// git/path 依赖与嵌套的可选依赖行。
package lockdeps

import (
	"bufio"
	"regexp"
	"strings"
)

// EcoHex Elixir 生态常量（OSV 生态名 Hex 映射在 server 侧做）。
const EcoHex = "hex"

// mixHexRe 匹配 mix.lock 顶层条目：
//
//	"phoenix": {:hex, :phoenix, "1.6.0", ...
// 捕获组：1=包名（引号内），2=版本（引号内）。
var mixHexRe = regexp.MustCompile(`^\s{2}"([A-Za-z0-9_.\-]+)":\s*\{:hex,\s*:[A-Za-z0-9_.\-]+,\s*"([0-9][A-Za-z0-9.\-+]*)"`)

// ParseMixLock 解析 mix.lock。
func ParseMixLock(data []byte, rel string) ([]*Dep, error) {
	deps := make([]*Dep, 0, 64)
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(make([]byte, 0, 256*1024), 8*1024*1024)
	for sc.Scan() {
		if len(deps) >= maxDepsPerFile {
			break
		}
		m := mixHexRe.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		deps = append(deps, &Dep{
			Name: m[1], Version: m[2], RawVersion: m[2],
			Ecosystem: EcoHex, Resolved: true, Trusted: true,
			Source: "mix.lock", RelPath: rel,
		})
	}
	return deps, sc.Err()
}
