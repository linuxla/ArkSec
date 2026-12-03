// 小语种声明清单：Perl（cpanfile）、CFML/CommandBox（box.json）。
// 这些生态 OSV 官方暂无对应库，组件可识别入库并展示，但不参与 CVE
// 自动匹配（ecoKnown 返回 false）——诚实化：识别得到，匹配不了就标清。
package lockdeps

import (
	"bufio"
	"encoding/json"
	"regexp"
	"strings"
)

// EcoPerl / EcoCFML 生态常量（仅用于组件展示，无 OSV 映射）。
const (
	EcoPerl = "perl"
	EcoCFML = "cfml"
)

// cpanfile `'Module::Name', '1.23';` / `requires 'M', '>= 1.2';`
var cpanReqRe = regexp.MustCompile(`^\s*(?:requires|recommends|suggests)\s+["']([A-Za-z0-9_:.\-]+)["']\s*,\s*["']([0-9][A-Za-z0-9_.\-]*)["']`)

// ParseCpanfile 解析 cpanfile 的 requires/recommends/suggests 钉版依赖。
func ParseCpanfile(data []byte, rel string) ([]*Dep, error) {
	deps := make([]*Dep, 0, 64)
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(make([]byte, 0, 256*1024), 8*1024*1024)
	for sc.Scan() {
		if len(deps) >= maxDepsPerFile {
			break
		}
		m := cpanReqRe.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		deps = append(deps, &Dep{
			Name: m[1], Version: m[2], RawVersion: m[2],
			Ecosystem: EcoPerl, Resolved: true, Trusted: false,
			Source: "cpanfile", RelPath: rel,
		})
	}
	return deps, sc.Err()
}

// box.json CommandBox 依赖：{"dependencies":{"foo":"1.2.3", ...}}
func ParseBoxJSON(data []byte, rel string) ([]*Dep, error) {
	var box struct {
		Dependencies map[string]string `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &box); err != nil {
		return nil, err
	}
	deps := make([]*Dep, 0, len(box.Dependencies))
	for name, ver := range box.Dependencies {
		if name == "" || len(deps) >= maxDepsPerFile {
			continue
		}
		v := strings.TrimSpace(ver)
		// 精确版本（数字开头、无范围符）才 Resolved；forgebox 坐标如
		// "user/pkg@1.2.3" 取 @ 后版本，保留 @ 前为包名。
		if i := strings.LastIndex(v, "@"); i > 0 {
			name = v[:i]
			v = strings.TrimSpace(v[i+1:])
		}
		exact := v != "" && v[0] >= '0' && v[0] <= '9' &&
			!strings.ContainsAny(v, "<>=~*,")
		if exact {
			deps = append(deps, &Dep{
				Name: name, Version: v, RawVersion: ver,
				Ecosystem: EcoCFML, Resolved: true, Trusted: false,
				Source: "box.json", RelPath: rel,
			})
		}
	}
	return deps, nil
}
