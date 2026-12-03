// Python 生态：requirements.txt（== 钉版，Trusted）与 poetry.lock
// （锁定清单，Trusted；手写最小 TOML 行解析，只认 [[package]] 段内的
// name/version 键，其余结构忽略）。名称一律 PEP 503 规范化。
package lockdeps

import (
	"bufio"
	"strings"
)

// ParseRequirementsTxt 解析 requirements.txt。只有 == / === 钉版算
// Resolved（pip 实际安装该精确版本，可信）；>= / ~= / < 等范围声明
// Resolved=false（不参与匹配）；-r/-e/-- 选项行、行尾注释、续行符处理。
func ParseRequirementsTxt(data []byte, rel string) ([]*Dep, error) {
	// 先合并续行（\ 结尾）。
	var lines []string
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	var cont string
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if strings.HasSuffix(l, "\\") {
			cont += strings.TrimSuffix(l, "\\") + " "
			continue
		}
		if cont != "" {
			l = strings.TrimSpace(cont + l)
			cont = ""
		}
		if l == "" {
			continue
		}
		lines = append(lines, l)
	}
	if cont != "" {
		lines = append(lines, strings.TrimSpace(cont))
	}

	deps := make([]*Dep, 0, 16)
	for _, line := range lines {
		if len(deps) >= maxDepsPerFile {
			break
		}
		// 去注释（# 后全删，但 URL fragment 的 # 少见，够用）。
		if i := strings.Index(line, "#"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" || strings.HasPrefix(line, "-") || strings.HasPrefix(line, "--") {
			continue // -r -e -i --index-url 等选项
		}
		d := parseRequirementLine(line, rel)
		if d != nil {
			deps = append(deps, d)
		}
	}
	return deps, sc.Err()
}

// parseRequirementLine "name[extras]==1.2.3" / "name>=1.0" / "name"。
func parseRequirementLine(line, rel string) *Dep {
	// 名字止于 [ ( = < > ! ~ ; 空白。
	i := 0
	for i < len(line) {
		c := line[i]
		if c == '[' || c == '(' || c == '=' || c == '<' || c == '>' || c == '!' ||
			c == '~' || c == ';' || c == ' ' || c == '\t' {
			break
		}
		i++
	}
	name := strings.TrimSpace(line[:i])
	if name == "" {
		return nil
	}
	rest := strings.TrimSpace(line[i:])
	if strings.HasPrefix(rest, "[") { // extras：跳到 ] 之后
		if j := strings.IndexByte(rest, ']'); j >= 0 {
			rest = strings.TrimSpace(rest[j+1:])
		} else {
			rest = ""
		}
	}
	var ver, raw string
	resolved := false
	switch {
	case rest == "" || strings.HasPrefix(rest, ";"): // 无版本约束
		return nil // 未钉版：不入清单（避免噪音；诚实化=宁缺不猜）
	case strings.HasPrefix(rest, "=="):
		ver = strings.TrimSpace(strings.TrimPrefix(rest, "=="))
		ver = strings.TrimPrefix(ver, "=") // === 也算精确
		if j := strings.IndexAny(ver, " \t;"); j >= 0 {
			ver = ver[:j]
		}
		raw = ver
		resolved = pyVersionExact(ver)
	default:
		// 范围运算符（>= <= ~= != > <）：声明而非锁定，保留完整约束原文。
		if j := strings.IndexByte(rest, ';'); j >= 0 {
			rest = rest[:j]
		}
		raw = strings.TrimSpace(rest)
	}
	if raw == "" && ver == "" {
		return nil
	}
	d := &Dep{
		Name: pep503(name), RawVersion: raw, Ecosystem: EcoPyPI,
		Resolved: resolved, Trusted: true, Source: "requirements.txt", RelPath: rel,
	}
	if resolved {
		d.Version = ver
	}
	return d
}

// pyVersionExact 是否为可锁定的精确版本（数字开头、无范围运算符）。
func pyVersionExact(v string) bool {
	if v == "" {
		return false
	}
	if v[0] == '*' || strings.ContainsAny(v, "<>!~=") {
		return false
	}
	c := v[0]
	if c == 'v' {
		if len(v) < 2 {
			return false
		}
		c = v[1]
	}
	return c >= '0' && c <= '9'
}

// ParsePoetryLock 解析 poetry.lock（手写最小 TOML：[[package]] 段内的
// name/version 键）。段内其他键（files/description/...）忽略。
func ParsePoetryLock(data []byte, rel string) ([]*Dep, error) {
	deps := make([]*Dep, 0, 32)
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(make([]byte, 0, 1024*1024), 4*1024*1024)
	inPkg := false
	var name, version string
	flush := func() {
		if inPkg && name != "" && version != "" && pyVersionExact(version) {
			deps = append(deps, &Dep{
				Name: pep503(name), Version: version, RawVersion: version,
				Ecosystem: EcoPyPI, Resolved: true, Trusted: true,
				Source: "poetry.lock", RelPath: rel,
			})
		}
		name, version = "", ""
	}
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasPrefix(line, "[[package]]"):
			flush()
			inPkg = true
		case strings.HasPrefix(line, "["):
			// 其他顶层段（[metadata]/[[files]]...）：结束当前 package。
			flush()
			inPkg = false
		case inPkg && strings.HasPrefix(line, "name"):
			name = tomlStringValue(line)
		case inPkg && strings.HasPrefix(line, "version"):
			version = tomlStringValue(line)
		}
		if len(deps) >= maxDepsPerFile {
			break
		}
	}
	flush()
	return deps, sc.Err()
}

// tomlStringValue 取 "key = \"value\"" 的 value（去引号与行尾注释）。
func tomlStringValue(line string) string {
	i := strings.Index(line, "=")
	if i < 0 {
		return ""
	}
	v := strings.TrimSpace(line[i+1:])
	if j := strings.Index(v, "#"); j >= 0 && !strings.Contains(v[:j], "\"") {
		v = strings.TrimSpace(v[:j])
	}
	v = strings.Trim(v, "\"")
	return strings.TrimSpace(v)
}
