// JVM 声明清单：build.gradle / build.gradle.kts（Groovy 与 Kotlin DSL）
// 与 build.sbt。三者依赖本质都是 Maven 坐标 group:artifact:version，
// 因此统一归入 maven 生态走 OSV Maven 库匹配。
//
// 诚实化：这些是「声明清单」而非锁定文件——版本可能被解析/依赖管理
// 改写，故 Trusted=false（命中走 review），只有精确版本字面量才 Resolved。
// 变量插值（$version / "${v}"）、范围（1.+ / [1,2)）、git 坐标一律跳过。
package lockdeps

import (
	"bufio"
	"regexp"
	"strings"
)

// gradleCoordRe 匹配 `group:artifact:version` 三元组（带引号）。
// 覆盖 implementation 'g:a:v' / implementation("g:a:v") / classpath 等。
var gradleCoordRe = regexp.MustCompile(`["']([A-Za-z0-9_.\-]+):([A-Za-z0-9_.\-]+):([0-9][A-Za-z0-9_.\-+]*)`)

// gradleMapRe 匹配 `group: 'g', name: 'a', version: 'v'`（顺序无关，分字段）。
var (
	gradleGroupRe   = regexp.MustCompile(`group\s*[:=]\s*["']([A-Za-z0-9_.\-]+)["']`)
	gradleNameRe    = regexp.MustCompile(`name\s*[:=]\s*["']([A-Za-z0-9_.\-]+)["']`)
	gradleVersionRe = regexp.MustCompile(`version\s*[:=]\s*["']([0-9][A-Za-z0-9_.\-+]*)["']`)
)

// sbtDepRe 匹配 `"group" % "artifact" % "version"` 与 `%%`（Scala 交叉版本）。
// 版本可能带引号也可能裸写（`% "1.2.3"` / `% 1.2.3`），均接收。
var sbtDepRe = regexp.MustCompile(`"([A-Za-z0-9_.\-]+)"\s*%{1,2}\s*"([A-Za-z0-9_.\-]+)"\s*%\s*["']?([0-9][A-Za-z0-9_.\-+]*)["']?`)

// ParseGradle 解析 build.gradle / build.gradle.kts / build.sbt 的依赖声明。
func ParseGradle(data []byte, rel string) ([]*Dep, error) {
	source := "build.gradle"
	lower := strings.ToLower(rel)
	if strings.HasSuffix(lower, "build.gradle.kts") {
		source = "build.gradle.kts"
	} else if strings.HasSuffix(lower, "build.sbt") {
		source = "build.sbt"
	}
	deps := make([]*Dep, 0, 64)
	seen := map[string]bool{}
	add := func(group, name, ver string) {
		if group == "" || name == "" || ver == "" || !jvmVersionExact(ver) {
			return
		}
		key := group + ":" + name + ":" + ver
		if seen[key] || len(deps) >= maxDepsPerFile {
			return
		}
		seen[key] = true
		deps = append(deps, &Dep{
			Group: group, Name: name, Version: ver, RawVersion: ver,
			Ecosystem: EcoMaven, Resolved: true, Trusted: false,
			Source: source, RelPath: rel,
		})
	}

	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(make([]byte, 0, 256*1024), 8*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "//") || strings.HasPrefix(line, "#") {
			continue
		}
		// 变量插值/版本区间：整行跳过，不猜版本。
		// Kotlin DSL 的 () / Groovy 的 + 号拼接版本也可能出现，但正则只认
		// 数字开头的精确版本字面量，插值行本就匹配不到；这里只额外拦住
		// 含 $ 或 [..] 区间语法的行，避免误取半截版本。
		if strings.Contains(line, "$") || strings.Contains(line, "..") ||
			strings.Contains(line, "[") {
			continue
		}
		if source == "build.sbt" {
			for _, m := range sbtDepRe.FindAllStringSubmatch(line, -1) {
				add(m[1], m[2], m[3])
			}
			continue
		}
		// 三元组坐标。
		for _, m := range gradleCoordRe.FindAllStringSubmatch(line, -1) {
			add(m[1], m[2], m[3])
		}
		// map 形式（group/name/version 同一行）。
		if g := gradleGroupRe.FindStringSubmatch(line); g != nil {
			n := gradleNameRe.FindStringSubmatch(line)
			v := gradleVersionRe.FindStringSubmatch(line)
			if n != nil && v != nil {
				add(g[1], n[1], v[1])
			}
		}
	}
	return deps, sc.Err()
}

// jvmVersionExact 精确版本字面量（数字开头、无比较/通配符）。
func jvmVersionExact(v string) bool {
	if v == "" {
		return false
	}
	if strings.ContainsAny(v, "<>=~*[],() ") {
		return false
	}
	c := v[0]
	return c >= '0' && c <= '9'
}
