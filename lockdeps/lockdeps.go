// =====================================================================
// lockdeps：多生态锁定文件/依赖清单解析器（SCA Phase 2，见
// docs/SCA能力建设实施方案.md）。定位与 javadeps 一致——尽力而为的
// 最小可行解析：解析不了/不确定的部分如实标注，绝不猜测。
//
// 设计约定：
//   - 纯 Go 标准库，无第三方解析器依赖（TOML/JSON 均手写最小解析）；
//   - 锁定文件（package-lock.json / poetry.lock / requirements.txt 的
//     == 钉版）= 实际安装清单 → Trusted=true，CVE 命中可自动确认；
//   - 声明文件（package.json / go.mod）= 意图声明，可能被解析器/MVS
//     改写（go.mod 是 MVS 下界）→ Trusted=false，命中标 review；
//   - 版本范围声明（^1.2.0 / >=3.7 / *）→ Resolved=false，不参与匹配；
//   - 全程无网络，无文件系统副作用。
// =====================================================================
package lockdeps

import (
	"strings"
)

// 生态常量（库内小写；OSV 生态名映射在 server 侧做）。
const (
	EcoNPM   = "npm"
	EcoGo    = "go"
	EcoPyPI  = "pypi"
	EcoMaven = "maven" // Gradle/sbt 声明的 JVM 依赖走 Maven 坐标
)

// maxDepsPerFile 单文件解析条数上限（超大 lock 截断防炸内存；
// package-lock 数千条属正常，5000 足够覆盖真实项目）。
const maxDepsPerFile = 5000

// Dep 一行依赖（锁定或声明）。
type Dep struct {
	Group      string // maven groupId（仅 Gradle/sbt 坐标）；其余生态留空
	Name       string // npm 含 scope（@scope/pkg）；go 为完整 module path；pypi 为 PEP 503 规范名；maven 为 artifactId
	Version    string // 锁定的精确版本；空 = 未锁定（范围声明）
	RawVersion string // 声明原文（^1.2.0、>=3.7 等），诚实展示用
	Ecosystem  string // npm / go / pypi
	Resolved   bool   // 版本是否锁定精确
	Trusted    bool   // 锁定清单 = true；声明清单 = false
	Dev        bool   // devDependencies / poetry dev 组 / requirements dev 文件外部区分
	Source     string // package-lock / package.json / go.mod / requirements.txt / poetry.lock
	RelPath    string
}

// PURL 按 purl-spec 生成；坐标残缺返回空串（诚实化：不构造半截坐标）。
//   - npm:  pkg:npm/<name>@<ver>（scope 的 @ 转义为 %40）
//   - go:   pkg:golang/<module-path>@<ver>（版本去 v 前缀）
//   - pypi: pkg:pypi/<pep503-name>@<ver>
func (d *Dep) PURL() string {
	if d.Name == "" || d.Version == "" || !d.Resolved {
		return ""
	}
	name := d.Name
	ver := d.Version
	switch d.Ecosystem {
	case EcoNPM:
		if strings.Contains(name, "/") && !strings.HasPrefix(name, "@") {
			return "" // 非法 npm 名（含路径段）
		}
		if strings.HasPrefix(name, "@") {
			name = "%40" + name[1:]
		}
		if strings.Contains(ver, "/") {
			return "" // git/url 依赖混入版本位：不构造
		}
		return "pkg:npm/" + name + "@" + ver
	case EcoGo:
		if strings.ContainsAny(name, " \t") {
			return ""
		}
		ver = strings.TrimPrefix(ver, "v")
		return "pkg:golang/" + name + "@" + ver
	case EcoPyPI:
		return "pkg:pypi/" + pep503(name) + "@" + ver
	case EcoNuGet:
		// NuGet 包名区分大小写且允许 .，不折叠；含路径段/空白不构造。
		if strings.ContainsAny(name, " /\\ \t") {
			return ""
		}
		return "pkg:nuget/" + name + "@" + ver
	case EcoPackagist:
		// composer.lock 的 name 本身就是 vendor/pkg 小写坐标。
		if !strings.Contains(name, "/") || strings.ContainsAny(name, " \t") {
			return ""
		}
		return "pkg:packagist/" + strings.ToLower(name) + "@" + ver
	case EcoRubyGems:
		if strings.ContainsAny(name, " /\\ \t") {
			return ""
		}
		return "pkg:rubygems/" + name + "@" + ver
	case EcoCargo:
		if strings.ContainsAny(name, " /\\ \t") {
			return ""
		}
		return "pkg:cargo/" + name + "@" + ver
	case EcoPub:
		if strings.ContainsAny(name, " /\\ \t") {
			return ""
		}
		return "pkg:pub/" + name + "@" + ver
	case EcoHex:
		if strings.ContainsAny(name, " /\\ \t") {
			return ""
		}
		return "pkg:hex/" + name + "@" + ver
	case EcoMaven:
		// Gradle/sbt 声明坐标：group:artifact，两者都不含空白/路径段才构造。
		if d.Group == "" || strings.ContainsAny(d.Group, " /\\ \t") ||
			strings.ContainsAny(name, " /\\ \t") {
			return ""
		}
		return "pkg:maven/" + d.Group + "/" + name + "@" + ver
	}
	return ""
}

// pep503 PEP 503 名称规范化：小写、连续 -_. 折叠为 -。
func pep503(name string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(name) {
		if r == '-' || r == '_' || r == '.' {
			if !lastDash {
				b.WriteByte('-')
				lastDash = true
			}
			continue
		}
		b.WriteRune(r)
		lastDash = false
	}
	return b.String()
}
