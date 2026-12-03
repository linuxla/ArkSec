// =====================================================================
// lockdeps · PHP Composer / Ruby Bundler 解析器（SCA 多语言增量）
//
//   - composer.lock：Composer 实际安装锁定清单（JSON，packages 与
//     packages-dev 两个数组，坐标均为精确版本）→ Trusted=true。
//   - composer.json：意图声明（require/require-dev）。版本约束多为
//     范围（^1.2 / ~2.0 / >=3），仅当约束是"精确版本字面量"（不含
//     ^ ~ > < * | , 空格区间）才 Resolved=true 参与匹配，否则诚实
//     标注 Resolved=false → Trusted=false，命中标 review。
//   - Gemfile.lock：Bundler 锁定清单。GEM 段的 specs 区 `name (ver)`
//     为实际安装清单 → Trusted=true；PLATFORMS / DEPENDENCIES 区
//     跳过（DEPENDENCIES 是范围声明）。
//
// 解析原则与包内其他解析器一致：纯 Go 标准库，尽力而为的最小解析。
// =====================================================================
package lockdeps

import (
	"encoding/json"
	"regexp"
	"strings"
)

// composerLockFile / composerJSONFile / gemfileLockFile 来源标签。
const (
	srcComposerLock = "composer.lock"
	srcComposerJSON = "composer.json"
	srcGemfileLock  = "Gemfile.lock"
)

type composerLockFile struct {
	Packages    []composerPkg `json:"packages"`
	PackagesDev []composerPkg `json:"packages-dev"`
}

type composerPkg struct {
	Name    string `json:"name"`    // vendor/pkg（packagist 坐标，小写）
	Version string `json:"version"` // 精确版本（含 v 前缀的如 v1.2.3）
}

// ParseComposerLock 解析 composer.lock（锁定 → Trusted=true）。
func ParseComposerLock(data []byte, relPath string) ([]*Dep, error) {
	var cf composerLockFile
	if err := json.Unmarshal(data, &cf); err != nil {
		return nil, err
	}
	deps := make([]*Dep, 0, len(cf.Packages)+len(cf.PackagesDev))
	appendPkg := func(ps []composerPkg, dev bool) {
		for _, p := range ps {
			if p.Name == "" || len(deps) >= maxDepsPerFile {
				continue
			}
			deps = append(deps, &Dep{
				Name:      p.Name,
				Version:   strings.TrimPrefix(strings.TrimSpace(p.Version), "v"),
				Ecosystem: EcoPackagist,
				Resolved:  p.Version != "",
				Trusted:   true,
				Dev:       dev,
				Source:    srcComposerLock,
				RelPath:   relPath,
			})
		}
	}
	appendPkg(cf.Packages, false)
	appendPkg(cf.PackagesDev, true)
	return deps, nil
}

// composerExactVer 判定版本约束是否为精确版本字面量（无范围运算符）。
// ^1.2、~2.0、>=3、1.* 、1.0 - 2.0、1.2 || 1.3 均不是；"1.2.3"、"v1.2.3" 是。
func composerExactVer(c string) bool {
	c = strings.TrimSpace(c)
	if c == "" {
		return false
	}
	if strings.ContainsAny(c, "^~><*|, ") {
		return false
	}
	// 剩下的形如 1.2.3 / v1.2.3 / dev-main（分支名）——分支不是版本。
	if strings.HasPrefix(strings.ToLower(c), "dev-") {
		return false
	}
	return strings.ContainsAny(c, "0123456789")
}

// ParseComposerJSON 解析 composer.json（声明清单 → Trusted=false）。
func ParseComposerJSON(data []byte, relPath string) ([]*Dep, error) {
	var cj struct {
		Require    map[string]string `json:"require"`
		RequireDev map[string]string `json:"require-dev"`
	}
	if err := json.Unmarshal(data, &cj); err != nil {
		return nil, err
	}
	deps := make([]*Dep, 0, len(cj.Require)+len(cj.RequireDev))
	appendReq := func(m map[string]string, dev bool) {
		for name, cons := range m {
			if name == "php" || name == "php-64bit" || strings.HasPrefix(name, "ext-") ||
				strings.HasPrefix(name, "lib-") || len(deps) >= maxDepsPerFile {
				continue // 平台依赖不是 packagist 包
			}
			exact := composerExactVer(cons)
			deps = append(deps, &Dep{
				Name:       name,
				Version:    map[bool]string{true: strings.TrimPrefix(strings.TrimSpace(cons), "v"), false: ""}[exact],
				RawVersion: cons,
				Ecosystem:  EcoPackagist,
				Resolved:   exact,
				Trusted:    false,
				Dev:        dev,
				Source:     srcComposerJSON,
				RelPath:    relPath,
			})
		}
	}
	appendReq(cj.Require, false)
	appendReq(cj.RequireDev, true)
	return deps, nil
}

var gemSpecRe = regexp.MustCompile(`(?m)^[ ]{4}([A-Za-z0-9_.\-]+) \(([0-9][A-Za-z0-9.\-+]*)\)`)

// ParseGemfileLock 解析 Gemfile.lock 的 GEM specs 段（锁定 → Trusted=true）。
// specs 区特征：四空格缩进的 `name (version)` 行；只取第一个 GEM 段
// （REMOTE VERSIONS 段是远端清单，不是安装清单，跳过）。
func ParseGemfileLock(data []byte, relPath string) ([]*Dep, error) {
	// 截到 REMOTE 段之前（specs 在前、REMOTE VERSIONS 在后；无 REMOTE 则全取）。
	text := string(data)
	if i := strings.Index(text, "REMOTE "); i >= 0 {
		text = text[:i]
	}
	deps := make([]*Dep, 0, 64)
	for _, m := range gemSpecRe.FindAllStringSubmatch(text, maxDepsPerFile) {
		deps = append(deps, &Dep{
			Name:      m[1],
			Version:   m[2],
			Ecosystem: EcoRubyGems,
			Resolved:  true,
			Trusted:   true,
			Source:    srcGemfileLock,
			RelPath:   relPath,
		})
	}
	return deps, nil
}
