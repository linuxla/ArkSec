// npm 生态：package-lock.json（锁定清单，Trusted）与 package.json
// （声明清单，Trusted=false）。覆盖 lockfileVersion 1/2/3 的主流形态；
// git/file/url 依赖与 alias 依赖诚实跳过（版本不可靠，不猜）。
package lockdeps

import (
	"encoding/json"
	"strings"
)

// npmLockFile package-lock.json 顶层结构（v1 dependencies + v2/v3 packages 双兼容）。
type npmLockFile struct {
	LockfileVersion int `json:"lockfileVersion"`
	Packages        map[string]struct {
		Version     string `json:"version"`
		Name        string `json:"name"` // alias 依赖的真实名（v3）
		Dev         bool   `json:"dev"`
		DevOptional bool   `json:"devOptional"`
	} `json:"packages"`
	Dependencies map[string]struct {
		Version string `json:"version"`
		Dev     bool   `json:"dev"`
	} `json:"dependencies"`
}

// ParseNpmLock 解析 package-lock.json。返回锁定依赖列表。
func ParseNpmLock(data []byte, rel string) ([]*Dep, error) {
	var f npmLockFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, err
	}
	deps := make([]*Dep, 0, 64)
	add := func(name, version string, dev bool) {
		if len(deps) >= maxDepsPerFile {
			return
		}
		name = strings.TrimSpace(name)
		version = strings.TrimSpace(version)
		if name == "" || !npmVersionExact(version) {
			return // git/file/url/alias/坏版本：诚实跳过
		}
		deps = append(deps, &Dep{
			Name: name, Version: version, RawVersion: version,
			Ecosystem: EcoNPM, Resolved: true, Trusted: true,
			Dev: dev, Source: "package-lock", RelPath: rel,
		})
	}

	// v2/v3：packages map，键形如 "node_modules/lodash" 或嵌套
	// "node_modules/a/node_modules/@scope/b"——取最后一个 node_modules/ 段。
	for key, ent := range f.Packages {
		if key == "" || key == "/" {
			continue // 根工程自身
		}
		name := npmNameFromPath(key)
		if name == "" {
			continue
		}
		// alias 依赖（version 为 "npm:real@1.2.3" 或带 name 字段）跳过：
		// 实际安装坐标与声明名不一致，统计口径复杂，如实不入库。
		if strings.HasPrefix(ent.Version, "npm:") || ent.Name != "" {
			continue
		}
		add(name, ent.Version, ent.Dev || ent.DevOptional)
	}

	// v1：dependencies map，键即包名。
	if len(f.Packages) == 0 {
		for name, ent := range f.Dependencies {
			add(name, ent.Version, ent.Dev)
		}
	}
	return deps, nil
}

// npmNameFromPath 从 packages 键提取包名（最后一个 node_modules/ 段）。
func npmNameFromPath(key string) string {
	idx := strings.LastIndex(key, "node_modules/")
	if idx < 0 {
		return ""
	}
	name := key[idx+len("node_modules/"):]
	if name == "" || strings.HasPrefix(name, "@") && !strings.Contains(name, "/") {
		// "@scope" 截断（嵌套路径切一半）：非法，跳过
		return ""
	}
	return name
}

// npmVersionExact 版本是否为可锁定的精确 registry 版本（1.2.3 / 1.2.3-beta.1）。
func npmVersionExact(v string) bool {
	if v == "" || strings.ContainsAny(v, ":/ ") {
		return false // github: file: http 链接与带空格的坏值
	}
	if !strings.ContainsAny(v, "0123456789") {
		return false
	}
	// 主版本必须以数字开头
	i := 0
	for i < len(v) && v[i] >= '0' && v[i] <= '9' {
		i++
	}
	return i > 0
}

// ParseNpmPackageJSON 解析 package.json 声明依赖（dependencies +
// devDependencies）。Trusted=false（声明≠安装）；范围版本 Resolved=false。
func ParseNpmPackageJSON(data []byte, rel string) ([]*Dep, error) {
	var pkg struct {
		Name            string            `json:"name"`
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if err := json.Unmarshal(data, &pkg); err != nil {
		return nil, err
	}
	deps := make([]*Dep, 0, 16)
	appendSection := func(m map[string]string, dev bool) {
		for name, rv := range m {
			if len(deps) >= maxDepsPerFile {
				return
			}
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			resolved := npmVersionExact(strings.TrimSpace(rv))
			ver := ""
			if resolved {
				ver = strings.TrimSpace(rv)
			}
			deps = append(deps, &Dep{
				Name: name, Version: ver,
				RawVersion: rv, Ecosystem: EcoNPM, Resolved: resolved, Trusted: false,
				Dev: dev, Source: "package.json", RelPath: rel,
			})
		}
	}
	appendSection(pkg.Dependencies, false)
	appendSection(pkg.DevDependencies, true)
	return deps, nil
}
