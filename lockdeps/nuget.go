// =====================================================================
// lockdeps · NuGet 生态解析器（SCA 多语言增量）
//
//   - packages.config：NuGet 经典声明清单（XML <package id version>）。
//     用户工程明文钉版坐标 → Trusted=true。
//   - *.csproj：MSBuild 工程文件中的 <PackageReference Include Version>
//     （新式 SDK 风格工程的声明清单）。声明 ≠ 安装 → Trusted=false，
//     命中标 review；版本缺失（集中版本管理）→ Resolved=false。
//
// 解析原则与包内其他解析器一致：纯 Go 标准库，尽力而为的最小解析，
// 解析不了的部分如实标注，绝不猜测。XML 声明为 GBK/GB2312 的旧工程
// 文件剥掉 encoding 标注后再解（坐标均为 ASCII 属性值，中文只在
// 注释/元数据中出现，不影响解析）。
// =====================================================================
package lockdeps

import (
	"bytes"
	"encoding/xml"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"
)

// EcoNuGet / EcoPackagist / EcoRubyGems 新增生态常量（OSV 生态名映射在 server 侧做）。
const (
	EcoNuGet     = "nuget"
	EcoPackagist = "packagist"
	EcoRubyGems  = "rubygems"
)

// maxCompRefs 单 csproj 组件引用上限（防御异常工程文件）。
const maxCompRefs = 1000

// utf8OrGBK 宽松转码：合法 UTF-8 原样返回；否则剥掉 XML 声明里的 GBK
// encoding 标注（避免 xml.Unmarshal 按 GBK 拒读），ASCII 坐标不受影响。
func utf8OrGBK(data []byte) []byte {
	if utf8.Valid(data) {
		return data
	}
	s := xmlDeclGBK.ReplaceAllString(string(data), "")
	return []byte(s)
}

var xmlDeclGBK = regexp.MustCompile(`(?is)<\?xml[^>]*encoding\s*=\s*"(?:gb2312|gbk|windows-1252|iso-8859-1)"[^>]*\?>`)

type nugetPackagesConfig struct {
	Packages []struct {
		ID      string `xml:"id,attr"`
		Version string `xml:"version,attr"`
	} `xml:"package"`
}

// ParsePackagesConfig 解析 NuGet packages.config。坐标完整（id+version）
// → Resolved=true / Trusted=true（用户工程明文钉版）。
func ParsePackagesConfig(data []byte, relPath string) ([]*Dep, error) {
	var cfg nugetPackagesConfig
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = false
	// 旧 VS 工程常见 gb2312/gbk 声明：坐标均为 ASCII，非法 UTF-8 字节
	// （注释/元数据里的中文）宽松替换，不影响 id/version 解析。
	dec.CharsetReader = func(charset string, input io.Reader) (io.Reader, error) {
		b, err := io.ReadAll(input)
		if err != nil {
			return nil, err
		}
		if !utf8.Valid(b) {
			b = []byte(strings.ToValidUTF8(string(b), "?"))
		}
		return bytes.NewReader(b), nil
	}
	if err := dec.Decode(&cfg); err != nil {
		return nil, err
	}
	deps := make([]*Dep, 0, len(cfg.Packages))
	for _, p := range cfg.Packages {
		if p.ID == "" {
			continue
		}
		if len(deps) >= maxDepsPerFile {
			break
		}
		deps = append(deps, &Dep{
			Name:      p.ID,
			Version:   strings.TrimSpace(p.Version),
			Ecosystem: EcoNuGet,
			Resolved:  p.Version != "",
			Trusted:   true,
			Source:    "packages.config",
			RelPath:   relPath,
		})
	}
	return deps, nil
}

// compRefRe 抓取 <PackageReference ...> 起始标签（含跨行属性；Include 与
// Version 属性顺序无关）。新式 csproj 带 xmlns 命名空间，但标签名本身
// 无前缀，regexp 直接可用。
var (
	compRefRe = regexp.MustCompile(`(?is)<PackageReference\b([^>]*)/>?`)
	attrRe    = func(attr string) *regexp.Regexp {
		return regexp.MustCompile(`(?i)\b` + attr + `\s*=\s*"([^"]*)"`)
	}
)

// ParseCSProj 解析 csproj 中的 PackageReference（SDK 风格声明清单）。
// Include+Version 齐全 → Resolved=true；Version 缺失（集中版本管理）
// → Resolved=false，诚实不猜。声明 ≠ 安装 → Trusted=false。
func ParseCSProj(data []byte, relPath string) ([]*Dep, error) {
	src := utf8OrGBK(data)
	if !utf8.Valid(src) {
		return nil, &xml.SyntaxError{Msg: "非 UTF-8/GBK 文本", Line: 0}
	}
	matches := compRefRe.FindAllStringSubmatch(string(src), maxCompRefs)
	deps := make([]*Dep, 0, len(matches))
	incRe := attrRe("Include")
	verRe := attrRe(`Version`)
	seen := map[string]bool{}
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		attrs := m[1]
		inc := incRe.FindStringSubmatch(attrs)
		if inc == nil {
			continue
		}
		name := strings.TrimSpace(inc[1])
		if name == "" || seen[name] {
			continue
		}
		if len(deps) >= maxDepsPerFile {
			break
		}
		seen[name] = true
		ver := ""
		if sm := verRe.FindStringSubmatch(attrs); sm != nil {
			ver = strings.TrimSpace(sm[1])
		}
		deps = append(deps, &Dep{
			Name:       name,
			Version:    ver,
			RawVersion: ver,
			Ecosystem:  EcoNuGet,
			Resolved:   ver != "" && !strings.ContainsAny(ver, "*[], ()"),
			Trusted:    false,
			Source:     "csproj",
			RelPath:    relPath,
		})
	}
	return deps, nil
}
