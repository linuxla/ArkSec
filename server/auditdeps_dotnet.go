// =====================================================================
// server · .NET 程序集（bin/*.dll）组件识别（SCA 多语言增量）
//
// 不反编译、不引第三方库：用 debug/pe 打开 PE，在 .rsrc 段里按
// UTF-16LE 字面量定位 VS_VERSIONINFO 的 FileVersion / ProductVersion
// 键值对（.NET 程序集与原生 DLL 都会带）。解析不出版本时诚实留空
// （不猜版本 → 不参与 CVE 匹配，仅展示坐标）。
//
// 语义：bin 里的 DLL 名 ≠ NuGet 包名（虽然多数一致），来源标
// "dll 程序集"（GAVSource=manifest）→ CVE 命中标 review，与 pom
// 声明同级诚实化。
// =====================================================================
package server

import (
	"bytes"
	"debug/pe"
	"path/filepath"
	"strings"
	"unicode/utf16"
)

// scanDotNetDLL 从 PE .rsrc 的 VERSIONINFO 提取程序集文件名与版本。
// version 为空 = 无版本元数据（诚实化：调用方不入 CVE 匹配）。
func scanDotNetDLL(path string) (name, version string) {
	base := filepath.Base(path)
	name = strings.TrimSuffix(base, filepath.Ext(base))

	f, err := pe.Open(path)
	if err != nil {
		return name, ""
	}
	defer f.Close()

	for _, s := range f.Sections {
		if s.Name != ".rsrc" {
			continue
		}
		data, err := s.Data()
		if err != nil || len(data) == 0 {
			return name, ""
		}
		// .NET 程序集 NuGet 坐标版本通常与 FileVersion（AssemblyVersion）
		// 一致；ProductVersion 作为兜底。
		if v := verInfoString(data, "FileVersion"); v != "" {
			return name, v
		}
		if v := verInfoString(data, "ProductVersion"); v != "" {
			return name, v
		}
		return name, ""
	}
	return name, ""
}

// verInfoString 在 .rsrc 数据里找 UTF-16LE 的 key\0，取其后（按 4 字节
// 对齐）的 UTF-16LE 值串。带版本形状校验（至少一个数字、长度上限），
// 避免把无关 UTF-16 文本当版本。
func verInfoString(data []byte, key string) string {
	keyBytes := utf16LEBytes(key + "\x00")
	from := 0
	for {
		idx := bytes.Index(data[from:], keyBytes)
		if idx < 0 {
			return ""
		}
		start := from + idx + len(keyBytes)
		// VS_VERSIONINFO 键后按 4 字节边界对齐再放值（结构内部相对对齐，
		// .rsrc 段首本身对齐，段内偏移近似即可；取错则下轮继续找）。
		p := start
		for _, cand := range []int{(p + 3) &^ 3, p} {
			if v := readUTF16LE(data[cand:], 64); versionLike(v) {
				return v
			}
		}
		from = start
	}
}

// readUTF16LE 读取以 \0\0 结尾的 UTF-16LE 串，limit 为字符数上限。
func readUTF16LE(b []byte, limit int) string {
	units := make([]uint16, 0, limit)
	for i := 0; i+1 < len(b) && len(units) < limit; i += 2 {
		u := uint16(b[i]) | uint16(b[i+1])<<8
		if u == 0 {
			break
		}
		units = append(units, u)
	}
	return string(utf16.Decode(units))
}

// versionLike 值形状校验：非空、含数字、长度合理、无控制字符。
func versionLike(v string) bool {
	if v == "" || len(v) > 40 {
		return false
	}
	hasDigit := false
	for _, r := range v {
		if r >= '0' && r <= '9' {
			hasDigit = true
		}
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return hasDigit
}

func utf16LEBytes(s string) []byte {
	us := utf16.Encode([]rune(s))
	b := make([]byte, 0, len(us)*2)
	for _, u := range us {
		b = append(b, byte(u), byte(u>>8))
	}
	return b
}

// dotNetDLLName 程序集展示坐标：DLL 名即 artifact（NuGet 包名多数一致）。
func dotNetDLLName(path string) string {
	return strings.TrimSuffix(filepath.Base(path), filepath.Ext(filepath.Base(path)))
}
