package server

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/encoding/simplifiedchinese"
)

// 源码编码归一化：Windows 打的包常见 GBK 文件名 + GBK 文本。
// ① BuildKit 构建上下文经 gRPC 传输时拒绝非 UTF-8 路径（docker build 直接失败）；
// ② mono CodeDom 在无 BOM 时按 Latin1 读 .cs，UTF-8 中文字节 0x85 被误判为
//
//	NEL 行终止符，切断代码行产生 CS1525。这里统一在构建前一次性修好，
//	用户无需重新上传源码包。
var sourceTextExt = map[string]bool{
	".cs": true, ".aspx": true, ".ascx": true, ".master": true, ".ashx": true,
	".config": true, ".xml": true, ".js": true, ".html": true, ".htm": true,
	".css": true, ".txt": true, ".sitemap": true, ".resx": true, ".browser": true,
}

// 需要 UTF-8 BOM 的编译单元（mono/xsp4 动态编译）
var sourceCompileExt = map[string]bool{
	".cs": true, ".aspx": true, ".ascx": true, ".master": true, ".ashx": true,
}

type sourceNormalizeStats struct {
	Names int
	Texts int
	BOMs  int
}

// decodeSourceName 非法 UTF-8 路径名按 GBK→UTF-8 解码；仍不可解时用替换符
// 保证路径合法（BuildKit 要求）。
func decodeSourceName(name string) string {
	if utf8.ValidString(name) {
		return name
	}
	if decoded, err := simplifiedchinese.GBK.NewDecoder().String(name); err == nil && utf8.ValidString(decoded) {
		return decoded
	}
	return strings.ToValidUTF8(name, "_")
}

// normalizeSourceEncoding 递归归一化 root 下的文件名与文本编码（幂等）。
// 子目录先递归再改名，避免父目录重命名后子路径失效；符号链接一律跳过。
func normalizeSourceEncoding(root string, logf func(string, ...any)) (sourceNormalizeStats, error) {
	var stats sourceNormalizeStats
	var walk func(string) error
	walk = func(dir string) error {
		ents, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, e := range ents {
			full := filepath.Join(dir, e.Name())
			info, err := e.Info()
			if err != nil || info.Mode()&os.ModeSymlink != 0 {
				continue // 符号链接不跟随（安全边界与解压一致）
			}
			if e.IsDir() {
				if err := walk(full); err != nil {
					return err
				}
			} else {
				ext := strings.ToLower(filepath.Ext(e.Name()))
				if sourceTextExt[ext] && info.Size() <= 32<<20 {
					data, rerr := os.ReadFile(full)
					if rerr == nil {
						changed := false
						if !utf8.Valid(data) {
							if decoded, derr := simplifiedchinese.GBK.NewDecoder().Bytes(data); derr == nil && utf8.Valid(decoded) {
								data = decoded
							} else {
								data = []byte(strings.ToValidUTF8(string(data), "\uFFFD"))
							}
							changed = true
						}
						if sourceCompileExt[ext] && !bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}) {
							data = append([]byte{0xEF, 0xBB, 0xBF}, data...)
							stats.BOMs++
							changed = true
						}
						if changed {
							if werr := os.WriteFile(full, data, info.Mode().Perm()); werr != nil {
								return fmt.Errorf("写入 %s 失败：%w", e.Name(), werr)
							}
							stats.Texts++
						}
					}
				}
			}
			// 文件名归一化（目录递归完成后再改自身）
			decoded := decodeSourceName(e.Name())
			if decoded != e.Name() {
				dst := filepath.Join(dir, decoded)
				if _, statErr := os.Stat(dst); statErr == nil {
					return fmt.Errorf("归一化文件名冲突：%s → %s", e.Name(), decoded)
				}
				if rerr := os.Rename(full, dst); rerr != nil {
					return fmt.Errorf("重命名 %q 失败：%w", e.Name(), rerr)
				}
				stats.Names++
			}
		}
		return nil
	}
	if err := walk(root); err != nil {
		return stats, err
	}
	if logf != nil && (stats.Names > 0 || stats.Texts > 0) {
		logf("源码编码归一化完成：文件名 %d 个、文本 %d 个（含 BOM %d 个）", stats.Names, stats.Texts, stats.BOMs)
	}
	return stats, nil
}
