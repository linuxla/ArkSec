//go:build embedui

package server

// 内置默认技能库，随生产 `-tags embedui` 构建嵌入单一二进制。构建时 repo 的
// `skills/` 目录被拷贝到 `server/skillsdist/`（与 server/webui/dist 同思路），
// 首次运行时物化（seed-if-missing）到可写技能目录——这样全新部署只需一个二进制
// 就带全技能库，不依赖开发机上的外部文件。（自 antifox 上游移植，去知识库依赖。）

import (
	"embed"
	"io/fs"
	"log"
	"os"
	"path/filepath"
)

//go:embed all:skillsdist
var embeddedSkills embed.FS

// materializeEmbeddedSkills 把每个嵌入的默认 skill 写入 skillDir（仅当目录不存在，
// seed-if-missing）。已有技能与用户编辑永不覆盖。
func materializeEmbeddedSkills(skillDir string) {
	root, err := fs.Sub(embeddedSkills, "skillsdist")
	if err != nil {
		return
	}
	entries, err := fs.ReadDir(root, ".")
	if err != nil {
		return
	}
	seeded := 0
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		if _, err := os.Stat(filepath.Join(skillDir, name)); err == nil {
			continue // already present → keep (never clobber edits)
		}
		if err := writeEmbeddedSkill(root, name, skillDir); err != nil {
			log.Printf("[skill] 物化 %s 失败: %v", name, err)
			continue
		}
		seeded++
	}
	if seeded > 0 {
		log.Printf("[skill] 物化内置 skill %d 个 → %s", seeded, skillDir)
	}
}

func writeEmbeddedSkill(root fs.FS, name, skillDir string) error {
	return fs.WalkDir(root, name, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		target := filepath.Join(skillDir, filepath.FromSlash(p))
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := fs.ReadFile(root, p)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
}
