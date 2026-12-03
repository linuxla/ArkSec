//go:build !embedui

package server

// Dev 构建（无 `embedui` tag）直接从磁盘读技能（ARTEX_SKILL_DIR / repo skills/），
// 没有需要从二进制物化的内容。
func materializeEmbeddedSkills(string) {}
