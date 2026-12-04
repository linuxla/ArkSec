package db

import "strings"

// escapeLike 转义 LIKE/ILIKE 模式元字符（审计加固 V-10）：LIKE 查询的值全部走
// 参数化绑定，注入面已经关闭，但 % 与 _ 会改变匹配语义（通配符注入——仅影响
// 检索行为，无注入风险）。PostgreSQL LIKE 的默认转义符是反斜杠，因此转义后的
// 值按字面匹配，无需额外 ESCAPE 子句。findings.go / chat_mentions.go 既有的
// 内联 Replacer 统一收编到这里。
func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}
