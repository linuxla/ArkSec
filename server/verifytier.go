package server

// 代码审计 · 六档终认状态机（Phase A，评估文档 3.3 节）：
// 把「攻击是否成功」的判定收敛为 Crucible 式分级结论，替代旧三态。
//
//	confirmed      已确认（沙箱攻击成功 / 重放特征命中且与基线存在差异）
//	partial        部分确认（仅诊断信号：响应与基线有差异但无特征命中）
//	reachable      代码可达（白盒推演通过但未执行，AI 复核确认口径）
//	not_reproduced 未复现（验证失败但保留漏洞——绝不因验证失败删漏洞）
//	false_positive 误报（白盒推演不通；由人工/AI 复核降档，不由执行器判定）
//	（legacy：verified / unverified / not_reachable 历史行保留只读兼容）
//
// 铁律（与 DeepAudit 的关键分歧）：验证失败只能降档，永不删除漏洞。

import "strings"

// verifyTierLatest 当前写入侧使用的档位集合（旧三态仅兼容读）。
const (
	tierConfirmed      = "confirmed"
	tierPartial        = "partial"
	tierReachable      = "reachable"
	tierNotReproduced  = "not_reproduced"
	tierFalsePositive  = "false_positive"
	tierLegacyVerified = "verified"
)

// tierFromVerdictText 由执行器的人类可读结论推断档位（沙箱/重放共用）。
func tierFromVerdictText(verdict string) string {
	switch {
	case strings.Contains(verdict, "已确认"):
		return tierConfirmed
	case strings.Contains(verdict, "部分确认"):
		return tierPartial
	case strings.Contains(verdict, "代码可达"):
		return tierReachable
	case strings.Contains(verdict, "误报"):
		return tierFalsePositive
	case strings.Contains(verdict, "未复现"):
		return tierNotReproduced
	default:
		return "" // 未判定/执行失败等：不覆盖 verify_result，保留原值
	}
}

// replayTier 重放基线差异比对 → 档位：
//   - 特征命中 + 与基线有差异 → confirmed（攻击成功，且排除了「响应本来就这样」）；
//   - 特征命中 + 与基线相同   → partial（诊断信号：标记是响应固有内容）；
//   - 无特征命中 + 有差异     → partial（响应行为改变但未见特征）；
//   - 无特征命中 + 无差异     → not_reproduced。
func replayTier(hit, diffBaseline bool) string {
	switch {
	case hit && diffBaseline:
		return tierConfirmed
	case hit:
		return tierPartial
	case diffBaseline:
		return tierPartial
	default:
		return tierNotReproduced
	}
}

// baselineRaw 构造基线请求报文：把载荷替换为等长无害填充（保持请求形态）。
// 载荷为空或不在报文中时返回空串（跳过基线比对）。
func baselineRaw(raw, payload string) string {
	if strings.TrimSpace(payload) == "" || !strings.Contains(raw, payload) {
		return ""
	}
	filler := strings.Repeat("A", len(payload))
	return strings.Replace(raw, payload, filler, 1)
}

// respSame 两次响应是否视为相同（状态码 + 响应体全等）。
func respSame(status1 int, body1 []byte, status2 int, body2 []byte) bool {
	return status1 == status2 && string(body1) == string(body2)
}
