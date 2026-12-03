package server

// 代码审计 · E0-E3 证据强度模型：
// 把「证据有多硬」和「结论是什么」拆成两个正交维度，避免把沙箱里的
// harness 命中（E2）当成目标系统端到端可利用（E3）。
//
//	E0 静态命中       —— 仅静态分析/LLM 发现，无运行证据
//	E1 sink 可达      —— 白盒推演或独立复核确认路径可达，未执行
//	E2 沙箱命中       —— 通用沙箱里 mock/harness 执行并出现输出特征，非目标环境
//	E3 目标端复现     —— 真实目标服务上特征命中且与基线存在差异（dynamic verify）
//
// 铁律：证据等级只按来源单调抬升；沙箱永远不能产出 E3；验证失败不删漏洞。

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

const (
	EvidenceE0 = "E0"
	EvidenceE1 = "E1"
	EvidenceE2 = "E2"
	EvidenceE3 = "E3"
)

// EvidenceSpec 是单个证据等级的展示与裁决口径。
type EvidenceSpec struct {
	Rank       int
	Label      string
	Summary    string
	VerifyTier string // 该等级允许写入的 verify_result 档位；空串表示不覆盖
	HumanHint  string // 前端提示：还差什么才能升级
}

var evidenceSpecs = map[string]EvidenceSpec{
	EvidenceE0: {0, "静态命中", "仅静态分析发现，尚无运行证据", "", "需人工确认代码路径与触发条件"},
	EvidenceE1: {1, "代码可达", "白盒推演/独立复核确认 sink 可达，但未执行运行时验证", tierReachable, "代码路径成立，仍需运行时验证"},
	EvidenceE2: {2, "沙箱命中", "（历史遗留）通用沙箱 harness 命中：未连接真实目标的脚本自证，不作为漏洞确认依据", tierPartial, "历史遗留档位：需人工确认真实可利用性"},
	EvidenceE3: {3, "目标端复现", "目标服务上特征命中且与基线存在差异", tierConfirmed, "已在目标端复现，可进入人工终审"},
}

// EvidenceSpecOf 未知等级一律按 E0 处理，避免脏值抬高证据。
func EvidenceSpecOf(level string) EvidenceSpec {
	if spec, ok := evidenceSpecs[strings.ToUpper(strings.TrimSpace(level))]; ok {
		return spec
	}
	return evidenceSpecs[EvidenceE0]
}

func EvidenceRank(level string) int { return EvidenceSpecOf(level).Rank }

// EvidenceCanPromote 只允许单调抬升；同级重复写入没有意义。
func EvidenceCanPromote(current, next string) bool {
	return EvidenceRank(next) > EvidenceRank(current)
}

// TierForEvidence 把证据等级映射成 verify_result 建议档位。
// E0 返回空串表示不覆盖既有 verify_result。
func TierForEvidence(level string) string { return EvidenceSpecOf(level).VerifyTier }

// EvidenceDetail 落库明细，用于前端解释「凭什么给这个等级」。
type EvidenceDetail struct {
	Source  string   `json:"source"` // static | fresh_verifier | sandbox | dynamic
	Reason  string   `json:"reason"`
	Signals []string `json:"signals,omitempty"`
	At      string   `json:"at"`
}

func NewEvidenceDetail(source, reason string, signals ...string) EvidenceDetail {
	return EvidenceDetail{
		Source:  source,
		Reason:  reason,
		Signals: signals,
		At:      time.Now().Format("2006-01-02 15:04:05"),
	}
}

// verifySubMap 从 verify JSONB 中取子对象（dynamic / sandbox），容错空值。
func verifySubMap(verify json.RawMessage, key string) map[string]any {
	out := map[string]any{}
	var top map[string]json.RawMessage
	if json.Unmarshal(verify, &top) != nil {
		return out
	}
	if raw, ok := top[key]; ok {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func anyString(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func anyBool(v any) bool {
	b, _ := v.(bool)
	return b
}

// InferEvidenceFromVerify 依据 verify 子对象推断当前证据等级。
// 闭环验证原则：只有「隔离环境中对真实靶场目标实际触发」——sandbox intranet
// 命中（EXPLOIT_CONFIRMED 且证据留存）或 dynamic 真实目标重放命中——才给 E3；
// 未连接真实目标的沙箱 harness 命中只是「脚本可运行」，不再作为证据升级
// 依据（历史遗留的 E2 行保持不变，不降档）。
func InferEvidenceFromVerify(v *db.AuditVuln) (string, EvidenceDetail) {
	if v == nil {
		return EvidenceE0, NewEvidenceDetail("static", "漏洞对象为空")
	}

	dy := verifySubMap(v.Verify, "dynamic")
	if strings.EqualFold(anyString(dy["status"]), "done") {
		verdict := anyString(dy["verdict"])
		if strings.Contains(verdict, "已确认") && !strings.Contains(verdict, "部分确认") {
			return EvidenceE3, NewEvidenceDetail("dynamic",
				"目标端特征命中且与基线存在差异："+verdict,
				"http-feature-hit", "baseline-diff")
		}
	}

	sb := verifySubMap(v.Verify, "sandbox")
	if strings.EqualFold(anyString(sb["status"]), "done") && anyBool(sb["confirmed"]) &&
		anyString(sb["network"]) == "intranet" && anyString(sb["target"]) != "" {
		signals := []string{"target-exploit-hit"}
		if ev := anyString(sb["evidence"]); ev != "" {
			signals = append(signals, ev)
		}
		signals = append(signals, "target="+anyString(sb["target"]), "network=intranet")
		return EvidenceE3, NewEvidenceDetail("sandbox",
			"隔离环境实际触发：POC 对真实靶场目标攻击成功（EXPLOIT_CONFIRMED），执行日志与证据已留存", signals...)
	}

	if v.VerifyResult == tierReachable || v.AIVerdict == "confirmed" {
		return EvidenceE1, NewEvidenceDetail("fresh_verifier",
			"白盒复核确认代码路径可达，但尚无运行时执行证据")
	}

	return EvidenceE0, NewEvidenceDetail("static", "仅有静态命中证据")
}

// PromoteVulnEvidence 仅在证据强度提升时落库，防止低强度来源覆盖高强度结论。
// 返回是否发生了升级。
func PromoteVulnEvidence(st *db.AuditStore, v *db.AuditVuln, level string, detail EvidenceDetail) (bool, error) {
	if st == nil || v == nil || !EvidenceCanPromote(v.EvidenceLevel, level) {
		return false, nil
	}
	if err := st.SetVulnEvidence(v.ID, level, detail); err != nil {
		return false, err
	}
	v.EvidenceLevel = level
	return true, nil
}

// ReconcileProjectEvidence 扫描收口后的证据对账：存量行默认 E0，按 verify
// 推断并单调抬升。只有真实目标实际触发（sandbox intranet 命中 / dynamic 命中）
// 才抬到 E3；harness 命中不再抬档；人工终审的 verify_result 不受影响。
func ReconcileProjectEvidence(st *db.AuditStore, projectID int64) {
	if st == nil || projectID <= 0 {
		return
	}
	vulns, _, err := st.ListVulns(db.AuditVulnFilter{ProjectID: projectID, Limit: 10000})
	if err != nil {
		return
	}
	for _, v := range vulns {
		level, detail := InferEvidenceFromVerify(v)
		if _, err := PromoteVulnEvidence(st, v, level, detail); err != nil {
			continue
		}
	}
}
