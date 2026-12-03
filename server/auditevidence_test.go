package server

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestEvidenceRankAndPromotion(t *testing.T) {
	if EvidenceRank(EvidenceE0) != 0 || EvidenceRank(EvidenceE3) != 3 {
		t.Fatalf("unexpected ranks: E0=%d E3=%d", EvidenceRank(EvidenceE0), EvidenceRank(EvidenceE3))
	}
	if EvidenceRank("E9") != 0 {
		t.Fatalf("unknown level should default to E0 rank, got %d", EvidenceRank("E9"))
	}
	if !EvidenceCanPromote(EvidenceE0, EvidenceE2) {
		t.Fatal("E0 -> E2 should be allowed")
	}
	if EvidenceCanPromote(EvidenceE3, EvidenceE2) {
		t.Fatal("E3 -> E2 must not be promoted (downgrade)")
	}
	if EvidenceCanPromote(EvidenceE2, EvidenceE2) {
		t.Fatal("same level should not count as promotion")
	}
	if got := TierForEvidence(EvidenceE2); got != tierPartial {
		t.Fatalf("E2 should map to partial, got %q", got)
	}
	if got := TierForEvidence(EvidenceE3); got != tierConfirmed {
		t.Fatalf("E3 should map to confirmed, got %q", got)
	}
	if got := TierForEvidence(EvidenceE0); got != "" {
		t.Fatalf("E0 should not override verify_result, got %q", got)
	}
}

func TestInferEvidenceFromVerify(t *testing.T) {
	cases := []struct {
		name      string
		verify    string
		vres      string
		aiVerdict string
		want      string
	}{
		{
			name: "static only", verify: `{}`, want: EvidenceE0,
		},
		{
			name: "fresh verifier confirmed gives E1", verify: `{}`,
			aiVerdict: "confirmed", want: EvidenceE1,
		},
		{
			// 闭环验证原则：未连接真实目标的 harness 命中只是「脚本可运行」，
			// 不作为漏洞确认依据，不升档（历史 E2 行保持不变，不降档）。
			name:   "sandbox harness hit without real target gives no promotion",
			verify: `{"sandbox":{"status":"done","confirmed":true,"evidence":"uid=root","network":"none"}}`,
			want:   EvidenceE0,
		},
		{
			// 闭环验证原则：只有隔离环境中对真实靶场目标实际触发才给 E3。
			name:   "sandbox hit against real intranet target gives E3",
			verify: `{"sandbox":{"status":"done","confirmed":true,"evidence":"EXPLOIT_CONFIRMED: uid=root","network":"intranet","target":"http://172.30.0.3:8080"}}`,
			want:   EvidenceE3,
		},
		{
			// network=intranet 但 target 为空（历史脏数据/未完成验证）：不视为真实触发。
			name:   "sandbox intranet hit without target gives no promotion",
			verify: `{"sandbox":{"status":"done","confirmed":true,"network":"intranet"}}`,
			want:   EvidenceE0,
		},
		{
			name:   "dynamic confirmed gives E3",
			verify: `{"dynamic":{"status":"done","verdict":"已确认（特征命中且与基线存在差异）"}}`,
			want:   EvidenceE3,
		},
		{
			name:   "dynamic partial must not give E3",
			verify: `{"dynamic":{"status":"done","verdict":"部分确认（特征为响应固有内容，未见攻击差异）"}}`,
			want:   EvidenceE0,
		},
		{
			name:   "dynamic confirmed wins over sandbox",
			verify: `{"dynamic":{"status":"done","verdict":"已确认（特征命中且与基线存在差异）"},"sandbox":{"status":"done","confirmed":true}}`,
			want:   EvidenceE3,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := &db.AuditVuln{
				Verify:       json.RawMessage(tc.verify),
				VerifyResult: tc.vres,
				AIVerdict:    tc.aiVerdict,
			}
			got, detail := InferEvidenceFromVerify(v)
			if got != tc.want {
				t.Fatalf("want %s, got %s (detail: %+v)", tc.want, got, detail)
			}
			if detail.Source == "" || detail.Reason == "" {
				t.Fatalf("detail should carry source and reason: %+v", detail)
			}
		})
	}
}

func TestEvidenceDetailRoundTrip(t *testing.T) {
	d := NewEvidenceDetail("sandbox", "沙箱命中", "hit1", "hit2")
	b, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	var out EvidenceDetail
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.Source != "sandbox" || len(out.Signals) != 2 {
		t.Fatalf("round trip failed: %+v", out)
	}
}
