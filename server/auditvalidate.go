package server

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Go 版确定性校验器：替代 Cloudflare skill 的 validate-coverage-ledger.cjs /
// validate-findings.cjs，保持 ArkSec 单二进制交付。校验器不做发现，只做证伪：
// 任何结构或语义不一致都阻断后续阶段。

var auditFingerprintRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+\-]*$`)

const (
	AuditVerdictConfirmed       = "confirmed"
	AuditVerdictNeedsValidation = "needs_validation"
	AuditVerdictRejected        = "rejected"
)

// AuditTraceStep 是一条有序证据链上的单步。多步链必须以 entrypoint 开始、
// sink 结束，中间只允许 propagation。
type AuditTraceStep struct {
	Kind string `json:"kind"`
	Path string `json:"path"`
	Line int    `json:"line"`
}

// AuditFindingRecord 是 Cloudflare finding 三态在 ArkSec 的内部表示。
// 它与 verify_result 正交：本结构表达 AI 证据裁决，verify_result 表达沙箱/人工终认。
type AuditFindingRecord struct {
	Fingerprint      string           `json:"fingerprint"`
	Title            string           `json:"title"`
	Verdict          string           `json:"verdict"`
	RootCause        string           `json:"root_cause"`
	ClaimedRootCause string           `json:"claimed_root_cause"`
	Description      string           `json:"description"`
	Blocker          string           `json:"blocker"`
	Reason           string           `json:"reason"`
	Trace            []AuditTraceStep `json:"trace"`
	Evidence         []string         `json:"evidence"`
	Conditions       []string         `json:"conditions"`
	Severity         string           `json:"severity"`
	Confidence       string           `json:"confidence"`
	ValidationPlan   []string         `json:"validation_plan"`
}

// validAuditFingerprint 拒绝行号、wave、agent、严重程度或裁决名进入指纹。
func validAuditFingerprint(fp string) bool {
	return auditFingerprintRE.MatchString(fp) && len(fp) <= 200
}

// ValidateCoverageLedger 校验账本结构与状态一致性。
func ValidateCoverageLedger(units []db.AuditCoverageUnit, meta *db.AuditRunMetadata) error {
	var errs []error
	seen := make(map[string]bool, len(units))
	for i, u := range units {
		tag := fmt.Sprintf("coverage[%d]", i)
		if u.CoverageID == "" {
			errs = append(errs, fmt.Errorf("%s: coverage_id 为空", tag))
		} else {
			if seen[u.CoverageID] {
				errs = append(errs, fmt.Errorf("%s: 重复 coverage_id %q", tag, u.CoverageID))
			}
			seen[u.CoverageID] = true
			tag = u.CoverageID
		}
		switch u.State {
		case "planned", "in_progress", "covered", "candidate", "blocked", "deferred", "out_of_scope":
		default:
			errs = append(errs, fmt.Errorf("%s: 非法 state %q", tag, u.State))
		}
		if u.Wave < 0 {
			errs = append(errs, fmt.Errorf("%s: wave 不能为负", tag))
		}
		if u.State == "covered" && (len(u.ReviewedPaths) == 0 || len(u.Checks) == 0) {
			errs = append(errs, fmt.Errorf("%s: covered 必须有 reviewed_paths 与 checks", tag))
		}
		if u.State == "blocked" && len(u.Fingerprints) > 0 {
			errs = append(errs, fmt.Errorf("%s: blocked 不能携带 candidate 指纹", tag))
		}
		if u.State == "candidate" && len(u.Fingerprints) == 0 {
			errs = append(errs, fmt.Errorf("%s: candidate 必须绑定指纹", tag))
		}
		if (u.State == "deferred" || u.State == "out_of_scope") && strings.TrimSpace(u.Reason) == "" {
			errs = append(errs, fmt.Errorf("%s: %s 必须给出 reason", tag, u.State))
		}
		for _, fp := range u.Fingerprints {
			if !validAuditFingerprint(fp) {
				errs = append(errs, fmt.Errorf("%s: 非法 fingerprint %q", tag, fp))
			}
		}
	}
	if meta != nil {
		switch meta.Profile {
		case "quick", "standard", "deep":
		default:
			errs = append(errs, fmt.Errorf("run metadata: 非法 profile %q", meta.Profile))
		}
		switch meta.RunStatus {
		case "running", "incomplete", "complete", "failed":
		default:
			errs = append(errs, fmt.Errorf("run metadata: 非法 run_status %q", meta.RunStatus))
		}
		if meta.RunStatus == "incomplete" && strings.TrimSpace(meta.IncompleteReason) == "" {
			errs = append(errs, errors.New("run metadata: incomplete 必须给出 incomplete_reason"))
		}
		if meta.RunStatus == "complete" {
			for _, u := range units {
				if u.State == "deferred" || u.State == "blocked" || u.State == "out_of_scope" {
					errs = append(errs, fmt.Errorf("%s: 存在未覆盖单元却声明 complete", u.CoverageID))
					break
				}
			}
		}
	}
	return errors.Join(errs...)
}

// ValidateFindings 校验 findings 三态的字段契约。confirmed 不得带 blocker；
// needs_validation 不得给 severity；rejected 必须说明 disprove 理由。
func ValidateFindings(records []AuditFindingRecord) error {
	var errs []error
	if len(records) > 1000 {
		errs = append(errs, fmt.Errorf("findings 超过 1000 条上限：%d", len(records)))
	}
	seen := make(map[string]bool, len(records))
	for i, r := range records {
		tag := fmt.Sprintf("finding[%d]", i)
		if !validAuditFingerprint(r.Fingerprint) {
			errs = append(errs, fmt.Errorf("%s: 非法 fingerprint %q", tag, r.Fingerprint))
		} else if seen[r.Fingerprint] {
			errs = append(errs, fmt.Errorf("%s: 重复 fingerprint %q", tag, r.Fingerprint))
		}
		seen[r.Fingerprint] = true
		if r.Title == "" {
			errs = append(errs, fmt.Errorf("%s: title 为空", tag))
		}
		if err := validateTrace(r.Trace); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", tag, err))
		}
		if len(r.Evidence) == 0 {
			errs = append(errs, fmt.Errorf("%s: evidence 为空", tag))
		}
		switch r.Verdict {
		case AuditVerdictConfirmed:
			if r.RootCause == "" || r.Severity == "" {
				errs = append(errs, fmt.Errorf("%s: confirmed 必须给出 root_cause 与 severity", tag))
			}
			if r.Blocker != "" || len(r.ValidationPlan) > 0 {
				errs = append(errs, fmt.Errorf("%s: confirmed 不得携带 blocker/validation_plan", tag))
			}
		case AuditVerdictNeedsValidation:
			if strings.TrimSpace(r.Blocker) == "" || len(r.ValidationPlan) == 0 {
				errs = append(errs, fmt.Errorf("%s: needs_validation 必须给出 blocker 与 validation_plan", tag))
			}
			if r.Severity != "" {
				errs = append(errs, fmt.Errorf("%s: needs_validation 不得给出 severity", tag))
			}
			if r.RootCause != "" {
				errs = append(errs, fmt.Errorf("%s: needs_validation 只能给出 claimed_root_cause", tag))
			}
		case AuditVerdictRejected:
			if strings.TrimSpace(r.Reason) == "" {
				errs = append(errs, fmt.Errorf("%s: rejected 必须给出 reason", tag))
			}
			if r.Severity != "" || r.Blocker != "" {
				errs = append(errs, fmt.Errorf("%s: rejected 不得给出 severity/blocker", tag))
			}
		default:
			errs = append(errs, fmt.Errorf("%s: 非法 verdict %q", tag, r.Verdict))
		}
	}
	return errors.Join(errs...)
}

func validateTrace(trace []AuditTraceStep) error {
	if len(trace) == 0 {
		return errors.New("trace 为空")
	}
	if len(trace) == 1 {
		if trace[0].Kind != "entrypoint" && trace[0].Kind != "sink" {
			return fmt.Errorf("单步 trace 只能是 entrypoint 或 sink，实际 %q", trace[0].Kind)
		}
	}
	for i, st := range trace {
		if strings.TrimSpace(st.Path) == "" {
			return fmt.Errorf("trace[%d]: path 为空", i)
		}
		if i == 0 && st.Kind != "entrypoint" {
			return fmt.Errorf("trace[0]: 必须以 entrypoint 开始，实际 %q", st.Kind)
		}
		if i == len(trace)-1 && st.Kind != "sink" {
			return fmt.Errorf("trace[%d]: 必须以 sink 结束，实际 %q", i, st.Kind)
		}
		if i > 0 && i < len(trace)-1 && st.Kind != "propagation" {
			return fmt.Errorf("trace[%d]: 中间步只能是 propagation，实际 %q", i, st.Kind)
		}
	}
	return nil
}

// ValidateRunConsistency 校验账本、findings 与运行元数据之间的交叉约束。
// incomplete 扫描允许报告已独立验证的记录，但不得把未验证候选伪装成 findings。
func ValidateRunConsistency(meta *db.AuditRunMetadata, units []db.AuditCoverageUnit, records []AuditFindingRecord) error {
	var errs []error
	unitFPs := make(map[string]string, len(units))
	for _, u := range units {
		for _, fp := range u.Fingerprints {
			unitFPs[fp] = u.CoverageID
		}
	}
	recordFPs := make(map[string]bool, len(records))
	for _, r := range records {
		recordFPs[r.Fingerprint] = true
		if _, ok := unitFPs[r.Fingerprint]; !ok {
			errs = append(errs, fmt.Errorf("finding %q 不在任何 coverage unit 的候选指纹中", r.Fingerprint))
		}
	}
	if meta != nil {
		if meta.RunStatus == "complete" {
			for fp, id := range unitFPs {
				if !recordFPs[fp] {
					errs = append(errs, fmt.Errorf("coverage %s 的候选 %q 没有最终裁决", id, fp))
				}
			}
		}
		if meta.RunStatus == "incomplete" && strings.TrimSpace(meta.IncompleteReason) == "" {
			errs = append(errs, errors.New("incomplete run 缺少 incomplete_reason"))
		}
	}
	return errors.Join(errs...)
}

// BuildCoverageSummary 生成前端 coverage 摘要。
func BuildCoverageSummary(units []db.AuditCoverageUnit) map[string]int {
	out := map[string]int{
		"total": 0, "planned": 0, "in_progress": 0, "covered": 0,
		"candidate": 0, "blocked": 0, "deferred": 0, "out_of_scope": 0,
	}
	for _, u := range units {
		out["total"]++
		if _, ok := out[u.State]; ok {
			out[u.State]++
		}
	}
	return out
}
