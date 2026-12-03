package server

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestBuildAuditCoverageUnits(t *testing.T) {
	files := []auditSourceFile{
		{rel: "src/auth/login.php", content: "session_start(); if ($_POST['token']) { mysql_query($sql); }"},
		{rel: "src/util/file.php", content: "file_get_contents($_GET['path']);"},
		{rel: "src/auth/login.php", content: "duplicate file"},
	}
	units := buildAuditCoverageUnits(files, "log4j 2.14")
	if len(units) < 3 {
		t.Fatalf("expected at least 3 units, got %d", len(units))
	}
	seen := map[string]bool{}
	for _, u := range units {
		if seen[u.CoverageID] {
			t.Fatalf("duplicate coverage id: %s", u.CoverageID)
		}
		seen[u.CoverageID] = true
		if u.State != "planned" {
			t.Fatalf("unexpected state: %s", u.State)
		}
	}
	if err := ValidateCoverageLedger(units, nil); err != nil {
		t.Fatalf("built ledger invalid: %v", err)
	}
}

func TestValidateCoverageLedger(t *testing.T) {
	units := []db.AuditCoverageUnit{
		{CoverageID: "auth-login-session", State: "covered", Wave: 0,
			ReviewedPaths: []string{"src/login.go"}, Checks: []map[string]any{{"id": "c1"}}},
		{CoverageID: "upload-path-traversal", State: "candidate", Wave: 1,
			Fingerprints: []string{"path-traversal/upload"}, Attempts: []map[string]any{}},
		{CoverageID: "cloud-iam", State: "deferred", Reason: "budget_cannot_reserve_critics_and_validation"},
	}
	if err := ValidateCoverageLedger(units, &db.AuditRunMetadata{
		ScanID: 1, ProjectID: 1, Profile: "standard", RunStatus: "incomplete",
		IncompleteReason: "validation_budget_exhausted",
	}); err != nil {
		t.Fatalf("valid ledger rejected: %v", err)
	}

	bad := append([]db.AuditCoverageUnit{}, units...)
	bad[0].State = "covered"
	bad[0].Checks = nil
	bad[1].Fingerprints = []string{"bad fingerprint!"}
	if err := ValidateCoverageLedger(bad, nil); err == nil {
		t.Fatal("expected ledger validation failure")
	} else if !strings.Contains(err.Error(), "covered 必须") || !strings.Contains(err.Error(), "非法 fingerprint") {
		t.Fatalf("unexpected errors: %v", err)
	}
}

func TestValidateFindingsThreeVerdicts(t *testing.T) {
	trace := []AuditTraceStep{{Kind: "entrypoint", Path: "src/http.go"}, {Kind: "sink", Path: "src/db.go"}}
	records := []AuditFindingRecord{
		{Fingerprint: "auth/bypass-cookie", Title: "cookie bypass", Verdict: AuditVerdictConfirmed,
			RootCause: "missing signature", Severity: "high", Trace: trace, Evidence: []string{"src/http.go:42"}},
		{Fingerprint: "auth/jwt-unknown", Title: "jwt claim", Verdict: AuditVerdictNeedsValidation,
			ClaimedRootCause: "possible alg confusion", Blocker: "deployment config not source-visible",
			ValidationPlan: []string{"owner observes alg allowlist"}, Trace: trace, Evidence: []string{"src/jwt.go:9"}},
		{Fingerprint: "auth/false-positive", Title: "old lead", Verdict: AuditVerdictRejected,
			Reason: "source shows preventing control", Trace: trace, Evidence: []string{"src/filter.go:12"}},
	}
	if err := ValidateFindings(records); err != nil {
		t.Fatalf("valid findings rejected: %v", err)
	}

	bad := []AuditFindingRecord{{
		Fingerprint: "auth/bad", Title: "bad", Verdict: AuditVerdictNeedsValidation,
		Severity: "high", Trace: trace, Evidence: []string{"x"},
	}}
	if err := ValidateFindings(bad); err == nil {
		t.Fatal("expected needs_validation severity rejection")
	} else if !strings.Contains(err.Error(), "不得给出 severity") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateRunConsistency(t *testing.T) {
	units := []db.AuditCoverageUnit{{
		CoverageID: "upload-path", State: "candidate", Fingerprints: []string{"path-traversal/upload"},
	}}
	meta := &db.AuditRunMetadata{ScanID: 1, ProjectID: 1, Profile: "quick", RunStatus: "complete"}
	records := []AuditFindingRecord{{Fingerprint: "path-traversal/upload", Verdict: AuditVerdictRejected}}
	if err := ValidateRunConsistency(meta, units, records); err != nil {
		t.Fatalf("consistent run rejected: %v", err)
	}

	meta.RunStatus = "incomplete"
	meta.IncompleteReason = ""
	if err := ValidateRunConsistency(meta, units, records); err == nil {
		t.Fatal("expected incomplete reason rejection")
	}

	records[0].Fingerprint = "orphan/finding"
	if err := ValidateRunConsistency(meta, units, records); err == nil {
		t.Fatal("expected orphan finding rejection")
	}
}

func TestBuildCoverageSummary(t *testing.T) {
	units := []db.AuditCoverageUnit{
		{State: "covered"}, {State: "covered"}, {State: "candidate"}, {State: "deferred"},
	}
	got := BuildCoverageSummary(units)
	if got["total"] != 4 || got["covered"] != 2 || got["candidate"] != 1 || got["deferred"] != 1 {
		t.Fatalf("unexpected summary: %v", got)
	}
}
