package acceptance

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAuthorizationMeasurementContractAlignment(t *testing.T) {
	root := repoRoot(t)
	contract := mustReadRepoFile(t, root, "docs/authorization-measurement-contract.md")
	authzDoc := mustReadRepoFile(t, root, "docs/authorization-regression.md")

	if !strings.Contains(authzDoc, "authorization-measurement-contract.md") {
		t.Errorf("docs/authorization-regression.md must link to docs/authorization-measurement-contract.md")
	}

	t.Run("covers every Case v1 category", func(t *testing.T) {
		var schema struct {
			Properties struct {
				Category struct {
					Enum []string `json:"enum"`
				} `json:"category"`
			} `json:"properties"`
		}
		mustUnmarshalRepoJSON(t, root, "schemas/authorization-case-v1.schema.json", &schema)
		if len(schema.Properties.Category.Enum) == 0 {
			t.Fatalf("no category enum values found in authorization-case-v1.schema.json")
		}
		for _, cat := range schema.Properties.Category.Enum {
			if !strings.Contains(contract, "`"+cat+"`") {
				t.Errorf("docs/authorization-measurement-contract.md is missing Case v1 category %q", cat)
			}
		}
	})

	t.Run("covers every Policy v1 credential kind", func(t *testing.T) {
		for _, kind := range []string{"bearer", "api_key_header", "basic"} {
			if !strings.Contains(contract, "`"+kind+"`") {
				t.Errorf("docs/authorization-measurement-contract.md is missing Policy v1 credential_kind %q", kind)
			}
		}
	})

	t.Run("covers every Report v1 reason code", func(t *testing.T) {
		var schema struct {
			Defs struct {
				ReasonCode struct {
					Enum []string `json:"enum"`
				} `json:"reason_code"`
			} `json:"$defs"`
		}
		mustUnmarshalRepoJSON(t, root, "schemas/authorization-report-v1.schema.json", &schema)
		if len(schema.Defs.ReasonCode.Enum) == 0 {
			t.Fatalf("no reason_code enum values found in authorization-report-v1.schema.json")
		}
		for _, code := range schema.Defs.ReasonCode.Enum {
			if !strings.Contains(contract, "`"+code+"`") {
				t.Errorf("docs/authorization-measurement-contract.md is missing Report v1 reason_code %q", code)
			}
		}
	})

	t.Run("enforces preregistration governance clauses", func(t *testing.T) {
		requiredClauses := []string{
			"Non-Evidence Exclusions",
			"code coverage",
			"Release Gates vs. Diagnostic Metrics",
			"\"characterization\"",
			"\"acceptance\"",
			"threshold_profile_version",
			"No silent promotion from characterization to acceptance",
			"`preflight_rejection`",
			"`budget_preflight_rejection_accuracy`",
			"policy_max_response_size",
			"applied_max_response_size != policy_max_response_size",
			"decoded_bytes_read",
			"evaluated_body_bytes",
			"observed_preflight_rejection_code",
			"invocation_surface",
			"report.MarshalAuthorizationReport",
			"outcome_key(run, cell)",
			"(\"not_run\", \"not_run\")",
			"order-varying pair",
			"seed-varying pair",
			"boundary\\_match",
			"expected_inconclusive_auth_rejected",
			"stability_operational_failure_cell_count",
			"stability_operational_failure_run_count",
		}
		for _, clause := range requiredClauses {
			if !strings.Contains(contract, clause) {
				t.Errorf("docs/authorization-measurement-contract.md is missing required clause %q", clause)
			}
		}
	})
}

func mustUnmarshalRepoJSON(t *testing.T, root, rel string, dst any) {
	t.Helper()
	raw := mustReadRepoFile(t, root, rel)
	if err := json.Unmarshal([]byte(raw), dst); err != nil {
		t.Fatalf("unmarshal %s: %v", rel, err)
	}
}
