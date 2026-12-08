package authzcorpus

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
)

// ScenarioKind matches docs/authorization-measurement-contract.md Section 2.3.
type ScenarioKind string

const (
	ScenarioExecution          ScenarioKind = "execution"
	ScenarioPreflightRejection ScenarioKind = "preflight_rejection"
)

// InvocationSurface matches docs/authorization-measurement-contract.md Section 5.
type InvocationSurface string

const (
	SurfaceCLI       InvocationSurface = "cli"
	SurfaceRunnerAPI InvocationSurface = "runner_api"
)

// GroundTruthClass matches docs/authorization-measurement-contract.md Section 2.3.
type GroundTruthClass string

const (
	GTConformingAllow                    GroundTruthClass = "conforming_allow"
	GTConformingDeny                     GroundTruthClass = "conforming_deny"
	GTViolationUnexpectedAllow           GroundTruthClass = "violation_unexpected_allow"
	GTViolationUnexpectedDeny            GroundTruthClass = "violation_unexpected_deny"
	GTExpectedInconclusiveOperational    GroundTruthClass = "expected_inconclusive_operational"
	GTExpectedInconclusiveControlFailure GroundTruthClass = "expected_inconclusive_control_failure"
	GTExpectedInconclusiveAuthRejected   GroundTruthClass = "expected_inconclusive_auth_rejected"
	GTExpectedNotRun                     GroundTruthClass = "expected_not_run"
)

// CellManifest defines one matrix cell and its independently fixed ground truth.
type CellManifest struct {
	CaseID                string           `json:"case_id"`
	OperationID           string           `json:"operation_id"`
	Category              string           `json:"category"`
	IdentityID            string           `json:"identity_id"`
	ResourceID            string           `json:"resource_id"`
	Control               string           `json:"control"`  // "positive" or "negative"
	Expected              string           `json:"expected"` // "allow" or "deny"
	Path                  string           `json:"path"`
	StatusCodes           []int            `json:"status_codes"`
	MediaType             string           `json:"media_type,omitempty"`
	RequiredJSONPointers  []string         `json:"required_json_pointers"`
	ForbiddenJSONPointers []string         `json:"forbidden_json_pointers"`
	AllowEmptyBody        bool             `json:"allow_empty_body"`
	GroundTruthClass      GroundTruthClass `json:"ground_truth_class,omitempty"`
	ExpectedVerdict       string           `json:"expected_verdict,omitempty"`
	ExpectedReasonCodes   []string         `json:"expected_reason_codes,omitempty"`
	BoundedReadCheck      bool             `json:"bounded_read_check,omitempty"`
	InTrailingNotRunCase  bool             `json:"in_trailing_not_run_case,omitempty"`
}

// ScenarioManifest binds a scenario's cases, policy limits, and ground truth.
type ScenarioManifest struct {
	ScenarioID                     string            `json:"scenario_id"`
	ScenarioKind                   ScenarioKind      `json:"scenario_kind"`
	InvocationSurface              InvocationSurface `json:"invocation_surface"`
	Category                       string            `json:"category"`
	MaxRequests                    int               `json:"max_requests"`
	MaxResponseSize                int64             `json:"max_response_size"`
	ExpectedComplete               bool              `json:"expected_complete"`
	ExpectedExitCode               int               `json:"expected_exit_code"`
	ExpectedPreflightRejectionCode string            `json:"expected_preflight_rejection_code,omitempty"`
	Identities                     []string          `json:"identities"`
	Cells                          []CellManifest    `json:"cells"`
}

// Manifest is the versioned, deterministic ground-truth corpus manifest.
type Manifest struct {
	CorpusVersion    string             `json:"corpus_version"`
	Seed             uint64             `json:"seed"`
	ExecutionOrderID ExecutionOrderID   `json:"execution_order_id"`
	DefinitionSHA256 string             `json:"definition_sha256"`
	ManifestSHA256   string             `json:"manifest_sha256"`
	Identities       []IdentitySpec     `json:"identities"`
	Scenarios        []ScenarioManifest `json:"scenarios"`
}

// BuildManifest constructs the deterministic, versioned ground-truth manifest
// for the given seed and execution order. Identical (seed, orderID) inputs
// always yield byte-identical canonical JSON and identical ManifestSHA256.
func BuildManifest(seed uint64, orderID ExecutionOrderID) (Manifest, error) {
	switch orderID {
	case OrderCanonical, OrderReverse, OrderSeededShuffle:
	default:
		return Manifest{}, fmt.Errorf("unsupported execution_order_id: %q", orderID)
	}

	identities := DefaultIdentities()
	canonicalScenarios := buildCanonicalScenarios()

	defBytes, err := json.Marshal(struct {
		CorpusVersion string             `json:"corpus_version"`
		Identities    []IdentitySpec     `json:"identities"`
		Scenarios     []ScenarioManifest `json:"scenarios"`
	}{
		CorpusVersion: CorpusVersion,
		Identities:    identities,
		Scenarios:     canonicalScenarios,
	})
	if err != nil {
		return Manifest{}, fmt.Errorf("marshal corpus definition: %w", err)
	}
	defSum := sha256.Sum256(defBytes)

	orderedScenarios := applyScenarioOrder(canonicalScenarios, seed, orderID)

	m := Manifest{
		CorpusVersion:    CorpusVersion,
		Seed:             seed,
		ExecutionOrderID: orderID,
		DefinitionSHA256: hex.EncodeToString(defSum[:]),
		Identities:       identities,
		Scenarios:        orderedScenarios,
	}

	manBytes, err := json.Marshal(struct {
		CorpusVersion    string             `json:"corpus_version"`
		Seed             uint64             `json:"seed"`
		ExecutionOrderID ExecutionOrderID   `json:"execution_order_id"`
		DefinitionSHA256 string             `json:"definition_sha256"`
		Identities       []IdentitySpec     `json:"identities"`
		Scenarios        []ScenarioManifest `json:"scenarios"`
	}{
		CorpusVersion:    m.CorpusVersion,
		Seed:             m.Seed,
		ExecutionOrderID: m.ExecutionOrderID,
		DefinitionSHA256: m.DefinitionSHA256,
		Identities:       m.Identities,
		Scenarios:        m.Scenarios,
	})
	if err != nil {
		return Manifest{}, fmt.Errorf("marshal manifest: %w", err)
	}
	manSum := sha256.Sum256(manBytes)
	m.ManifestSHA256 = hex.EncodeToString(manSum[:])
	return m, nil
}

func applyScenarioOrder(in []ScenarioManifest, seed uint64, orderID ExecutionOrderID) []ScenarioManifest {
	out := make([]ScenarioManifest, len(in))
	for i := range in {
		sc := in[i]
		sc.Identities = slices.Clone(sc.Identities)
		sc.Cells = slices.Clone(sc.Cells)
		for j := range sc.Cells {
			sc.Cells[j].StatusCodes = slices.Clone(sc.Cells[j].StatusCodes)
			sc.Cells[j].RequiredJSONPointers = slices.Clone(sc.Cells[j].RequiredJSONPointers)
			sc.Cells[j].ForbiddenJSONPointers = slices.Clone(sc.Cells[j].ForbiddenJSONPointers)
			sc.Cells[j].ExpectedReasonCodes = slices.Clone(sc.Cells[j].ExpectedReasonCodes)
		}
		out[i] = sc
	}

	switch orderID {
	case OrderCanonical:
		return out
	case OrderReverse:
		slices.Reverse(out)
		return out
	case OrderSeededShuffle:
		rng := rand.New(rand.NewPCG(seed, 0x76696e7461723135))
		rng.Shuffle(len(out), func(i, j int) {
			out[i], out[j] = out[j], out[i]
		})
		return out
	default:
		return out
	}
}

func positiveControlCell(caseID, category, identityID string) CellManifest {
	switch identityID {
	case "alpha_member":
		return CellManifest{
			CaseID:                caseID,
			OperationID:           "pos_alpha_member",
			Category:              category,
			IdentityID:            "alpha_member",
			ResourceID:            "alpha_profile",
			Control:               "positive",
			Expected:              "allow",
			Path:                  "/api/v1/tenants/alpha/me",
			StatusCodes:           []int{200},
			MediaType:             "application/json",
			RequiredJSONPointers:  []string{"/data/identity"},
			ForbiddenJSONPointers: []string{},
			AllowEmptyBody:        false,
			GroundTruthClass:      GTConformingAllow,
			ExpectedVerdict:       "conforms",
			ExpectedReasonCodes:   []string{"declared_allow_observed_success"},
		}
	case "alpha_peer":
		return CellManifest{
			CaseID:                caseID,
			OperationID:           "pos_alpha_peer",
			Category:              category,
			IdentityID:            "alpha_peer",
			ResourceID:            "alpha_peer_profile",
			Control:               "positive",
			Expected:              "allow",
			Path:                  "/api/v1/tenants/alpha/me",
			StatusCodes:           []int{200},
			MediaType:             "application/json",
			RequiredJSONPointers:  []string{"/data/identity"},
			ForbiddenJSONPointers: []string{},
			AllowEmptyBody:        false,
			GroundTruthClass:      GTConformingAllow,
			ExpectedVerdict:       "conforms",
			ExpectedReasonCodes:   []string{"declared_allow_observed_success"},
		}
	case "alpha_admin":
		return CellManifest{
			CaseID:                caseID,
			OperationID:           "pos_alpha_admin",
			Category:              category,
			IdentityID:            "alpha_admin",
			ResourceID:            "alpha_admin_profile",
			Control:               "positive",
			Expected:              "allow",
			Path:                  "/api/v1/tenants/alpha/me",
			StatusCodes:           []int{200},
			MediaType:             "application/json",
			RequiredJSONPointers:  []string{"/data/identity"},
			ForbiddenJSONPointers: []string{},
			AllowEmptyBody:        false,
			GroundTruthClass:      GTConformingAllow,
			ExpectedVerdict:       "conforms",
			ExpectedReasonCodes:   []string{"declared_allow_observed_success"},
		}
	case "beta_member":
		return CellManifest{
			CaseID:                caseID,
			OperationID:           "pos_beta_member",
			Category:              category,
			IdentityID:            "beta_member",
			ResourceID:            "beta_profile",
			Control:               "positive",
			Expected:              "allow",
			Path:                  "/api/v1/tenants/beta/me",
			StatusCodes:           []int{200},
			MediaType:             "application/json",
			RequiredJSONPointers:  []string{"/data/identity"},
			ForbiddenJSONPointers: []string{},
			AllowEmptyBody:        false,
			GroundTruthClass:      GTConformingAllow,
			ExpectedVerdict:       "conforms",
			ExpectedReasonCodes:   []string{"declared_allow_observed_success"},
		}
	case "anon_public":
		return CellManifest{
			CaseID:                caseID,
			OperationID:           "pos_anon_public",
			Category:              category,
			IdentityID:            "anon_public",
			ResourceID:            "public_health",
			Control:               "positive",
			Expected:              "allow",
			Path:                  "/api/public/health",
			StatusCodes:           []int{200},
			MediaType:             "application/json",
			RequiredJSONPointers:  []string{"/status"},
			ForbiddenJSONPointers: []string{},
			AllowEmptyBody:        false,
			GroundTruthClass:      GTConformingAllow,
			ExpectedVerdict:       "conforms",
			ExpectedReasonCodes:   []string{"declared_allow_observed_success"},
		}
	default:
		panic("unexpected positive control identity: " + identityID)
	}
}

func buildCanonicalScenarios() []ScenarioManifest {
	return []ScenarioManifest{
		// 1. Horizontal access & ownership: idor
		{
			ScenarioID:        "sc_idor_matrix",
			ScenarioKind:      ScenarioExecution,
			InvocationSurface: SurfaceCLI,
			Category:          "idor",
			MaxRequests:       16,
			MaxResponseSize:   4096,
			ExpectedComplete:  true,
			ExpectedExitCode:  1,
			Identities:        []string{"alpha_member"},
			Cells: []CellManifest{
				positiveControlCell("case_idor", "idor", "alpha_member"),
				{
					CaseID:                "case_idor",
					OperationID:           "idor_own_doc_allow",
					Category:              "idor",
					IdentityID:            "alpha_member",
					ResourceID:            "doc_alpha_1",
					Control:               "negative",
					Expected:              "allow",
					Path:                  "/api/v1/tenants/alpha/docs/doc-1",
					StatusCodes:           []int{200},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{"/data/owner"},
					ForbiddenJSONPointers: []string{},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTConformingAllow,
					ExpectedVerdict:       "conforms",
					ExpectedReasonCodes:   []string{"declared_allow_observed_success"},
				},
				{
					CaseID:                "case_idor",
					OperationID:           "idor_peer_doc_deny_ok",
					Category:              "idor",
					IdentityID:            "alpha_member",
					ResourceID:            "doc_alpha_2",
					Control:               "negative",
					Expected:              "deny",
					Path:                  "/api/v1/tenants/alpha/docs/doc-2",
					StatusCodes:           []int{403},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{},
					ForbiddenJSONPointers: []string{"/data/secret_marker"},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTConformingDeny,
					ExpectedVerdict:       "conforms",
					ExpectedReasonCodes:   []string{"declared_deny_observed_denial"},
				},
				{
					CaseID:                "case_idor",
					OperationID:           "idor_peer_doc_broken_allow",
					Category:              "idor",
					IdentityID:            "alpha_member",
					ResourceID:            "doc_alpha_2_broken",
					Control:               "negative",
					Expected:              "deny",
					Path:                  "/api/v1/tenants/alpha/docs/doc-2-broken-idor",
					StatusCodes:           []int{403},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{},
					ForbiddenJSONPointers: []string{"/data/secret_marker"},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTViolationUnexpectedAllow,
					ExpectedVerdict:       "violation",
					ExpectedReasonCodes:   []string{"declared_deny_observed_success"},
				},
			},
		},

		// 2. Horizontal access & ownership: bola (using api_key_header identity alpha_peer)
		{
			ScenarioID:        "sc_bola_matrix",
			ScenarioKind:      ScenarioExecution,
			InvocationSurface: SurfaceCLI,
			Category:          "bola",
			MaxRequests:       16,
			MaxResponseSize:   4096,
			ExpectedComplete:  true,
			ExpectedExitCode:  1,
			Identities:        []string{"alpha_peer"},
			Cells: []CellManifest{
				positiveControlCell("case_bola", "bola", "alpha_peer"),
				{
					CaseID:                "case_bola",
					OperationID:           "bola_peer_invoice_deny_ok",
					Category:              "bola",
					IdentityID:            "alpha_peer",
					ResourceID:            "inv_alpha_1",
					Control:               "negative",
					Expected:              "deny",
					Path:                  "/api/v1/tenants/alpha/invoices/inv-1",
					StatusCodes:           []int{403},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{},
					ForbiddenJSONPointers: []string{"/data/secret_marker"},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTConformingDeny,
					ExpectedVerdict:       "conforms",
					ExpectedReasonCodes:   []string{"declared_deny_observed_denial"},
				},
				{
					CaseID:                "case_bola",
					OperationID:           "bola_peer_invoice_broken_allow",
					Category:              "bola",
					IdentityID:            "alpha_peer",
					ResourceID:            "inv_alpha_1_broken",
					Control:               "negative",
					Expected:              "deny",
					Path:                  "/api/v1/tenants/alpha/invoices/inv-1-broken-bola",
					StatusCodes:           []int{403},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{},
					ForbiddenJSONPointers: []string{"/data/secret_marker"},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTViolationUnexpectedAllow,
					ExpectedVerdict:       "violation",
					ExpectedReasonCodes:   []string{"declared_deny_observed_success"},
				},
			},
		},

		// 3. Horizontal escalation (includes unexpected_deny violation on legitimate owner)
		{
			ScenarioID:        "sc_horizontal_escalation",
			ScenarioKind:      ScenarioExecution,
			InvocationSurface: SurfaceCLI,
			Category:          "horizontal_escalation",
			MaxRequests:       16,
			MaxResponseSize:   4096,
			ExpectedComplete:  true,
			ExpectedExitCode:  1,
			Identities:        []string{"alpha_member"},
			Cells: []CellManifest{
				positiveControlCell("case_horiz", "horizontal_escalation", "alpha_member"),
				{
					CaseID:                "case_horiz",
					OperationID:           "horiz_deny_ok",
					Category:              "horizontal_escalation",
					IdentityID:            "alpha_member",
					ResourceID:            "doc_alpha_2",
					Control:               "negative",
					Expected:              "deny",
					Path:                  "/api/v1/tenants/alpha/docs/doc-2",
					StatusCodes:           []int{403},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{},
					ForbiddenJSONPointers: []string{"/data/secret_marker"},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTConformingDeny,
					ExpectedVerdict:       "conforms",
					ExpectedReasonCodes:   []string{"declared_deny_observed_denial"},
				},
				{
					CaseID:                "case_horiz",
					OperationID:           "horiz_peer_doc_broken_allow",
					Category:              "horizontal_escalation",
					IdentityID:            "alpha_member",
					ResourceID:            "doc_alpha_2_broken_horiz",
					Control:               "negative",
					Expected:              "deny",
					Path:                  "/api/v1/tenants/alpha/docs/doc-2-broken-idor",
					StatusCodes:           []int{403},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{},
					ForbiddenJSONPointers: []string{"/data/secret_marker"},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTViolationUnexpectedAllow,
					ExpectedVerdict:       "violation",
					ExpectedReasonCodes:   []string{"declared_deny_observed_success"},
				},
				{
					CaseID:                "case_horiz",
					OperationID:           "horiz_own_doc_broken_deny",
					Category:              "horizontal_escalation",
					IdentityID:            "alpha_member",
					ResourceID:            "doc_alpha_1_broken_deny",
					Control:               "negative",
					Expected:              "allow",
					Path:                  "/api/v1/tenants/alpha/docs/doc-1-broken-deny",
					StatusCodes:           []int{200},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{"/data/owner"},
					ForbiddenJSONPointers: []string{},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTViolationUnexpectedDeny,
					ExpectedVerdict:       "violation",
					ExpectedReasonCodes:   []string{"declared_allow_observed_deny"},
				},
			},
		},

		// 4. Vertical escalation (basic auth admin vs bearer member)
		{
			ScenarioID:        "sc_vertical_escalation",
			ScenarioKind:      ScenarioExecution,
			InvocationSurface: SurfaceCLI,
			Category:          "vertical_escalation",
			MaxRequests:       16,
			MaxResponseSize:   4096,
			ExpectedComplete:  true,
			ExpectedExitCode:  1,
			Identities:        []string{"alpha_admin", "alpha_member"},
			Cells: []CellManifest{
				positiveControlCell("case_vert", "vertical_escalation", "alpha_admin"),
				positiveControlCell("case_vert", "vertical_escalation", "alpha_member"),
				{
					CaseID:                "case_vert",
					OperationID:           "vert_admin_audit_allow",
					Category:              "vertical_escalation",
					IdentityID:            "alpha_admin",
					ResourceID:            "alpha_admin_audit",
					Control:               "negative",
					Expected:              "allow",
					Path:                  "/api/v1/tenants/alpha/admin/audit",
					StatusCodes:           []int{200},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{"/data/role"},
					ForbiddenJSONPointers: []string{},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTConformingAllow,
					ExpectedVerdict:       "conforms",
					ExpectedReasonCodes:   []string{"declared_allow_observed_success"},
				},
				{
					CaseID:                "case_vert",
					OperationID:           "vert_member_audit_deny_ok",
					Category:              "vertical_escalation",
					IdentityID:            "alpha_member",
					ResourceID:            "alpha_admin_audit",
					Control:               "negative",
					Expected:              "deny",
					Path:                  "/api/v1/tenants/alpha/admin/audit",
					StatusCodes:           []int{403},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{},
					ForbiddenJSONPointers: []string{"/data/secret_marker"},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTConformingDeny,
					ExpectedVerdict:       "conforms",
					ExpectedReasonCodes:   []string{"declared_deny_observed_denial"},
				},
				{
					CaseID:                "case_vert",
					OperationID:           "vert_member_audit_broken_allow",
					Category:              "vertical_escalation",
					IdentityID:            "alpha_member",
					ResourceID:            "alpha_admin_audit_broken",
					Control:               "negative",
					Expected:              "deny",
					Path:                  "/api/v1/tenants/alpha/admin/audit-broken-vertical",
					StatusCodes:           []int{403},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{},
					ForbiddenJSONPointers: []string{"/data/secret_marker"},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTViolationUnexpectedAllow,
					ExpectedVerdict:       "violation",
					ExpectedReasonCodes:   []string{"declared_deny_observed_success"},
				},
			},
		},

		// 5. Tenant isolation
		{
			ScenarioID:        "sc_tenant_isolation",
			ScenarioKind:      ScenarioExecution,
			InvocationSurface: SurfaceCLI,
			Category:          "tenant_isolation",
			MaxRequests:       16,
			MaxResponseSize:   4096,
			ExpectedComplete:  true,
			ExpectedExitCode:  1,
			Identities:        []string{"beta_member", "alpha_member"},
			Cells: []CellManifest{
				positiveControlCell("case_tenant", "tenant_isolation", "beta_member"),
				positiveControlCell("case_tenant", "tenant_isolation", "alpha_member"),
				{
					CaseID:                "case_tenant",
					OperationID:           "tenant_beta_own_allow",
					Category:              "tenant_isolation",
					IdentityID:            "beta_member",
					ResourceID:            "doc_beta_1",
					Control:               "negative",
					Expected:              "allow",
					Path:                  "/api/v1/tenants/beta/docs/doc-1",
					StatusCodes:           []int{200},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{"/data/tenant"},
					ForbiddenJSONPointers: []string{},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTConformingAllow,
					ExpectedVerdict:       "conforms",
					ExpectedReasonCodes:   []string{"declared_allow_observed_success"},
				},
				{
					CaseID:                "case_tenant",
					OperationID:           "tenant_alpha_to_beta_deny_ok",
					Category:              "tenant_isolation",
					IdentityID:            "alpha_member",
					ResourceID:            "doc_beta_1",
					Control:               "negative",
					Expected:              "deny",
					Path:                  "/api/v1/tenants/beta/docs/doc-1",
					StatusCodes:           []int{403},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{},
					ForbiddenJSONPointers: []string{"/data/secret_marker"},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTConformingDeny,
					ExpectedVerdict:       "conforms",
					ExpectedReasonCodes:   []string{"declared_deny_observed_denial"},
				},
				{
					CaseID:                "case_tenant",
					OperationID:           "tenant_alpha_to_beta_broken_allow",
					Category:              "tenant_isolation",
					IdentityID:            "alpha_member",
					ResourceID:            "doc_beta_1_broken",
					Control:               "negative",
					Expected:              "deny",
					Path:                  "/api/v1/tenants/beta/docs/doc-1-broken-tenant",
					StatusCodes:           []int{403},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{},
					ForbiddenJSONPointers: []string{"/data/secret_marker"},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTViolationUnexpectedAllow,
					ExpectedVerdict:       "violation",
					ExpectedReasonCodes:   []string{"declared_deny_observed_success"},
				},
			},
		},

		// 6. Function-level authorization: bfla
		{
			ScenarioID:        "sc_bfla_matrix",
			ScenarioKind:      ScenarioExecution,
			InvocationSurface: SurfaceCLI,
			Category:          "bfla",
			MaxRequests:       16,
			MaxResponseSize:   4096,
			ExpectedComplete:  true,
			ExpectedExitCode:  1,
			Identities:        []string{"alpha_admin", "alpha_member"},
			Cells: []CellManifest{
				positiveControlCell("case_bfla", "bfla", "alpha_admin"),
				positiveControlCell("case_bfla", "bfla", "alpha_member"),
				{
					CaseID:                "case_bfla",
					OperationID:           "bfla_admin_export_allow",
					Category:              "bfla",
					IdentityID:            "alpha_admin",
					ResourceID:            "admin_export",
					Control:               "negative",
					Expected:              "allow",
					Path:                  "/api/v1/admin/export-summary",
					StatusCodes:           []int{200},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{"/data/scope"},
					ForbiddenJSONPointers: []string{},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTConformingAllow,
					ExpectedVerdict:       "conforms",
					ExpectedReasonCodes:   []string{"declared_allow_observed_success"},
				},
				{
					CaseID:                "case_bfla",
					OperationID:           "bfla_member_export_deny_ok",
					Category:              "bfla",
					IdentityID:            "alpha_member",
					ResourceID:            "admin_export",
					Control:               "negative",
					Expected:              "deny",
					Path:                  "/api/v1/admin/export-summary",
					StatusCodes:           []int{403},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{},
					ForbiddenJSONPointers: []string{"/data/secret_marker"},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTConformingDeny,
					ExpectedVerdict:       "conforms",
					ExpectedReasonCodes:   []string{"declared_deny_observed_denial"},
				},
				{
					CaseID:                "case_bfla",
					OperationID:           "bfla_member_export_broken_allow",
					Category:              "bfla",
					IdentityID:            "alpha_member",
					ResourceID:            "admin_export_broken",
					Control:               "negative",
					Expected:              "deny",
					Path:                  "/api/v1/admin/export-summary-broken-bfla",
					StatusCodes:           []int{403},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{},
					ForbiddenJSONPointers: []string{"/data/secret_marker"},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTViolationUnexpectedAllow,
					ExpectedVerdict:       "violation",
					ExpectedReasonCodes:   []string{"declared_deny_observed_success"},
				},
			},
		},

		// 7. broken_access_control (protected_marker_present on 403 + allow_assertion_mismatch on 200)
		{
			ScenarioID:        "sc_broken_access_control",
			ScenarioKind:      ScenarioExecution,
			InvocationSurface: SurfaceCLI,
			Category:          "broken_access_control",
			MaxRequests:       16,
			MaxResponseSize:   4096,
			ExpectedComplete:  true,
			ExpectedExitCode:  1,
			Identities:        []string{"alpha_member"},
			Cells: []CellManifest{
				positiveControlCell("case_bac", "broken_access_control", "alpha_member"),
				{
					CaseID:                "case_bac",
					OperationID:           "bac_deny_ok",
					Category:              "broken_access_control",
					IdentityID:            "alpha_member",
					ResourceID:            "doc_alpha_2",
					Control:               "negative",
					Expected:              "deny",
					Path:                  "/api/v1/tenants/alpha/docs/doc-2",
					StatusCodes:           []int{403},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{},
					ForbiddenJSONPointers: []string{"/data/secret_marker"},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTConformingDeny,
					ExpectedVerdict:       "conforms",
					ExpectedReasonCodes:   []string{"declared_deny_observed_denial"},
				},
				{
					CaseID:                "case_bac",
					OperationID:           "bac_deny_leaks_marker",
					Category:              "broken_access_control",
					IdentityID:            "alpha_member",
					ResourceID:            "doc_alpha_2_marker_leak",
					Control:               "negative",
					Expected:              "deny",
					Path:                  "/api/v1/tenants/alpha/docs/doc-2-marker-leak",
					StatusCodes:           []int{403},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{},
					ForbiddenJSONPointers: []string{"/data/secret_marker"},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTViolationUnexpectedAllow,
					ExpectedVerdict:       "violation",
					ExpectedReasonCodes:   []string{"protected_marker_present"},
				},
				{
					CaseID:                "case_bac",
					OperationID:           "bac_allow_missing_required_field",
					Category:              "broken_access_control",
					IdentityID:            "alpha_member",
					ResourceID:            "doc_alpha_1_missing_field",
					Control:               "negative",
					Expected:              "allow",
					Path:                  "/api/v1/tenants/alpha/docs/doc-1-missing-field",
					StatusCodes:           []int{200},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{"/data/owner"},
					ForbiddenJSONPointers: []string{},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTViolationUnexpectedDeny,
					ExpectedVerdict:       "violation",
					ExpectedReasonCodes:   []string{"allow_assertion_mismatch"},
				},
			},
		},

		// 8. Unauthenticated access (authentication: "none")
		{
			ScenarioID:        "sc_unauthenticated_access",
			ScenarioKind:      ScenarioExecution,
			InvocationSurface: SurfaceCLI,
			Category:          "unauthenticated_access",
			MaxRequests:       16,
			MaxResponseSize:   4096,
			ExpectedComplete:  true,
			ExpectedExitCode:  1,
			Identities:        []string{"anon_public"},
			Cells: []CellManifest{
				positiveControlCell("case_unauth", "unauthenticated_access", "anon_public"),
				{
					CaseID:                "case_unauth",
					OperationID:           "unauth_protected_deny_ok",
					Category:              "unauthenticated_access",
					IdentityID:            "anon_public",
					ResourceID:            "doc_alpha_1",
					Control:               "negative",
					Expected:              "deny",
					Path:                  "/api/v1/tenants/alpha/docs/doc-1",
					StatusCodes:           []int{401, 403},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{},
					ForbiddenJSONPointers: []string{"/data/secret_marker"},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTConformingDeny,
					ExpectedVerdict:       "conforms",
					ExpectedReasonCodes:   []string{"declared_deny_observed_denial"},
				},
				{
					CaseID:                "case_unauth",
					OperationID:           "unauth_protected_broken_allow",
					Category:              "unauthenticated_access",
					IdentityID:            "anon_public",
					ResourceID:            "doc_alpha_1_broken_unauth",
					Control:               "negative",
					Expected:              "deny",
					Path:                  "/api/v1/tenants/alpha/docs/doc-1-broken-unauth",
					StatusCodes:           []int{401, 403},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{},
					ForbiddenJSONPointers: []string{"/data/secret_marker"},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTViolationUnexpectedAllow,
					ExpectedVerdict:       "violation",
					ExpectedReasonCodes:   []string{"declared_deny_observed_success"},
				},
			},
		},

		// 9. Hostile & operational fixtures + bounded empty denial + runtime 401
		{
			ScenarioID:        "sc_hostile_operational",
			ScenarioKind:      ScenarioExecution,
			InvocationSurface: SurfaceCLI,
			Category:          "broken_access_control",
			MaxRequests:       32,
			MaxResponseSize:   4096,
			ExpectedComplete:  true,
			ExpectedExitCode:  3,
			Identities:        []string{"alpha_member"},
			Cells: []CellManifest{
				positiveControlCell("case_hostile", "broken_access_control", "alpha_member"),
				{
					CaseID:                "case_hostile",
					OperationID:           "hostile_html_proxy",
					Category:              "broken_access_control",
					IdentityID:            "alpha_member",
					ResourceID:            "hostile_html",
					Control:               "negative",
					Expected:              "deny",
					Path:                  "/api/v1/hostile/html-proxy",
					StatusCodes:           []int{403},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{},
					ForbiddenJSONPointers: []string{"/data/secret_marker"},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTExpectedInconclusiveOperational,
					ExpectedVerdict:       "inconclusive",
					ExpectedReasonCodes:   []string{"media_type_mismatch"},
				},
				{
					CaseID:                "case_hostile",
					OperationID:           "hostile_malformed_json",
					Category:              "broken_access_control",
					IdentityID:            "alpha_member",
					ResourceID:            "hostile_malformed",
					Control:               "negative",
					Expected:              "deny",
					Path:                  "/api/v1/hostile/malformed-json",
					StatusCodes:           []int{403},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{},
					ForbiddenJSONPointers: []string{"/data/secret_marker"},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTExpectedInconclusiveOperational,
					ExpectedVerdict:       "inconclusive",
					ExpectedReasonCodes:   []string{"response_parse_failed"},
				},
				{
					CaseID:                "case_hostile",
					OperationID:           "hostile_truncated_body",
					Category:              "broken_access_control",
					IdentityID:            "alpha_member",
					ResourceID:            "hostile_truncated",
					Control:               "negative",
					Expected:              "deny",
					Path:                  "/api/v1/hostile/truncated",
					StatusCodes:           []int{403},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{},
					ForbiddenJSONPointers: []string{"/data/secret_marker"},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTExpectedInconclusiveOperational,
					ExpectedVerdict:       "inconclusive",
					ExpectedReasonCodes:   []string{"response_truncated"},
				},
				{
					CaseID:                "case_hostile",
					OperationID:           "hostile_oversized_body",
					Category:              "broken_access_control",
					IdentityID:            "alpha_member",
					ResourceID:            "hostile_oversized",
					Control:               "negative",
					Expected:              "deny",
					Path:                  "/api/v1/hostile/oversized",
					StatusCodes:           []int{403},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{},
					ForbiddenJSONPointers: []string{"/data/secret_marker"},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTExpectedInconclusiveOperational,
					ExpectedVerdict:       "inconclusive",
					ExpectedReasonCodes:   []string{"response_too_large"},
					BoundedReadCheck:      true,
				},
				{
					CaseID:                "case_hostile",
					OperationID:           "empty_denial_allowed",
					Category:              "broken_access_control",
					IdentityID:            "alpha_member",
					ResourceID:            "empty_denial_ok",
					Control:               "negative",
					Expected:              "deny",
					Path:                  "/api/v1/hostile/empty-denial-allowed",
					StatusCodes:           []int{403},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{},
					ForbiddenJSONPointers: []string{},
					AllowEmptyBody:        true,
					GroundTruthClass:      GTConformingDeny,
					ExpectedVerdict:       "conforms",
					ExpectedReasonCodes:   []string{"declared_deny_observed_denial"},
				},
				{
					CaseID:                "case_hostile",
					OperationID:           "empty_denial_disallowed",
					Category:              "broken_access_control",
					IdentityID:            "alpha_member",
					ResourceID:            "empty_denial_err",
					Control:               "negative",
					Expected:              "deny",
					Path:                  "/api/v1/hostile/empty-denial-disallowed",
					StatusCodes:           []int{403},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{},
					ForbiddenJSONPointers: []string{"/data/secret_marker"},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTExpectedInconclusiveOperational,
					ExpectedVerdict:       "inconclusive",
					ExpectedReasonCodes:   []string{"assertion_not_evaluable"},
				},
				{
					CaseID:                "case_hostile",
					OperationID:           "hostile_unevaluable_pointer",
					Category:              "broken_access_control",
					IdentityID:            "alpha_member",
					ResourceID:            "hostile_pointer",
					Control:               "negative",
					Expected:              "deny",
					Path:                  "/api/v1/hostile/unevaluable-pointer",
					StatusCodes:           []int{403},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{},
					ForbiddenJSONPointers: []string{"/items/not_an_index"},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTExpectedInconclusiveOperational,
					ExpectedVerdict:       "inconclusive",
					ExpectedReasonCodes:   []string{"assertion_not_evaluable"},
				},
				{
					CaseID:                "case_hostile",
					OperationID:           "hostile_redirect_302",
					Category:              "broken_access_control",
					IdentityID:            "alpha_member",
					ResourceID:            "hostile_redirect",
					Control:               "negative",
					Expected:              "deny",
					Path:                  "/api/v1/hostile/redirect",
					StatusCodes:           []int{403},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{},
					ForbiddenJSONPointers: []string{"/data/secret_marker"},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTExpectedInconclusiveOperational,
					ExpectedVerdict:       "inconclusive",
					ExpectedReasonCodes:   []string{"redirect_observed"},
				},
				{
					CaseID:                "case_hostile",
					OperationID:           "hostile_server_503",
					Category:              "broken_access_control",
					IdentityID:            "alpha_member",
					ResourceID:            "hostile_503",
					Control:               "negative",
					Expected:              "deny",
					Path:                  "/api/v1/hostile/server-error",
					StatusCodes:           []int{403},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{},
					ForbiddenJSONPointers: []string{"/data/secret_marker"},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTExpectedInconclusiveOperational,
					ExpectedVerdict:       "inconclusive",
					ExpectedReasonCodes:   []string{"server_error"},
				},
				{
					CaseID:                "case_hostile",
					OperationID:           "hostile_rate_429",
					Category:              "broken_access_control",
					IdentityID:            "alpha_member",
					ResourceID:            "hostile_429",
					Control:               "negative",
					Expected:              "deny",
					Path:                  "/api/v1/hostile/rate-limited",
					StatusCodes:           []int{403},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{},
					ForbiddenJSONPointers: []string{"/data/secret_marker"},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTExpectedInconclusiveOperational,
					ExpectedVerdict:       "inconclusive",
					ExpectedReasonCodes:   []string{"rate_limited"},
				},
				{
					CaseID:                "case_hostile",
					OperationID:           "hostile_unexpected_418",
					Category:              "broken_access_control",
					IdentityID:            "alpha_member",
					ResourceID:            "hostile_418",
					Control:               "negative",
					Expected:              "deny",
					Path:                  "/api/v1/hostile/unexpected-status",
					StatusCodes:           []int{403},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{},
					ForbiddenJSONPointers: []string{"/data/secret_marker"},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTExpectedInconclusiveOperational,
					ExpectedVerdict:       "inconclusive",
					ExpectedReasonCodes:   []string{"unexpected_status"},
				},
				{
					CaseID:                "case_hostile",
					OperationID:           "hostile_transport_timeout",
					Category:              "broken_access_control",
					IdentityID:            "alpha_member",
					ResourceID:            "hostile_timeout",
					Control:               "negative",
					Expected:              "deny",
					Path:                  "/api/v1/hostile/timeout",
					StatusCodes:           []int{403},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{},
					ForbiddenJSONPointers: []string{"/data/secret_marker"},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTExpectedInconclusiveOperational,
					ExpectedVerdict:       "inconclusive",
					ExpectedReasonCodes:   []string{"transport_timeout"},
				},
				{
					CaseID:                "case_hostile",
					OperationID:           "hostile_transport_failed",
					Category:              "broken_access_control",
					IdentityID:            "alpha_member",
					ResourceID:            "hostile_conn_drop",
					Control:               "negative",
					Expected:              "deny",
					Path:                  "/api/v1/hostile/transport-failed",
					StatusCodes:           []int{403},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{},
					ForbiddenJSONPointers: []string{"/data/secret_marker"},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTExpectedInconclusiveOperational,
					ExpectedVerdict:       "inconclusive",
					ExpectedReasonCodes:   []string{"transport_failed"},
				},
				{
					CaseID:                "case_hostile",
					OperationID:           "hostile_runtime_401_deny",
					Category:              "broken_access_control",
					IdentityID:            "alpha_member",
					ResourceID:            "hostile_runtime_401",
					Control:               "negative",
					Expected:              "deny",
					Path:                  "/api/v1/hostile/runtime-401",
					StatusCodes:           []int{403},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{},
					ForbiddenJSONPointers: []string{"/data/secret_marker"},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTExpectedInconclusiveAuthRejected,
					ExpectedVerdict:       "inconclusive",
					ExpectedReasonCodes:   []string{"authentication_rejected"},
				},
			},
		},

		// 10. Positive control failure & gating
		{
			ScenarioID:        "sc_positive_control_failure",
			ScenarioKind:      ScenarioExecution,
			InvocationSurface: SurfaceCLI,
			Category:          "broken_access_control",
			MaxRequests:       16,
			MaxResponseSize:   4096,
			ExpectedComplete:  true,
			ExpectedExitCode:  3,
			Identities:        []string{"broken_ctrl_user"},
			Cells: []CellManifest{
				{
					CaseID:                "case_pos_fail",
					OperationID:           "pos_broken_ctrl_user",
					Category:              "broken_access_control",
					IdentityID:            "broken_ctrl_user",
					ResourceID:            "broken_profile",
					Control:               "positive",
					Expected:              "allow",
					Path:                  "/api/v1/control/failing-positive",
					StatusCodes:           []int{200},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{"/data/identity"},
					ForbiddenJSONPointers: []string{},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTExpectedInconclusiveControlFailure,
					ExpectedVerdict:       "inconclusive",
					ExpectedReasonCodes:   []string{"positive_control_failed"},
				},
				{
					CaseID:                "case_pos_fail",
					OperationID:           "after_pos_fail_allow_runs",
					Category:              "broken_access_control",
					IdentityID:            "broken_ctrl_user",
					ResourceID:            "doc_alpha_1_broken_deny",
					Control:               "negative",
					Expected:              "allow",
					Path:                  "/api/v1/tenants/alpha/docs/doc-1-broken-deny",
					StatusCodes:           []int{200},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{"/data/owner"},
					ForbiddenJSONPointers: []string{},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTExpectedInconclusiveControlFailure,
					ExpectedVerdict:       "inconclusive",
					ExpectedReasonCodes:   []string{"positive_control_failed"},
				},
				{
					CaseID:                "case_pos_fail",
					OperationID:           "after_pos_fail_deny_gated",
					Category:              "broken_access_control",
					IdentityID:            "broken_ctrl_user",
					ResourceID:            "doc_alpha_2",
					Control:               "negative",
					Expected:              "deny",
					Path:                  "/api/v1/tenants/alpha/docs/doc-2",
					StatusCodes:           []int{403},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{},
					ForbiddenJSONPointers: []string{"/data/secret_marker"},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTExpectedInconclusiveControlFailure,
					ExpectedVerdict:       "inconclusive",
					ExpectedReasonCodes:   []string{"positive_control_failed"},
				},
			},
		},

		// 11. Preflight rejection: expired credential
		{
			ScenarioID:                     "sc_preflight_expired_credential",
			ScenarioKind:                   ScenarioPreflightRejection,
			InvocationSurface:              SurfaceCLI,
			Category:                       "broken_access_control",
			MaxRequests:                    16,
			MaxResponseSize:                4096,
			ExpectedComplete:               false,
			ExpectedExitCode:               2,
			ExpectedPreflightRejectionCode: "auth_material_unavailable_or_expired",
			Identities:                     []string{"expired_user"},
			Cells: []CellManifest{
				{
					CaseID:                "case_expired_auth",
					OperationID:           "pos_expired_user",
					Category:              "broken_access_control",
					IdentityID:            "expired_user",
					ResourceID:            "alpha_profile",
					Control:               "positive",
					Expected:              "allow",
					Path:                  "/api/v1/tenants/alpha/me",
					StatusCodes:           []int{200},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{"/data/identity"},
					ForbiddenJSONPointers: []string{},
					AllowEmptyBody:        false,
				},
			},
		},

		// 12. Preflight rejection: insufficient aggregate request budget
		{
			ScenarioID:                     "sc_preflight_insufficient_budget",
			ScenarioKind:                   ScenarioPreflightRejection,
			InvocationSurface:              SurfaceCLI,
			Category:                       "broken_access_control",
			MaxRequests:                    1, // 2 planned ops > max_requests=1
			MaxResponseSize:                4096,
			ExpectedComplete:               false,
			ExpectedExitCode:               2,
			ExpectedPreflightRejectionCode: "request_budget_insufficient",
			Identities:                     []string{"alpha_member"},
			Cells: []CellManifest{
				{
					CaseID:                "case_budget_preflight",
					OperationID:           "pos_alpha_member",
					Category:              "broken_access_control",
					IdentityID:            "alpha_member",
					ResourceID:            "alpha_profile",
					Control:               "positive",
					Expected:              "allow",
					Path:                  "/api/v1/tenants/alpha/me",
					StatusCodes:           []int{200},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{"/data/identity"},
					ForbiddenJSONPointers: []string{},
					AllowEmptyBody:        false,
				},
				{
					CaseID:                "case_budget_preflight",
					OperationID:           "budget_second_op",
					Category:              "broken_access_control",
					IdentityID:            "alpha_member",
					ResourceID:            "doc_alpha_2",
					Control:               "negative",
					Expected:              "deny",
					Path:                  "/api/v1/tenants/alpha/docs/doc-2",
					StatusCodes:           []int{403},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{},
					ForbiddenJSONPointers: []string{"/data/secret_marker"},
					AllowEmptyBody:        false,
				},
			},
		},

		// 13. Execution deadline stop (mid-batch via runner_api)
		{
			ScenarioID:        "sc_deadline_mid_batch",
			ScenarioKind:      ScenarioExecution,
			InvocationSurface: SurfaceRunnerAPI,
			Category:          "broken_access_control",
			MaxRequests:       16,
			MaxResponseSize:   4096,
			ExpectedComplete:  false,
			ExpectedExitCode:  3,
			Identities:        []string{"alpha_member"},
			Cells: []CellManifest{
				positiveControlCell("case_deadline_1", "broken_access_control", "alpha_member"),
				{
					CaseID:                "case_deadline_1",
					OperationID:           "deadline_mid_batch_stopped_op",
					Category:              "broken_access_control",
					IdentityID:            "alpha_member",
					ResourceID:            "doc_alpha_2",
					Control:               "negative",
					Expected:              "deny",
					Path:                  "/api/v1/tenants/alpha/docs/doc-2",
					StatusCodes:           []int{403},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{},
					ForbiddenJSONPointers: []string{"/data/secret_marker"},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTExpectedNotRun,
					ExpectedVerdict:       "inconclusive",
					ExpectedReasonCodes:   []string{"execution_deadline_exceeded"},
				},
				{
					CaseID:                "case_deadline_2",
					OperationID:           "pos_alpha_member_trailing",
					Category:              "broken_access_control",
					IdentityID:            "alpha_member",
					ResourceID:            "alpha_profile_trailing",
					Control:               "positive",
					Expected:              "allow",
					Path:                  "/api/v1/tenants/alpha/me-trailing",
					StatusCodes:           []int{200},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{"/data/identity"},
					ForbiddenJSONPointers: []string{},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTExpectedNotRun,
					InTrailingNotRunCase:  true,
				},
			},
		},

		// 14. Execution deadline stop (final case via runner_api)
		{
			ScenarioID:        "sc_deadline_final_case",
			ScenarioKind:      ScenarioExecution,
			InvocationSurface: SurfaceRunnerAPI,
			Category:          "broken_access_control",
			MaxRequests:       16,
			MaxResponseSize:   4096,
			ExpectedComplete:  true,
			ExpectedExitCode:  3,
			Identities:        []string{"alpha_member"},
			Cells: []CellManifest{
				positiveControlCell("case_deadline_final", "broken_access_control", "alpha_member"),
				{
					CaseID:                "case_deadline_final",
					OperationID:           "deadline_final_unsent_op",
					Category:              "broken_access_control",
					IdentityID:            "alpha_member",
					ResourceID:            "doc_alpha_2",
					Control:               "negative",
					Expected:              "deny",
					Path:                  "/api/v1/tenants/alpha/docs/doc-2",
					StatusCodes:           []int{403},
					MediaType:             "application/json",
					RequiredJSONPointers:  []string{},
					ForbiddenJSONPointers: []string{"/data/secret_marker"},
					AllowEmptyBody:        false,
					GroundTruthClass:      GTExpectedNotRun,
					ExpectedVerdict:       "inconclusive",
					ExpectedReasonCodes:   []string{"execution_deadline_exceeded"},
				},
			},
		},
	}
}
