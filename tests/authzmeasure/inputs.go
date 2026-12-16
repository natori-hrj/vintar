package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/natori-hrj/vintar/internal/authorization"
	"github.com/natori-hrj/vintar/internal/execution"
	corpus "github.com/natori-hrj/vintar/tests/authzcorpus"
	"github.com/pelletier/go-toml/v2"
)

type bundle struct {
	planned []string
	cases   []authorization.Case
	files   [][]byte
	policy  []byte
	parsed  *execution.AuthorizationPolicy
}

func digest(v any) string {
	// All callers supply fixed JSON types with integer or string leaves.
	data, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

// Only the private corpus supplies case material. Assertions and approvals are
// rendered independently of the classification expected by the measurement.
func render(s corpus.ScenarioManifest, origin string) (bundle, error) {
	var b bundle
	var identities, bindings, approvals []map[string]any
	for _, spec := range corpus.DefaultIdentities() {
		if !slices.Contains(s.Identities, spec.ID) {
			continue
		}
		identities = append(identities, map[string]any{"id": spec.ID, "label": spec.Label, "authentication": spec.Authentication})
		binding := map[string]any{"identity_id": spec.ID, "authentication": spec.Authentication}
		if spec.Authentication == "required" {
			binding["credential_kind"] = spec.CredentialKind
			binding["env_var"] = spec.EnvVar
			binding["header_name"] = spec.HeaderName
			if spec.ExpiresAt != "" {
				binding["expires_at"] = spec.ExpiresAt
			}
		}
		bindings = append(bindings, binding)
	}
	for _, cell := range s.Cells {
		if !slices.Contains(b.planned, cell.CaseID) {
			b.planned = append(b.planned, cell.CaseID)
		}
	}
	for _, id := range b.planned {
		var ops, approved []map[string]any
		for _, c := range s.Cells {
			if c.CaseID != id {
				continue
			}
			assertions := map[string]any{"status_codes": c.StatusCodes, "required_json_pointers": c.RequiredJSONPointers,
				"forbidden_json_pointers": c.ForbiddenJSONPointers, "allow_empty_body": c.AllowEmptyBody}
			if c.MediaType != "" {
				assertions["media_type"] = c.MediaType
			}
			ops = append(ops, map[string]any{"id": c.OperationID, "identity_id": c.IdentityID, "resource_id": c.ResourceID,
				"control": c.Control, "expected": c.Expected, "assertions": assertions,
				"request": map[string]string{"method": "GET", "url": origin + c.Path, "allowed_origin": origin}})
			approved = append(approved, map[string]any{"operation_id": c.OperationID, "identity_id": c.IdentityID,
				"method": "GET", "path": c.Path, "expected": c.Expected})
		}
		raw, err := toml.Marshal(map[string]any{"version": 1, "id": id, "category": s.Category, "type": authorization.CheckType,
			"environment_class": "ci-isolated", "identities": identities, "operations": ops})
		if err != nil {
			return b, err
		}
		parsed, err := authorization.Parse(raw)
		if err != nil {
			return b, fmt.Errorf("corpus case %s: %w", id, err)
		}
		b.cases = append(b.cases, parsed)
		b.files = append(b.files, raw)
		approvals = append(approvals, map[string]any{"case_id": id, "case_sha256": parsed.SHA256(), "origin": origin,
			"environment_class": parsed.EnvironmentClass(), "operations": approved})
	}
	rate := 10.0
	if s.InvocationSurface == corpus.SurfaceRunnerAPI {
		rate = 0.5
	}
	policy, err := json.Marshal(map[string]any{"schema_version": 1, "policy_type": "authorization_execution",
		"identities": bindings, "approvals": approvals, "limits": map[string]any{"max_requests": s.MaxRequests,
			"max_response_size": s.MaxResponseSize, "max_timeout_seconds": 1, "max_requests_per_second": rate}})
	if err != nil {
		return b, err
	}
	b.policy = policy
	b.parsed, err = execution.ParseAuthorizationPolicy(policy)
	return b, err
}

// Normalize the ephemeral loopback port and recompute all dependent case
// digests. Hash the ordered file and policy bundles with JSON framing.
func inputs(m corpus.Manifest) ([]bundle, string, string, error) {
	var cases [][][]byte
	var policies []json.RawMessage
	var bundles []bundle
	for _, s := range m.Scenarios {
		b, err := render(s, "http://127.0.0.1:1")
		if err != nil {
			return nil, "", "", err
		}
		cases = append(cases, b.files)
		policies = append(policies, b.policy)
		bundles = append(bundles, b)
	}
	return bundles, digest(cases), digest(policies), nil
}
