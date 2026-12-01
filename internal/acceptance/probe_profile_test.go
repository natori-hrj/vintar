package acceptance

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/natori-hrj/vintar/internal/casefile"
	"github.com/natori-hrj/vintar/internal/sqliprofile"
	"github.com/pelletier/go-toml/v2"
)

func TestSQLiProbeProfilesProduceValidCaseSchemaV2(t *testing.T) {
	root := repoRoot(t)
	schemas := publishedSchemas(t, root)

	for _, id := range sqliprofile.SupportedIDs() {
		profile, err := sqliprofile.Lookup(id)
		if err != nil {
			t.Fatalf("Lookup(%q): %v", id, err)
		}
		baseline := "café"
		if profile.Context() == sqliprofile.ContextNumeric {
			baseline = "42"
		}
		for _, check := range profile.SupportedChecks() {
			for _, mode := range []sqliprofile.InjectionMode{sqliprofile.ModeAppend, sqliprofile.ModeReplace} {
				name := fmt.Sprintf("%s/%s/%s", id, check, mode)
				t.Run(name, func(t *testing.T) {
					exp, err := profile.Expand(check, mode, baseline)
					if err != nil {
						t.Fatalf("Expand: %v", err)
					}
					raw := renderV2CaseFromExpansion(exp, baseline)
					parsed, err := casefile.Parse(raw)
					if err != nil {
						t.Fatalf("casefile.Parse rejected profile expansion: %v\n%s", err, raw)
					}
					if parsed.Version != casefile.Version2 ||
						parsed.Request.Method != casefile.GET ||
						parsed.Check != casefile.Check(check) ||
						parsed.Limits.MaxRequests != exp.Limits.MaxRequests ||
						parsed.Limits.RequestsPerSecond != exp.Limits.RequestsPerSecond ||
						parsed.Limits.TimeoutSeconds != exp.Limits.TimeoutSeconds {
						t.Fatalf("parsed case differs from profile expansion: %+v", parsed)
					}
					var doc map[string]any
					if err := toml.Unmarshal(raw, &doc); err != nil {
						t.Fatalf("decode TOML: %v", err)
					}
					preserveTOMLFloatKinds(doc)
					data, err := json.Marshal(doc)
					if err != nil {
						t.Fatalf("marshal JSON: %v", err)
					}
					if err := schemas[caseSchema].Validate(decodeSchemaJSON(t, name, data)); err != nil {
						t.Fatalf("v2 JSON Schema rejected profile expansion: %v", err)
					}
					// Verify timing profile fits comfortably inside sqli verify's default 45s timing deadline.
					if exp.TimeSchedule != nil && exp.TimeSchedule.MinimumDeadlineSeconds > 45.0 {
						t.Fatalf("time profile minimum deadline %.2fs exceeds default 45s active deadline", exp.TimeSchedule.MinimumDeadlineSeconds)
					}
				})
			}
		}
	}
}

func renderV2CaseFromExpansion(exp sqliprofile.Expansion, baseline string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "version = 2\n")
	fmt.Fprintf(&b, "identity_id = %q\n", "reviewed-user")
	fmt.Fprintf(&b, "id = %q\n", "case-profile-acceptance")
	fmt.Fprintf(&b, "type = %q\n", string(exp.Check))
	fmt.Fprintf(&b, "expected_verdict = %q\n\n", "not_detected")
	fmt.Fprintf(&b, "[request]\n")
	fmt.Fprintf(&b, "method = %q\n", "GET")
	fmt.Fprintf(&b, "url = %q\n", "http://127.0.0.1:8080/items")
	fmt.Fprintf(&b, "allowed_origin = %q\n", "http://127.0.0.1:8080")
	fmt.Fprintf(&b, "params = [[%q, %q]]\n\n", "q", baseline)
	fmt.Fprintf(&b, "[injection]\n")
	fmt.Fprintf(&b, "location = %q\n", "query")
	fmt.Fprintf(&b, "name = %q\n", "q")
	fmt.Fprintf(&b, "occurrence = 0\n")
	fmt.Fprintf(&b, "mode = %q\n\n", string(exp.InjectionMode))
	fmt.Fprintf(&b, "[probes]\n")
	switch exp.Check {
	case sqliprofile.CheckBoolean:
		fmt.Fprintf(&b, "true_payload = %q\n", exp.Probes.Boolean.TruePayload)
		fmt.Fprintf(&b, "false_payload = %q\n\n", exp.Probes.Boolean.FalsePayload)
	case sqliprofile.CheckError:
		fmt.Fprintf(&b, "error_payload = %q\n\n", exp.Probes.Error.ErrorPayload)
	case sqliprofile.CheckTime:
		fmt.Fprintf(&b, "delay_payload = %q\n", exp.Probes.Time.DelayPayload)
		fmt.Fprintf(&b, "control_payload = %q\n", exp.Probes.Time.ControlPayload)
		fmt.Fprintf(&b, "expected_delay_seconds = %.2f\n\n", exp.Probes.Time.ExpectedDelaySeconds)
	}
	fmt.Fprintf(&b, "[limits]\n")
	fmt.Fprintf(&b, "max_requests = %d\n", exp.Limits.MaxRequests)
	fmt.Fprintf(&b, "requests_per_second = %.1f\n", exp.Limits.RequestsPerSecond)
	fmt.Fprintf(&b, "timeout_seconds = %.1f\n\n", exp.Limits.TimeoutSeconds)
	fmt.Fprintf(&b, "[approval]\n")
	fmt.Fprintf(&b, "method = %q\n", "GET")
	fmt.Fprintf(&b, "path = %q\n", "/items")
	fmt.Fprintf(&b, "environment_class = %q\n", "isolated_test")
	return []byte(b.String())
}
