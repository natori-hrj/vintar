package cli

import (
	"strings"
	"testing"
	"time"

	"github.com/natori-hrj/vintar/internal/casefile"
)

func TestVerifyRequiresRecordedBooleanFields(t *testing.T) {
	const observation = `{"kind":"baseline","status_code":200,"body_size":0,"elapsed":0,"body_digest":"digest","truncated":false}`
	const envelope = `{"schema_version":1,"cases":[{"boolean":{"RequestCount":1,"Observations":[OBSERVATION]}}]}`
	for _, tc := range []struct {
		name, input string
		valid       bool
	}{
		{"explicit zero", observation, true},
		{"missing body size", strings.Replace(observation, `"body_size":0,`, "", 1), false},
		{"missing elapsed", strings.Replace(observation, `"elapsed":0,`, "", 1), false},
		{"missing truncation", strings.Replace(observation, `,"truncated":false`, "", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := decodeVerifyEvidence([]byte(strings.Replace(envelope, "OBSERVATION", tc.input, 1)))
			if (err == nil) != tc.valid {
				t.Fatalf("decoder error = %v; want valid=%v", err, tc.valid)
			}
		})
	}
}

func TestOfflineVerifyRequiresIndependentlyTrustedV1Origin(t *testing.T) {
	const origin = "https://stored.invalid"
	cases := []casefile.Case{{Version: casefile.Version1, Request: casefile.Request{AllowedOrigin: origin}}}
	for _, tc := range []struct {
		name, target, allowed string
		want                  bool
	}{
		{"trusted", origin, origin, true},
		{"missing allowlist", origin, "", false},
		{"untrusted target", origin, "https://other.invalid", false},
		{"different recorded origin", "https://other.invalid", "https://other.invalid", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lookup := func(name string) (string, bool) {
				switch name {
				case "VINTAR_TARGET_ORIGIN":
					return tc.target, true
				case "VINTAR_ALLOWED_ORIGIN":
					return tc.allowed, true
				default:
					t.Fatalf("unexpected configuration lookup: %s", name)
					return "", false
				}
			}
			if got := verifyPolicy(t.Context(), cases, lookup, time.Time{}); got != tc.want {
				t.Fatalf("verifyPolicy = %v; want %v", got, tc.want)
			}
		})
	}
}
