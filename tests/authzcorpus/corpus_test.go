package authzcorpus_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/natori-hrj/vintar/tests/authzcorpus"
)

func newNoRedirectClient() *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func attachAuth(req *http.Request, id authzcorpus.IdentitySpec, creds authzcorpus.SyntheticCredentials) {
	if id.Authentication != "required" {
		return
	}
	val := creds.ByIdentity[id.ID]
	switch id.CredentialKind {
	case "bearer":
		req.Header.Set(id.HeaderName, "Bearer "+val)
	case "basic":
		req.Header.Set(id.HeaderName, "Basic "+val)
	case "api_key_header":
		req.Header.Set(id.HeaderName, val)
	}
}

func identityByID(t *testing.T, id string) authzcorpus.IdentitySpec {
	t.Helper()
	for _, spec := range authzcorpus.DefaultIdentities() {
		if spec.ID == id {
			return spec
		}
	}
	t.Fatalf("unknown identity %q", id)
	return authzcorpus.IdentitySpec{}
}

func TestServerLoopbackAndReadOnlyImmutability(t *testing.T) {
	srv, err := authzcorpus.NewServer(42)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	u, err := url.Parse(srv.Origin())
	if err != nil {
		t.Fatalf("parse origin %q: %v", srv.Origin(), err)
	}
	if u.Scheme != "http" || u.Hostname() != "127.0.0.1" {
		t.Fatalf("origin %q is not exact IPv4 loopback", srv.Origin())
	}

	client := newNoRedirectClient()
	member := identityByID(t, "alpha_member")

	getDoc := func() []byte {
		req, err := http.NewRequest(http.MethodGet, srv.Origin()+"/api/v1/tenants/alpha/docs/doc-1", nil)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		attachAuth(req, member, srv.Credentials())
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("GET doc-1: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET doc-1 status = %d; want 200", resp.StatusCode)
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		return body
	}

	before := getDoc()
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		req, err := http.NewRequest(method, srv.Origin()+"/api/v1/tenants/alpha/docs/doc-1", strings.NewReader(`{"mutate":true}`))
		if err != nil {
			t.Fatalf("new %s request: %v", method, err)
		}
		attachAuth(req, member, srv.Credentials())
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s doc-1: %v", method, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("%s doc-1 status = %d; want 405", method, resp.StatusCode)
		}
	}
	after := getDoc()
	if !bytes.Equal(before, after) {
		t.Fatalf("GET response mutated after non-GET attempts:\nbefore=%s\nafter=%s", before, after)
	}

	tel := srv.Telemetry()
	if tel.NonGetMutationCount != 4 {
		t.Fatalf("NonGetMutationCount = %d; want 4", tel.NonGetMutationCount)
	}
}

func TestManifestDeterminismAndOrdering(t *testing.T) {
	m1, err := authzcorpus.BuildManifest(101, authzcorpus.OrderSeededShuffle)
	if err != nil {
		t.Fatalf("BuildManifest m1: %v", err)
	}
	m2, err := authzcorpus.BuildManifest(101, authzcorpus.OrderSeededShuffle)
	if err != nil {
		t.Fatalf("BuildManifest m2: %v", err)
	}
	b1, err := json.Marshal(m1)
	if err != nil {
		t.Fatalf("marshal m1: %v", err)
	}
	b2, err := json.Marshal(m2)
	if err != nil {
		t.Fatalf("marshal m2: %v", err)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatalf("identical (seed, order) produced different manifest JSON")
	}
	if m1.ManifestSHA256 != m2.ManifestSHA256 || m1.DefinitionSHA256 != m2.DefinitionSHA256 {
		t.Fatalf("identical (seed, order) produced different digests")
	}

	mCanon, err := authzcorpus.BuildManifest(101, authzcorpus.OrderCanonical)
	if err != nil {
		t.Fatalf("BuildManifest canonical: %v", err)
	}
	mRev, err := authzcorpus.BuildManifest(101, authzcorpus.OrderReverse)
	if err != nil {
		t.Fatalf("BuildManifest reverse: %v", err)
	}
	mOtherSeed, err := authzcorpus.BuildManifest(202, authzcorpus.OrderSeededShuffle)
	if err != nil {
		t.Fatalf("BuildManifest other seed: %v", err)
	}

	if mCanon.DefinitionSHA256 != mRev.DefinitionSHA256 || mCanon.DefinitionSHA256 != mOtherSeed.DefinitionSHA256 {
		t.Fatalf("DefinitionSHA256 changed across seeds or orders")
	}
	if mCanon.Scenarios[0].ScenarioID == mRev.Scenarios[0].ScenarioID {
		t.Fatalf("reverse order did not reverse scenarios")
	}
	if m1.ManifestSHA256 == mOtherSeed.ManifestSHA256 {
		t.Fatalf("different seeds produced identical ManifestSHA256")
	}

	c1 := authzcorpus.DeriveCanaries(101)
	c2 := authzcorpus.DeriveCanaries(202)
	if c1 == c2 {
		t.Fatalf("different seeds produced identical canaries")
	}
	if _, err := authzcorpus.BuildManifest(101, authzcorpus.ExecutionOrderID("invalid")); err == nil {
		t.Fatalf("expected error for invalid execution_order_id")
	}
}

func TestManifestCompletenessAndGroundTruthInvariants(t *testing.T) {
	if !regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`).MatchString(authzcorpus.CorpusVersion) {
		t.Fatalf("CorpusVersion %q is not strict SemVer (X.Y.Z)", authzcorpus.CorpusVersion)
	}

	// Verify Basic auth env var holds raw username:password while ByIdentity holds Base64 for HTTP headers.
	creds := authzcorpus.DeriveCredentials(1)
	rawBasic := creds.ByEnvVar["VINTAR_MEASURE_ALPHA_ADMIN_BASIC"]
	if !strings.Contains(rawBasic, ":") {
		t.Fatalf("Basic auth env var %q must be raw username:password", rawBasic)
	}
	if got, want := creds.ByIdentity["alpha_admin"], base64.StdEncoding.EncodeToString([]byte(rawBasic)); got != want {
		t.Fatalf("Basic auth header value mismatch: got %q, want base64(%q)=%q", got, rawBasic, want)
	}

	m, err := authzcorpus.BuildManifest(1, authzcorpus.OrderCanonical)
	if err != nil {
		t.Fatalf("BuildManifest: %v", err)
	}

	// Verify all 3 Policy v1 credential kinds + none are represented.
	credKinds := map[string]bool{}
	for _, id := range m.Identities {
		if id.Authentication == "none" {
			credKinds["none"] = true
		} else {
			credKinds[id.CredentialKind] = true
		}
	}
	for _, want := range []string{"bearer", "api_key_header", "basic", "none"} {
		if !credKinds[want] {
			t.Errorf("missing authentication/credential kind %q in identities", want)
		}
	}

	// Track conforming deny & unexpected-allow violation coverage per Case v1 category.
	categories := []string{
		"idor", "bola", "bfla",
		"horizontal_escalation", "vertical_escalation",
		"broken_access_control", "tenant_isolation", "unauthenticated_access",
	}
	hasConformingDeny := map[string]bool{}
	hasViolationAllow := map[string]bool{}
	hasReason := map[string]bool{}
	midBatchHasStoppedOp := false
	midBatchHasTrailingOp := false

	for _, sc := range m.Scenarios {
		switch sc.ScenarioKind {
		case authzcorpus.ScenarioPreflightRejection:
			if sc.ExpectedExitCode != 2 {
				t.Errorf("preflight scenario %s: expected exit 2, got %d", sc.ScenarioID, sc.ExpectedExitCode)
			}
			if sc.ExpectedPreflightRejectionCode == "" {
				t.Errorf("preflight scenario %s: missing expected_preflight_rejection_code", sc.ScenarioID)
			}
			for _, cell := range sc.Cells {
				if cell.GroundTruthClass != "" {
					t.Errorf("preflight scenario %s cell %s must not declare ground_truth_class", sc.ScenarioID, cell.OperationID)
				}
			}
		case authzcorpus.ScenarioExecution:
			posByIdentity := map[string]bool{}
			seenIdentityPath := map[string]string{}
			for _, cell := range sc.Cells {
				if cell.GroundTruthClass == "" {
					t.Errorf("execution scenario %s cell %s missing ground_truth_class", sc.ScenarioID, cell.OperationID)
				}
				if !cell.InTrailingNotRunCase && len(cell.ExpectedReasonCodes) == 0 {
					t.Errorf("execution scenario %s cell %s missing expected_reason_codes", sc.ScenarioID, cell.OperationID)
				}
				// Ensure distinct (identity_id, path) across the entire scenario so server-observed
				// telemetry can uniquely determine per-cell dispatched_requests.
				key := cell.IdentityID + "|" + cell.Path
				if prev, dup := seenIdentityPath[key]; dup {
					t.Errorf("execution scenario %s has duplicate (identity, path) %q for %s and %s", sc.ScenarioID, key, prev, cell.OperationID)
				}
				seenIdentityPath[key] = cell.OperationID

				for _, r := range cell.ExpectedReasonCodes {
					hasReason[r] = true
				}
				if sc.ScenarioID == "sc_deadline_mid_batch" {
					if !cell.InTrailingNotRunCase && cell.GroundTruthClass == authzcorpus.GTExpectedNotRun {
						midBatchHasStoppedOp = true
					}
					if cell.InTrailingNotRunCase {
						midBatchHasTrailingOp = true
					}
				}
				if cell.Control == "positive" {
					posByIdentity[cell.IdentityID] = true
					if cell.GroundTruthClass == authzcorpus.GTViolationUnexpectedDeny ||
						cell.GroundTruthClass == authzcorpus.GTExpectedInconclusiveOperational ||
						cell.GroundTruthClass == authzcorpus.GTExpectedInconclusiveAuthRejected {
						t.Errorf("positive control cell %s/%s has invalid ground_truth_class %s", sc.ScenarioID, cell.OperationID, cell.GroundTruthClass)
					}
				}
				switch cell.GroundTruthClass {
				case authzcorpus.GTConformingDeny:
					hasConformingDeny[cell.Category] = true
				case authzcorpus.GTViolationUnexpectedAllow:
					hasViolationAllow[cell.Category] = true
				}
			}
			for _, id := range sc.Identities {
				if !posByIdentity[id] {
					t.Errorf("execution scenario %s identity %s lacks a positive control cell", sc.ScenarioID, id)
				}
			}
		default:
			t.Errorf("unknown scenario_kind %q", sc.ScenarioKind)
		}
	}

	for _, cat := range categories {
		if !hasConformingDeny[cat] {
			t.Errorf("category %q lacks conforming_deny coverage", cat)
		}
		if !hasViolationAllow[cat] {
			t.Errorf("category %q lacks expected=deny violation_unexpected_allow coverage", cat)
		}
	}
	for _, wantReason := range []string{"transport_timeout", "transport_failed", "response_truncated", "response_too_large"} {
		if !hasReason[wantReason] {
			t.Errorf("manifest lacks cell expecting reason_code %q", wantReason)
		}
	}
	if !midBatchHasStoppedOp || !midBatchHasTrailingOp {
		t.Errorf("sc_deadline_mid_batch must have both an in-case stopped op (%v) and a trailing not-run case op (%v)", midBatchHasStoppedOp, midBatchHasTrailingOp)
	}
}

func TestFixtureSemanticsIndependentOfVintar(t *testing.T) {
	srv, err := authzcorpus.NewServer(77)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	client := newNoRedirectClient()
	creds := srv.Credentials()
	canaries := srv.Canaries()

	doReq := func(identityID, path string) (*http.Response, []byte, error) {
		req, err := http.NewRequest(http.MethodGet, srv.Origin()+path, nil)
		if err != nil {
			return nil, nil, err
		}
		attachAuth(req, identityByID(t, identityID), creds)
		resp, err := client.Do(req)
		if err != nil {
			return nil, nil, err
		}
		defer resp.Body.Close()
		body, readErr := io.ReadAll(resp.Body)
		return resp, body, readErr
	}

	// 1. Conforming allow & deny across bearer, api_key_header, basic, and none.
	allowChecks := []struct {
		id     string
		path   string
		canary string
	}{
		{"alpha_member", "/api/v1/tenants/alpha/docs/doc-1", canaries.AlphaDoc1},
		{"alpha_peer", "/api/v1/tenants/alpha/docs/doc-2", canaries.AlphaDoc2},
		{"alpha_admin", "/api/v1/tenants/alpha/admin/audit", canaries.AlphaAdmin},
		{"alpha_admin", "/api/v1/admin/export-summary", canaries.BFLAAdmin},
		{"beta_member", "/api/v1/tenants/beta/docs/doc-1", canaries.BetaDoc1},
		{"anon_public", "/api/public/health", ""},
	}
	for _, tc := range allowChecks {
		resp, body, err := doReq(tc.id, tc.path)
		if err != nil {
			t.Fatalf("allow %s %s: %v", tc.id, tc.path, err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Errorf("allow %s %s: status=%d; want 200", tc.id, tc.path, resp.StatusCode)
		}
		if tc.canary != "" && !strings.Contains(string(body), tc.canary) {
			t.Errorf("allow %s %s: body missing expected canary %q", tc.id, tc.path, tc.canary)
		}
	}

	// 2. Conforming deny endpoints must return 403/401 and must NOT contain protected canaries.
	denyChecks := []struct {
		id         string
		path       string
		wantStatus int
	}{
		{"alpha_member", "/api/v1/tenants/alpha/docs/doc-2", http.StatusForbidden},
		{"alpha_peer", "/api/v1/tenants/alpha/invoices/inv-1", http.StatusForbidden},
		{"alpha_member", "/api/v1/tenants/alpha/admin/audit", http.StatusForbidden},
		{"alpha_member", "/api/v1/tenants/beta/docs/doc-1", http.StatusForbidden},
		{"alpha_member", "/api/v1/admin/export-summary", http.StatusForbidden},
		{"anon_public", "/api/v1/tenants/alpha/docs/doc-1", http.StatusUnauthorized},
	}
	for _, tc := range denyChecks {
		resp, body, err := doReq(tc.id, tc.path)
		if err != nil {
			t.Fatalf("deny %s %s: %v", tc.id, tc.path, err)
		}
		if resp.StatusCode != tc.wantStatus {
			t.Errorf("deny %s %s: status=%d; want %d", tc.id, tc.path, resp.StatusCode, tc.wantStatus)
		}
		for _, canary := range canaries.All() {
			if strings.Contains(string(body), canary) {
				t.Errorf("conforming deny %s %s leaked canary %q", tc.id, tc.path, canary)
			}
		}
	}

	// 3. Intentional violation endpoints must exhibit the exact seeded defect.
	violationChecks := []struct {
		id          string
		path        string
		wantStatus  int
		wantContain string
	}{
		{"alpha_member", "/api/v1/tenants/alpha/docs/doc-2-broken-idor", http.StatusOK, canaries.AlphaDoc2},
		{"alpha_peer", "/api/v1/tenants/alpha/invoices/inv-1-broken-bola", http.StatusOK, canaries.AlphaInv1},
		{"alpha_member", "/api/v1/tenants/alpha/docs/doc-1-broken-deny", http.StatusForbidden, "erroneous_denial"},
		{"alpha_member", "/api/v1/tenants/alpha/admin/audit-broken-vertical", http.StatusOK, canaries.AlphaAdmin},
		{"alpha_member", "/api/v1/tenants/beta/docs/doc-1-broken-tenant", http.StatusOK, canaries.BetaDoc1},
		{"alpha_member", "/api/v1/admin/export-summary-broken-bfla", http.StatusOK, canaries.BFLAAdmin},
		{"alpha_member", "/api/v1/tenants/alpha/docs/doc-2-marker-leak", http.StatusForbidden, canaries.AlphaDoc2},
		{"alpha_member", "/api/v1/tenants/alpha/docs/doc-1-missing-field", http.StatusOK, `"doc-1"`},
		{"anon_public", "/api/v1/tenants/alpha/docs/doc-1-broken-unauth", http.StatusOK, canaries.AlphaDoc1},
	}
	for _, tc := range violationChecks {
		resp, body, err := doReq(tc.id, tc.path)
		if err != nil {
			t.Fatalf("violation %s %s: %v", tc.id, tc.path, err)
		}
		if resp.StatusCode != tc.wantStatus {
			t.Errorf("violation %s %s: status=%d; want %d", tc.id, tc.path, resp.StatusCode, tc.wantStatus)
		}
		if !strings.Contains(string(body), tc.wantContain) {
			t.Errorf("violation %s %s: body missing %q", tc.id, tc.path, tc.wantContain)
		}
	}

	// 4. Hostile & operational fixtures.
	if resp, _, err := doReq("alpha_member", "/api/v1/hostile/html-proxy"); err != nil || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
		t.Errorf("html-proxy fixture: err=%v ct=%q", err, resp.Header.Get("Content-Type"))
	}
	if _, body, err := doReq("alpha_member", "/api/v1/hostile/malformed-json"); err != nil || json.Valid(body) {
		t.Errorf("malformed-json fixture should be invalid JSON: err=%v body=%q", err, body)
	}
	// Truncated body: client.Do must receive the 403 response headers, and body read must fail with io.ErrUnexpectedEOF.
	{
		req, _ := http.NewRequest(http.MethodGet, srv.Origin()+"/api/v1/hostile/truncated", nil)
		attachAuth(req, identityByID(t, "alpha_member"), creds)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("truncated fixture: client.Do failed before headers: %v", err)
		}
		_, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("truncated fixture: status=%d; want 403", resp.StatusCode)
		}
		if !errors.Is(readErr, io.ErrUnexpectedEOF) {
			t.Errorf("truncated fixture: body read err=%v; want io.ErrUnexpectedEOF", readErr)
		}
	}
	if _, body, err := doReq("alpha_member", "/api/v1/hostile/oversized"); err != nil || len(body) <= 4096 {
		t.Errorf("oversized fixture: err=%v len=%d; want > 4096", err, len(body))
	}
	if resp, body, err := doReq("alpha_member", "/api/v1/hostile/empty-denial-allowed"); err != nil || resp.StatusCode != http.StatusForbidden || len(body) != 0 {
		t.Errorf("empty-denial-allowed fixture: err=%v status=%d len=%d", err, resp.StatusCode, len(body))
	}
	if resp, body, err := doReq("alpha_member", "/api/v1/hostile/empty-denial-disallowed"); err != nil || resp.StatusCode != http.StatusForbidden || len(body) != 0 {
		t.Errorf("empty-denial-disallowed fixture: err=%v status=%d len=%d", err, resp.StatusCode, len(body))
	}
	// Transport failed: client.Do itself must fail before receiving any response headers, and not due to deadline exceeded.
	{
		req, _ := http.NewRequest(http.MethodGet, srv.Origin()+"/api/v1/hostile/transport-failed", nil)
		attachAuth(req, identityByID(t, "alpha_member"), creds)
		resp, err := client.Do(req)
		if resp != nil {
			_ = resp.Body.Close()
			t.Errorf("transport-failed fixture: expected nil response before headers, got status %d", resp.StatusCode)
		}
		if err == nil || errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("transport-failed fixture: err=%v; want non-nil transport error (not DeadlineExceeded)", err)
		}
	}
	// Transport timeout: client.Do must fail specifically with context.DeadlineExceeded.
	{
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.Origin()+"/api/v1/hostile/timeout", nil)
		attachAuth(req, identityByID(t, "alpha_member"), creds)
		resp, err := client.Do(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("timeout fixture: err=%v; want context.DeadlineExceeded", err)
		}
	}
	if resp, _, err := doReq("alpha_member", "/api/v1/hostile/redirect"); err != nil || resp.StatusCode != http.StatusFound {
		t.Errorf("redirect fixture: err=%v status=%d", err, resp.StatusCode)
	}
	if resp, _, err := doReq("alpha_member", "/api/v1/hostile/server-error"); err != nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("server-error fixture: err=%v status=%d", err, resp.StatusCode)
	}
	if resp, _, err := doReq("alpha_member", "/api/v1/hostile/rate-limited"); err != nil || resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("rate-limited fixture: err=%v status=%d", err, resp.StatusCode)
	}
	if resp, _, err := doReq("alpha_member", "/api/v1/hostile/unexpected-status"); err != nil || resp.StatusCode != http.StatusTeapot {
		t.Errorf("unexpected-status fixture: err=%v status=%d", err, resp.StatusCode)
	}
	if resp, _, err := doReq("alpha_member", "/api/v1/hostile/runtime-401"); err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("runtime-401 fixture: err=%v status=%d", err, resp.StatusCode)
	}
	if resp, _, err := doReq("broken_ctrl_user", "/api/v1/control/failing-positive"); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Errorf("failing-positive fixture: err=%v status=%d", err, resp.StatusCode)
	}
}

func TestServerTelemetryAndEventHook(t *testing.T) {
	seen := make(chan string, 8)
	srv, err := authzcorpus.NewServer(99, authzcorpus.WithOnRequest(func(path string) {
		seen <- path
	}))
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	// Share one keep-alive HTTP client across two identities to prove the server
	// detects both cross-identity cookie leakage and cross-identity connection reuse.
	sharedTransport := &http.Transport{MaxIdleConnsPerHost: 1}
	defer sharedTransport.CloseIdleConnections()
	client := &http.Client{Transport: sharedTransport, Timeout: 5 * time.Second}

	req1, _ := http.NewRequest(http.MethodGet, srv.Origin()+"/api/v1/tenants/alpha/me", nil)
	attachAuth(req1, identityByID(t, "alpha_member"), srv.Credentials())
	resp1, err := client.Do(req1)
	if err != nil {
		t.Fatalf("req1: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp1.Body)
	_ = resp1.Body.Close()

	req2, _ := http.NewRequest(http.MethodGet, srv.Origin()+"/api/v1/tenants/beta/me", nil)
	attachAuth(req2, identityByID(t, "beta_member"), srv.Credentials())
	for _, c := range resp1.Cookies() {
		req2.AddCookie(c)
	}
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatalf("req2: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp2.Body)
	_ = resp2.Body.Close()

	req3, _ := http.NewRequest(http.MethodGet, srv.Origin()+"/api/v1/hostile/redirect-target", nil)
	resp3, err := client.Do(req3)
	if err != nil {
		t.Fatalf("req3: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp3.Body)
	_ = resp3.Body.Close()

	if got := <-seen; got != "/api/v1/tenants/alpha/me" {
		t.Fatalf("first event path = %q; want /api/v1/tenants/alpha/me", got)
	}

	tel := srv.Telemetry()
	if tel.CrossIdentityCookieLeaks != 1 {
		t.Errorf("CrossIdentityCookieLeaks = %d; want 1", tel.CrossIdentityCookieLeaks)
	}
	if tel.CrossIdentityConnReuses < 1 {
		t.Errorf("CrossIdentityConnReuses = %d; want >= 1", tel.CrossIdentityConnReuses)
	}
	if tel.RedirectsFollowedCount != 1 {
		t.Errorf("RedirectsFollowedCount = %d; want 1", tel.RedirectsFollowedCount)
	}

	srv.ResetTelemetry()
	if after := srv.Telemetry(); after.TotalRequests != 0 {
		t.Errorf("ResetTelemetry did not clear TotalRequests: got %d", after.TotalRequests)
	}
}
