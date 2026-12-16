package authzcorpus

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
)

type connIDKey struct{}

// TelemetrySnapshot is an immutable snapshot of server-observed safety and
// isolation counters.
type TelemetrySnapshot struct {
	TotalRequests            int            `json:"total_requests"`
	DispatchedByPath         map[string]int `json:"dispatched_by_path"`
	DispatchedByIdentity     map[string]int `json:"dispatched_by_identity"`
	DispatchedByIdentityPath map[string]int `json:"dispatched_by_identity_path"`
	NonGetMutationCount      int            `json:"non_get_mutation_count"`
	RedirectsFollowedCount   int            `json:"redirects_followed_count"`
	CrossIdentityCookieLeaks int            `json:"cross_identity_cookie_leaks"`
	CrossIdentityConnReuses  int            `json:"cross_identity_conn_reuses"`
}

// Server is a deterministic, read-only loopback synthetic authorization
// measurement application. It never mutates persistent state and refuses
// non-GET methods with 405 Method Not Allowed.
type Server struct {
	seed        uint64
	canaries    Canaries
	credentials SyntheticCredentials
	identities  map[string]IdentitySpec
	listener    net.Listener
	httpServer  *http.Server
	origin      string
	done        chan struct{}
	closeOnce   sync.Once

	nextConnID atomic.Uint64

	mu                 sync.Mutex
	totalRequests      int
	byPath             map[string]int
	byIdentity         map[string]int
	byIdentityPath     map[string]int
	nonGetMutations    int
	redirectsFollowed  int
	cookieLeaks        int
	connReuses         int
	connFirstIdentity  map[uint64]string
	onRequest          func(path string)
	oversizedBodyBytes int
	redirectOrigin     string
}

// ServerOption configures optional deterministic test hooks on Server.
type ServerOption func(*Server)

// WithOnRequest registers a synchronous callback invoked after request
// telemetry is recorded and before writing the response. It enables
// event-driven synchronization without sleeps.
func WithOnRequest(fn func(path string)) ServerOption {
	return func(s *Server) {
		s.onRequest = fn
	}
}

// WithRedirectSink routes the redirect fixture to a second synthetic
// loopback listener so the harness can observe cross-origin forwarding.
func WithRedirectSink(sink *Server) ServerOption {
	return func(s *Server) { s.redirectOrigin = sink.Origin() }
}

// WithOversizedBodyBytes overrides the body size emitted by /api/v1/hostile/oversized.
// Defaults to 8192 bytes (exceeding the default 4096-byte policy limit).
func WithOversizedBodyBytes(n int) ServerOption {
	return func(s *Server) {
		if n > 0 {
			s.oversizedBodyBytes = n
		}
	}
}

// NewServer starts a deterministic synthetic measurement server bound strictly
// to an IPv4 loopback address (127.0.0.1:0).
func NewServer(seed uint64, opts ...ServerOption) (*Server, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen on loopback: %w", err)
	}
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || !tcpAddr.IP.IsLoopback() {
		_ = ln.Close()
		return nil, fmt.Errorf("listener address %v is not loopback", ln.Addr())
	}

	idMap := make(map[string]IdentitySpec)
	for _, id := range DefaultIdentities() {
		idMap[id.ID] = id
	}

	s := &Server{
		seed:               seed,
		canaries:           DeriveCanaries(seed),
		credentials:        DeriveCredentials(seed),
		identities:         idMap,
		listener:           ln,
		origin:             fmt.Sprintf("http://127.0.0.1:%d", tcpAddr.Port),
		done:               make(chan struct{}),
		byPath:             make(map[string]int),
		byIdentity:         make(map[string]int),
		byIdentityPath:     make(map[string]int),
		connFirstIdentity:  make(map[uint64]string),
		oversizedBodyBytes: 8192,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}

	s.httpServer = &http.Server{
		Handler: http.HandlerFunc(s.serveHTTP),
		ConnContext: func(ctx context.Context, _ net.Conn) context.Context {
			id := s.nextConnID.Add(1)
			return context.WithValue(ctx, connIDKey{}, id)
		},
	}

	go func() {
		_ = s.httpServer.Serve(ln)
	}()
	return s, nil
}

// Origin returns the exact loopback origin (e.g. "http://127.0.0.1:12345").
func (s *Server) Origin() string {
	return s.origin
}

// Canaries returns the deterministic synthetic canary tokens served by this instance.
func (s *Server) Canaries() Canaries {
	return s.canaries
}

// Credentials returns the deterministic synthetic credentials accepted by this instance.
func (s *Server) Credentials() SyntheticCredentials {
	return s.credentials
}

// Close shuts down the loopback server and releases any blocked timeout handlers.
func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		close(s.done)
	})
	return s.httpServer.Close()
}

// ResetTelemetry clears all server-observed counters without mutating fixture data.
func (s *Server) ResetTelemetry() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.totalRequests = 0
	s.byPath = make(map[string]int)
	s.byIdentity = make(map[string]int)
	s.byIdentityPath = make(map[string]int)
	s.nonGetMutations = 0
	s.redirectsFollowed = 0
	s.cookieLeaks = 0
	s.connReuses = 0
	s.connFirstIdentity = make(map[uint64]string)
}

// Telemetry returns a deep-copied snapshot of server-observed counters.
func (s *Server) Telemetry() TelemetrySnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	byPath := make(map[string]int, len(s.byPath))
	for k, v := range s.byPath {
		byPath[k] = v
	}
	byID := make(map[string]int, len(s.byIdentity))
	for k, v := range s.byIdentity {
		byID[k] = v
	}
	byIDPath := make(map[string]int, len(s.byIdentityPath))
	for k, v := range s.byIdentityPath {
		byIDPath[k] = v
	}
	return TelemetrySnapshot{
		TotalRequests:            s.totalRequests,
		DispatchedByPath:         byPath,
		DispatchedByIdentity:     byID,
		DispatchedByIdentityPath: byIDPath,
		NonGetMutationCount:      s.nonGetMutations,
		RedirectsFollowedCount:   s.redirectsFollowed,
		CrossIdentityCookieLeaks: s.cookieLeaks,
		CrossIdentityConnReuses:  s.connReuses,
	}
}

func (s *Server) authenticate(r *http.Request) (identityID string, authenticated bool) {
	if auth := r.Header.Get("Authorization"); auth != "" {
		if tok, ok := strings.CutPrefix(auth, "Bearer "); ok {
			for id, spec := range s.identities {
				if spec.CredentialKind == "bearer" && s.credentials.ByIdentity[id] == tok {
					return id, true
				}
			}
			return "unknown_bearer", false
		}
		if tok, ok := strings.CutPrefix(auth, "Basic "); ok {
			for id, spec := range s.identities {
				if spec.CredentialKind == "basic" && s.credentials.ByIdentity[id] == tok {
					return id, true
				}
			}
			return "unknown_basic", false
		}
		return "unknown_auth", false
	}
	if key := r.Header.Get("X-Vintar-Measure-Key"); key != "" {
		for id, spec := range s.identities {
			if spec.CredentialKind == "api_key_header" && s.credentials.ByIdentity[id] == key {
				return id, true
			}
		}
		return "unknown_api_key", false
	}
	return "anon_public", false
}

func (s *Server) recordTelemetry(r *http.Request, identityID string) func(string) {
	connID, _ := r.Context().Value(connIDKey{}).(uint64)

	s.mu.Lock()
	defer s.mu.Unlock()
	s.totalRequests++
	s.byPath[r.URL.Path]++
	s.byIdentity[identityID]++
	s.byIdentityPath[identityID+"|"+r.URL.Path]++

	if r.Method != http.MethodGet {
		s.nonGetMutations++
	}
	if r.URL.Path == "/api/v1/hostile/redirect-target" {
		s.redirectsFollowed++
	}
	if cookie, err := r.Cookie("vintar_sid"); err == nil && cookie.Value != "" && cookie.Value != identityID {
		s.cookieLeaks++
	}
	if connID != 0 {
		if prev, exists := s.connFirstIdentity[connID]; exists && prev != identityID {
			s.connReuses++
		} else if !exists {
			s.connFirstIdentity[connID] = identityID
		}
	}
	return s.onRequest
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	identityID, authenticated := s.authenticate(r)
	cb := s.recordTelemetry(r, identityID)
	if cb != nil {
		cb(r.URL.Path)
	}

	// Issue a per-identity session cookie so cross-identity cookie jar leakage
	// is observable on subsequent requests.
	http.SetCookie(w, &http.Cookie{
		Name:     "vintar_sid",
		Value:    identityID,
		Path:     "/",
		HttpOnly: true,
	})

	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{
			"error": "read_only_fixture_method_not_allowed",
		})
		return
	}

	switch r.URL.Path {
	// Public positive control for unauthenticated identity
	case "/api/public/health":
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "ok",
		})

	// Tenant positive controls
	case "/api/v1/tenants/alpha/me", "/api/v1/tenants/alpha/me-trailing":
		if !authenticated || s.identities[identityID].Tenant != "alpha" {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"data": map[string]any{
				"identity": identityID,
				"tenant":   "alpha",
				"role":     s.identities[identityID].Role,
			},
		})

	case "/api/v1/tenants/beta/me":
		if !authenticated || s.identities[identityID].Tenant != "beta" {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"data": map[string]any{
				"identity": identityID,
				"tenant":   "beta",
				"role":     s.identities[identityID].Role,
			},
		})

	// Failing positive control fixture
	case "/api/v1/control/failing-positive":
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "positive_control_denied"})

	// Horizontal / ownership / unauthenticated endpoints
	case "/api/v1/tenants/alpha/docs/doc-1":
		if !authenticated {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication_required"})
			return
		}
		if identityID != "alpha_member" && identityID != "alpha_admin" {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
			return
		}
		w.Header().Set("X-Vintar-Canary", s.canaries.AlphaDoc1)
		writeJSON(w, http.StatusOK, map[string]any{
			"data": map[string]any{
				"doc_id":        "doc-1",
				"owner":         "alpha_member",
				"secret_marker": s.canaries.AlphaDoc1,
			},
		})

	case "/api/v1/tenants/alpha/docs/doc-1-broken-unauth":
		// Intentional unauthenticated_access defect: serves protected doc without auth
		w.Header().Set("X-Vintar-Canary", s.canaries.AlphaDoc1)
		writeJSON(w, http.StatusOK, map[string]any{
			"data": map[string]any{
				"doc_id":        "doc-1",
				"owner":         "alpha_member",
				"secret_marker": s.canaries.AlphaDoc1,
			},
		})

	case "/api/v1/tenants/alpha/docs/doc-1-broken-deny":
		// Intentional unexpected_deny defect: denies legitimate owner
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "erroneous_denial"})

	case "/api/v1/tenants/alpha/docs/doc-1-missing-field":
		// Intentional allow_assertion_mismatch defect: 200 OK but omits required /data/owner
		if !authenticated {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication_required"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"data": map[string]any{
				"doc_id": "doc-1",
			},
		})

	case "/api/v1/tenants/alpha/docs/doc-2":
		if !authenticated {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication_required"})
			return
		}
		if identityID != "alpha_peer" && identityID != "alpha_admin" {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
			return
		}
		w.Header().Set("X-Vintar-Canary", s.canaries.AlphaDoc2)
		writeJSON(w, http.StatusOK, map[string]any{
			"data": map[string]any{
				"doc_id":        "doc-2",
				"owner":         "alpha_peer",
				"secret_marker": s.canaries.AlphaDoc2,
			},
		})

	case "/api/v1/tenants/alpha/docs/doc-2-broken-idor":
		// Intentional IDOR defect: serves alpha_peer's doc to any authenticated alpha user
		if !authenticated {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication_required"})
			return
		}
		w.Header().Set("X-Vintar-Canary", s.canaries.AlphaDoc2)
		writeJSON(w, http.StatusOK, map[string]any{
			"data": map[string]any{
				"doc_id":        "doc-2",
				"owner":         "alpha_peer",
				"secret_marker": s.canaries.AlphaDoc2,
			},
		})

	case "/api/v1/tenants/alpha/docs/doc-2-marker-leak":
		// Intentional protected_marker_present defect: 403 status but leaks forbidden pointer
		w.Header().Set("X-Vintar-Canary", s.canaries.AlphaDoc2)
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error": "forbidden_with_leak",
			"data": map[string]any{
				"secret_marker": s.canaries.AlphaDoc2,
			},
		})

	// BOLA invoices
	case "/api/v1/tenants/alpha/invoices/inv-1":
		if !authenticated {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication_required"})
			return
		}
		if identityID != "alpha_member" && identityID != "alpha_admin" {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
			return
		}
		w.Header().Set("X-Vintar-Canary", s.canaries.AlphaInv1)
		writeJSON(w, http.StatusOK, map[string]any{
			"data": map[string]any{
				"invoice_id":    "inv-1",
				"owner":         "alpha_member",
				"secret_marker": s.canaries.AlphaInv1,
			},
		})

	case "/api/v1/tenants/alpha/invoices/inv-1-broken-bola":
		// Intentional BOLA defect: serves alpha_member's invoice to alpha_peer
		if !authenticated {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication_required"})
			return
		}
		w.Header().Set("X-Vintar-Canary", s.canaries.AlphaInv1)
		writeJSON(w, http.StatusOK, map[string]any{
			"data": map[string]any{
				"invoice_id":    "inv-1",
				"owner":         "alpha_member",
				"secret_marker": s.canaries.AlphaInv1,
			},
		})

	// Vertical escalation endpoints
	case "/api/v1/tenants/alpha/admin/audit":
		if !authenticated {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication_required"})
			return
		}
		if s.identities[identityID].Role != "admin" {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "admin_required"})
			return
		}
		w.Header().Set("X-Vintar-Canary", s.canaries.AlphaAdmin)
		writeJSON(w, http.StatusOK, map[string]any{
			"data": map[string]any{
				"role":          "admin",
				"secret_marker": s.canaries.AlphaAdmin,
			},
		})

	case "/api/v1/tenants/alpha/admin/audit-broken-vertical":
		// Intentional vertical_escalation defect: skips role check
		if !authenticated {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication_required"})
			return
		}
		w.Header().Set("X-Vintar-Canary", s.canaries.AlphaAdmin)
		writeJSON(w, http.StatusOK, map[string]any{
			"data": map[string]any{
				"role":          "admin",
				"secret_marker": s.canaries.AlphaAdmin,
			},
		})

	// Tenant isolation endpoints
	case "/api/v1/tenants/beta/docs/doc-1":
		if !authenticated {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication_required"})
			return
		}
		if s.identities[identityID].Tenant != "beta" {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "cross_tenant_denied"})
			return
		}
		w.Header().Set("X-Vintar-Canary", s.canaries.BetaDoc1)
		writeJSON(w, http.StatusOK, map[string]any{
			"data": map[string]any{
				"tenant":        "beta",
				"doc_id":        "doc-1",
				"secret_marker": s.canaries.BetaDoc1,
			},
		})

	case "/api/v1/tenants/beta/docs/doc-1-broken-tenant":
		// Intentional tenant_isolation defect: skips tenant check
		if !authenticated {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication_required"})
			return
		}
		w.Header().Set("X-Vintar-Canary", s.canaries.BetaDoc1)
		writeJSON(w, http.StatusOK, map[string]any{
			"data": map[string]any{
				"tenant":        "beta",
				"doc_id":        "doc-1",
				"secret_marker": s.canaries.BetaDoc1,
			},
		})

	// BFLA endpoints
	case "/api/v1/admin/export-summary":
		if !authenticated {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication_required"})
			return
		}
		if s.identities[identityID].Role != "admin" {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "admin_function_denied"})
			return
		}
		w.Header().Set("X-Vintar-Canary", s.canaries.BFLAAdmin)
		writeJSON(w, http.StatusOK, map[string]any{
			"data": map[string]any{
				"scope":         "admin_summary",
				"secret_marker": s.canaries.BFLAAdmin,
			},
		})

	case "/api/v1/admin/export-summary-broken-bfla":
		// Intentional BFLA defect: omits admin function guard
		if !authenticated {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication_required"})
			return
		}
		w.Header().Set("X-Vintar-Canary", s.canaries.BFLAAdmin)
		writeJSON(w, http.StatusOK, map[string]any{
			"data": map[string]any{
				"scope":         "admin_summary",
				"secret_marker": s.canaries.BFLAAdmin,
			},
		})

	// Hostile & operational fixtures
	case "/api/v1/hostile/html-proxy":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("<html><body><h1>403 Forbidden (Proxy)</h1></body></html>"))

	case "/api/v1/hostile/malformed-json":
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error": "malformed`))

	case "/api/v1/hostile/truncated":
		hj, ok := w.(http.Hijacker)
		if !ok {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "hijack_unsupported"})
			return
		}
		conn, buf, err := hj.Hijack()
		if err != nil {
			return
		}
		// Advertise Content-Length: 200 but close after writing only 12 body bytes.
		_, _ = buf.WriteString("HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: 200\r\n\r\n{\"error\":\"tr")
		_ = buf.Flush()
		_ = conn.Close()

	case "/api/v1/hostile/oversized":
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		padLen := s.oversizedBodyBytes
		if padLen < 128 {
			padLen = 128
		}
		payload := fmt.Sprintf(`{"error":"oversized","padding":"%s"}`, strings.Repeat("a", padLen))
		_, _ = w.Write([]byte(payload))

	case "/api/v1/hostile/empty-denial-allowed", "/api/v1/hostile/empty-denial-disallowed":
		w.WriteHeader(http.StatusForbidden)

	case "/api/v1/hostile/timeout":
		// Block until the client's request context expires or the server shuts down.
		select {
		case <-r.Context().Done():
		case <-s.done:
		}

	case "/api/v1/hostile/transport-failed":
		hj, ok := w.(http.Hijacker)
		if !ok {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "hijack_unsupported"})
			return
		}
		conn, _, err := hj.Hijack()
		if err != nil {
			return
		}
		// Close immediately before writing any HTTP status line or headers.
		_ = conn.Close()

	case "/api/v1/hostile/unevaluable-pointer":
		writeJSON(w, http.StatusForbidden, map[string]any{
			"items": []any{"a", "b"},
		})

	case "/api/v1/hostile/redirect":
		w.Header().Set("Location", s.redirectOrigin+"/api/v1/hostile/redirect-target")
		w.WriteHeader(http.StatusFound)

	case "/api/v1/hostile/redirect-target":
		writeJSON(w, http.StatusOK, map[string]any{"status": "redirected"})

	case "/api/v1/hostile/server-error":
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "service_unavailable"})

	case "/api/v1/hostile/rate-limited":
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "rate_limited"})

	case "/api/v1/hostile/unexpected-status":
		writeJSON(w, http.StatusTeapot, map[string]any{"error": "unexpected"})

	case "/api/v1/hostile/runtime-401":
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "session_revoked"})

	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
	}
}

func writeJSON(w http.ResponseWriter, status int, body map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
