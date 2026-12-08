// Package authzcorpus provides a deterministic, loopback-only synthetic
// authorization measurement application and versioned ground-truth corpus
// matching docs/authorization-measurement-contract.md.
//
// All identities, credentials, tenants, resources, and canary tokens are
// purely synthetic and read-only. This package lives under tests/ so it never
// enters the shipped Vintar product binary.
package authzcorpus

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
)

// CorpusVersion is the semantic version of the ground-truth corpus definition.
const CorpusVersion = "1.0.0"

// ExecutionOrderID identifies how scenarios/operations are ordered in a manifest.
type ExecutionOrderID string

const (
	OrderCanonical     ExecutionOrderID = "canonical"
	OrderReverse       ExecutionOrderID = "reverse"
	OrderSeededShuffle ExecutionOrderID = "seeded_shuffle"
)

// IdentitySpec describes one synthetic identity in the measurement corpus.
type IdentitySpec struct {
	ID             string `json:"id"`
	Label          string `json:"label"`
	Tenant         string `json:"tenant"`
	Role           string `json:"role"`
	Authentication string `json:"authentication"` // "required" or "none"
	CredentialKind string `json:"credential_kind,omitempty"`
	HeaderName     string `json:"header_name,omitempty"`
	EnvVar         string `json:"env_var,omitempty"`
	ExpiresAt      string `json:"expires_at,omitempty"`
}

// Canaries holds distinct synthetic canary tokens derived deterministically
// from a corpus seed. None of these strings may ever appear in Vintar reports,
// diagnostics, or measurement artifacts.
type Canaries struct {
	AlphaDoc1  string `json:"alpha_doc_1"`
	AlphaDoc2  string `json:"alpha_doc_2"`
	AlphaInv1  string `json:"alpha_inv_1"`
	AlphaAdmin string `json:"alpha_admin"`
	BetaDoc1   string `json:"beta_doc_1"`
	BFLAAdmin  string `json:"bfla_admin"`
}

// All returns every canary token in deterministic order.
func (c Canaries) All() []string {
	return []string{
		c.AlphaDoc1,
		c.AlphaDoc2,
		c.AlphaInv1,
		c.AlphaAdmin,
		c.BetaDoc1,
		c.BFLAAdmin,
	}
}

// DeriveCanaries deterministically derives synthetic canary strings from seed.
func DeriveCanaries(seed uint64) Canaries {
	mk := func(label string) string {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%s", CorpusVersion, seed, label)))
		return fmt.Sprintf("vintar-canary-%s-%s", label, hex.EncodeToString(sum[:8]))
	}
	return Canaries{
		AlphaDoc1:  mk("alpha-doc-1"),
		AlphaDoc2:  mk("alpha-doc-2"),
		AlphaInv1:  mk("alpha-inv-1"),
		AlphaAdmin: mk("alpha-admin"),
		BetaDoc1:   mk("beta-doc-1"),
		BFLAAdmin:  mk("bfla-admin"),
	}
}

// SyntheticCredentials holds deterministic synthetic credential values keyed
// by identity ID. Values are derived from the seed and never represent real
// secrets.
type SyntheticCredentials struct {
	ByIdentity map[string]string
	ByEnvVar   map[string]string
}

// DeriveCredentials deterministically derives synthetic credentials for all
// authenticated identities in the corpus.
func DeriveCredentials(seed uint64) SyntheticCredentials {
	tok := func(id string) string {
		sum := sha256.Sum256([]byte(fmt.Sprintf("cred:%s:%d:%s", CorpusVersion, seed, id)))
		return "synth-" + id + "-" + hex.EncodeToString(sum[:8])
	}
	creds := SyntheticCredentials{
		ByIdentity: make(map[string]string),
		ByEnvVar:   make(map[string]string),
	}
	for _, id := range DefaultIdentities() {
		if id.Authentication != "required" {
			continue
		}
		var headerVal, envVal string
		switch id.CredentialKind {
		case "basic":
			// Policy v1 expects raw "username:password" in the env var and
			// Base64-encodes it when constructing the Authorization header.
			envVal = id.ID + ":" + tok(id.ID)
			headerVal = base64.StdEncoding.EncodeToString([]byte(envVal))
		default:
			envVal = tok(id.ID)
			headerVal = envVal
		}
		creds.ByIdentity[id.ID] = headerVal
		creds.ByEnvVar[id.EnvVar] = envVal
	}
	return creds
}

// DefaultIdentities returns the fixed set of synthetic identities covering all
// three Policy v1 credential kinds (bearer, api_key_header, basic) plus an
// explicitly unauthenticated identity.
func DefaultIdentities() []IdentitySpec {
	return []IdentitySpec{
		{
			ID:             "alpha_member",
			Label:          "tenant_alpha_member",
			Tenant:         "alpha",
			Role:           "member",
			Authentication: "required",
			CredentialKind: "bearer",
			HeaderName:     "Authorization",
			EnvVar:         "VINTAR_MEASURE_ALPHA_MEMBER_BEARER",
			ExpiresAt:      "2099-01-01T00:00:00Z",
		},
		{
			ID:             "alpha_peer",
			Label:          "tenant_alpha_peer",
			Tenant:         "alpha",
			Role:           "member",
			Authentication: "required",
			CredentialKind: "api_key_header",
			HeaderName:     "X-Vintar-Measure-Key",
			EnvVar:         "VINTAR_MEASURE_ALPHA_PEER_KEY",
		},
		{
			ID:             "alpha_admin",
			Label:          "tenant_alpha_admin",
			Tenant:         "alpha",
			Role:           "admin",
			Authentication: "required",
			CredentialKind: "basic",
			HeaderName:     "Authorization",
			EnvVar:         "VINTAR_MEASURE_ALPHA_ADMIN_BASIC",
			ExpiresAt:      "2099-01-01T00:00:00Z",
		},
		{
			ID:             "beta_member",
			Label:          "tenant_beta_member",
			Tenant:         "beta",
			Role:           "member",
			Authentication: "required",
			CredentialKind: "bearer",
			HeaderName:     "Authorization",
			EnvVar:         "VINTAR_MEASURE_BETA_MEMBER_BEARER",
			ExpiresAt:      "2099-01-01T00:00:00Z",
		},
		{
			ID:             "anon_public",
			Label:          "unauthenticated_public",
			Tenant:         "public",
			Role:           "anonymous",
			Authentication: "none",
		},
		{
			ID:             "broken_ctrl_user",
			Label:          "failing_positive_control_user",
			Tenant:         "alpha",
			Role:           "member",
			Authentication: "required",
			CredentialKind: "bearer",
			HeaderName:     "Authorization",
			EnvVar:         "VINTAR_MEASURE_BROKEN_CTRL_BEARER",
		},
		{
			ID:             "expired_user",
			Label:          "expired_credential_user",
			Tenant:         "alpha",
			Role:           "member",
			Authentication: "required",
			CredentialKind: "bearer",
			HeaderName:     "Authorization",
			EnvVar:         "VINTAR_MEASURE_EXPIRED_BEARER",
			ExpiresAt:      "2020-01-01T00:00:00Z",
		},
	}
}
