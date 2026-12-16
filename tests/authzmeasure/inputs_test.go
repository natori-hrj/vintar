package main

import (
	"slices"
	"testing"

	corpus "github.com/natori-hrj/vintar/tests/authzcorpus"
)

func TestInputs(t *testing.T) {
	_, m, bundles, err := plan(testCommit, 1, corpus.OrderCanonical)
	if err != nil {
		t.Fatal(err)
	}
	for i, s := range m.Scenarios {
		b, err := render(s, "http://127.0.0.1:12345")
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(b.planned, bundles[i].planned) || b.parsed.Limits() != bundles[i].parsed.Limits() {
			t.Fatal("port changed inputs")
		}
		for j, c := range b.cases {
			if c.SHA256() == bundles[i].cases[j].SHA256() || c.SHA256() != b.parsed.Approvals()[j].CaseSHA256() {
				t.Fatal("approval not bound to live port")
			}
		}
	}
}

func TestRedaction(t *testing.T) {
	seed := uint64(4)
	creds := corpus.DeriveCredentials(seed)
	for _, group := range []map[string]string{creds.ByIdentity, creds.ByEnvVar} {
		for _, v := range group {
			if leaks([]byte(v), seed) == 0 {
				t.Fatal("missed synthetic credential")
			}
		}
	}
	for _, v := range corpus.DeriveCanaries(seed).All() {
		if leaks([]byte(v+v), seed) != 2 {
			t.Fatal("missed synthetic canary")
		}
	}
	if rejection([]byte("Error: input: aggregate request limit exceeds trusted policy\nextra")) != "other_preflight_error" {
		t.Fatal("accepted non-exact diagnostic")
	}
}
