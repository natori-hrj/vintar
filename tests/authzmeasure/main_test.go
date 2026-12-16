package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	corpus "github.com/natori-hrj/vintar/tests/authzcorpus"
)

const testCommit = "0123456789012345678901234567890123456789"

func decode(t *testing.T, raw []byte) artifact {
	t.Helper()
	var a artifact
	if err := json.Unmarshal(raw, &a); err != nil {
		t.Fatal(err)
	}
	return a
}

func wire(t *testing.T, a artifact) []byte {
	t.Helper()
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	return append(raw, '\n')
}

func TestMeasurement(t *testing.T) {
	t.Setenv("VINTAR_TARGET_ORIGIN", "must-not-be-used")
	t.Setenv("VINTAR_AUTHORIZATION_POLICY_FILE", "must-not-be-opened")
	t.Setenv("VINTAR_AUTHORIZATION_POLICY_JSON", "must-not-be-used")
	t.Setenv("VINTAR_MEASURE_ALPHA_MEMBER_BEARER", "must-not-be-used")
	args := []string{"-seed", "42"}
	var out, diag bytes.Buffer
	if code := command(t.Context(), args, testCommit, &out, &diag); code != 0 {
		t.Fatalf("measurement exit %d, %d output bytes: %s", code, out.Len(), diag.String())
	}
	raw := out.Bytes()
	a := decode(t, raw)
	want := metrics{Detection: rate{10, 10}, Missed: rate{0, 10}, False: rate{0, 43}, Conforming: rate{27, 27}, Operational: rate{12, 12},
		Unexpected: rate{0, 37}, Control: rate{3, 3}, Expiry: rate{1, 1}, Budget: rate{1, 1}, Auth: rate{1, 1}, Boundary: rate{3, 3},
		Planned: 59, Budgeted: 225, Used: 52, Dispatched: 52}
	if a.Metrics != want || *readFixture(&a) != (readCounts{4096, 4096, 4097, 0}) {
		t.Fatalf("incorrect totals: %+v", a.Metrics)
	}
	t.Run("validation", func(t *testing.T) { testValidation(t, raw) })
	t.Run("metrics", func(t *testing.T) { testMetrics(t, raw) })
	if os.Getenv("VINTAR_TARGET_ORIGIN") != "must-not-be-used" || os.Getenv("VINTAR_MEASURE_ALPHA_MEMBER_BEARER") != "must-not-be-used" {
		t.Fatal("environment not restored")
	}
	if bytes.Contains(raw, []byte("must-not-be-used")) || leaks(raw, 42) != 0 || leaks(diag.Bytes(), 42) != 0 {
		t.Fatal("private value escaped")
	}
	if !strings.Contains(diag.String(), "pacing_waits=") {
		t.Fatal("missing runtime diagnostics")
	}
	path := filepath.Join(t.TempDir(), "result.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if code := command(t.Context(), []string{"-validate", path}, testCommit, io.Discard, io.Discard); code != 0 {
		t.Fatalf("offline validation exit %d", code)
	}
	t.Run("same inputs", func(t *testing.T) {
		var again bytes.Buffer
		if command(t.Context(), args, testCommit, &again, io.Discard) != 0 || !bytes.Equal(raw, again.Bytes()) {
			t.Fatal("non-deterministic artifact")
		}
	})
}

func TestInterrupted(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var out bytes.Buffer
	code := command(ctx, nil, testCommit, &out, io.Discard)
	if code != 130 || validate(out.Bytes(), testCommit) != errIncomplete || decode(t, out.Bytes()).Status != "interrupted" {
		t.Fatalf("interruption not retained: %d", code)
	}
}

func TestInvalidArguments(t *testing.T) {
	for _, args := range [][]string{{"-validate", ""}, {"-order", "other"}, {"-seed", "-1"}, {"-validate", "missing", "-seed", "3"}, {"-target", "other"}, {"-kind", "acceptance"}} {
		var buf bytes.Buffer
		if command(t.Context(), args, testCommit, &buf, io.Discard) != 2 || buf.Len() != 0 {
			t.Fatal("accepted invalid arguments")
		}
	}
	if command(t.Context(), nil, "", io.Discard, io.Discard) != 2 {
		t.Fatal("accepted missing revision")
	}
}

func TestInputsAllOrders(t *testing.T) {
	for _, order := range []corpus.ExecutionOrderID{corpus.OrderCanonical, corpus.OrderReverse, corpus.OrderSeededShuffle} {
		p, _, _, err := plan(testCommit, 42, order)
		if err != nil {
			t.Fatal(err)
		}
		q, _, _, err := plan(testCommit, 42, order)
		if err != nil || p != q {
			t.Fatal("unstable provenance")
		}
	}
}
