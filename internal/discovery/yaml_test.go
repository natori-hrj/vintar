package discovery

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/natori-hrj/vintar/internal/strictjson"
)

func TestDecodeYAMLScalars(t *testing.T) {
	const data = "\ufeff" + `---
scalars:
  [null, true, false, -0, 12, 1.0, -2.3e+4, 1E-9999, "null", 'true',
   Null, TRUE, False, yes, no, on, off, 2026-01-02, 01, 0x10, 0o17,
   1_000, +1, .5, 1., ~, .inf, .nan, 1:30, "λ"]
blank:
empty: [[], {}]
literal: |-
  true
folded: >-
  null
punctuation: text ! & * # ! in comment
quoted: "! foo"
<<value: <<
"<<": keep
01: leading zero
Null: upper case
...
# trailing comment
`
	const want = `{"01":"leading zero","<<":"keep","<<value":"<<","Null":"upper case","blank":"","empty":[[],{}],"folded":"null","literal":"true","punctuation":"text ! & *","quoted":"! foo","scalars":[null,true,false,-0,12,1.0,-2.3e+4,1E-9999,"null","true","Null","TRUE","False","yes","no","on","off","2026-01-02","01","0x10","0o17","1_000","+1",".5","1.","~",".inf",".nan","1:30","λ"]}`
	expected, parseErr := strictjson.Parse([]byte(want))
	got, err := decodeYAMLValue([]byte(data))
	if err != nil || parseErr != nil || !reflect.DeepEqual(got, expected) {
		t.Fatalf("decodeYAMLValue() = %v, %v; want %v", got, err, expected)
	}
	got, err = decodeYAMLValue([]byte("---\n...\n"))
	if err != nil || got != "" {
		t.Fatalf("explicit empty document = %v, %v; want an empty string", got, err)
	}
}

func TestDecodeYAMLRejectsRestrictedSyntax(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		want        error
	}{
		{"empty stream", "# comment\n", errYAMLEmpty},
		{"multiple documents", "---\na: b\n...\n---\nx: y\n", errYAMLMultiple},
		{"trailing broken document", "---\na: b\n---\n[source-marker\n", errYAMLSyntax},
		{"invalid UTF-8", "x: \xff", errYAMLUTF8},
		{"UTF-16", "\xff\xfex\x00", errYAMLUTF8},
		{"escaped surrogate", `x: "\uD800"`, errYAMLSyntax},
		{"malformed", "x: [source-marker\n", errYAMLSyntax},
		{"anchor", "x: &source-marker value\n", errYAMLAnchor},
		{"anchor on key", "&key x: value\n", errYAMLAnchor},
		{"alias with anchor", "first: &a value\nsecond: *a\n", errYAMLAnchor},
		{"unknown alias", "x: *source-marker\n", errYAMLSyntax},
		{"tag on scalar", "x: !!str source-marker\n", errYAMLTag},
		{"tag on flow sequence", "x: !!seq []\n", errYAMLTag},
		{"tag on block mapping", "x: !!map\n  child: value\n", errYAMLTag},
		{"tag on key", "{!!str 123: value}", errYAMLTag},
		{"custom tag", "x: !source-marker value\n", errYAMLTag},
		{"non-specific scalar", "x: ! value\n", errYAMLTag},
		{"non-specific empty scalar", "x: !\n", errYAMLTag},
		{"non-specific sequence", "x: ! []\n", errYAMLTag},
		{"non-specific block map", "x: !\n  child: value\n", errYAMLTag},
		{"non-specific explicit key", "? ! key\n: value\n", errYAMLTag},
		{"non-specific flow key", "{! key: value}", errYAMLTag},
		{"non-specific UTF-8 column", "{αβ: ! value}", errYAMLTag},
		{"non-specific CRLF", "a: value\r\nb: ! true\r\n", errYAMLTag},
		{"non-specific NEL", "a: value\u0085b: ! true\n", errYAMLTag},
		{"non-specific LS", "a: value\u2028b: ! true\n", errYAMLTag},
		{"non-specific initial BOM", "\ufeff! []\n", errYAMLTag},
		{"plain merge", "<<: {}\n", errYAMLMerge},
		{"duplicate decoded keys", "source-marker: 1\n\"source-\\u006darker\": 2\n", errYAMLDuplicate},
		{"nested duplicate", "x: {a: null, 'a': false}\n", errYAMLDuplicate},
		{"sequence key", "? [1, 2]\n: value\n", errYAMLKey},
		{"mapping key", "? {a: b}\n: value\n", errYAMLKey},
		{"integer key", "-10: value\n", errYAMLKey},
		{"decimal key", "2.5e2: value\n", errYAMLKey},
		{"Boolean key", "false: value\n", errYAMLKey},
		{"null key", "null: value\n", errYAMLKey},
		{"float overflow", "x: -1.2e9999\n", errYAMLNumber},
		{"integer overflow", "x: -" + strings.Repeat("1", 4301), errYAMLNumber},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := decodeYAMLValue([]byte(tc.input))
			if got != nil || !errors.Is(err, tc.want) {
				t.Fatalf("decodeYAMLValue() = %v, %v; want nil and %v", got, err, tc.want)
			}
			if strings.Contains(err.Error(), "source-marker") {
				t.Fatal("diagnostic echoed source text")
			}
		})
	}
}

func TestDecodeYAMLBounds(t *testing.T) {
	const prefix = "a: b\n#"
	for _, bound := range []struct {
		name string
		max  int
		make func(int) string
		err  error
	}{
		{"bytes", maxYAMLBytes, func(n int) string {
			return prefix + strings.Repeat(".", n-len(prefix))
		}, errYAMLSize},
		{"depth", maxYAMLDepth, func(n int) string {
			return strings.Repeat("[", n) + "0" + strings.Repeat("]", n)
		}, errYAMLDepth},
		{"sequence nodes", maxYAMLNodes, func(n int) string {
			return strings.Repeat("- 0\n", n-1)
		}, errYAMLNodes},
		{"mapping nodes", maxYAMLNodes, func(n int) string {
			var doc strings.Builder
			for i := 1; i < n; i++ {
				fmt.Fprintf(&doc, "k%d: 0\n", i)
			}
			return doc.String()
		}, errYAMLNodes},
	} {
		t.Run(bound.name, func(t *testing.T) {
			got, err := decodeYAMLValue([]byte(bound.make(bound.max)))
			if err != nil || got == nil {
				t.Fatalf("at limit: invalid document or error %v", err)
			}
			got, err = decodeYAMLValue([]byte(bound.make(bound.max + 1)))
			if got != nil || !errors.Is(err, bound.err) {
				t.Fatalf("over limit: got output = %t, error %v; want no output and %v", got != nil, err, bound.err)
			}
		})
	}
}

func TestInventoryDoesNotExpandYAMLToJSON(t *testing.T) {
	const prefix = "openapi: 3.1.0\npaths: {}\nx-note: '"
	doc := []byte(prefix + strings.Repeat("\\", maxYAMLBytes/2) + "'\n")
	report, err := buildTestInventory(doc, "spec.yaml")
	if err != nil || len(report.Operations) != 0 {
		t.Fatalf("bounded source with non-inventoried scalar must not hit an intermediate JSON limit: %v", err)
	}
}

func TestInventoryRejectsInvalidYAMLWithoutPartialResults(t *testing.T) {
	const prefix = "openapi: 3.1.0\npaths:\n  /a:\n    get: {}\n"
	for _, tc := range []struct {
		name, doc string
	}{
		{"duplicate method", prefix + "    get: {}\n"},
		{"trailing document", prefix + "---\na: b\n"},
		{"invalid method shape", prefix + "  /z: {get: false}\n"},
		{"invalid OpenAPI version", "openapi: 3.1\npaths: {}\n"},
		{"external URL", prefix + "  /z: {$ref: 'https://example.invalid/spec.yaml#/paths/~1a'}\n"},
		{"external file", prefix + "  /z: {$ref: 'other.yaml#/paths/~1a'}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := buildTestInventory([]byte(tc.doc), "spec.yaml")
			if got.ReportType != "" || err == nil {
				t.Fatalf("invalid YAML produced an inventory: %#v, %v", got, err)
			}
		})
	}
}

func FuzzDecodeYAML(f *testing.F) {
	for _, seed := range []string{
		"openapi: 3.1.0\npaths: {/a: {post: {}, get: {}}}\n",
		"first: &anchor [yes, no]\nsecond: *anchor\n",
		"{αβ: ! false}",
		"\ufeff! []",
		"key: null\r\n'key': value\r\n",
		"\"<<\": quoted\n",
		"a: [0, -0, 1.0, 1e-99999, 1e99999]\n",
		"---\n----\n---\nnull",
		`{"/\uD800": true}`,
		"\xff",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 8<<10 {
			return
		}
		value, err := decodeYAMLValue(data)
		again, againErr := decodeYAMLValue(data)
		if !reflect.DeepEqual(value, again) || (err == nil) != (againErr == nil) {
			t.Fatal("conversion is not deterministic")
		}
		if err != nil {
			if value != nil || again != nil || err.Error() != againErr.Error() {
				t.Fatal("conversion returned partial output or inconsistent error")
			}
			return
		}
		if !validJSONScalars(value, maxYAMLNodes) {
			t.Fatal("YAML produced a value outside the bounded JSON model")
		}
	})
}
