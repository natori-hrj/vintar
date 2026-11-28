package httpurl

import (
	"testing"
)

func TestParsePreservesRequestTarget(t *testing.T) {
	for _, tc := range []struct {
		raw, target string
		origin      Origin
	}{
		{"HTTP://EXAMPLE.test:80/a%2fb//%7E?q=%2f+&q=", "/a%2fb//%7E?q=%2f+&q=", Origin{"http", "example.test", 80}},
		{"https://xn--bcher-kva.test/", "/", Origin{"https", "xn--bcher-kva.test", 443}},
		{"http://[2001:0DB8::1]:8080/fixed?", "/fixed?", Origin{"http", "2001:0db8::1", 8080}},
		{"http://127.0.0.1", "/", Origin{"http", "127.0.0.1", 80}},
		{"http://EXAMPLE.test./caf%C3%A9", "/caf%C3%A9", Origin{"http", "example.test.", 80}},
		{"http://host.test/?q=%7Bdraft%7D", "/?q=%7Bdraft%7D", Origin{"http", "host.test", 80}},
	} {
		u, origin, err := Parse(tc.raw)
		if err != nil || origin != tc.origin || u.RequestURI() != tc.target {
			t.Errorf("Parse(%q) = %v, %+v, %v", tc.raw, u, origin, err)
		}
	}
}

func TestParseRejectsAmbiguousOrUnsupportedSyntax(t *testing.T) {
	for _, raw := range []string{
		"//example.test", "ftp://example.test", "http:example.test", "http://",
		"http://fixture@host.test", "http://:@host.test", "http://host.test/#", "http://host.test/#fragment",
		"http://bücher.test", "http://127．0．0．1", "http://%E2%84%AA.test", "http://127.0.0.1.",
		"http://0177.0.0.1", "http://0x7f000001", "http://127.1", "http://[127.0.0.1]",
		"http://[::1%25eth0]", "http://::1", "http://host.test:+80", "http://host.test:080",
		"http://host.test:", "http://host.test:0", "http://host.test:65536", "http://host.test:８０",
		"http://host.test//path", "http://host.test/%2Fpath", "http://host.test/a/../b",
		"http://host.test/a/%2E/b", "http://host.test/a%2f..%2fb", "http://host.test/a%5cb",
		"http://host.test/a%00b", "http://host.test/a b", "http://host.test/café",
		"http://host.test/?q=unescaped query", "http://host.test/?q=%zz", "http://host.test/?q=%0d",
		"http://host.test/?q={draft}", "http://host.test/?q=[draft]", "http://host.test/a[1]",
	} {
		if u, origin, err := Parse(raw); err == nil || u != nil || origin != (Origin{}) {
			t.Errorf("unsafe URL admitted: %q, %v, %+v", raw, u, origin)
		}
	}
}
