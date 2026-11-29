package execution

import "testing"

func TestParseLoopbackOriginRequiresExactLiteral(t *testing.T) {
	for _, raw := range []string{"http://127.0.0.1:8080", "https://[::1]:8443"} {
		if _, err := ParseLoopbackOrigin(raw); err != nil {
			t.Errorf("rejected %s: %v", raw, err)
		}
	}
	for _, raw := range []string{"http://localhost:8080", "http://127.0.0.2:8080", "http://2130706433:8080", "http://[::1%25lo]:8080", "https://192.0.2.1"} {
		if _, err := ParseLoopbackOrigin(raw); err == nil {
			t.Errorf("accepted non-exact loopback %s", raw)
		}
	}
}
