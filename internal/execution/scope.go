package execution

import (
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/natori-hrj/vintar/internal/httpurl"
)

// Origin is a comparable parsed HTTP(S) origin. Its zero value is invalid.
// Parsing alone does not add it to an independently trusted allowlist.
type Origin struct {
	scheme string
	host   string
	port   uint16
}

// ParseLoopbackOrigin accepts only the two literal loopback addresses. Host
// names, alternate IPv4 spellings, zones, and addresses resolved by DNS do
// not cross the active verification boundary.
func ParseLoopbackOrigin(raw string) (Origin, error) {
	origin, err := ParseTrustedOrigin(raw)
	if err != nil {
		return Origin{}, errors.New("invalid loopback origin")
	}
	if origin.host != "127.0.0.1" && origin.host != "::1" {
		return Origin{}, errors.New("origin is not exact loopback")
	}
	return origin, nil
}

func ParseTrustedOrigin(raw string) (Origin, error) {
	origin, err := httpurl.ParseOrigin(raw)
	if err != nil {
		return Origin{}, errors.New("invalid trusted origin")
	}
	return Origin{origin.Scheme, origin.Host, origin.Port}, nil
}

// RebindApprovedPath requires an independently trusted exact origin match.
// The caller remains responsible for prior approval of the literal path.
func RebindApprovedPath(target Origin, allowed []Origin, approvedPath string) (string, error) {
	if target.port == 0 || !slices.Contains(allowed, target) {
		return "", errors.New("target origin is not allowed")
	}
	if !httpurl.ValidPath(approvedPath) {
		return "", errors.New("invalid approved path")
	}
	host := target.host
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if target.port != httpurl.DefaultPort(target.scheme) {
		host += ":" + strconv.FormatUint(uint64(target.port), 10)
	}
	base := (&url.URL{Scheme: target.scheme, Host: host}).String()
	if parsed, err := ParseTrustedOrigin(base); err != nil || parsed != target {
		return "", errors.New("target origin must be parsed")
	}
	return base + approvedPath, nil
}
