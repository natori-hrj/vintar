package authorization

import (
	"strings"
	"unicode"
)

// normalizeAuthorityASCII converts any non-ASCII Unicode DNS labels in a URL
// authority into their RFC 3492 Punycode ASCII form while preserving an
// optional port suffix. IPv6 literals, userinfo, and invalid labels are
// returned unmodified or rejected so callers can fail closed via httpurl.
func normalizeAuthorityASCII(authority string) (string, bool) {
	if authority == "" || strings.ContainsRune(authority, '@') {
		return authority, true
	}
	if isASCII(authority) {
		return authority, true
	}
	if strings.HasPrefix(authority, "[") {
		// IPv6 literals must be ASCII.
		return "", false
	}

	host := authority
	portSuffix := ""
	if colon := strings.LastIndexByte(authority, ':'); colon >= 0 {
		host = authority[:colon]
		portSuffix = authority[colon:]
		if !isASCII(portSuffix) {
			return "", false
		}
	}

	asciiHost, ok := encodeIDNHost(host)
	if !ok {
		return "", false
	}
	return asciiHost + portSuffix, true
}

func encodeIDNHost(host string) (string, bool) {
	if host == "" {
		return "", false
	}
	trailingDot := strings.HasSuffix(host, ".")
	trimmed := strings.TrimSuffix(host, ".")
	if trimmed == "" {
		return "", false
	}
	labels := strings.Split(trimmed, ".")
	out := make([]string, len(labels))
	for i, label := range labels {
		if label == "" {
			return "", false
		}
		if isASCII(label) {
			out[i] = strings.ToLower(label)
			continue
		}
		encoded, ok := encodePunycodeLabel(label)
		if !ok || len(encoded) > 63 {
			return "", false
		}
		out[i] = encoded
	}
	joined := strings.Join(out, ".")
	if trailingDot {
		joined += "."
	}
	return joined, true
}

// encodePunycodeLabel encodes one non-ASCII DNS label using RFC 3492 Punycode
// with the "xn--" ACE prefix.
func encodePunycodeLabel(label string) (string, bool) {
	runes := make([]rune, 0, len(label))
	for _, r := range label {
		if r < 0x20 || r == 0x7f || unicode.IsSpace(r) || unicode.IsControl(r) {
			return "", false
		}
		if r < 0x80 && !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-') {
			return "", false
		}
		runes = append(runes, unicode.ToLower(r))
	}
	if len(runes) == 0 || runes[0] == '-' || runes[len(runes)-1] == '-' {
		return "", false
	}

	const (
		base        = 36
		tMin        = 1
		tMax        = 26
		skew        = 38
		damp        = 700
		initialBias = 72
		initialN    = 128
		maxInt      = 1<<31 - 1
	)

	var out strings.Builder
	out.WriteString("xn--")
	basicCount := 0
	for _, r := range runes {
		if r < initialN {
			out.WriteByte(byte(r))
			basicCount++
		}
	}
	h := basicCount
	if basicCount > 0 {
		out.WriteByte('-')
	}

	n := initialN
	delta := 0
	bias := initialBias

	for h < len(runes) {
		m := maxInt
		for _, r := range runes {
			if int(r) >= n && int(r) < m {
				m = int(r)
			}
		}
		if m-n > (maxInt-delta)/(h+1) {
			return "", false
		}
		delta += (m - n) * (h + 1)
		n = m

		for _, r := range runes {
			if int(r) < n {
				delta++
				if delta == 0 {
					return "", false
				}
			} else if int(r) == n {
				q := delta
				for k := base; ; k += base {
					t := k - bias
					if t < tMin {
						t = tMin
					} else if t > tMax {
						t = tMax
					}
					if q < t {
						break
					}
					digit := t + (q-t)%(base-t)
					out.WriteByte(punycodeDigit(digit))
					q = (q - t) / (base - t)
				}
				out.WriteByte(punycodeDigit(q))
				bias = adaptBias(delta, h+1, h == basicCount, base, tMin, tMax, skew, damp)
				delta = 0
				h++
			}
		}
		delta++
		n++
	}
	return out.String(), true
}

func punycodeDigit(d int) byte {
	if d < 26 {
		return byte('a' + d)
	}
	return byte('0' + (d - 26))
}

func adaptBias(delta, numPoints int, firstTime bool, base, tMin, tMax, skew, damp int) int {
	if firstTime {
		delta /= damp
	} else {
		delta /= 2
	}
	delta += delta / numPoints
	k := 0
	threshold := ((base - tMin) * tMax) / 2
	for delta > threshold {
		delta /= base - tMin
		k += base
	}
	return k + ((base-tMin+1)*delta)/(delta+skew)
}

func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}
