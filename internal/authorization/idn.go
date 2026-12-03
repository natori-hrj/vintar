package authorization

import (
	"strings"
	"unicode"

	"golang.org/x/net/idna"
)

var idnaLookupProfile = idna.New(
	idna.MapForLookup(),
	idna.Transitional(false),
	idna.StrictDomainName(true),
	idna.ValidateLabels(true),
	idna.VerifyDNSLength(true),
	idna.CheckHyphens(true),
	idna.BidiRule(),
)

// normalizeAuthorityASCII converts any non-ASCII Unicode DNS labels in a URL
// authority into their IDNA2008 ASCII form while preserving an optional port
// suffix. It applies UTS #46 nontransitional lookup mapping (preserving
// U+0130 -> "i\u0307" distinct from "i" and normalizing Unicode label
// separators U+3002/U+FF0E/U+FF61 to ".") and enforces IDNA2008 code-point
// categories so disallowed symbols such as U+2603 are rejected.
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

	asciiHost, err := idnaLookupProfile.ToASCII(host)
	if err != nil || asciiHost == "" || !isASCII(asciiHost) {
		return "", false
	}
	unicodeHost, err := idnaLookupProfile.ToUnicode(asciiHost)
	if err != nil || unicodeHost == "" {
		return "", false
	}
	if !validIDNA2008UnicodeHost(unicodeHost) {
		return "", false
	}
	return strings.ToLower(asciiHost) + portSuffix, true
}

// validIDNA2008UnicodeHost rejects code points outside RFC 5892 LetterDigits
// and permitted ASCII/Context exceptions (for example symbols like U+2603).
func validIDNA2008UnicodeHost(host string) bool {
	trimmed := strings.TrimSuffix(host, ".")
	if trimmed == "" {
		return false
	}
	for label := range strings.SplitSeq(trimmed, ".") {
		if label == "" {
			return false
		}
		for _, r := range label {
			if r < 0x80 {
				if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
					continue
				}
				return false
			}
			if !isIDNA2008AllowedRune(r) {
				return false
			}
		}
	}
	return true
}

func isIDNA2008AllowedRune(r rune) bool {
	// RFC 5892 Section 2.1 LetterDigits: Ll, Lu, Lo, Nd, Lm, Mn, Mc.
	if unicode.In(r, unicode.Ll, unicode.Lu, unicode.Lo, unicode.Nd, unicode.Lm, unicode.Mn, unicode.Mc) {
		return true
	}
	// RFC 5892 ContextO / ContextJ exceptions.
	switch r {
	case 0x00B7, 0x0375, 0x05F3, 0x05F4, 0x200C, 0x200D, 0x30FB:
		return true
	default:
		return false
	}
}

func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}
