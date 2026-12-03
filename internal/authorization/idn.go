package authorization

import (
	"strings"
	"unicode"

	"golang.org/x/net/idna"
	"golang.org/x/text/unicode/norm"
)

var idnaSeparators = strings.NewReplacer("。", ".", "．", ".", "｡", ".")

var idnaLookupProfile = idna.New(
	idna.MapForLookup(),
	idna.Transitional(false),
	idna.StrictDomainName(true),
	idna.ValidateLabels(true),
	idna.VerifyDNSLength(true),
	idna.CheckHyphens(true),
	idna.CheckJoiners(true),
	idna.BidiRule(),
)

// normalizeAuthorityASCII converts any Unicode DNS labels or ASCII A-labels
// ("xn--") in a URL authority into their validated IDNA2008 ASCII form while
// preserving an optional port suffix. It rejects non-NFC or compatibility-width
// spellings (such as fullwidth Latin letters), validates ACE labels as well as
// Unicode labels, and enforces RFC 5892 code-point and CONTEXTO rules.
func normalizeAuthorityASCII(authority string) (string, bool) {
	if authority == "" || strings.ContainsRune(authority, '@') {
		return authority, true
	}
	if strings.HasPrefix(authority, "[") {
		if !isASCII(authority) {
			return "", false
		}
		return authority, true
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

	if isASCII(host) {
		if !hasACELabel(host) {
			return authority, true
		}
	} else {
		host = idnaSeparators.Replace(host)
		if !validInputUnicodeHost(host) {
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

func hasACELabel(host string) bool {
	trimmed := strings.TrimSuffix(host, ".")
	for label := range strings.SplitSeq(trimmed, ".") {
		if len(label) >= 4 && strings.EqualFold(label[:4], "xn--") {
			return true
		}
	}
	return false
}

// validInputUnicodeHost requires NFC and rejects compatibility-width/form
// characters (e.g. fullwidth Latin letters) before UTS #46 lookup mapping.
func validInputUnicodeHost(host string) bool {
	if !norm.NFC.IsNormalString(host) || !norm.NFKC.IsNormalString(host) {
		return false
	}
	return true
}

// validIDNA2008UnicodeHost rejects code points outside RFC 5892 LetterDigits
// and enforces RFC 5892 CONTEXTO rules (such as U+00B7 middle dot between 'l').
func validIDNA2008UnicodeHost(host string) bool {
	trimmed := strings.TrimSuffix(host, ".")
	if trimmed == "" {
		return false
	}
	for label := range strings.SplitSeq(trimmed, ".") {
		if !validIDNA2008Label([]rune(label)) {
			return false
		}
	}
	return true
}

func validIDNA2008Label(runes []rune) bool {
	if len(runes) == 0 {
		return false
	}
	for i, r := range runes {
		if r < 0x80 {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
				continue
			}
			return false
		}
		if !isIDNA2008AllowedRune(runes, i, r) {
			return false
		}
	}
	return true
}

func isIDNA2008AllowedRune(runes []rune, i int, r rune) bool {
	// RFC 5892 Section 2.1 LetterDigits: Ll, Lu, Lo, Nd, Lm, Mn, Mc.
	if unicode.In(r, unicode.Ll, unicode.Lu, unicode.Lo, unicode.Nd, unicode.Lm, unicode.Mn, unicode.Mc) {
		return true
	}
	// RFC 5892 Appendix A ContextO / ContextJ rules.
	switch r {
	case 0x00B7: // MIDDLE DOT: must be immediately surrounded by U+006C ('l').
		return i > 0 && i+1 < len(runes) && runes[i-1] == 'l' && runes[i+1] == 'l'
	case 0x0375: // GREEK LOWER NUMERAL SIGN (KERAIA): must be followed by Greek script.
		return i+1 < len(runes) && unicode.Is(unicode.Greek, runes[i+1])
	case 0x05F3, 0x05F4: // HEBREW PUNCTUATION GERESH / GERSHAYIM: must be preceded by Hebrew script.
		return i > 0 && unicode.Is(unicode.Hebrew, runes[i-1])
	case 0x30FB: // KATAKANA MIDDLE DOT: label must contain Hiragana, Katakana, or Han.
		for _, other := range runes {
			if unicode.In(other, unicode.Hiragana, unicode.Katakana, unicode.Han) {
				return true
			}
		}
		return false
	case 0x200C, 0x200D: // ZWNJ / ZWJ: validated by idna.CheckJoiners(true).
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
