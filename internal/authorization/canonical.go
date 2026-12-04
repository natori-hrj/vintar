package authorization

import (
	"bytes"
	"strconv"
	"unicode/utf16"
)

// canonicalCaseJSON encodes a validated Case into compact, ASCII-escaped JSON
// with lexicographically sorted object keys matching Python's
// json.dumps(root, ensure_ascii=True, allow_nan=False, sort_keys=True, separators=(",", ":")).
func canonicalCaseJSON(c Case) []byte {
	var b bytes.Buffer
	b.WriteByte('{')

	b.WriteString(`"category":`)
	writeCanonicalString(&b, string(c.category))

	b.WriteString(`,"environment_class":`)
	writeCanonicalString(&b, c.environmentClass)

	b.WriteString(`,"id":`)
	writeCanonicalString(&b, c.id)

	b.WriteString(`,"identities":[`)
	for i, ident := range c.identities {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"authentication":`)
		writeCanonicalString(&b, string(ident.authentication))
		b.WriteString(`,"id":`)
		writeCanonicalString(&b, ident.id)
		b.WriteString(`,"label":`)
		writeCanonicalString(&b, ident.label)
		b.WriteByte('}')
	}
	b.WriteByte(']')

	b.WriteString(`,"operations":[`)
	for i, op := range c.operations {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"assertions":{`)
		b.WriteString(`"allow_empty_body":`)
		if op.assertions.allowEmptyBody {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
		b.WriteString(`,"forbidden_json_pointers":`)
		writeCanonicalStringSlice(&b, op.assertions.forbiddenJSONPointers)
		if op.assertions.hasMediaType {
			b.WriteString(`,"media_type":`)
			writeCanonicalString(&b, op.assertions.mediaType)
		}
		b.WriteString(`,"required_json_pointers":`)
		writeCanonicalStringSlice(&b, op.assertions.requiredJSONPointers)
		b.WriteString(`,"status_codes":[`)
		for j, code := range op.assertions.statusCodes {
			if j > 0 {
				b.WriteByte(',')
			}
			b.WriteString(strconv.Itoa(code))
			if j < len(op.assertions.statusCodeIsFloat) && op.assertions.statusCodeIsFloat[j] {
				b.WriteString(".0")
			}
		}
		b.WriteString(`]}`)

		b.WriteString(`,"control":`)
		writeCanonicalString(&b, string(op.control))

		b.WriteString(`,"expected":`)
		writeCanonicalString(&b, string(op.expected))

		b.WriteString(`,"id":`)
		writeCanonicalString(&b, op.id)

		b.WriteString(`,"identity_id":`)
		writeCanonicalString(&b, op.identityID)

		b.WriteString(`,"request":{`)
		b.WriteString(`"allowed_origin":`)
		writeCanonicalString(&b, op.request.allowedOrigin)
		b.WriteString(`,"method":`)
		writeCanonicalString(&b, string(op.request.method))
		b.WriteString(`,"url":`)
		writeCanonicalString(&b, op.request.url)
		b.WriteByte('}')

		b.WriteString(`,"resource_id":`)
		writeCanonicalString(&b, op.resourceID)
		b.WriteByte('}')
	}
	b.WriteByte(']')

	b.WriteString(`,"type":`)
	writeCanonicalString(&b, c.checkType)

	b.WriteString(`,"version":`)
	if c.versionIsFloat {
		b.WriteString(strconv.FormatInt(c.version, 10))
		b.WriteString(".0")
	} else {
		b.WriteString(strconv.FormatInt(c.version, 10))
	}

	b.WriteByte('}')
	return b.Bytes()
}

func writeCanonicalStringSlice(b *bytes.Buffer, items []string) {
	b.WriteByte('[')
	for i, s := range items {
		if i > 0 {
			b.WriteByte(',')
		}
		writeCanonicalString(b, s)
	}
	b.WriteByte(']')
}

func writeCanonicalString(b *bytes.Buffer, s string) {
	const hexDigits = "0123456789abcdef"
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r >= 0x20 && r <= 0x7e {
				b.WriteByte(byte(r))
			} else if r <= 0xffff {
				b.WriteString(`\u`)
				b.WriteByte(hexDigits[(r>>12)&0xf])
				b.WriteByte(hexDigits[(r>>8)&0xf])
				b.WriteByte(hexDigits[(r>>4)&0xf])
				b.WriteByte(hexDigits[r&0xf])
			} else {
				r1, r2 := utf16.EncodeRune(r)
				for _, u := range [2]rune{r1, r2} {
					b.WriteString(`\u`)
					b.WriteByte(hexDigits[(u>>12)&0xf])
					b.WriteByte(hexDigits[(u>>8)&0xf])
					b.WriteByte(hexDigits[(u>>4)&0xf])
					b.WriteByte(hexDigits[u&0xf])
				}
			}
		}
	}
	b.WriteByte('"')
}
