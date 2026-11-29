// Package discovery inventories operations from offline OpenAPI documents.
package discovery

import (
	"errors"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

var (
	errPathItemRef = errors.New("OpenAPI path item reference must be a resolvable local JSON pointer")
	methods        = [...]string{"delete", "get", "head", "options", "patch", "post", "put", "trace"}
	escapeToken    = strings.NewReplacer("~", "~0", "/", "~1")
	unescapeToken  = strings.NewReplacer("~0", "~", "~1", "/")
)

func lookupPointerFragment(root map[string]any, fragment string) (any, string, error) {
	if fragment == "" {
		return root, "", nil
	}
	pointer, err := url.PathUnescape(fragment)
	if err != nil || !utf8.ValidString(pointer) || !strings.HasPrefix(pointer, "/") {
		return nil, "", errPathItemRef
	}
	var value any = root
	rest := pointer[1:]
	for {
		raw, next, more := strings.Cut(rest, "/")
		for i := 0; i < len(raw); i++ {
			if raw[i] == '~' {
				i++
				if i == len(raw) || (raw[i] != '0' && raw[i] != '1') {
					return nil, "", errPathItemRef
				}
			}
		}
		token := unescapeToken.Replace(raw)
		switch node := value.(type) {
		case map[string]any:
			var ok bool
			value, ok = node[token]
			if !ok {
				return nil, "", errPathItemRef
			}
		case []any:
			if !canonicalDecimal(token) {
				return nil, "", errPathItemRef
			}
			index, err := strconv.Atoi(token)
			if err != nil || index >= len(node) {
				return nil, "", errPathItemRef
			}
			value = node[index]
		default:
			return nil, "", errPathItemRef
		}
		if !more {
			return value, pointer, nil
		}
		rest = next
	}
}

func canonicalDecimal(token string) bool {
	if token == "" || (len(token) > 1 && token[0] == '0') {
		return false
	}
	for i := 0; i < len(token); i++ {
		if token[i] < '0' || token[i] > '9' {
			return false
		}
	}
	return true
}
