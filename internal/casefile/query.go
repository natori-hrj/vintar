package casefile

import (
	"net/url"
	"strings"
)

type QueryPair struct {
	Name  string
	Value string
}

// EncodeQuery percent-encodes names and values in their supplied order, using
// RFC 3986 unreserved bytes and retaining repetitions and empty values.
func EncodeQuery(pairs []QueryPair) string {
	var out strings.Builder
	for i, pair := range pairs {
		if i != 0 {
			out.WriteByte('&')
		}
		out.WriteString(strings.ReplaceAll(url.QueryEscape(pair.Name), "+", "%20"))
		out.WriteByte('=')
		out.WriteString(strings.ReplaceAll(url.QueryEscape(pair.Value), "+", "%20"))
	}
	return out.String()
}
