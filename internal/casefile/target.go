package casefile

import "github.com/natori-hrj/vintar/internal/httpurl"

// A case declaration is inert. Matching origins here does not authorize I/O.
func (v *validator) checkTarget(r Request) string {
	u, target, err := httpurl.Parse(r.URL)
	v.require(err == nil && !u.ForceQuery && u.RawQuery == "", "invalid case target URL")
	allowed, allowedErr := httpurl.ParseOrigin(r.AllowedOrigin)
	v.require(allowedErr == nil, "invalid case origin")
	v.require(target == allowed, "case target does not match declared origin")
	if err != nil {
		return ""
	}
	return u.EscapedPath()
}
