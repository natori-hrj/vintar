package sqliprofile

import (
	"regexp"

	"github.com/natori-hrj/vintar/internal/decision"
)

// reviewedErrorSignatures mirrors the fixed, reviewed DBMS diagnostic allowlist
// used by the active Error check so generated error payloads never self-trigger
// a registered signature.
var reviewedErrorSignatures = []struct {
	pattern   *regexp.Regexp
	signature decision.Signature
}{
	{
		pattern:   regexp.MustCompile(`(?i)(?:Microsoft (?:OLE DB Provider|ODBC SQL Server Driver)[^\r\n]{0,128}SQL Server[^\r\n]{0,128}(?:Incorrect syntax near|Unclosed quotation mark)|SQLServerException:[^\r\n]{0,128}(?:Incorrect syntax near|Unclosed quotation mark))`),
		signature: decision.Signature{DBMS: "mssql", ID: "mssql_syntax_error"},
	},
	{
		pattern:   regexp.MustCompile(`(?i)(?:SQLSTATE\[42000\][^\r\n]{0,96}(?:1064|SQL syntax)|You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version)`),
		signature: decision.Signature{DBMS: "mysql", ID: "mysql_syntax_error_1064"},
	},
	{
		pattern:   regexp.MustCompile(`(?i)(?:ORA-00917:\s{0,16}missing comma|ORA-00933:\s{0,16}SQL command not properly ended|ORA-01756:\s{0,16}quoted string not properly terminated)`),
		signature: decision.Signature{DBMS: "oracle", ID: "oracle_syntax_error"},
	},
	{
		pattern:   regexp.MustCompile(`(?i)(?:org\.postgresql\.util\.PSQLException|PG::SyntaxError):\s{0,16}ERROR:\s{0,16}syntax error at or near`),
		signature: decision.Signature{DBMS: "postgresql", ID: "postgresql_syntax_error"},
	},
	{
		pattern:   regexp.MustCompile(`(?i)(?:sqlite3\.)?OperationalError:\s{0,16}(?:near\s{1,8}[^\r\n]{0,128}\s{1,8}syntax error|unrecognized token:)`),
		signature: decision.Signature{DBMS: "sqlite", ID: "sqlite_operational_syntax"},
	},
}

// ContainsRegisteredErrorSignature reports whether text matches any signature
// in the reviewed Error SQLi allowlist.
func ContainsRegisteredErrorSignature(text string) bool {
	for _, entry := range reviewedErrorSignatures {
		if entry.pattern.MatchString(text) {
			return true
		}
	}
	return false
}
