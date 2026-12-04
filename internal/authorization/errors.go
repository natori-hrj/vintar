package authorization

import "errors"

// ValidationCode is a closed, static diagnostic code for Authorization Case v1.
type ValidationCode string

const (
	CodeSourceInvalid                ValidationCode = "authorization_case_source_invalid"
	CodeUnreadable                   ValidationCode = "authorization_case_unreadable"
	CodeSchemaInvalid                ValidationCode = "authorization_case_schema_invalid"
	CodeOriginPortInvalid            ValidationCode = "authorization_case_origin_port_invalid"
	CodePathTemplateUnsupported      ValidationCode = "authorization_case_path_template_unsupported"
	CodePathDotSegmentUnsupported    ValidationCode = "authorization_case_path_dot_segment_unsupported"
	CodeRequestTargetChanged         ValidationCode = "authorization_case_request_target_changed"
	CodeDenySuccessStatusUnsupported ValidationCode = "authorization_deny_success_status_unsupported"
	CodeDenyBodyAssertionRequired    ValidationCode = "authorization_deny_body_assertion_required"
	CodePositiveControlRequired      ValidationCode = "authorization_positive_control_required"
)

// ValidationError is a closed diagnostic that never echoes case values, URLs, or paths.
type ValidationError struct {
	Code    ValidationCode
	why     string
	instead string
}

func (e *ValidationError) Error() string {
	return string(e.Code) + ": Why: " + e.why + " Instead: " + e.instead
}

// CodeOf extracts the closed ValidationCode from an error, if present.
func CodeOf(err error) (ValidationCode, bool) {
	var ve *ValidationError
	if errors.As(err, &ve) {
		return ve.Code, true
	}
	return "", false
}

// ErrUnreadable returns the closed diagnostic for unreadable case files.
func ErrUnreadable() error {
	return &ValidationError{
		Code:    CodeUnreadable,
		why:     "the selected case is not a bounded regular UTF-8 file.",
		instead: "select one reviewed authorization Case v1 file.",
	}
}

func errSourceInvalid() error {
	return &ValidationError{
		Code:    CodeSourceInvalid,
		why:     "the case is not valid bounded UTF-8 TOML.",
		instead: "supply one authorization Case v1 TOML document.",
	}
}

func errSchemaInvalid() error {
	return &ValidationError{
		Code:    CodeSchemaInvalid,
		why:     "the case does not match the closed authorization Case v1 contract.",
		instead: "supply only explicit reviewed identities, GET operations, literal paths, controls, and bounded assertions.",
	}
}

func errOriginPortInvalid() error {
	return &ValidationError{
		Code:    CodeOriginPortInvalid,
		why:     "an authorization case origin has a port outside the allowed range.",
		instead: "use a port from 1 through 65535 or omit it to select the scheme default.",
	}
}

func errPathTemplateUnsupported() error {
	return &ValidationError{
		Code:    CodePathTemplateUnsupported,
		why:     "an authorization case request path contains a template marker.",
		instead: "supply one reviewed literal path without braces or encoded braces.",
	}
}

func errPathDotSegmentUnsupported() error {
	return &ValidationError{
		Code:    CodePathDotSegmentUnsupported,
		why:     "an authorization case request path contains a dot segment.",
		instead: "supply one reviewed literal path without raw or percent-encoded dot segments.",
	}
}

func errRequestTargetChanged() error {
	return &ValidationError{
		Code:    CodeRequestTargetChanged,
		why:     "the request target would differ from the reviewed literal path.",
		instead: "review and approve the byte-preserved normalized literal path instead.",
	}
}

func errDenySuccessStatusUnsupported() error {
	return &ValidationError{
		Code:    CodeDenySuccessStatusUnsupported,
		why:     "authorization Case v1 cannot represent denial as a 2xx response, including an empty result.",
		instead: "use an explicit non-2xx denial contract or defer this case to a future schema.",
	}
}

func errDenyBodyAssertionRequired() error {
	return &ValidationError{
		Code:    CodeDenyBodyAssertionRequired,
		why:     "a denial operation has no protected-field absence assertion and does not explicitly allow an empty body.",
		instead: "declare at least one forbidden_json_pointer or set allow_empty_body to true after review.",
	}
}

func errPositiveControlRequired() error {
	return &ValidationError{
		Code:    CodePositiveControlRequired,
		why:     "every identity and exact origin used by the case must have its own positive control, including unauthenticated identities.",
		instead: "add one reviewed public positive control for each unauthenticated identity and one authenticated control for every other identity-origin pair.",
	}
}
