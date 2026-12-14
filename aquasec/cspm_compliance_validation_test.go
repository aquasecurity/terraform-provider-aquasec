package aquasec

import (
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func cspmValidationErrors(f schema.SchemaValidateFunc, v string) int {
	_, errs := f(v, "field")
	return len(errs)
}

func TestCspmComplianceTextValidation(t *testing.T) {
	cases := []struct {
		name  string
		f     schema.SchemaValidateFunc
		value string
		ok    bool
	}{
		{"program name", validateCspmProgramName, `CIS 1.2 (custom): "baseline" / {prod} $x;`, true},
		{"program name empty", validateCspmProgramName, "", false},
		{"program name too long", validateCspmProgramName, strings.Repeat("a", 256), false},
		{"program name max length", validateCspmProgramName, strings.Repeat("a", 255), true},
		{"program description newline", validateCspmProgramDescription, "line one\nline two", false},
		{"program description tab", validateCspmProgramDescription, "a\tb", false},
		{"program description non-ASCII", validateCspmProgramDescription, "café", false},
		{"program description angle bracket", validateCspmProgramDescription, "a <b>", false},
		{"program description backslash", validateCspmProgramDescription, `a\b`, false},
		{"program description max length", validateCspmProgramDescription, strings.Repeat("a", 1024), true},
		{"program description too long", validateCspmProgramDescription, strings.Repeat("a", 1025), false},
		{"control name", validateCspmControlName, "1.1 Ensure MFA is enabled [root] #2 = 100%", true},
		{"control name semicolon", validateCspmControlName, "a; b", false},
		{"control name dollar", validateCspmControlName, "$a", false},
		{"control name brace", validateCspmControlName, "{a}", false},
		{"control description semicolon", validateCspmControlDescription, "a; b", true},
		{"control description dollar", validateCspmControlDescription, "$a", false},
		{"control description brace", validateCspmControlDescription, "{a}", false},
		{"control description section sign", validateCspmControlDescription, "§ 4", false},
		{"control description backtick", validateCspmControlDescription, "`a`", false},
		{"control description empty", validateCspmControlDescription, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n := cspmValidationErrors(tc.f, tc.value)
			if tc.ok && n != 0 {
				t.Errorf("expected %q to be valid, got %d errors", tc.value, n)
			}
			if !tc.ok && n == 0 {
				t.Errorf("expected %q to be invalid", tc.value)
			}
		})
	}
}
