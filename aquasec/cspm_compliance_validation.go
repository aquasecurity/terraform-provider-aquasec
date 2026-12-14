package aquasec

import (
	"regexp"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

// The CSPM API checks compliance program and control names and descriptions
// against fixed character sets, separately on create (POST) and update (PUT).
// A value in Terraform is sent on both, so each pattern below allows only the
// characters that both accept. Line breaks, tabs and non-ASCII characters are
// rejected everywhere.
const (
	cspmNameMaxLength        = 255
	cspmDescriptionMaxLength = 1024
)

var (
	// Programs: create and update accept the same set.
	cspmProgramTextPattern = regexp.MustCompile(`^[ A-Za-z0-9._~()'!*:@,;+?#$%^&={}\[\]|"/-]*$`)
	// Control names: create does not accept ; $ { }.
	cspmControlNamePattern = regexp.MustCompile(`^[ A-Za-z0-9._~()'!*:@,+?#%^&=\[\]|"/-]*$`)
	// Control descriptions: create does not accept $ { }, and update does not
	// accept § or the backtick that create allows.
	cspmControlDescriptionPattern = regexp.MustCompile(`^[ A-Za-z0-9._~()'!*:@,;+?#%^&=\[\]|"/-]*$`)
)

const (
	cspmProgramTextChars        = "letters, digits, spaces and `. _ ~ ( ) ' ! * : @ , ; + ? # $ % ^ & = { } [ ] | \" / -`"
	cspmControlNameChars        = "letters, digits, spaces and `. _ ~ ( ) ' ! * : @ , + ? # % ^ & = [ ] | \" / -`"
	cspmControlDescriptionChars = "letters, digits, spaces and `. _ ~ ( ) ' ! * : @ , ; + ? # % ^ & = [ ] | \" / -`"
)

func validateCspmComplianceText(pattern *regexp.Regexp, allowed string, maxLength int) schema.SchemaValidateFunc {
	return validation.All(
		validation.StringLenBetween(1, maxLength),
		validation.StringMatch(pattern, "may only contain ASCII "+allowed+
			" (no line breaks, tabs or other characters), as the Aqua CSPM API requires"),
	)
}

var (
	validateCspmProgramName        = validateCspmComplianceText(cspmProgramTextPattern, cspmProgramTextChars, cspmNameMaxLength)
	validateCspmProgramDescription = validateCspmComplianceText(cspmProgramTextPattern, cspmProgramTextChars, cspmDescriptionMaxLength)
	validateCspmControlName        = validateCspmComplianceText(cspmControlNamePattern, cspmControlNameChars, cspmNameMaxLength)
	validateCspmControlDescription = validateCspmComplianceText(cspmControlDescriptionPattern, cspmControlDescriptionChars, cspmDescriptionMaxLength)
)
