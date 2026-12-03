resource "aquasec_cspm_compliance_program" "example" {
  name        = "Internal Cloud Baseline"
  description = "Controls our cloud accounts must meet before going to production"
}

# A control in the program, with CSPM plugins mapped to it.
# plugin_ids are the numeric IDs of CSPM plugins (called tests by the Aqua API).
resource "aquasec_cspm_compliance_control" "logging" {
  program_id  = aquasec_cspm_compliance_program.example.id
  name        = "1.1 Logging is enabled"
  description = "Audit and flow logs are enabled and retained"
  plugin_ids  = [1335, 1106, 125, 873]
}

resource "aquasec_cspm_compliance_control" "encryption" {
  program_id  = aquasec_cspm_compliance_program.example.id
  name        = "1.2 Data is encrypted at rest"
  description = "Storage and databases use encryption at rest"
  plugin_ids  = [315, 232]
}
