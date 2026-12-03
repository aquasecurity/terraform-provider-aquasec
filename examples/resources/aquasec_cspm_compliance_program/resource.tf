# A custom CSPM compliance program. Add controls to it with
# aquasec_cspm_compliance_control.
resource "aquasec_cspm_compliance_program" "example" {
  name        = "Internal Cloud Baseline"
  description = "Controls our cloud accounts must meet before going to production"
}

output "program_id" {
  value = aquasec_cspm_compliance_program.example.id
}
