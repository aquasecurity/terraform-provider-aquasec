# Find a control by program and control name, then read its mapped plugins.
data "aquasec_cspm_compliance_programs" "all" {}

locals {
  program = one([
    for p in data.aquasec_cspm_compliance_programs.all.programs : p
    if p.name == "Internal Cloud Baseline"
  ])
  control = one([
    for c in local.program.controls : c
    if c.name == "1.1 Traffic is encrypted in transit"
  ])
}

data "aquasec_cspm_compliance_control" "example" {
  control_id = local.control.id
}

output "mapped_plugins" {
  value = data.aquasec_cspm_compliance_control.example.plugin_ids
}
