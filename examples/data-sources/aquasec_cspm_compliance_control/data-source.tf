data "aquasec_cspm_compliance_control" "example" {
  control_id = 3675
}

output "mapped_plugins" {
  value = data.aquasec_cspm_compliance_control.example.plugin_ids
}
