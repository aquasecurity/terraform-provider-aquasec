data "aquasec_cspm_compliance_programs" "all" {}

# Custom programs are the ones owned by your account
output "custom_programs" {
  value = [
    for p in data.aquasec_cspm_compliance_programs.all.programs : {
      id       = p.id
      name     = p.name
      controls = [for c in p.controls : c.name]
    } if !p.default
  ]
}
