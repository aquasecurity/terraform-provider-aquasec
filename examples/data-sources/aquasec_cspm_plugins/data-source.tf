# Built-in plugin, found by its key. Keys are the same in every environment,
# while plugin IDs are not.
data "aquasec_cspm_plugins" "s3_versioning" {
  query       = "bucketVersioning"
  cloud       = "aws"
  plugin_type = "built_in"
}

# Custom plugin created elsewhere (another Terraform project or the console),
# found by its custom ID or exact title.
data "aquasec_cspm_plugins" "storage_retention" {
  custom_id   = "STORAGE-001"
  plugin_type = "custom"
}

# Every AWS plugin whose title or description mentions S3 logging.
data "aquasec_cspm_plugins" "s3_logging" {
  search = "s3 logging"
  cloud  = "aws"
}

resource "aquasec_cspm_compliance_program" "example" {
  name        = "Internal Cloud Baseline"
  description = "Controls our cloud accounts must meet before going to production"
}

resource "aquasec_cspm_compliance_control" "storage" {
  program_id = aquasec_cspm_compliance_program.example.id
  name       = "1.2 Storage is versioned and logged"
  plugin_ids = concat(
    data.aquasec_cspm_plugins.s3_versioning.ids,
    data.aquasec_cspm_plugins.storage_retention.ids,
    data.aquasec_cspm_plugins.s3_logging.ids,
  )
}

output "s3_logging_plugins" {
  value = [for p in data.aquasec_cspm_plugins.s3_logging.plugins : "${p.id}: ${p.title}"]
}
