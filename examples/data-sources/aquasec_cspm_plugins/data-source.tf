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

# Every AWS plugin whose title, description, more info or key contains the
# exact text "S3 Bucket" (for example "S3 Bucket Logging"). search matches a
# substring, not separate words: "s3 logging" would not match that title.
data "aquasec_cspm_plugins" "s3_bucket" {
  search = "S3 Bucket"
  cloud  = "aws"
}

resource "aquasec_cspm_compliance_program" "example" {
  name        = "Internal Cloud Baseline"
  description = "Controls our cloud accounts must meet before going to production"
}

resource "aquasec_cspm_compliance_control" "storage" {
  program_id  = aquasec_cspm_compliance_program.example.id
  name        = "1.2 Storage is versioned and protected"
  description = "S3 buckets keep versions and follow the storage baseline"
  plugin_ids = concat(
    data.aquasec_cspm_plugins.s3_versioning.ids,
    data.aquasec_cspm_plugins.storage_retention.ids,
    data.aquasec_cspm_plugins.s3_bucket.ids,
  )
}

output "s3_bucket_plugins" {
  value = [for p in data.aquasec_cspm_plugins.s3_bucket.plugins : "${p.id}: ${p.title}"]
}
