## 0.16.1 (Unreleased)

BUG FIXES:

* `aquasec_assurance_custom_script`: Add the optional `type` argument (for example `type = "Host"`), and expose `type` on the data source. Scripts created from Terraform were stored with an empty type, so Aqua did not send `yaml` host compliance scripts to enforcers and host compliance scans failed. When `type` is omitted, the value stored in Aqua is kept, so updates no longer clear a type set in the console. Existing scripts created without a type need `type = "Host"` added to their configuration, which updates them in place (SLK-158349).

## 0.16.0 (Unreleased)

FEATURES:

* **New Resource:** `aquasec_cspm_plugin`: Manage custom CSPM plugins (ASL v2). SaaS only. ([#396](https://github.com/aquasecurity/terraform-provider-aquasec/pull/396))
* **New Resource:** `aquasec_cspm_compliance_program`: Manage custom CSPM compliance programs. SaaS only. ([#397](https://github.com/aquasecurity/terraform-provider-aquasec/pull/397))
* **New Resource:** `aquasec_cspm_compliance_control`: Manage controls in a CSPM compliance program and the plugins mapped to them. SaaS only. ([#397](https://github.com/aquasecurity/terraform-provider-aquasec/pull/397))
* **New Data Source:** `aquasec_cspm_compliance_programs`: List CSPM compliance programs and their controls. ([#397](https://github.com/aquasecurity/terraform-provider-aquasec/pull/397))
* **New Data Source:** `aquasec_cspm_compliance_control`: Read a CSPM compliance control and its mapped plugins. ([#397](https://github.com/aquasecurity/terraform-provider-aquasec/pull/397))
* **New Data Source:** `aquasec_cspm_plugins`: Look up built-in and custom CSPM plugin IDs by key, title, custom ID, or search text. ([#397](https://github.com/aquasecurity/terraform-provider-aquasec/pull/397))

BUG FIXES:

* `aquasec_container_runtime_policy`: Fix `Error: string is required` on `allowed_executables` when planning state created by v0.14.0 or earlier, and preserve `allowed_executables` while upgrading legacy state layouts (SLK-131724). ([#391](https://github.com/aquasecurity/terraform-provider-aquasec/pull/391))
* `aquasec_permission_set_saas` and `aquasec_role_mapping_saas`: Use current SaaS access-management endpoints and normalize server-provided action names.
* `aquasec_service` and `aquasec_firewall_policy`: Canonicalize omitted `anywhere` firewall resources as `0.0.0.0/0` to prevent persistent plan differences.
* SaaS development authentication: Route API-key provisioning through the development endpoint.

NOTES:

* CI: GitHub Actions dependencies are pinned through the workflow lockfile (`.github/workflows/actions.lock`). ([#394](https://github.com/aquasecurity/terraform-provider-aquasec/pull/394))
* `aquasec_application_scope_saas`: Added unit tests that guard the v2 scopes endpoint for CSP, SaaS, and SaaS-dev clients (SLK-128566). ([#389](https://github.com/aquasecurity/terraform-provider-aquasec/pull/389))

## 0.15.1 (June 24, 2026)

BUG FIXES:

* `aquasec_application_scope_saas`: Fix "unexpected end of JSON input" error on all CRUD operations. The SaaS code path was routing to an incorrect API endpoint. Now uses the auto-resolved CSP URL with the correct `/api/v2/access_management/scopes` path. No user configuration change required. ([#388](https://github.com/aquasecurity/terraform-provider-aquasec/pull/388))

## 0.1.0 (Unreleased)

BACKWARDS INCOMPATIBILITIES / NOTES:
