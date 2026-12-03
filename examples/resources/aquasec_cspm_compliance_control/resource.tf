resource "aquasec_cspm_compliance_program" "example" {
  name        = "Internal Cloud Baseline"
  description = "Controls our cloud accounts must meet before going to production"
}

# A custom CSPM plugin defined in the same configuration, so its ID can be
# referenced from state instead of being looked up per environment.
resource "aquasec_cspm_plugin" "https_listeners" {
  cloud              = "aws"
  category_id        = 1
  title              = "Load balancer listeners redirect to HTTPS"
  description        = "Checks that load balancer listeners redirect HTTP traffic to HTTPS."
  more_info          = "Unencrypted listeners expose traffic in transit."
  recommended_action = "Add a redirect action to HTTPS on every HTTP listener."
  severity           = "high"

  asl {
    target_resource = "ELBv2:describeListeners"
    apis            = ["ELBv2:describeLoadBalancers", "ELBv2:describeListeners"]
    conditions = jsonencode({
      type     = "condition"
      api      = "ELBv2:describeListeners"
      property = "Listeners[].DefaultActions[].RedirectConfig.Protocol"
      op       = "EQ"
      value    = "HTTPS"
    })
  }
}

# A control in the program, with the plugin mapped to it.
resource "aquasec_cspm_compliance_control" "https_listeners" {
  program_id  = aquasec_cspm_compliance_program.example.id
  name        = "1.1 Traffic is encrypted in transit"
  description = "Load balancers only serve HTTPS"
  plugin_ids  = [aquasec_cspm_plugin.https_listeners.id]
}
