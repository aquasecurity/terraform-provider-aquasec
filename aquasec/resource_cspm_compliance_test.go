package aquasec

import (
	"fmt"
	"testing"

	"github.com/aquasecurity/terraform-provider-aquasec/client"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/acctest"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/resource"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

const (
	testCspmComplianceProgramResourceName = "aquasec_cspm_compliance_program.test"
	testCspmComplianceControlResourceName = "aquasec_cspm_compliance_control.test"
)

// The control maps custom plugins created in the same configuration, so the test
// does not depend on plugin IDs that differ between environments.
func TestAccAquasecCspmCompliance_basic(t *testing.T) {
	if !isSaasEnv() {
		t.Skip("Skipping CSPM compliance test - not a SaaS environment")
	}

	name := acctest.RandomWithPrefix("tf-compliance")

	resource.Test(t, resource.TestCase{
		PreCheck:     func() { testAccPreCheck(t) },
		Providers:    testAccProviders,
		CheckDestroy: testAccCheckCspmComplianceDestroy,
		Steps: []resource.TestStep{
			{
				Config: testAccCspmComplianceConfig(name, name, "first description", "[aquasec_cspm_plugin.test[0].id, aquasec_cspm_plugin.test[1].id]"),
				Check: resource.ComposeTestCheckFunc(
					testAccCheckCspmComplianceProgramExists(testCspmComplianceProgramResourceName),
					resource.TestCheckResourceAttr(testCspmComplianceProgramResourceName, "name", name),
					resource.TestCheckResourceAttr(testCspmComplianceProgramResourceName, "description", "first description"),
					resource.TestCheckResourceAttrPair(testCspmComplianceControlResourceName, "program_id", testCspmComplianceProgramResourceName, "id"),
					resource.TestCheckResourceAttr(testCspmComplianceControlResourceName, "plugin_ids.#", "2"),
					resource.TestCheckTypeSetElemAttrPair(testCspmComplianceControlResourceName, "plugin_ids.*", "aquasec_cspm_plugin.test.0", "id"),
					resource.TestCheckTypeSetElemAttrPair(testCspmComplianceControlResourceName, "plugin_ids.*", "aquasec_cspm_plugin.test.1", "id"),
					resource.TestCheckResourceAttrPair("data.aquasec_cspm_compliance_control.test", "name", testCspmComplianceControlResourceName, "name"),
					resource.TestCheckResourceAttr("data.aquasec_cspm_compliance_control.test", "plugin_ids.#", "2"),
					resource.TestCheckResourceAttrSet("data.aquasec_cspm_compliance_programs.all", "programs.#"),
					resource.TestCheckResourceAttr("data.aquasec_cspm_plugins.custom", "ids.#", "1"),
					resource.TestCheckResourceAttrPair("data.aquasec_cspm_plugins.custom", "ids.0", "aquasec_cspm_plugin.test.0", "id"),
					resource.TestCheckResourceAttr("data.aquasec_cspm_plugins.versioning", "ids.#", "1"),
					resource.TestCheckResourceAttr("data.aquasec_cspm_plugins.versioning", "plugins.0.built_in", "true"),
				),
			},
			{
				// Rename both, unmap plugin 0, and map plugin 2 plus a built-in plugin found by the data source.
				Config: testAccCspmComplianceConfig(name, name+"-updated", "second description",
					"concat([aquasec_cspm_plugin.test[1].id, aquasec_cspm_plugin.test[2].id], data.aquasec_cspm_plugins.versioning.ids)"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(testCspmComplianceProgramResourceName, "name", name+"-updated"),
					resource.TestCheckResourceAttr(testCspmComplianceControlResourceName, "plugin_ids.#", "3"),
					resource.TestCheckTypeSetElemAttrPair(testCspmComplianceControlResourceName, "plugin_ids.*", "aquasec_cspm_plugin.test.1", "id"),
					resource.TestCheckTypeSetElemAttrPair(testCspmComplianceControlResourceName, "plugin_ids.*", "aquasec_cspm_plugin.test.2", "id"),
					resource.TestCheckTypeSetElemAttrPair(testCspmComplianceControlResourceName, "plugin_ids.*", "data.aquasec_cspm_plugins.versioning", "ids.0"),
				),
			},
			// The import steps use a config without data sources. Terraform 1.3+ writes data
			// sources into the imported state, and the SDK version used here (v2.19) then fails
			// ImportStateVerify because it can't match them to a resource. Import reads from the
			// API, so plugin_ids in this config doesn't affect what is verified.
			{
				Config:            testAccCspmComplianceImportConfig(name+"-updated", "second description"),
				ResourceName:      testCspmComplianceProgramResourceName,
				ImportState:       true,
				ImportStateVerify: true,
			},
			{
				Config:            testAccCspmComplianceImportConfig(name+"-updated", "second description"),
				ResourceName:      testCspmComplianceControlResourceName,
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

// testAccCspmComplianceConfig creates three custom plugins titled pluginPrefix-N, a program, and a control
// that maps the plugins listed in pluginIds (an HCL list expression).
func testAccCspmComplianceConfig(pluginPrefix, name, description, pluginIds string) string {
	return fmt.Sprintf(`
resource "aquasec_cspm_plugin" "test" {
  count = 3

  cloud              = "aws"
  # Category IDs differ between environments; 1 exists in every environment.
  category_id        = 1
  title              = "%[4]s-plugin-${count.index}"
  description        = "Plugin created by the compliance acceptance test"
  more_info          = "more info"
  recommended_action = "Redirect HTTP listeners to HTTPS"
  severity           = "low"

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

# Plugins looked up without shared state: a custom plugin by title, and a
# built-in plugin by its key, which is the same in every environment.
data "aquasec_cspm_plugins" "custom" {
  title       = "%[4]s-plugin-0"
  plugin_type = "custom"
  depends_on  = [aquasec_cspm_plugin.test]
}

data "aquasec_cspm_plugins" "versioning" {
  query       = "bucketVersioning"
  cloud       = "aws"
  plugin_type = "built_in"
}

resource "aquasec_cspm_compliance_program" "test" {
  name        = "%[1]s"
  description = "%[2]s"
}

resource "aquasec_cspm_compliance_control" "test" {
  program_id  = aquasec_cspm_compliance_program.test.id
  name        = "1.1 Terraform test control"
  description = "Control created by acceptance test"
  plugin_ids  = %[3]s
}

data "aquasec_cspm_compliance_control" "test" {
  control_id = aquasec_cspm_compliance_control.test.id
}

data "aquasec_cspm_compliance_programs" "all" {
  depends_on = [aquasec_cspm_compliance_control.test]
}
`, name, description, pluginIds, pluginPrefix)
}

// testAccCspmComplianceImportConfig is testAccCspmComplianceConfig without its data sources,
// for the import steps.
func testAccCspmComplianceImportConfig(name, description string) string {
	return fmt.Sprintf(`
resource "aquasec_cspm_compliance_program" "test" {
  name        = "%[1]s"
  description = "%[2]s"
}

resource "aquasec_cspm_compliance_control" "test" {
  program_id  = aquasec_cspm_compliance_program.test.id
  name        = "1.1 Terraform test control"
  description = "Control created by acceptance test"
}
`, name, description)
}

func testAccCheckCspmComplianceProgramExists(n string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources[n]
		if !ok {
			return fmt.Errorf("Resource not found in state: %s", n)
		}
		if rs.Primary.ID == "" {
			return fmt.Errorf("ID not set for resource: %s", n)
		}
		cli := testAccProvider.Meta().(*client.Client)
		_, err := cli.GetCspmComplianceProgram(rs.Primary.ID)
		return err
	}
}

func testAccCheckCspmComplianceDestroy(s *terraform.State) error {
	cli := testAccProvider.Meta().(*client.Client)
	for _, rs := range s.RootModule().Resources {
		var err error
		switch rs.Type {
		case "aquasec_cspm_compliance_program":
			_, err = cli.GetCspmComplianceProgram(rs.Primary.ID)
		case "aquasec_cspm_compliance_control":
			_, err = cli.GetCspmComplianceControl(rs.Primary.ID)
		default:
			continue
		}
		if err == nil {
			return fmt.Errorf("%s %q still exists", rs.Type, rs.Primary.ID)
		}
		if !isCspmNotFound(err) {
			return err
		}
	}
	return nil
}
