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

// Plugin (test) ids used here were mapped in the Aqua console when the API was captured.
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
				Config: testAccCspmComplianceConfig(name, "first description", "[1335, 1106]"),
				Check: resource.ComposeTestCheckFunc(
					testAccCheckCspmComplianceProgramExists(testCspmComplianceProgramResourceName),
					resource.TestCheckResourceAttr(testCspmComplianceProgramResourceName, "name", name),
					resource.TestCheckResourceAttr(testCspmComplianceProgramResourceName, "description", "first description"),
					resource.TestCheckResourceAttrPair(testCspmComplianceControlResourceName, "program_id", testCspmComplianceProgramResourceName, "id"),
					resource.TestCheckResourceAttr(testCspmComplianceControlResourceName, "plugin_ids.#", "2"),
					resource.TestCheckResourceAttrPair("data.aquasec_cspm_compliance_control.test", "name", testCspmComplianceControlResourceName, "name"),
					resource.TestCheckResourceAttr("data.aquasec_cspm_compliance_control.test", "plugin_ids.#", "2"),
					resource.TestCheckResourceAttrSet("data.aquasec_cspm_compliance_programs.all", "programs.#"),
				),
			},
			{
				Config: testAccCspmComplianceConfig(name+"-updated", "second description", "[1106, 125]"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(testCspmComplianceProgramResourceName, "name", name+"-updated"),
					resource.TestCheckResourceAttr(testCspmComplianceControlResourceName, "plugin_ids.#", "2"),
					resource.TestCheckTypeSetElemAttr(testCspmComplianceControlResourceName, "plugin_ids.*", "125"),
				),
			},
			{
				ResourceName:      testCspmComplianceProgramResourceName,
				ImportState:       true,
				ImportStateVerify: true,
			},
			{
				ResourceName:      testCspmComplianceControlResourceName,
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

func testAccCspmComplianceConfig(name, description, pluginIds string) string {
	return fmt.Sprintf(`
resource "aquasec_cspm_compliance_program" "test" {
  name        = "%s"
  description = "%s"
}

resource "aquasec_cspm_compliance_control" "test" {
  program_id  = aquasec_cspm_compliance_program.test.id
  name        = "1.1 Terraform test control"
  description = "Control created by acceptance test"
  plugin_ids  = %s
}

data "aquasec_cspm_compliance_control" "test" {
  control_id = aquasec_cspm_compliance_control.test.id
}

data "aquasec_cspm_compliance_programs" "all" {
  depends_on = [aquasec_cspm_compliance_control.test]
}
`, name, description, pluginIds)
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
