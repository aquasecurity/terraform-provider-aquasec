package aquasec

import (
	"context"

	"github.com/aquasecurity/terraform-provider-aquasec/client"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func dataSourceCspmCompliancePrograms() *schema.Resource {
	return &schema.Resource{
		Description: "The `aquasec_cspm_compliance_programs` data source lists the CSPM compliance programs visible to the account, " +
			"both built-in (such as PCI or CIS benchmarks) and custom, with their controls. Available in Aqua SaaS environments only.",
		ReadContext: dataCspmComplianceProgramsRead,
		Schema: map[string]*schema.Schema{
			"programs": {
				Type:        schema.TypeList,
				Computed:    true,
				Description: "The compliance programs.",
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"id": {
							Type:        schema.TypeInt,
							Computed:    true,
							Description: "ID of the compliance program.",
						},
						"name": {
							Type:        schema.TypeString,
							Computed:    true,
							Description: "Name of the compliance program.",
						},
						"description": {
							Type:        schema.TypeString,
							Computed:    true,
							Description: "Description of the compliance program.",
						},
						"account_id": {
							Type:        schema.TypeInt,
							Computed:    true,
							Description: "ID of the Aqua account that owns the program. `0` for built-in programs.",
						},
						"default": {
							Type:        schema.TypeBool,
							Computed:    true,
							Description: "Whether the program is built in to Aqua.",
						},
						"free": {
							Type:        schema.TypeBool,
							Computed:    true,
							Description: "Whether the program is available on free plans.",
						},
						"type": {
							Type:        schema.TypeString,
							Computed:    true,
							Description: "Program type, for example `pci`, `hipaa` or `default_program` for custom programs.",
						},
						"controls": {
							Type:        schema.TypeList,
							Computed:    true,
							Description: "The controls in the program.",
							Elem: &schema.Resource{
								Schema: map[string]*schema.Schema{
									"id": {
										Type:        schema.TypeInt,
										Computed:    true,
										Description: "ID of the control.",
									},
									"name": {
										Type:        schema.TypeString,
										Computed:    true,
										Description: "Name of the control.",
									},
									"description": {
										Type:        schema.TypeString,
										Computed:    true,
										Description: "Description of the control.",
									},
								},
							},
						},
					},
				},
			},
		},
	}
}

func dataCspmComplianceProgramsRead(ctx context.Context, d *schema.ResourceData, m interface{}) diag.Diagnostics {
	c := m.(*client.Client)

	programs, err := c.GetCspmCompliancePrograms()
	if err != nil {
		return diag.FromErr(err)
	}
	if err := d.Set("programs", flattenCspmCompliancePrograms(programs)); err != nil {
		return diag.FromErr(err)
	}
	d.SetId("aquasec_cspm_compliance_programs")
	return nil
}

func flattenCspmCompliancePrograms(programs []client.CspmComplianceProgram) []interface{} {
	result := make([]interface{}, len(programs))
	for i, program := range programs {
		controls := make([]interface{}, len(program.Controls))
		for j, control := range program.Controls {
			controls[j] = map[string]interface{}{
				"id":          control.Id,
				"name":        control.Name,
				"description": control.Description,
			}
		}
		result[i] = map[string]interface{}{
			"id":          program.Id,
			"name":        program.Name,
			"description": program.Description,
			"account_id":  program.AccountId,
			"default":     program.Default,
			"free":        program.Free,
			"type":        program.Type,
			"controls":    controls,
		}
	}
	return result
}
