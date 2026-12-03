package aquasec

import (
	"context"
	"fmt"

	"github.com/aquasecurity/terraform-provider-aquasec/client"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func dataSourceCspmComplianceControl() *schema.Resource {
	return &schema.Resource{
		Description: "The `aquasec_cspm_compliance_control` data source reads a CSPM compliance control and the plugins mapped to it. " +
			"Available in Aqua SaaS environments only.",
		ReadContext: dataCspmComplianceControlRead,
		Schema: map[string]*schema.Schema{
			"control_id": {
				Type:        schema.TypeInt,
				Required:    true,
				Description: "ID of the control to read.",
			},
			"program_id": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "ID of the compliance program the control belongs to.",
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
			"plugin_ids": {
				Type:        schema.TypeSet,
				Computed:    true,
				Description: "IDs of the CSPM plugins mapped to the control.",
				Elem:        &schema.Schema{Type: schema.TypeInt},
			},
		},
	}
}

func dataCspmComplianceControlRead(ctx context.Context, d *schema.ResourceData, m interface{}) diag.Diagnostics {
	c := m.(*client.Client)

	id := fmt.Sprintf("%d", d.Get("control_id").(int))
	control, err := c.GetCspmComplianceControl(id)
	if err != nil {
		return diag.FromErr(err)
	}

	d.SetId(id)
	if err := d.Set("program_id", control.ProgramId); err != nil {
		return diag.FromErr(err)
	}
	if err := d.Set("name", control.Name); err != nil {
		return diag.FromErr(err)
	}
	if err := d.Set("description", control.Description); err != nil {
		return diag.FromErr(err)
	}
	if err := d.Set("plugin_ids", control.TestIds()); err != nil {
		return diag.FromErr(err)
	}
	return nil
}
