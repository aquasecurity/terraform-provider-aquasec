package aquasec

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/aquasecurity/terraform-provider-aquasec/client"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func resourceCspmComplianceProgram() *schema.Resource {
	return &schema.Resource{
		Description: "The `aquasec_cspm_compliance_program` resource manages a custom CSPM compliance program in Aqua SaaS. " +
			"Add controls to the program with `aquasec_cspm_compliance_control`. Available in Aqua SaaS environments only.",
		ReadContext:   resourceCspmComplianceProgramRead,
		CreateContext: resourceCspmComplianceProgramCreate,
		UpdateContext: resourceCspmComplianceProgramUpdate,
		DeleteContext: resourceCspmComplianceProgramDelete,
		Importer: &schema.ResourceImporter{
			StateContext: schema.ImportStatePassthroughContext,
		},
		Schema: map[string]*schema.Schema{
			"name": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "Name of the compliance program.",
			},
			"description": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Description of the compliance program.",
			},
			"account_id": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "ID of the Aqua account that owns the program.",
			},
			"type": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Program type reported by Aqua. Custom programs are `default_program`.",
			},
			"control_ids": {
				Type:        schema.TypeList,
				Computed:    true,
				Description: "IDs of the controls that belong to the program.",
				Elem:        &schema.Schema{Type: schema.TypeInt},
			},
		},
	}
}

// isCspmNotFound reports whether err means the CSPM object no longer exists.
func isCspmNotFound(err error) bool {
	return errors.Is(err, client.ErrCspmComplianceNotFound) || strings.Contains(err.Error(), "404")
}

func resourceCspmComplianceProgramRead(ctx context.Context, d *schema.ResourceData, m interface{}) diag.Diagnostics {
	c := m.(*client.Client)

	program, err := c.GetCspmComplianceProgram(d.Id())
	if err != nil {
		if isCspmNotFound(err) {
			d.SetId("")
			return nil
		}
		return diag.FromErr(err)
	}

	controlIds := make([]int, 0, len(program.Controls))
	for _, control := range program.Controls {
		controlIds = append(controlIds, control.Id)
	}

	if err := d.Set("name", program.Name); err != nil {
		return diag.FromErr(err)
	}
	if err := d.Set("description", program.Description); err != nil {
		return diag.FromErr(err)
	}
	if err := d.Set("account_id", program.AccountId); err != nil {
		return diag.FromErr(err)
	}
	if err := d.Set("type", program.Type); err != nil {
		return diag.FromErr(err)
	}
	if err := d.Set("control_ids", controlIds); err != nil {
		return diag.FromErr(err)
	}
	return nil
}

func resourceCspmComplianceProgramCreate(ctx context.Context, d *schema.ResourceData, m interface{}) diag.Diagnostics {
	c := m.(*client.Client)

	program := expandCspmComplianceProgram(d)
	if err := c.CreateCspmComplianceProgram(program); err != nil {
		return diag.FromErr(err)
	}
	d.SetId(fmt.Sprintf("%d", program.Id))

	return resourceCspmComplianceProgramRead(ctx, d, m)
}

func resourceCspmComplianceProgramUpdate(ctx context.Context, d *schema.ResourceData, m interface{}) diag.Diagnostics {
	c := m.(*client.Client)

	if d.HasChanges("name", "description") {
		if err := c.UpdateCspmComplianceProgram(d.Id(), expandCspmComplianceProgram(d)); err != nil {
			return diag.FromErr(err)
		}
	}
	return resourceCspmComplianceProgramRead(ctx, d, m)
}

func resourceCspmComplianceProgramDelete(ctx context.Context, d *schema.ResourceData, m interface{}) diag.Diagnostics {
	c := m.(*client.Client)

	if err := c.DeleteCspmComplianceProgram(d.Id()); err != nil && !isCspmNotFound(err) {
		return diag.FromErr(err)
	}
	d.SetId("")
	return nil
}

func expandCspmComplianceProgram(d *schema.ResourceData) *client.CspmComplianceProgram {
	return &client.CspmComplianceProgram{
		Name:        d.Get("name").(string),
		Description: d.Get("description").(string),
	}
}
