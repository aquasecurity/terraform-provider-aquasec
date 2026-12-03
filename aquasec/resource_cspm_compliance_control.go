package aquasec

import (
	"context"
	"fmt"

	"github.com/aquasecurity/terraform-provider-aquasec/client"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func resourceCspmComplianceControl() *schema.Resource {
	return &schema.Resource{
		Description: "The `aquasec_cspm_compliance_control` resource manages a control within a custom CSPM compliance program " +
			"in Aqua SaaS, and the CSPM plugins mapped to it. Available in Aqua SaaS environments only.",
		ReadContext:   resourceCspmComplianceControlRead,
		CreateContext: resourceCspmComplianceControlCreate,
		UpdateContext: resourceCspmComplianceControlUpdate,
		DeleteContext: resourceCspmComplianceControlDelete,
		Importer: &schema.ResourceImporter{
			StateContext: schema.ImportStatePassthroughContext,
		},
		Schema: map[string]*schema.Schema{
			"program_id": {
				Type:        schema.TypeInt,
				Required:    true,
				ForceNew:    true,
				Description: "ID of the compliance program the control belongs to. Changing it creates a new control.",
			},
			"name": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "Name of the control, for example `1.1 Ensure MFA is enabled`.",
			},
			"description": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Description of the control.",
			},
			"plugin_ids": {
				Type:        schema.TypeSet,
				Optional:    true,
				Description: "IDs of the CSPM plugins mapped to the control: `aquasec_cspm_plugin.<name>.id` for a custom plugin in the same configuration, or `ids` from the `aquasec_cspm_plugins` data source for built-in plugins and plugins managed elsewhere. The Aqua API calls these tests (`test_id`).",
				Elem:        &schema.Schema{Type: schema.TypeInt},
			},
		},
	}
}

func resourceCspmComplianceControlRead(ctx context.Context, d *schema.ResourceData, m interface{}) diag.Diagnostics {
	c := m.(*client.Client)

	control, err := c.GetCspmComplianceControl(d.Id())
	if err != nil {
		if isCspmNotFound(err) {
			d.SetId("")
			return nil
		}
		return diag.FromErr(err)
	}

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

func resourceCspmComplianceControlCreate(ctx context.Context, d *schema.ResourceData, m interface{}) diag.Diagnostics {
	c := m.(*client.Client)

	control := expandCspmComplianceControl(d)
	if err := c.CreateCspmComplianceControl(control); err != nil {
		return diag.FromErr(err)
	}
	d.SetId(fmt.Sprintf("%d", control.Id))

	pluginIds := expandIntSet(d.Get("plugin_ids").(*schema.Set))
	if deleted, err := mapNewCspmComplianceControlPlugins(c, d.Id(), pluginIds); err != nil {
		if deleted {
			// Nothing is left in Aqua, so the next apply creates the control afresh.
			d.SetId("")
			return diag.FromErr(err)
		}
		// The control could not be deleted: keep its ID so Terraform tracks it
		// (as tainted) and record the plugins that are actually mapped.
		return append(diag.FromErr(err), resourceCspmComplianceControlRead(ctx, d, m)...)
	}

	return resourceCspmComplianceControlRead(ctx, d, m)
}

func resourceCspmComplianceControlUpdate(ctx context.Context, d *schema.ResourceData, m interface{}) diag.Diagnostics {
	c := m.(*client.Client)

	var err error
	if d.HasChanges("name", "description") {
		err = c.UpdateCspmComplianceControl(d.Id(), expandCspmComplianceControl(d))
	}
	if err == nil && d.HasChange("plugin_ids") {
		oldRaw, newRaw := d.GetChange("plugin_ids")
		oldSet, newSet := oldRaw.(*schema.Set), newRaw.(*schema.Set)
		err = changeCspmComplianceControlPlugins(c, d.Id(),
			expandIntSet(newSet.Difference(oldSet)), expandIntSet(oldSet.Difference(newSet)))
	}
	if err != nil {
		// Record what Aqua actually holds, so the next plan shows the changes
		// that were not applied instead of treating them as done.
		return append(diag.FromErr(err), resourceCspmComplianceControlRead(ctx, d, m)...)
	}

	return resourceCspmComplianceControlRead(ctx, d, m)
}

// cspmComplianceControlPluginAPI is the part of the client used to change a
// control's plugin mappings.
type cspmComplianceControlPluginAPI interface {
	AddCspmComplianceControlTest(controlId string, testId int) error
	RemoveCspmComplianceControlTest(controlId string, testId int) error
	DeleteCspmComplianceControl(id string) error
}

// changeCspmComplianceControlPlugins unmaps remove and then maps add,
// stopping at the first failure.
func changeCspmComplianceControlPlugins(api cspmComplianceControlPluginAPI, controlId string, add, remove []int) error {
	for _, pluginId := range remove {
		if err := api.RemoveCspmComplianceControlTest(controlId, pluginId); err != nil {
			return fmt.Errorf("failed to unmap plugin %d from control %s: %w", pluginId, controlId, err)
		}
	}
	for _, pluginId := range add {
		if err := api.AddCspmComplianceControlTest(controlId, pluginId); err != nil {
			return fmt.Errorf("failed to map plugin %d to control %s: %w", pluginId, controlId, err)
		}
	}
	return nil
}

// mapNewCspmComplianceControlPlugins maps plugins to a control that was just
// created. If a mapping fails, it deletes the control so that no half-built
// control is left in Aqua, and reports whether the delete succeeded.
func mapNewCspmComplianceControlPlugins(api cspmComplianceControlPluginAPI, controlId string, pluginIds []int) (deleted bool, err error) {
	mapErr := changeCspmComplianceControlPlugins(api, controlId, pluginIds, nil)
	if mapErr == nil {
		return false, nil
	}
	if delErr := api.DeleteCspmComplianceControl(controlId); delErr != nil && !isCspmNotFound(delErr) {
		return false, fmt.Errorf("%w; deleting the new control %s also failed: %v", mapErr, controlId, delErr)
	}
	return true, fmt.Errorf("%w; the new control %s was deleted", mapErr, controlId)
}

func resourceCspmComplianceControlDelete(ctx context.Context, d *schema.ResourceData, m interface{}) diag.Diagnostics {
	c := m.(*client.Client)

	if err := c.DeleteCspmComplianceControl(d.Id()); err != nil && !isCspmNotFound(err) {
		return diag.FromErr(err)
	}
	d.SetId("")
	return nil
}

func expandCspmComplianceControl(d *schema.ResourceData) *client.CspmComplianceControl {
	return &client.CspmComplianceControl{
		ProgramId:   d.Get("program_id").(int),
		Name:        d.Get("name").(string),
		Description: d.Get("description").(string),
	}
}

func expandIntSet(set *schema.Set) []int {
	ids := make([]int, 0, set.Len())
	for _, v := range set.List() {
		ids = append(ids, v.(int))
	}
	return ids
}
