package aquasec

import (
	"context"
	"fmt"
	"strings"

	"github.com/aquasecurity/terraform-provider-aquasec/client"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

const (
	cspmPluginTypeBuiltIn = "built_in"
	cspmPluginTypeCustom  = "custom"
)

func dataSourceCspmPlugins() *schema.Resource {
	return &schema.Resource{
		Description: "The `aquasec_cspm_plugins` data source looks up CSPM plugins, built-in or custom, so they can be " +
			"referenced without knowing their IDs, for example in `aquasec_cspm_compliance_control.plugin_ids`. " +
			"Plugin IDs can differ between Aqua environments, so look plugins up by `query`, `title` or `custom_id` " +
			"rather than hardcoding IDs. All filters are optional and combine with AND; with no filters every plugin is returned. " +
			"Available in Aqua SaaS environments only.",
		ReadContext: dataCspmPluginsRead,
		Schema: map[string]*schema.Schema{
			"search": {
				Type:     schema.TypeString,
				Optional: true,
				Description: "Search text, as in the Aqua console. Returns plugins whose title, description, more info, key " +
					"(`query`) or ID contains this exact text, so `S3 Bucket` matches `S3 Bucket Logging` but `s3 logging` " +
					"does not. It is not a word search. A search that matches nothing returns empty `ids` without an error. " +
					"Use it to narrow large lookups; combine with `title` or `query` for an exact match.",
			},
			"title": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Exact plugin title, for example `S3 Bucket Versioning`.",
			},
			"query": {
				Type:     schema.TypeString,
				Optional: true,
				Description: "Exact plugin key, for example `bucketVersioning`. Built-in plugin keys are the same in every " +
					"environment, which makes this the most reliable way to find a built-in plugin.",
			},
			"cloud": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Cloud provider the plugin checks, for example `aws`, `azure`, `google` or `oracle`.",
			},
			"custom_id": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Exact custom ID set on a custom plugin (`aquasec_cspm_plugin.custom_id`).",
			},
			"plugin_type": {
				Type:         schema.TypeString,
				Optional:     true,
				Description:  "Return only `built_in` plugins provided by Aqua, or only `custom` plugins created in your account.",
				ValidateFunc: validation.StringInSlice([]string{cspmPluginTypeBuiltIn, cspmPluginTypeCustom}, false),
			},
			"ids": {
				Type:        schema.TypeList,
				Computed:    true,
				Description: "IDs of the matching plugins, ready to use in `aquasec_cspm_compliance_control.plugin_ids`.",
				Elem:        &schema.Schema{Type: schema.TypeInt},
			},
			"plugins": {
				Type:        schema.TypeList,
				Computed:    true,
				Description: "The matching plugins.",
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"id": {
							Type:        schema.TypeInt,
							Computed:    true,
							Description: "ID of the plugin.",
						},
						"query": {
							Type:        schema.TypeString,
							Computed:    true,
							Description: "Plugin key, for example `bucketVersioning`.",
						},
						"title": {
							Type:        schema.TypeString,
							Computed:    true,
							Description: "Title of the plugin.",
						},
						"description": {
							Type:        schema.TypeString,
							Computed:    true,
							Description: "What the plugin checks.",
						},
						"cloud": {
							Type:        schema.TypeString,
							Computed:    true,
							Description: "Cloud provider the plugin checks.",
						},
						"severity": {
							Type:        schema.TypeString,
							Computed:    true,
							Description: "Severity of the plugin's findings.",
						},
						"category_id": {
							Type:        schema.TypeInt,
							Computed:    true,
							Description: "ID of the plugin's category.",
						},
						"category": {
							Type:        schema.TypeString,
							Computed:    true,
							Description: "Name of the plugin's category, for example `S3`.",
						},
						"custom_id": {
							Type:        schema.TypeString,
							Computed:    true,
							Description: "Custom ID of a custom plugin, or empty.",
						},
						"built_in": {
							Type:        schema.TypeBool,
							Computed:    true,
							Description: "Whether the plugin is provided by Aqua rather than created in your account.",
						},
						"disabled": {
							Type:        schema.TypeBool,
							Computed:    true,
							Description: "Whether the plugin is disabled for your account.",
						},
					},
				},
			},
		},
	}
}

// cspmPluginFilter holds the exact-match filters applied to the API's results.
type cspmPluginFilter struct {
	title, query, cloud, customId, pluginType string
}

func (f cspmPluginFilter) matches(p client.CspmPluginSummary) bool {
	switch {
	case f.title != "" && p.Title != f.title,
		f.query != "" && p.Query != f.query,
		f.cloud != "" && p.Cloud != f.cloud,
		f.customId != "" && p.CustomId != f.customId,
		f.pluginType == cspmPluginTypeBuiltIn && !p.IsBuiltIn(),
		f.pluginType == cspmPluginTypeCustom && p.IsBuiltIn():
		return false
	}
	return true
}

func dataCspmPluginsRead(ctx context.Context, d *schema.ResourceData, m interface{}) diag.Diagnostics {
	c := m.(*client.Client)

	filter := cspmPluginFilter{
		title:      d.Get("title").(string),
		query:      d.Get("query").(string),
		cloud:      d.Get("cloud").(string),
		customId:   d.Get("custom_id").(string),
		pluginType: d.Get("plugin_type").(string),
	}
	search := d.Get("search").(string)
	apiSearch := search
	if apiSearch == "" {
		apiSearch = cspmTitleSearch(filter.title)
	}

	all, err := c.GetCspmPlugins(apiSearch)
	if err != nil {
		return diag.FromErr(err)
	}

	ids, plugins := flattenCspmPlugins(all, filter)
	if err := d.Set("ids", ids); err != nil {
		return diag.FromErr(err)
	}
	if err := d.Set("plugins", plugins); err != nil {
		return diag.FromErr(err)
	}
	d.SetId(fmt.Sprintf("cspm_plugins|%s|%s|%s|%s|%s|%s", search, filter.title, filter.query, filter.cloud, filter.customId, filter.pluginType))
	return nil
}

// cspmTitleSearch returns the API search to use for an exact title lookup, so
// the API narrows the list instead of returning every plugin. The API matches
// search as a SQL LIKE pattern, where a backslash is an escape character, so a
// title containing one would never match; then nothing is searched and the
// exact-title filter is applied to the full list instead.
func cspmTitleSearch(title string) string {
	if strings.Contains(title, `\`) {
		return ""
	}
	return title
}

func flattenCspmPlugins(all []client.CspmPluginSummary, filter cspmPluginFilter) ([]int, []interface{}) {
	ids := []int{}
	plugins := []interface{}{}
	for _, p := range all {
		if !filter.matches(p) {
			continue
		}
		ids = append(ids, p.Id)
		plugins = append(plugins, map[string]interface{}{
			"id":          p.Id,
			"query":       p.Query,
			"title":       p.Title,
			"description": p.Description,
			"cloud":       p.Cloud,
			"severity":    p.Severity,
			"category_id": p.CategoryId,
			"category":    p.CategoryName(),
			"custom_id":   p.CustomId,
			"built_in":    p.IsBuiltIn(),
			"disabled":    p.Disabled,
		})
	}
	return ids, plugins
}
