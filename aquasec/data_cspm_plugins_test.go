package aquasec

import (
	"reflect"
	"testing"

	"github.com/aquasecurity/terraform-provider-aquasec/client"
)

func TestFlattenCspmPlugins_Filters(t *testing.T) {
	all := []client.CspmPluginSummary{
		{Id: 1, Cloud: "aws", Query: "bucketVersioning", Title: "S3 Bucket Versioning", Default: true},
		{Id: 2, Cloud: "azure", Query: "blobVersioning", Title: "Blob Versioning", Default: true},
		{Id: 3, Cloud: "aws", Query: "customS3", Title: "S3 Bucket Versioning", AccountId: 5, CustomId: "S3-001"},
	}
	cases := []struct {
		name   string
		filter cspmPluginFilter
		want   []int
	}{
		{"no filter", cspmPluginFilter{}, []int{1, 2, 3}},
		{"query", cspmPluginFilter{query: "bucketVersioning"}, []int{1}},
		{"title", cspmPluginFilter{title: "S3 Bucket Versioning"}, []int{1, 3}},
		{"title is exact", cspmPluginFilter{title: "S3 Bucket"}, []int{}},
		{"cloud", cspmPluginFilter{cloud: "azure"}, []int{2}},
		{"custom_id", cspmPluginFilter{customId: "S3-001"}, []int{3}},
		{"built in", cspmPluginFilter{title: "S3 Bucket Versioning", pluginType: cspmPluginTypeBuiltIn}, []int{1}},
		{"custom", cspmPluginFilter{pluginType: cspmPluginTypeCustom}, []int{3}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ids, plugins := flattenCspmPlugins(all, tc.filter)
			if !reflect.DeepEqual(ids, tc.want) {
				t.Fatalf("expected ids %v, got %v", tc.want, ids)
			}
			if len(plugins) != len(ids) {
				t.Fatalf("expected %d plugins, got %d", len(ids), len(plugins))
			}
		})
	}
	_, plugins := flattenCspmPlugins(all, cspmPluginFilter{customId: "S3-001"})
	if p := plugins[0].(map[string]interface{}); p["built_in"] != false || p["custom_id"] != "S3-001" {
		t.Errorf("unexpected flattened custom plugin %v", p)
	}
}

func TestCspmTitleSearch_SkipsTitlesWithBackslash(t *testing.T) {
	if got := cspmTitleSearch("S3 Bucket Versioning"); got != "S3 Bucket Versioning" {
		t.Errorf("expected the title to be searched, got %q", got)
	}
	if got := cspmTitleSearch(`a\b`); got != "" {
		t.Errorf("a title with a backslash must not be searched, got %q", got)
	}
	// The exact-title filter still finds it in the full list.
	all := []client.CspmPluginSummary{{Id: 1, Title: `a\b`, AccountId: 5}, {Id: 2, Title: "ab", AccountId: 5}}
	if ids, _ := flattenCspmPlugins(all, cspmPluginFilter{title: `a\b`}); !reflect.DeepEqual(ids, []int{1}) {
		t.Errorf("expected only plugin 1, got %v", ids)
	}
}
