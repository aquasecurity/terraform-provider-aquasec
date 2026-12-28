package aquasec

import (
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

func assuranceScriptConfig(extra map[string]interface{}) map[string]interface{} {
	cfg := map[string]interface{}{
		"name":    "CustomScan-cis-1.12-node",
		"engine":  "yaml",
		"kind":    "kubernetes",
		"path":    "CustomScan-cis-1.12-node.yaml",
		"snippet": "controls:\n",
	}
	for k, v := range extra {
		cfg[k] = v
	}
	return cfg
}

// SLK-158349: type from the config is sent to the API.
func TestExpandAssuranceScript_SendsType(t *testing.T) {
	d := schema.TestResourceDataRaw(t, resourceAssuranceScript().Schema, assuranceScriptConfig(map[string]interface{}{"type": "Host"}))

	if got := expandAssuranceScript(d).Type; got != "Host" {
		t.Fatalf("expected type %q, got %q", "Host", got)
	}
}

func TestExpandAssuranceScript_OmittedTypeIsEmptyOnCreate(t *testing.T) {
	d := schema.TestResourceDataRaw(t, resourceAssuranceScript().Schema, assuranceScriptConfig(nil))

	if got := expandAssuranceScript(d).Type; got != "" {
		t.Fatalf("expected empty type, got %q", got)
	}
}

// An update with type omitted from the config sends the type stored in state, so a type
// set in the console is not cleared.
func TestExpandAssuranceScript_OmittedTypeKeepsStateValue(t *testing.T) {
	r := resourceAssuranceScript()
	d := r.Data(&terraform.InstanceState{
		ID: "42",
		Attributes: map[string]string{
			"name":    "CustomScan-cis-1.12-node",
			"engine":  "yaml",
			"kind":    "kubernetes",
			"path":    "CustomScan-cis-1.12-node.yaml",
			"snippet": "controls:\n",
			"type":    "Host",
		},
	})

	if got := expandAssuranceScript(d).Type; got != "Host" {
		t.Fatalf("expected type from state %q, got %q", "Host", got)
	}
}

func TestAssuranceScriptSchema_TypeOptionalComputed(t *testing.T) {
	s := resourceAssuranceScript().Schema["type"]
	if s == nil || !s.Optional || !s.Computed || s.ForceNew {
		t.Fatalf("type must be Optional, Computed and not ForceNew, got %+v", s)
	}
	if ds := dataSourceAssuranceScript().Schema["type"]; ds == nil || !ds.Computed {
		t.Fatalf("data source type must be Computed, got %+v", ds)
	}
}
