package aquasec

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aquasecurity/terraform-provider-aquasec/client"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

func ebpfGroupConfig(attrs map[string]interface{}) *terraform.ResourceConfig {
	raw := map[string]interface{}{
		"group_id":     "g",
		"type":         "agent",
		"orchestrator": []interface{}{map[string]interface{}{}},
	}
	for k, v := range attrs {
		raw[k] = v
	}
	return terraform.NewResourceConfigRaw(raw)
}

func TestEnforcerGroupNetworkEbpf_Validation(t *testing.T) {
	const unsupported, mixed = "supported only on Linux groups", "cannot be combined with"

	tests := []struct {
		name    string
		attrs   map[string]interface{}
		wantErr string
	}{
		{"both scopes", map[string]interface{}{"container_network_ebpf_protection": true, "host_network_ebpf_protection": true}, ""},
		{"legacy only", map[string]interface{}{"network_protection": true, "host_network_protection": true}, ""},
		{"legacy explicitly off", map[string]interface{}{"container_network_ebpf_protection": true, "network_protection": false, "host_network_protection": false}, ""},
		{"ebpf explicitly off", map[string]interface{}{"container_network_ebpf_protection": false, "network_protection": true}, ""},
		{"same scope on both", map[string]interface{}{"container_network_ebpf_protection": true, "network_protection": true}, mixed},
		{"container ebpf with host legacy", map[string]interface{}{"container_network_ebpf_protection": true, "host_network_protection": true}, mixed},
		{"host ebpf with container legacy", map[string]interface{}{"host_network_ebpf_protection": true, "network_protection": true}, mixed},
		{"windows", map[string]interface{}{"container_network_ebpf_protection": true, "host_os": "Windows"}, unsupported},
		{"vm enforcer", map[string]interface{}{"host_network_ebpf_protection": true, "type": "host_enforcer"}, unsupported},
		{"kube enforcer", map[string]interface{}{"container_network_ebpf_protection": true, "type": "kube_enforcer"}, unsupported},
		{"vm enforcer on legacy", map[string]interface{}{"host_network_protection": true, "type": "host_enforcer"}, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := resourceEnforcerGroup().Diff(context.Background(), nil, ebpfGroupConfig(tt.attrs), nil)
			if tt.wantErr == "" && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("expected an error containing %q, got %v", tt.wantErr, err)
			}
		})
	}
}

func TestEnforcerGroupNetworkEbpf_Lifecycle(t *testing.T) {
	stored := client.EnforcerGroup{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			stored = client.EnforcerGroup{}
			if err := json.NewDecoder(r.Body).Decode(&stored); err != nil {
				t.Error(err)
			}
		}
		json.NewEncoder(w).Encode(stored)
	}))
	defer srv.Close()

	ac, err := client.NewClient(srv.URL, "u", "p", "", "", false, false, nil)
	if err != nil {
		t.Fatal(err)
	}

	steps := []struct {
		name                                string
		attrs                               map[string]interface{}
		container, host, legacy, wantNotice bool
	}{
		{"create without unified mode", map[string]interface{}{"container_network_ebpf_protection": true, "host_network_ebpf_protection": true}, true, true, false, true},
		{"turn unified mode on", map[string]interface{}{"unified_mode": true, "container_network_ebpf_protection": true, "host_network_ebpf_protection": true}, true, true, false, false},
		{"turn one scope off", map[string]interface{}{"unified_mode": true, "container_network_ebpf_protection": true}, true, false, false, false},
		{"turn the other scope on", map[string]interface{}{"unified_mode": true, "container_network_ebpf_protection": true, "host_network_ebpf_protection": true}, true, true, false, false},
		{"turn only the container scope off", map[string]interface{}{"unified_mode": true, "host_network_ebpf_protection": true}, false, true, false, false},
		{"turn unified mode off", map[string]interface{}{"container_network_ebpf_protection": true}, true, false, false, true},
		{"back to legacy", map[string]interface{}{"unified_mode": true, "network_protection": true}, false, false, true, false},
		{"unrelated change keeps legacy", map[string]interface{}{"unified_mode": true, "network_protection": true, "description": "d"}, false, false, true, false},
	}

	ctx, r := context.Background(), resourceEnforcerGroup()
	var state *terraform.InstanceState
	for _, step := range steps {
		diff, err := r.Diff(ctx, state, ebpfGroupConfig(step.attrs), ac)
		if err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}

		var diags diag.Diagnostics
		if state, diags = r.Apply(ctx, state, diff, ac); diags.HasError() {
			t.Fatalf("%s: %v", step.name, diags)
		}
		if (len(diags) > 0) != step.wantNotice {
			t.Errorf("%s: unexpected warnings: %v", step.name, diags)
		}
		if stored.ContainerNetworkEbpfProtection != step.container || stored.HostNetworkEbpfProtection != step.host || stored.NetworkProtection != step.legacy {
			t.Errorf("%s: server got container=%v host=%v legacy=%v", step.name,
				stored.ContainerNetworkEbpfProtection, stored.HostNetworkEbpfProtection, stored.NetworkProtection)
		}
	}

	// A legacy group has nothing to change after an upgrade from a provider without these attributes.
	delete(state.Attributes, "container_network_ebpf_protection")
	delete(state.Attributes, "host_network_ebpf_protection")
	diff, err := r.Diff(ctx, state, ebpfGroupConfig(steps[len(steps)-1].attrs), ac)
	if err != nil {
		t.Fatal(err)
	}
	for attr, change := range diff.Attributes {
		if strings.Contains(attr, "network") {
			t.Errorf("unexpected change after an upgrade: %s %v", attr, change)
		}
	}

	// A change made in the console has to show up as drift.
	stored.ContainerNetworkEbpfProtection, stored.HostNetworkEbpfProtection = true, true
	state, diags := r.RefreshWithoutUpgrade(ctx, state, ac)
	if diags.HasError() {
		t.Fatal(diags)
	}
	for _, attr := range []string{"container_network_ebpf_protection", "host_network_ebpf_protection"} {
		if state.Attributes[attr] != "true" {
			t.Errorf("%s was not read back from the server", attr)
		}
	}
}
