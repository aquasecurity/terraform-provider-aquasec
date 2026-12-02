package aquasec

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/aquasecurity/terraform-provider-aquasec/client"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/acctest"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/resource"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

func TestAquasecCspmPlugin(t *testing.T) {
	t.Parallel()
	title := acctest.RandomWithPrefix("terraform-test")
	description := "Created using Terraform"
	updatedDescription := "Updated using Terraform"

	resource.Test(t, resource.TestCase{
		PreCheck:     func() { testAccPreCheck(t) },
		Providers:    testAccProviders,
		CheckDestroy: testAccCheckCspmPluginDestroy,
		Steps: []resource.TestStep{
			{
				Config: testAccCheckCspmPlugin(title, description),
				Check: resource.ComposeTestCheckFunc(
					testAccCheckCspmPluginExists("aquasec_cspm_plugin.tftest"),
					resource.TestCheckResourceAttr("aquasec_cspm_plugin.tftest", "title", title),
					resource.TestCheckResourceAttr("aquasec_cspm_plugin.tftest", "description", description+"\n"),
					resource.TestCheckResourceAttr("aquasec_cspm_plugin.tftest", "cloud", "aws"),
					resource.TestCheckResourceAttr("aquasec_cspm_plugin.tftest", "asl.0.target_resource", "ELBv2:describeListeners"),
					resource.TestCheckResourceAttr("aquasec_cspm_plugin.tftest", "asl.0.apis.#", "3"),
				),
			},
			{
				Config: testAccCheckCspmPlugin(title, updatedDescription),
				Check: resource.ComposeTestCheckFunc(
					testAccCheckCspmPluginExists("aquasec_cspm_plugin.tftest"),
					resource.TestCheckResourceAttr("aquasec_cspm_plugin.tftest", "description", updatedDescription+"\n"),
				),
			},
			{
				ResourceName:      "aquasec_cspm_plugin.tftest",
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

func testAccCheckCspmPlugin(title string, description string) string {
	return fmt.Sprintf(`
	resource "aquasec_cspm_plugin" "tftest" {
		cloud       = "aws"
		# Category IDs are assigned per environment as plugins are deployed, so there is no
		# stable ID for ELBv2; 1 exists in every environment.
		category_id = 1
		title       = "%s"
		description = <<-EOT
			%s
		EOT

		more_info = "more info"

		recommended_action = <<-EOT
			here are things you need to do
		EOT

		custom_id = "TEST002"
		severity  = "high"

		asl {
			target_resource = "ELBv2:describeListeners"
			apis            = ["ELBv2:describeLoadBalancers", "ELBv2:describeListeners", "ELBv2:describeRules"]

			scope = jsonencode({
				type     = "condition"
				api      = "ELBv2:describeListeners"
				property = "Listeners[].Protocol"
				op       = "EQ"
				value    = "HTTP"
			})

			conditions = jsonencode({
				type       = "group"
				operator   = "OR"
				conditions = [
					{
						type     = "condition"
						api      = "ELBv2:describeListeners"
						property = "Listeners[].DefaultActions[].RedirectConfig.Protocol"
						op       = "EQ"
						value    = "HTTPS"
					},
					{
						type     = "condition"
						api      = "ELBv2:describeRules"
						property = "Rules[].Actions[].RedirectConfig.Protocol"
						op       = "EQ"
						value    = "HTTPS"
					},
				]
			})
		}
	}
	`, title, description)
}

func testAccCheckCspmPluginExists(n string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources[n]
		if !ok {
			return fmt.Errorf("%s not found in state", n)
		}
		if rs.Primary.ID == "" {
			return fmt.Errorf("ID for %s not set in state", n)
		}

		id, err := strconv.Atoi(rs.Primary.ID)
		if err != nil {
			return err
		}
		plugin, err := testAccProvider.Meta().(*client.Client).GetPlugin(id)
		if err != nil {
			return err
		}
		if plugin == nil {
			return fmt.Errorf("CSPM plugin %d not found", id)
		}
		return nil
	}
}

func testAccCheckCspmPluginDestroy(s *terraform.State) error {
	c := testAccProvider.Meta().(*client.Client)
	for _, rs := range s.RootModule().Resources {
		if rs.Type != "aquasec_cspm_plugin" {
			continue
		}
		id, err := strconv.Atoi(rs.Primary.ID)
		if err != nil {
			return err
		}
		plugin, err := c.GetPlugin(id)
		if err != nil {
			return err
		}
		if plugin != nil {
			return fmt.Errorf("CSPM plugin %d still exists", id)
		}
	}
	return nil
}

// ----------------------------------------------------------------------------
// Unit tests (no Aqua environment needed)
// ----------------------------------------------------------------------------

func TestCspmPluginSchema(t *testing.T) {
	r := resourceCspmPlugin()
	if err := r.InternalValidate(nil, true); err != nil {
		t.Fatalf("schema is invalid: %v", err)
	}
	if r.Importer == nil {
		t.Fatal("aquasec_cspm_plugin must support import")
	}
	if !r.Schema["more_info"].Required {
		t.Error("more_info must be required: the API rejects a plugin without it")
	}
}

func TestValidateCspmText(t *testing.T) {
	validate := validateCspmText(1, 8192)
	accepted := []string{
		"Ensure S3 buckets are encrypted.",
		"S3: public buckets",
		"Tabs\tand\nnewlines\r\n are fine",
		"Uses <tags> and {braces}",
		"Non-ASCII — dash",
		strings.Repeat("é", 8192), // limit counts characters, not bytes
	}
	for _, v := range accepted {
		if _, errs := validate(v, "description"); len(errs) != 0 {
			t.Errorf("%q: unexpected errors %v", v, errs)
		}
	}
	rejected := []string{"", "bell\a", strings.Repeat("a", 8193)}
	for _, v := range rejected {
		if _, errs := validate(v, "description"); len(errs) == 0 {
			t.Errorf("%q: expected an error", v)
		}
	}

	// The API counts UTF-16 units, so an emoji takes two of the 255.
	title := validateCspmText(1, 255)
	if _, errs := title(strings.Repeat("😀", 127), "title"); len(errs) != 0 {
		t.Errorf("127 emoji (254 units) must pass: %v", errs)
	}
	if _, errs := title(strings.Repeat("😀", 128), "title"); len(errs) == 0 {
		t.Error("128 emoji (256 units) must fail like the API does")
	}
}

func TestCspmPluginEmptyLinkAndCustomID(t *testing.T) {
	s := resourceCspmPlugin().Schema
	for _, key := range []string{"link", "custom_id"} {
		if _, errs := s[key].ValidateFunc("", key); len(errs) != 0 {
			t.Errorf(`%s = "" must mean not set, got %v`, key, errs)
		}
	}
}

func TestValidateASLDocument(t *testing.T) {
	cases := []struct {
		name      string
		doc       string
		flat      bool // validated as conditions (true) or scope (false)
		wantError string
	}{
		{name: "acceptance test conditions", flat: true, doc: testASLGroup},
		{name: "flat array of conditions", flat: true, doc: `[{"type":"condition","api":"S3:listBuckets","property":"Name","op":"EXISTS"}]`},
		{name: "short api with service", flat: true, doc: `{"type":"condition","service":"S3","api":"listBuckets","property":"Name","op":"EXISTS"}`},
		{name: "IN with one string", flat: true, doc: `{"type":"condition","api":"S3:listBuckets","property":"Name","op":"IN","value":"a"}`},
		{name: "EXISTS with a value", flat: true, doc: `{"type":"condition","api":"S3:listBuckets","property":"Name","op":"EXISTS","value":""}`},
		{name: "numberOfHosts", flat: true, doc: `{"type":"function","api":"EC2:describeSecurityGroups","fn":"numberOfHosts","op":"GT","value":"256"}`},
		{name: "dateDifference", flat: true, doc: `{"type":"function","fn":"dateDifference","field":"Expiration","secondField":"NOW","unit":"DAYS","op":"LT","value":"-7"}`},
		{name: "isPublic", flat: true, doc: `{"type":"function","api":"S3:listBuckets","fn":"isPublic"}`},
		{name: "getResources with where", flat: true, doc: `{"type":"function","fn":"getResources","api":"EC2:describeSubnets","fieldValue":"SubnetId","fieldName":"SubnetId","transform":"EQ","where":{"type":"condition","api":"EC2:describeSubnets","property":"CidrBlock","op":"EQ","value":"10.0.0.0/16"}}`},
		{name: "element", flat: true, doc: `{"type":"element","api":"S3:listBuckets","property":"Rules[]","quantifier":"ANY","where":{"type":"condition","property":"Enabled","op":"ISTRUE"}}`},
		{name: "tag", flat: true, doc: `{"type":"tag","api":"S3:getBucketTagging","operator":"AND","key":{"op":"EQ","value":"env"},"values":[{"op":"IN","value":["prod","stage"]}]}`},
		{name: "negated group", flat: true, doc: `{"type":"group","operator":"AND","negate":true,"conditions":[{"type":"condition","property":"Name","op":"EXISTS"}]}`},

		{name: "flat array holding a group", flat: true, wantError: `may hold only "condition" nodes`, doc: `[` + testASLGroup + `]`},
		{name: "scope as an array", flat: false, wantError: "must be a single ASL node", doc: `[{"type":"condition","property":"Name","op":"EXISTS"}]`},
		{name: "numeric value as a number", flat: true, wantError: "needs a number written as a string", doc: `{"type":"function","api":"EC2:describeSecurityGroups","fn":"numberOfHosts","op":"GT","value":256}`},
		{name: "MATCHES on numberOfHosts", flat: true, wantError: "$.op: must be one of", doc: `{"type":"function","api":"EC2:describeSecurityGroups","fn":"numberOfHosts","op":"MATCHES","value":"256"}`},
		{name: "isPublic on an unsupported api", flat: true, wantError: "isPublic() supports only", doc: `{"type":"function","api":"EC2:describeVolumes","fn":"isPublic"}`},
		{name: "dateDifference missing unit", flat: true, wantError: `missing "unit"`, doc: `{"type":"function","fn":"dateDifference","field":"A","secondField":"NOW","op":"LT","value":"7"}`},
		{name: "operator on a condition", flat: true, wantError: `unexpected key "operator"`, doc: `{"type":"condition","property":"Name","op":"EQ","operator":"AND","value":"a"}`},
		{name: "unknown operator", flat: true, wantError: "$.op: must be one of", doc: `{"type":"condition","property":"Name","op":"EQUALS","value":"a"}`},
		{name: "number value on a condition", flat: true, wantError: "must be a string or an array of strings", doc: `{"type":"condition","property":"Size","op":"GT","value":7}`},
		{name: "missing type", flat: true, wantError: `missing "type"`, doc: `{"property":"Name","op":"EXISTS"}`},
		{name: "empty group", flat: true, wantError: "must be an array of 1-25 nodes", doc: `{"type":"group","operator":"AND","conditions":[]}`},
		{name: "tag key without op", flat: true, wantError: `$.key: missing "op"`, doc: `{"type":"tag","key":{"value":"env"},"values":[{"op":"EXISTS"}]}`},
		{name: "invalid JSON", flat: true, wantError: "not valid JSON", doc: `{"type":`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			errs := validateASLDocument(tc.doc, tc.flat)
			if tc.wantError == "" {
				if len(errs) != 0 {
					t.Fatalf("unexpected errors: %v", errs)
				}
				return
			}
			if !strings.Contains(strings.Join(errs, "\n"), tc.wantError) {
				t.Fatalf("expected an error containing %q, got %v", tc.wantError, errs)
			}
		})
	}
}

func TestCheckDeclaredAPIs(t *testing.T) {
	apis := []string{"S3:listBuckets", "EC2:describeSubnets"}
	cases := []struct {
		name    string
		doc     string
		missing string
	}{
		{name: "different case", doc: `{"type":"condition","api":"s3:listbuckets","property":"Name","op":"EXISTS"}`},
		{name: "short name", doc: `{"type":"condition","api":"listBuckets","property":"Name","op":"EXISTS"}`},
		{name: "short name with service", doc: `{"type":"condition","service":"S3","api":"listBuckets","property":"Name","op":"EXISTS"}`},
		{name: "short name, wrong service", doc: `{"type":"condition","service":"EC2","api":"listBuckets","property":"Name","op":"EXISTS"}`, missing: "listBuckets"},
		{name: "nested in an element where", doc: `{"type":"element","api":"S3:listBuckets","property":"X[]","quantifier":"ANY","where":{"type":"condition","api":"EC2:describeVolumes","property":"Y","op":"EXISTS"}}`, missing: "EC2:describeVolumes"},
		{name: "lookup api", doc: `{"type":"function","fn":"getResources","api":"IAM:listRoles"}`, missing: "IAM:listRoles"},
		{name: "flat array", doc: `[{"type":"condition","api":"EC2:describeSubnets","property":"A","op":"EXISTS"},{"type":"condition","api":"RDS:describeDBInstances","property":"B","op":"EXISTS"}]`, missing: "RDS:describeDBInstances"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := checkDeclaredAPIs("conditions", json.RawMessage(tc.doc), apis)
			if tc.missing == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.missing) {
				t.Fatalf("expected %q to be reported, got %v", tc.missing, err)
			}
		})
	}
}

func TestDeclaredASLAPIs(t *testing.T) {
	// isPublic on S3:listBuckets: the API stores two more apis than were declared.
	stored := []string{"S3:listBuckets", "S3:getBucketPolicyStatus", "S3:getBucketAcl"}

	if got := declaredASLAPIs(stored, []string{"S3:listBuckets"}); !reflect.DeepEqual(got, []string{"S3:listBuckets"}) {
		t.Errorf("added apis must not show as a change, got %v", got)
	}
	if got := declaredASLAPIs(stored, []string{"S3:getBucketAcl", "s3:listbuckets"}); !reflect.DeepEqual(got, []string{"S3:getBucketAcl", "s3:listbuckets"}) {
		t.Errorf("declared order and spelling must be kept, got %v", got)
	}
	if got := declaredASLAPIs([]string{"S3:listBuckets"}, []string{"S3:listBuckets", "EC2:describeVolumes"}); !reflect.DeepEqual(got, []string{"S3:listBuckets"}) {
		t.Errorf("an api removed outside Terraform must show as a change, got %v", got)
	}
	if got := declaredASLAPIs(stored, nil); !reflect.DeepEqual(got, stored) {
		t.Errorf("import must take the stored list, got %v", got)
	}
}

func TestFlattenASL(t *testing.T) {
	version := 2
	flat := flattenASL(&client.ASL{
		Version:        &version,
		APIs:           []string{"S3:listBuckets", "S3:getBucketAcl"},
		TargetResource: "S3:listBuckets",
		Conditions:     json.RawMessage(`{"type":"function","api":"S3:listBuckets","fn":"isPublic"}`),
		Scope:          json.RawMessage("null"),
	}, []string{"S3:listBuckets"})[0].(map[string]interface{})

	if _, ok := flat["scope"]; ok {
		t.Errorf("a null scope must read as no scope, got %q", flat["scope"])
	}
	if !reflect.DeepEqual(flat["apis"], []string{"S3:listBuckets"}) {
		t.Errorf("unexpected apis %v", flat["apis"])
	}
	if !reflect.DeepEqual(flat["effective_apis"], []string{"S3:listBuckets", "S3:getBucketAcl"}) {
		t.Errorf("unexpected effective_apis %v", flat["effective_apis"])
	}
}

func TestSuppressEquivalentSeverity(t *testing.T) {
	for _, pair := range [][2]string{{"high", "High"}, {"low", "warn"}, {"critical", "CRITICAL"}} {
		if !suppressEquivalentSeverity("severity", pair[0], pair[1], nil) {
			t.Errorf("%q and %q should be equivalent", pair[0], pair[1])
		}
	}
	if suppressEquivalentSeverity("severity", "high", "low", nil) {
		t.Error("high and low must differ")
	}
}

func TestCspmPluginDiff(t *testing.T) {
	state := &terraform.InstanceState{ID: "7", Attributes: map[string]string{
		"id": "7", "cloud": "aws", "title": "t", "description": "d", "more_info": "m",
		"recommended_action": "r", "severity": "high", "category_id": "1", "custom_id": "X",
		"asl.#": "1", "asl.0.version": "2", "asl.0.target_resource": "S3:listBuckets",
		"asl.0.apis.#": "1", "asl.0.apis.0": "S3:listBuckets",
		"asl.0.effective_apis.#": "1", "asl.0.effective_apis.0": "S3:listBuckets",
		"asl.0.conditions": `{"api":"S3:listBuckets","op":"EXISTS","property":"Name","type":"condition"}`,
	}}
	conditions := `{"type": "condition", "api": "S3:listBuckets", "property": "Name", "op": "EXISTS"}`
	configWith := func(customID, severity, targetResource, conditions string) *terraform.ResourceConfig {
		raw := map[string]interface{}{
			"cloud": "aws", "title": "t", "description": "d", "more_info": "m",
			"recommended_action": "r", "severity": severity, "category_id": 1,
			"asl": []interface{}{map[string]interface{}{
				"target_resource": targetResource,
				"apis":            []interface{}{"S3:listBuckets"},
				"conditions":      conditions,
			}},
		}
		if customID != "" {
			raw["custom_id"] = customID
		}
		return terraform.NewResourceConfigRaw(raw)
	}
	config := func(customID, severity string) *terraform.ResourceConfig {
		return configWith(customID, severity, "S3:listBuckets", conditions)
	}
	r := resourceCspmPlugin()

	diff, err := r.Diff(context.Background(), state, config("X", "High"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if diff != nil && !diff.Empty() {
		t.Errorf("severity case and JSON formatting must not show as a change: %v", diff.Attributes)
	}

	diff, err = r.Diff(context.Background(), state, config("Y", "high"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if diff == nil || diff.RequiresNew() {
		t.Errorf("changing custom_id must update in place: %v", diff)
	}

	diff, err = r.Diff(context.Background(), state, config("", "high"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if diff == nil || !diff.RequiresNew() {
		t.Errorf("removing custom_id must replace the plugin: %v", diff)
	}

	diff, err = r.Diff(context.Background(), state, config(unknownValue, "high"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if diff != nil && diff.RequiresNew() {
		t.Errorf("a custom_id unknown until apply must not replace the plugin: %v", diff.Attributes)
	}

	// The api checks run at plan time, and wait when a value is unknown until apply.
	_, err = r.Diff(context.Background(), state, configWith("X", "high", "S3:getBucketAcl", conditions), nil)
	if err == nil || !strings.Contains(err.Error(), "must be one of asl.apis") {
		t.Errorf("expected target_resource outside apis to fail the plan, got %v", err)
	}
	_, err = r.Diff(context.Background(), state, configWith("X", "high", "S3:listBuckets",
		`{"type":"condition","api":"EC2:describeVolumes","property":"Name","op":"EXISTS"}`), nil)
	if err == nil || !strings.Contains(err.Error(), "EC2:describeVolumes") {
		t.Errorf("expected an undeclared api to fail the plan, got %v", err)
	}
	if _, err = r.Diff(context.Background(), state, configWith("X", "high", "S3:listBuckets", unknownValue), nil); err != nil {
		t.Errorf("conditions unknown until apply must not fail the plan: %v", err)
	}
}

// unknownValue is how the SDK marks a config value that is unknown until apply
// (hcl2shim.UnknownVariableValue, which is internal to the SDK).
const unknownValue = "74D93920-ED26-11E3-AC10-0800200C9A66"

const testASLGroup = `{"type":"group","operator":"OR","conditions":[
	{"type":"condition","api":"ELBv2:describeListeners","property":"Listeners[].DefaultActions[].RedirectConfig.Protocol","op":"EQ","value":"HTTPS"},
	{"type":"condition","api":"ELBv2:describeRules","property":"Rules[].Actions[].RedirectConfig.Protocol","op":"EQ","value":"HTTPS"}]}`
