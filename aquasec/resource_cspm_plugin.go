package aquasec

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/aquasecurity/terraform-provider-aquasec/client"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/customdiff"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

// The field rules below follow the /v2/customplugin request schema, so a plan is
// rejected for the same reasons the API would reject the apply.
var (
	// Text fields accept anything but control characters other than tab, newline and
	// carriage return.
	controlCharPattern = regexp.MustCompile(`[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]`)
	// An empty link or custom_id means "not set": the API stores an empty link as no link,
	// and the client leaves an empty custom_id out of the request.
	linkPattern     = regexp.MustCompile(`^[ A-Za-z0-9._~()'!*:@,;+?#$%&=\[\]"/-]{0,255}$`)
	customIDPattern = regexp.MustCompile(`^[ A-Za-z0-9._~()'!*:@,;+?#$%&=\[\]"/-]{0,255}$`)
	apiNamePattern  = regexp.MustCompile(`^[a-z0-9A-Z_:]{5,100}$`)
)

// cspmSeverities are the values the API can store. It returns "warn" as "low".
var cspmSeverities = []string{"info", "low", "medium", "high", "critical", "warn"}

var (
	aslOperators = stringSet("EQ", "NE", "GT", "LT", "GTE", "LTE", "IN", "NOT_IN", "MATCHES", "NOTMATCHES",
		"LIKE", "STARTS_WITH", "ENDS_WITH", "CONTAINS", "NOTCONTAINS", "EXISTS", "NOT_EXISTS",
		"ISTRUE", "ISFALSE", "ISEMPTY", "NOTEMPTY")
	aslTransforms = stringSet("NONE", "STRING", "INTEGER", "DATE", "MINUTES_FROM", "HOURS_FROM", "DAYSFROM",
		"MONTHS_FROM", "COUNT", "EACH", "TO_LOWERCASE", "IPRANGE")
	aslQuantifiers     = stringSet("ANY", "ALL", "NONE")
	aslGroupOperators  = stringSet("AND", "OR")
	aslNumericOps      = stringSet("EQ", "NE", "GT", "GTE", "LT", "LTE")
	aslLookupMatches   = stringSet("EQ", "NE", "IN", "NOT_IN", "STARTS_WITH", "ENDS_WITH")
	aslDateUnits       = stringSet("SECONDS", "MINUTES", "HOURS", "DAYS", "MONTHS")
	aslAPIBearingTypes = stringSet("condition", "function", "element", "tag")
)

// aslFunction describes one ASL function node: the keys it takes besides "type" and
// "fn", the ones it requires, and, where the API restricts them, its supported apis and
// the form of its numeric "value".
type aslFunction struct {
	keys     []string
	required []string
	apis     []string
	value    *regexp.Regexp
}

var securityGroupAPIs = []string{"EC2:describeSecurityGroups"}

var aslFunctions = map[string]aslFunction{
	"isPublic": {keys: []string{"api"}, required: []string{"api"}, apis: []string{
		"EC2:describeSecurityGroups", "EC2:describeInstances", "RDS:describeDBInstances", "Lambda:listFunctions",
		"S3:listBuckets", "EKS:describeCluster", "virtualMachines:listAll", "servers:listSql",
		"servers:listPostgresFlexibleServer", "servers:listMysqlFlexibleServer", "webApps:list", "storageAccounts:list",
	}},
	"getResources":             {keys: []string{"api", "fieldValue", "fieldName", "transform", "where"}, required: []string{"api"}},
	"getResource":              {keys: []string{"api", "fieldValue", "fieldName", "transform", "where"}, required: []string{"api"}},
	"isKeyCustomerManaged":     {keys: []string{"api", "field"}, required: []string{"field"}},
	"dateDifference":           {keys: []string{"api", "field", "secondField", "unit", "op", "value"}, required: []string{"field", "secondField", "unit", "op", "value"}, value: regexp.MustCompile(`^-?[0-9]+$`)},
	"isScopePublic":            {keys: []string{"api", "field"}, required: []string{"api"}, apis: []string{"EC2:describeSecurityGroups", "networkSecurityGroups:listAll"}},
	"isPublicCIDR":             {keys: []string{"api"}, required: []string{"api"}, apis: securityGroupAPIs},
	"isPrivateCIDR":            {keys: []string{"api"}, required: []string{"api"}, apis: securityGroupAPIs},
	"isCIDR":                   {keys: []string{"api"}, required: []string{"api"}, apis: securityGroupAPIs},
	"isSecurityGroupReference": {keys: []string{"api", "field"}, required: []string{"api"}, apis: securityGroupAPIs},
	"isSecurityGroupInUse":     {keys: []string{"api"}, required: []string{"api"}, apis: securityGroupAPIs},
	"numberOfHosts":            {keys: []string{"api", "op", "value"}, required: []string{"api", "op", "value"}, apis: securityGroupAPIs, value: regexp.MustCompile(`^[0-9]+$`)},
	"uniqueExecutionRole":      {keys: []string{"api", "field"}, required: []string{"api"}, apis: []string{"Lambda:listFunctions"}},
}

func resourceCspmPlugin() *schema.Resource {
	return &schema.Resource{
		Description: "Manages an Aqua CSPM custom plugin: a custom compliance check written in ASL v2. " +
			"Available only in Aqua SaaS environments, for accounts with custom plugin v2 enabled.",
		CreateContext: resourceCspmPluginCreate,
		ReadContext:   resourceCspmPluginRead,
		UpdateContext: resourceCspmPluginUpdate,
		DeleteContext: resourceCspmPluginDelete,
		Importer: &schema.ResourceImporter{
			StateContext: schema.ImportStatePassthroughContext,
		},
		CustomizeDiff: customdiff.All(
			// The API cannot clear a custom ID, so removing one replaces the plugin. A value
			// that is unknown until apply (a module output, say) is not a removal.
			customdiff.ForceNewIf("custom_id", func(_ context.Context, d *schema.ResourceDiff, _ interface{}) bool {
				if !d.NewValueKnown("custom_id") {
					return false
				}
				old, new := d.GetChange("custom_id")
				return old.(string) != "" && new.(string) == ""
			}),
			validateCspmPluginASLAPIs,
		),

		Schema: map[string]*schema.Schema{
			"cloud": {
				Type:         schema.TypeString,
				Required:     true,
				ForceNew:     true,
				Description:  "Cloud provider the plugin checks: aws, azure, google or oracle. Changing it replaces the plugin.",
				ValidateFunc: validation.StringInSlice([]string{"aws", "azure", "google", "oracle"}, false),
			},
			"title": {
				Type:         schema.TypeString,
				Required:     true,
				Description:  "Plugin title, unique within the account. 1-255 characters.",
				ValidateFunc: validateCspmText(1, 255),
			},
			"description": {
				Type:         schema.TypeString,
				Required:     true,
				Description:  "What the plugin checks. 1-8192 characters.",
				ValidateFunc: validateCspmText(1, 8192),
			},
			"more_info": {
				Type:         schema.TypeString,
				Required:     true,
				Description:  "Background on the risk the plugin detects. 1-8192 characters.",
				ValidateFunc: validateCspmText(1, 8192),
			},
			"recommended_action": {
				Type:         schema.TypeString,
				Required:     true,
				Description:  "How to fix a failing resource. 1-16383 characters.",
				ValidateFunc: validateCspmText(1, 16383),
			},
			"link": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Documentation URL for the check. Removing it, or setting it to \"\", clears the link.",
				ValidateFunc: validation.StringMatch(linkPattern,
					`must be at most 255 characters of letters, digits, spaces, or one of: . _ ~ ( ) ' ! * : @ , ; + ? # $ % & = [ ] " / -`),
			},
			"severity": {
				Type:     schema.TypeString,
				Required: true,
				Description: "Severity: info, low, medium, high or critical (any case). The API stores it in lowercase " +
					"and reports warn as low; neither difference shows as a change.",
				ValidateFunc:     validation.StringInSlice(cspmSeverities, true),
				DiffSuppressFunc: suppressEquivalentSeverity,
			},
			"category_id": {
				Type:         schema.TypeInt,
				Required:     true,
				Description:  "ID of the Aqua CSPM category the plugin is listed under.",
				ValidateFunc: validation.IntAtLeast(1),
			},
			"custom_id": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Your own identifier for the plugin. \"\" means not set. The API cannot clear it, so removing it replaces the plugin.",
				ValidateFunc: validation.StringMatch(customIDPattern,
					`must be at most 255 characters of letters, digits, spaces, or one of: . _ ~ ( ) ' ! * : @ , ; + ? # $ % & = [ ] " / -`),
			},
			"asl": {
				Type:        schema.TypeList,
				Required:    true,
				MaxItems:    1,
				Description: "Aqua Security Language (ASL) v2 definition: the plugin's check logic.",
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"version": {
							Type:         schema.TypeInt,
							Optional:     true,
							Default:      2,
							Description:  "ASL version. Only 2 is supported.",
							ValidateFunc: validation.IntInSlice([]int{2}),
						},
						"apis": {
							Type:     schema.TypeList,
							Required: true,
							MinItems: 1,
							Description: "Cloud APIs the plugin reads, as service:api (e.g. S3:listBuckets). Every api a " +
								"condition, function or lookup names must be listed. After terraform import this holds the " +
								"stored list, which includes the apis the API adds for functions (see effective_apis), so the " +
								"first plan may show apis shrinking to your declared list; applying it is harmless.",
							Elem: &schema.Schema{
								Type: schema.TypeString,
								ValidateFunc: validation.StringMatch(apiNamePattern,
									"each API must be 5-100 characters of letters, digits, underscores or colons (e.g. S3:listBuckets)"),
							},
						},
						"effective_apis": {
							Type:     schema.TypeList,
							Computed: true,
							Description: "APIs the plugin collects: apis plus those the API adds for functions and " +
								"merged fields (e.g. S3:getBucketAcl for isPublic on S3:listBuckets).",
							Elem: &schema.Schema{Type: schema.TypeString},
						},
						"target_resource": {
							Type:        schema.TypeString,
							Required:    true,
							Description: "The api whose records the plugin reports on. Must be one of apis, spelled the same way.",
							ValidateFunc: validation.StringMatch(apiNamePattern,
								"must be 5-100 characters of letters, digits, underscores or colons (e.g. S3:listBuckets)"),
						},
						"conditions": {
							Type:     schema.TypeString,
							Required: true,
							Description: "The check as ASL JSON: a single node, or an array of up to 25 condition nodes. " +
								"Use jsonencode(...).",
							ValidateFunc:     validateASLConditions,
							DiffSuppressFunc: suppressEquivalentJSON,
						},
						"scope": {
							Type:             schema.TypeString,
							Optional:         true,
							Description:      "Optional pre-filter selecting the resources the check applies to, as a single ASL node in JSON. Use jsonencode(...).",
							ValidateFunc:     validateASLScope,
							DiffSuppressFunc: suppressEquivalentJSON,
						},
					},
				},
			},
		},
	}
}

func resourceCspmPluginCreate(ctx context.Context, d *schema.ResourceData, m interface{}) diag.Diagnostics {
	c := m.(*client.Client)

	asl, err := buildASLFromData(d)
	if err != nil {
		return diag.FromErr(err)
	}

	created, err := c.CreatePlugin(client.Plugin{
		Cloud:             d.Get("cloud").(string),
		Title:             d.Get("title").(string),
		Description:       d.Get("description").(string),
		Severity:          strings.ToLower(d.Get("severity").(string)),
		RecommendedAction: d.Get("recommended_action").(string),
		Link:              d.Get("link").(string),
		MoreInfo:          d.Get("more_info").(string),
		CategoryID:        d.Get("category_id").(int),
		CustomID:          d.Get("custom_id").(string),
		ASL:               asl,
	})
	if err != nil {
		return diag.FromErr(err)
	}

	d.SetId(strconv.Itoa(created.ID))
	return resourceCspmPluginRead(ctx, d, m)
}

func resourceCspmPluginRead(ctx context.Context, d *schema.ResourceData, m interface{}) diag.Diagnostics {
	c := m.(*client.Client)

	id, err := strconv.Atoi(d.Id())
	if err != nil {
		return diag.Errorf("invalid CSPM plugin ID %q: must be a number", d.Id())
	}

	plugin, err := c.GetPlugin(id)
	if err != nil {
		return diag.FromErr(err)
	}
	if plugin == nil {
		// Deleted outside Terraform: drop it from state so the next apply recreates it.
		d.SetId("")
		return nil
	}

	d.Set("cloud", plugin.Cloud)
	d.Set("title", plugin.Title)
	d.Set("description", plugin.Description)
	d.Set("severity", normalizeSeverity(plugin.EffectiveSeverity()))
	d.Set("recommended_action", plugin.RecommendedAction)
	d.Set("link", plugin.Link)
	d.Set("more_info", plugin.MoreInfo)
	d.Set("category_id", plugin.CategoryID)
	d.Set("custom_id", plugin.CustomID)

	if err := d.Set("asl", flattenASL(plugin.ASL, stateASLAPIs(d))); err != nil {
		return diag.FromErr(err)
	}
	return nil
}

func resourceCspmPluginUpdate(ctx context.Context, d *schema.ResourceData, m interface{}) diag.Diagnostics {
	c := m.(*client.Client)

	id, err := strconv.Atoi(d.Id())
	if err != nil {
		return diag.Errorf("invalid CSPM plugin ID %q: must be a number", d.Id())
	}

	asl, err := buildASLFromData(d)
	if err != nil {
		return diag.FromErr(err)
	}

	plugin := client.Plugin{
		Title:             d.Get("title").(string),
		Description:       d.Get("description").(string),
		RecommendedAction: d.Get("recommended_action").(string),
		Link:              d.Get("link").(string),
		MoreInfo:          d.Get("more_info").(string),
		CategoryID:        d.Get("category_id").(int),
		CustomID:          d.Get("custom_id").(string),
		ASL:               asl,
	}
	// Severity is recorded as an account override, so it is sent only when it changes.
	if d.HasChange("severity") {
		plugin.Severity = strings.ToLower(d.Get("severity").(string))
	}

	if err := c.UpdatePlugin(id, plugin); err != nil {
		return diag.FromErr(err)
	}
	return resourceCspmPluginRead(ctx, d, m)
}

func resourceCspmPluginDelete(ctx context.Context, d *schema.ResourceData, m interface{}) diag.Diagnostics {
	c := m.(*client.Client)

	id, err := strconv.Atoi(d.Id())
	if err != nil {
		return diag.Errorf("invalid CSPM plugin ID %q: must be a number", d.Id())
	}

	if err := c.DeletePlugin(id); err != nil {
		return diag.FromErr(err)
	}
	d.SetId("")
	return nil
}

// ----------------------------------------------------------------------------
// Building and reading the asl block
// ----------------------------------------------------------------------------

func buildASLFromData(d *schema.ResourceData) (*client.ASL, error) {
	aslList := d.Get("asl").([]interface{})
	if len(aslList) == 0 || aslList[0] == nil {
		return nil, fmt.Errorf("an asl block must be defined")
	}
	aslMap := aslList[0].(map[string]interface{})

	var version *int
	if v, ok := aslMap["version"].(int); ok && v > 0 {
		version = &v
	}

	apis := interfaceSliceToStrings(aslMap["apis"])
	targetResource := aslMap["target_resource"].(string)
	conditionsText := aslMap["conditions"].(string)
	scopeText, _ := aslMap["scope"].(string)
	scopeText = strings.TrimSpace(scopeText)

	if err := checkASLAPIs(apis, targetResource, conditionsText, scopeText); err != nil {
		return nil, err
	}

	conditions := json.RawMessage(conditionsText)
	var scope json.RawMessage
	if scopeText != "" {
		scope = json.RawMessage(scopeText)
	}

	return &client.ASL{
		Version:        version,
		APIs:           apis,
		TargetResource: targetResource,
		Conditions:     conditions,
		Scope:          scope,
	}, nil
}

// checkASLAPIs checks that target_resource is one of apis (the API matches it exactly) and
// that every api the conditions and scope name is listed in apis. This is stricter than
// the API on create, where it appends missing lookup apis itself, but matches update,
// where it validates before appending anything.
func checkASLAPIs(apis []string, targetResource, conditions, scope string) error {
	if !containsString(apis, targetResource) {
		return fmt.Errorf("asl.target_resource %q must be one of asl.apis, spelled the same way", targetResource)
	}
	if err := checkDeclaredAPIs("conditions", json.RawMessage(conditions), apis); err != nil {
		return err
	}
	if scope != "" {
		return checkDeclaredAPIs("scope", json.RawMessage(scope), apis)
	}
	return nil
}

// validateCspmPluginASLAPIs runs checkASLAPIs at plan time. It skips when any of the
// values is unknown until apply; buildASLFromData runs the same checks then.
func validateCspmPluginASLAPIs(_ context.Context, d *schema.ResourceDiff, _ interface{}) error {
	for _, key := range []string{"asl.0.apis", "asl.0.target_resource", "asl.0.conditions", "asl.0.scope"} {
		if !d.NewValueKnown(key) {
			return nil
		}
	}
	aslList, _ := d.Get("asl").([]interface{})
	if len(aslList) == 0 || aslList[0] == nil {
		return nil
	}
	aslMap := aslList[0].(map[string]interface{})

	apis := interfaceSliceToStrings(aslMap["apis"])
	for _, api := range apis {
		// An element unknown until apply reads as "". A real api is never empty.
		if api == "" {
			return nil
		}
	}
	targetResource, _ := aslMap["target_resource"].(string)
	conditions, _ := aslMap["conditions"].(string)
	scope, _ := aslMap["scope"].(string)
	if targetResource == "" || conditions == "" {
		return nil
	}
	return checkASLAPIs(apis, targetResource, conditions, scope)
}

// stateASLAPIs returns asl.apis as currently held in state (or config, during create).
func stateASLAPIs(d *schema.ResourceData) []string {
	aslList, ok := d.Get("asl").([]interface{})
	if !ok || len(aslList) == 0 || aslList[0] == nil {
		return nil
	}
	return interfaceSliceToStrings(aslList[0].(map[string]interface{})["apis"])
}

func flattenASL(asl *client.ASL, declared []string) []interface{} {
	if asl == nil {
		return nil
	}

	m := map[string]interface{}{
		"apis":            declaredASLAPIs(asl.APIs, declared),
		"effective_apis":  asl.APIs,
		"target_resource": asl.TargetResource,
	}
	if asl.Version != nil {
		m["version"] = *asl.Version
	}
	if raw := jsonOrEmpty(asl.Conditions); raw != "" {
		m["conditions"] = raw
	}
	if raw := jsonOrEmpty(asl.Scope); raw != "" {
		m["scope"] = raw
	}
	return []interface{}{m}
}

// declaredASLAPIs returns the api list as the user declared it. When saving, the API
// appends the apis that functions and merged fields need (isPublic on S3:listBuckets adds
// S3:getBucketPolicyStatus and S3:getBucketAcl), so echoing the stored list would show
// those as a change on every plan. Declared apis are kept, in their order and spelling,
// while the API still has them; the full stored list is in effective_apis. With nothing
// declared yet (import), the stored list is used as is.
func declaredASLAPIs(stored, declared []string) []string {
	if len(declared) == 0 {
		return stored
	}
	present := make(map[string]bool, len(stored))
	for _, api := range stored {
		present[strings.ToLower(api)] = true
	}
	out := make([]string, 0, len(declared))
	for _, api := range declared {
		if present[strings.ToLower(api)] {
			out = append(out, api)
		}
	}
	return out
}

// jsonOrEmpty returns raw as a string, or "" when it is absent or JSON null.
func jsonOrEmpty(raw json.RawMessage) string {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return ""
	}
	return s
}

// checkDeclaredAPIs reports the apis that nodes in an ASL tree name but asl.apis does not
// list, at any depth (groups, element and lookup "where" clauses). It matches the API's
// own rule: names compare case-insensitively, and a name without a service
// ("listBuckets", optionally with "service": "S3") matches a declared "S3:listBuckets".
func checkDeclaredAPIs(field string, raw json.RawMessage, apis []string) error {
	var tree interface{}
	if err := json.Unmarshal(raw, &tree); err != nil {
		return nil // already reported by the field validator
	}

	var missing []string
	seen := map[string]bool{}
	walkASLNodes(tree, func(node map[string]interface{}) {
		nodeType, _ := node["type"].(string)
		api, _ := node["api"].(string)
		if !aslAPIBearingTypes[nodeType] || api == "" {
			return
		}
		service, _ := node["service"].(string)
		if !aslAPIDeclared(apis, api, service) && !seen[api] {
			seen[api] = true
			missing = append(missing, api)
		}
	})
	if len(missing) == 0 {
		return nil
	}
	return fmt.Errorf("asl.%s references apis that are not listed in asl.apis: %s", field, strings.Join(missing, ", "))
}

func aslAPIDeclared(apis []string, api, service string) bool {
	api = strings.ToLower(api)
	service = strings.ToLower(service)
	for _, declared := range apis {
		declared = strings.ToLower(declared)
		if declared == api {
			return true
		}
		if strings.Contains(api, ":") {
			continue
		}
		parts := strings.Split(declared, ":")
		if parts[len(parts)-1] == api && (service == "" || parts[0] == service) {
			return true
		}
	}
	return false
}

// walkASLNodes calls visit for every JSON object in v, depth first, with object keys in
// sorted order so results are deterministic.
func walkASLNodes(v interface{}, visit func(map[string]interface{})) {
	switch t := v.(type) {
	case []interface{}:
		for _, e := range t {
			walkASLNodes(e, visit)
		}
	case map[string]interface{}:
		visit(t)
		for _, k := range sortedKeys(t) {
			walkASLNodes(t[k], visit)
		}
	}
}

// ----------------------------------------------------------------------------
// Diff suppression
// ----------------------------------------------------------------------------

// normalizeSeverity returns severity as the API reports it: lowercase, with warn as low.
func normalizeSeverity(severity string) string {
	severity = strings.ToLower(severity)
	if severity == "warn" {
		return "low"
	}
	return severity
}

func suppressEquivalentSeverity(k, old, new string, d *schema.ResourceData) bool {
	return normalizeSeverity(old) == normalizeSeverity(new)
}

// suppressEquivalentJSON ignores whitespace and key-order differences between JSON values.
func suppressEquivalentJSON(k, old, new string, d *schema.ResourceData) bool {
	if old == new {
		return true
	}
	var o, n interface{}
	if err := json.Unmarshal([]byte(old), &o); err != nil {
		return false
	}
	if err := json.Unmarshal([]byte(new), &n); err != nil {
		return false
	}
	return reflect.DeepEqual(o, n)
}

// ----------------------------------------------------------------------------
// Validation
// ----------------------------------------------------------------------------

// apiLength counts a string the way the API's request validation does: in UTF-16 code
// units, so a character outside the Basic Multilingual Plane (most emoji) counts as two.
func apiLength(s string) int {
	n := 0
	for _, r := range s {
		if r >= 0x10000 {
			n += 2
		} else {
			n++
		}
	}
	return n
}

// validateCspmText checks a free-text field: min..max characters as the API counts them
// (see apiLength) and no control characters other than tab, newline and carriage return.
func validateCspmText(min, max int) schema.SchemaValidateFunc {
	return func(val interface{}, key string) (warns []string, errs []error) {
		v, ok := val.(string)
		if !ok {
			return nil, []error{fmt.Errorf("expected %s to be a string", key)}
		}
		if n := apiLength(v); n < min || n > max {
			errs = append(errs, fmt.Errorf("%s must be %d-%d characters, got %d", key, min, max, n))
		}
		if controlCharPattern.MatchString(v) {
			errs = append(errs, fmt.Errorf("%s must not contain control characters other than tab, newline and carriage return", key))
		}
		return warns, errs
	}
}

func validateASLConditions(val interface{}, key string) ([]string, []error) {
	return validateASLField(val, key, true)
}

func validateASLScope(val interface{}, key string) ([]string, []error) {
	return validateASLField(val, key, false)
}

func validateASLField(val interface{}, key string, allowFlatArray bool) (warns []string, errs []error) {
	v, ok := val.(string)
	if !ok {
		return nil, []error{fmt.Errorf("expected %s to be a string", key)}
	}
	if strings.TrimSpace(v) == "" {
		if allowFlatArray {
			errs = append(errs, fmt.Errorf("invalid ASL in %s: must not be empty", key))
		}
		return warns, errs
	}
	for _, msg := range validateASLDocument(v, allowFlatArray) {
		errs = append(errs, fmt.Errorf("invalid ASL in %s: %s", key, msg))
	}
	return warns, errs
}

// validateASLDocument checks an ASL tree against the shapes the API accepts. conditions
// may also be a flat array of up to 25 condition nodes; scope must be a single node.
func validateASLDocument(doc string, allowFlatArray bool) []string {
	var tree interface{}
	if err := json.Unmarshal([]byte(doc), &tree); err != nil {
		return []string{fmt.Sprintf("not valid JSON: %v", err)}
	}

	arr, isArray := tree.([]interface{})
	if !isArray {
		return validateASLNode("$", tree)
	}
	if !allowFlatArray {
		return []string{"must be a single ASL node, not an array"}
	}
	if len(arr) < 1 || len(arr) > 25 {
		return []string{fmt.Sprintf("a flat conditions array must have 1-25 items, has %d", len(arr))}
	}
	var errs []string
	for i, el := range arr {
		path := fmt.Sprintf("$[%d]", i)
		if node, ok := el.(map[string]interface{}); !ok || node["type"] != "condition" {
			errs = append(errs, path+`: a flat conditions array may hold only "condition" nodes; wrap other node types in a "group"`)
			continue
		}
		errs = append(errs, validateASLNode(path, el)...)
	}
	return errs
}

func validateASLNode(path string, v interface{}) []string {
	node, ok := v.(map[string]interface{})
	if !ok {
		return []string{path + ": must be a JSON object"}
	}
	nodeType, _ := node["type"].(string)
	switch nodeType {
	case "condition":
		return validateConditionNode(path, node)
	case "function":
		return validateFunctionNode(path, node)
	case "element":
		return validateElementNode(path, node)
	case "tag":
		return validateTagNode(path, node)
	case "group":
		return validateGroupNode(path, node)
	case "":
		return []string{path + `: missing "type" (must be condition, function, element, tag or group)`}
	default:
		return []string{fmt.Sprintf("%s: unknown type %q (must be condition, function, element, tag or group)", path, nodeType)}
	}
}

func validateConditionNode(path string, node map[string]interface{}) []string {
	errs := aslKeys(path, node, []string{"type", "service", "subservice", "api", "property", "transform", "op", "value"}, []string{"property", "op"})
	for _, k := range []string{"service", "subservice", "api", "property"} {
		errs = append(errs, aslString(path, node, k, 255)...)
	}
	errs = append(errs, aslEnum(path, node, "transform", aslTransforms)...)
	errs = append(errs, aslEnum(path, node, "op", aslOperators)...)
	return append(errs, aslValue(path, node)...)
}

func validateFunctionNode(path string, node map[string]interface{}) []string {
	fn, ok := node["fn"].(string)
	if !ok || fn == "" {
		return []string{path + `: function is missing "fn"`}
	}
	spec, ok := aslFunctions[fn]
	if !ok {
		return []string{fmt.Sprintf("%s: unsupported function %q (supported: %s)", path, fn, strings.Join(sortedKeys(aslFunctions), ", "))}
	}

	errs := aslKeys(path, node, append([]string{"type", "fn"}, spec.keys...), spec.required)
	if api, ok := node["api"].(string); ok {
		switch {
		case spec.apis != nil && !containsString(spec.apis, api):
			errs = append(errs, fmt.Sprintf("%s.api: %s() supports only %s, got %q", path, fn, strings.Join(spec.apis, ", "), api))
		case spec.apis == nil && !apiNamePattern.MatchString(api):
			errs = append(errs, fmt.Sprintf("%s.api: must be 5-100 characters of letters, digits, underscores or colons, got %q", path, api))
		}
	} else if _, present := node["api"]; present {
		errs = append(errs, path+".api: must be a string")
	}
	for _, k := range []string{"field", "secondField", "fieldValue", "fieldName"} {
		errs = append(errs, aslString(path, node, k, 255)...)
	}
	errs = append(errs, aslEnum(path, node, "transform", aslLookupMatches)...)
	errs = append(errs, aslEnum(path, node, "unit", aslDateUnits)...)
	errs = append(errs, aslEnum(path, node, "op", aslNumericOps)...)
	if value, present := node["value"]; present && spec.value != nil {
		if s, ok := value.(string); !ok || !spec.value.MatchString(s) {
			errs = append(errs, fmt.Sprintf(`%s.value: %s() needs a number written as a string matching %s (e.g. "7"), got %v`, path, fn, spec.value, value))
		}
	}
	if where, present := node["where"]; present {
		errs = append(errs, validateASLNode(path+".where", where)...)
	}
	return errs
}

func validateElementNode(path string, node map[string]interface{}) []string {
	errs := aslKeys(path, node, []string{"type", "api", "property", "quantifier", "where"}, []string{"property", "quantifier", "where"})
	errs = append(errs, aslString(path, node, "api", 255)...)
	errs = append(errs, aslString(path, node, "property", 255)...)
	errs = append(errs, aslEnum(path, node, "quantifier", aslQuantifiers)...)
	if where, present := node["where"]; present {
		errs = append(errs, validateASLNode(path+".where", where)...)
	}
	return errs
}

func validateTagNode(path string, node map[string]interface{}) []string {
	errs := aslKeys(path, node, []string{"type", "api", "operator", "key", "values"}, []string{"key", "values"})
	errs = append(errs, aslString(path, node, "api", 255)...)
	errs = append(errs, aslEnum(path, node, "operator", aslGroupOperators)...)
	if key, present := node["key"]; present {
		errs = append(errs, validateTagComparison(path+".key", key)...)
	}
	if raw, present := node["values"]; present {
		values, ok := raw.([]interface{})
		if !ok || len(values) == 0 {
			errs = append(errs, path+".values: must be a non-empty array")
		}
		for i, v := range values {
			errs = append(errs, validateTagComparison(fmt.Sprintf("%s.values[%d]", path, i), v)...)
		}
	}
	return errs
}

func validateTagComparison(path string, v interface{}) []string {
	node, ok := v.(map[string]interface{})
	if !ok {
		return []string{path + ": must be a JSON object"}
	}
	errs := aslKeys(path, node, []string{"op", "transform", "value"}, []string{"op"})
	errs = append(errs, aslEnum(path, node, "op", aslOperators)...)
	errs = append(errs, aslEnum(path, node, "transform", aslTransforms)...)
	return append(errs, aslValue(path, node)...)
}

func validateGroupNode(path string, node map[string]interface{}) []string {
	errs := aslKeys(path, node, []string{"type", "operator", "negate", "conditions"}, []string{"operator", "conditions"})
	errs = append(errs, aslEnum(path, node, "operator", aslGroupOperators)...)
	if negate, present := node["negate"]; present {
		if _, ok := negate.(bool); !ok {
			errs = append(errs, path+".negate: must be true or false")
		}
	}
	if raw, present := node["conditions"]; present {
		children, ok := raw.([]interface{})
		if !ok || len(children) < 1 || len(children) > 25 {
			errs = append(errs, fmt.Sprintf("%s.conditions: must be an array of 1-25 nodes", path))
		}
		for i, child := range children {
			errs = append(errs, validateASLNode(fmt.Sprintf("%s.conditions[%d]", path, i), child)...)
		}
	}
	return errs
}

// aslKeys reports keys the node type does not take, and required keys that are missing.
func aslKeys(path string, node map[string]interface{}, allowed, required []string) []string {
	var errs []string
	for _, k := range sortedKeys(node) {
		if !containsString(allowed, k) {
			errs = append(errs, fmt.Sprintf("%s: unexpected key %q (allowed: %s)", path, k, strings.Join(allowed, ", ")))
		}
	}
	for _, k := range required {
		if _, ok := node[k]; !ok {
			errs = append(errs, fmt.Sprintf("%s: missing %q", path, k))
		}
	}
	return errs
}

// aslString reports key when it is present but not a string of at most maxLen characters.
func aslString(path string, node map[string]interface{}, key string, maxLen int) []string {
	v, present := node[key]
	if !present {
		return nil
	}
	s, ok := v.(string)
	if !ok {
		return []string{fmt.Sprintf("%s.%s: must be a string", path, key)}
	}
	if apiLength(s) > maxLen {
		return []string{fmt.Sprintf("%s.%s: must be at most %d characters", path, key, maxLen)}
	}
	return nil
}

// aslEnum reports key when it is present but not one of allowed.
func aslEnum(path string, node map[string]interface{}, key string, allowed map[string]bool) []string {
	v, present := node[key]
	if !present {
		return nil
	}
	if s, ok := v.(string); !ok || !allowed[s] {
		return []string{fmt.Sprintf("%s.%s: must be one of %s, got %v", path, key, strings.Join(sortedKeys(allowed), ", "), v)}
	}
	return nil
}

// aslValue checks a condition or tag "value": a string, or an array of strings, each at
// most 255 characters. IN and NOT_IN accept a single string as a one-item list.
func aslValue(path string, node map[string]interface{}) []string {
	v, present := node["value"]
	if !present {
		return nil
	}
	items := []interface{}{v}
	if arr, ok := v.([]interface{}); ok {
		items = arr
	}
	for _, item := range items {
		s, ok := item.(string)
		if !ok {
			return []string{fmt.Sprintf(`%s.value: must be a string or an array of strings (write numbers as strings, e.g. "7"), got %v`, path, v)}
		}
		if apiLength(s) > 255 {
			return []string{path + ".value: each value must be at most 255 characters"}
		}
	}
	return nil
}

// ----------------------------------------------------------------------------
// Small helpers
// ----------------------------------------------------------------------------

func stringSet(values ...string) map[string]bool {
	set := make(map[string]bool, len(values))
	for _, v := range values {
		set[v] = true
	}
	return set
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func interfaceSliceToStrings(v interface{}) []string {
	list, _ := v.([]interface{})
	out := make([]string, 0, len(list))
	for _, item := range list {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func containsString(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}
	return false
}
