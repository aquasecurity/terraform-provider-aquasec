package client

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strings"
	"testing"

	"github.com/aquasecurity/terraform-provider-aquasec/consts"
	"github.com/parnurzeal/gorequest"
)

type cspmRequest struct {
	method string
	url    string
	body   map[string]interface{}
}

// newCspmTestClient returns a SaaS dev client whose requests are answered by respond
// and recorded in the returned slice.
func newCspmTestClient(t *testing.T, respond func(req cspmRequest) (int, string)) (*Client, *[]cspmRequest) {
	t.Helper()
	cli, err := NewClientWithAPIKey(consts.SaasDevUrl, "test-api-key", "test-api-secret", true, nil)
	if err != nil {
		t.Fatalf("create client: %v", err)
	}
	cli.SetAuthToken("test-token")

	original := gorequest.DisableTransportSwap
	gorequest.DisableTransportSwap = true
	t.Cleanup(func() { gorequest.DisableTransportSwap = original })

	var requests []cspmRequest
	cli.gorequest.SetLogger(log.New(io.Discard, "", 0))
	cli.gorequest.Client.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		recorded := cspmRequest{method: req.Method, url: req.URL.String()}
		if req.Body != nil {
			raw, _ := io.ReadAll(req.Body)
			if len(raw) > 0 {
				if err := json.Unmarshal(raw, &recorded.body); err != nil {
					t.Fatalf("request body is not a JSON object: %v: %s", err, raw)
				}
			}
		}
		requests = append(requests, recorded)
		status, body := respond(recorded)
		return &http.Response{
			StatusCode: status,
			Status:     http.StatusText(status),
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(body)),
			Request:    req,
		}, nil
	})
	return cli, &requests
}

func TestCreatePlugin_SendsRequiredFieldsAndReturnsID(t *testing.T) {
	cli, requests := newCspmTestClient(t, func(cspmRequest) (int, string) {
		return http.StatusCreated, `{"status":201,"code":0,"data":{"id":42}}`
	})

	created, err := cli.CreatePlugin(Plugin{Cloud: "aws", Title: "t", Description: "d", Severity: "high",
		RecommendedAction: "r", MoreInfo: "m", CategoryID: 1,
		ASL: &ASL{APIs: []string{"S3:listBuckets"}, TargetResource: "S3:listBuckets", Conditions: json.RawMessage(`{"type":"condition"}`)}})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if created.ID != 42 {
		t.Fatalf("expected ID 42, got %d", created.ID)
	}

	req := (*requests)[0]
	if req.method != http.MethodPost || req.url != consts.SaasDevTokenUrl+"/v2/customplugin" {
		t.Fatalf("unexpected request %s %s", req.method, req.url)
	}
	if req.body["more_info"] != "m" {
		t.Errorf("more_info not sent: %v", req.body)
	}
	if link, ok := req.body["link"]; !ok || link != "" {
		t.Errorf("expected an empty link to be sent, got %v (present %v)", link, ok)
	}
	if _, ok := req.body["custom_id"]; ok {
		t.Errorf("empty custom_id must be left out: %v", req.body)
	}
}

func TestUpdatePlugin_SendsOneRequestWithoutIDOrCloud(t *testing.T) {
	cli, requests := newCspmTestClient(t, func(cspmRequest) (int, string) {
		return http.StatusOK, `{"status":200,"code":0,"data":{}}`
	})

	plugin := Plugin{ID: 7, Cloud: "aws", Title: "t", Description: "d", RecommendedAction: "r", MoreInfo: "m", CategoryID: 1}
	if err := cli.UpdatePlugin(7, plugin); err != nil {
		t.Fatalf("update: %v", err)
	}
	if len(*requests) != 1 {
		t.Fatalf("expected one request, got %d", len(*requests))
	}
	req := (*requests)[0]
	if req.method != http.MethodPut || req.url != consts.SaasDevTokenUrl+"/v2/customplugin/7" {
		t.Fatalf("unexpected request %s %s", req.method, req.url)
	}
	for _, key := range []string{"id", "cloud", "severity"} {
		if _, ok := req.body[key]; ok {
			t.Errorf("update must not send %q: %v", key, req.body)
		}
	}
	if link, ok := req.body["link"]; !ok || link != "" {
		t.Errorf("expected an empty link so the API clears it, got %v (present %v)", link, ok)
	}

	plugin.Severity = "critical"
	if err := cli.UpdatePlugin(7, plugin); err != nil {
		t.Fatalf("update with severity: %v", err)
	}
	if got := (*requests)[1].body["severity"]; got != "critical" {
		t.Errorf("expected severity in the update body, got %v", got)
	}
}

func TestGetPlugin_NotFoundReturnsNil(t *testing.T) {
	cli, _ := newCspmTestClient(t, func(cspmRequest) (int, string) {
		return http.StatusNotFound, `{"status":404,"code":1,"message":"Resource not found","errors":["No custom plugin found for the provided ID"]}`
	})

	plugin, err := cli.GetPlugin(7)
	if err != nil || plugin != nil {
		t.Fatalf("expected (nil, nil) for a missing plugin, got (%v, %v)", plugin, err)
	}
}

func TestGetPlugin_DecodesPlugin(t *testing.T) {
	cli, _ := newCspmTestClient(t, func(cspmRequest) (int, string) {
		return http.StatusOK, `{"status":200,"code":0,"data":{"id":7,"cloud":"aws","title":"t","severity":"low","link":null,
			"severities":[{"key_id":3,"account_id":1,"severity":"info"},{"key_id":null,"account_id":1,"severity":"high"}],
			"asl":{"version":2,"apis":["S3:listBuckets"],"targetResource":"S3:listBuckets","conditions":{"type":"condition"}}}}`
	})

	plugin, err := cli.GetPlugin(7)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if plugin.EffectiveSeverity() != "high" {
		t.Errorf("expected the account-wide override, got %q", plugin.EffectiveSeverity())
	}
	if plugin.Link != "" || plugin.ASL == nil || plugin.ASL.TargetResource != "S3:listBuckets" {
		t.Errorf("unexpected plugin: %+v", plugin)
	}
}

func TestCspmPluginErrors_IncludeAPIDetail(t *testing.T) {
	cli, _ := newCspmTestClient(t, func(req cspmRequest) (int, string) {
		if req.method == http.MethodPost {
			return 422, `{"status":422,"code":1,"message":"Invalid request","errors":[{"field":"data.more_info","message":"has less length than allowed"}]}`
		}
		return 422, `{"status":422,"code":1,"message":"Invalid request","errors":["api \"s3:listBucket\" is not listed in asl.apis."]}`
	})

	_, err := cli.CreatePlugin(Plugin{Title: "t"})
	if err == nil || !strings.Contains(err.Error(), "more_info has less length than allowed") {
		t.Errorf("create error lacks the validation detail: %v", err)
	}
	err = cli.UpdatePlugin(7, Plugin{Title: "t"})
	if err == nil || !strings.Contains(err.Error(), `is not listed in asl.apis`) {
		t.Errorf("update error lacks the API detail: %v", err)
	}
}

func TestDeletePlugin_AlreadyGoneIsSuccess(t *testing.T) {
	cli, _ := newCspmTestClient(t, func(cspmRequest) (int, string) {
		return http.StatusNotFound, `{"status":404,"code":1,"message":"Resource not found"}`
	})
	if err := cli.DeletePlugin(7); err != nil {
		t.Fatalf("expected a missing plugin to count as deleted, got %v", err)
	}
}

func TestCspmPlugins_RequireSaas(t *testing.T) {
	cli, err := NewClientWithTokenAuth("https://aqua.example.test", "user", "password", true, nil)
	if err != nil {
		t.Fatalf("create client: %v", err)
	}
	cli.gorequest.Client.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		t.Fatalf("no request expected outside SaaS, got %s %s", req.Method, req.URL)
		return nil, nil
	})

	if _, err := cli.GetPlugin(7); err == nil || !strings.Contains(err.Error(), "only in Aqua SaaS") {
		t.Errorf("expected a SaaS-only error, got %v", err)
	}
}
