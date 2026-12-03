package client

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/aquasecurity/terraform-provider-aquasec/consts"
	"github.com/parnurzeal/gorequest"
)

type recordedRequest struct {
	Method string
	URL    string
	Body   string
	Auth   string
}

type fakeResponse struct {
	status int
	body   string
}

// newCspmTestClient returns a SaaS client whose HTTP calls are answered by
// responses, keyed by "METHOD URL", and recorded in the returned slice.
func newCspmTestClient(t *testing.T, responses map[string]fakeResponse) (*Client, *[]recordedRequest) {
	t.Helper()
	cli, err := NewClientWithTokenAuth(consts.SaasEu1Url, "user", "password", true, nil)
	if err != nil {
		t.Fatalf("create client: %v", err)
	}
	cli.token = "test-token"

	originalDisableTransportSwap := gorequest.DisableTransportSwap
	gorequest.DisableTransportSwap = true
	t.Cleanup(func() {
		gorequest.DisableTransportSwap = originalDisableTransportSwap
	})

	cli.gorequest.SetLogger(log.New(io.Discard, "", 0))
	requests := []recordedRequest{}
	cli.gorequest.Client.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		body := ""
		if req.Body != nil {
			b, _ := io.ReadAll(req.Body)
			body = string(b)
		}
		key := req.Method + " " + req.URL.String()
		requests = append(requests, recordedRequest{Method: req.Method, URL: req.URL.String(), Body: body, Auth: req.Header.Get("Authorization")})
		resp, ok := responses[key]
		if !ok {
			return nil, fmt.Errorf("unexpected request %s", key)
		}
		return &http.Response{
			StatusCode: resp.status,
			Status:     fmt.Sprintf("%d", resp.status),
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(resp.body)),
			Request:    req,
		}, nil
	})
	return cli, &requests
}

const cspmProgramsListBody = `{"status":200,"code":0,"data":[
 {"id":747,"name":"Terraform Test","description":"Sample description","free":false,"account_id":123456,"default":false,
  "groups":[{"id":816,"name":"Default","programs_groups":{"enabled":true}}],
  "controls":[{"id":3675,"name":"Control 1","description":"Control description","program_id":747}],
  "type":"default_program"},
 {"id":1,"name":"PCI","description":"","free":false,"account_id":null,"default":true,"controls":[],"type":"pci"}
]}`

func TestCspmComplianceProgram_CreateAndGet(t *testing.T) {
	base := consts.SaasEu1TokenUrl
	cli, requests := newCspmTestClient(t, map[string]fakeResponse{
		"POST " + base + "/v2/programs":                           {201, `{"status":201,"code":0,"data":{"id":747,"name":"Terraform Test","description":"Sample description","created":"2026-12-03T11:23:56.588Z"}}`},
		"GET " + base + "/v2/programs?expand=control&global=true": {200, cspmProgramsListBody},
	})

	program := &CspmComplianceProgram{Name: "Terraform Test", Description: "Sample description"}
	if err := cli.CreateCspmComplianceProgram(program); err != nil {
		t.Fatalf("create program: %v", err)
	}
	if program.Id != 747 || program.Created != "2026-12-03T11:23:56.588Z" {
		t.Fatalf("unexpected created program %+v", program)
	}
	if got := (*requests)[0].Body; got != `{"description":"Sample description","name":"Terraform Test"}` {
		t.Fatalf("unexpected create payload %s", got)
	}
	if got := (*requests)[0].Auth; got != "Bearer test-token" {
		t.Fatalf("unexpected Authorization header %q", got)
	}

	got, err := cli.GetCspmComplianceProgram("747")
	if err != nil {
		t.Fatalf("get program: %v", err)
	}
	if got.Name != "Terraform Test" || got.AccountId != 123456 || got.Type != "default_program" || len(got.Controls) != 1 || got.Controls[0].Id != 3675 {
		t.Fatalf("unexpected program %+v", got)
	}

	_, err = cli.GetCspmComplianceProgram("999")
	if !errors.Is(err, ErrCspmComplianceNotFound) {
		t.Fatalf("expected not found error, got %v", err)
	}
}

func TestCspmComplianceProgram_UpdateAndDelete(t *testing.T) {
	base := consts.SaasEu1TokenUrl
	cli, requests := newCspmTestClient(t, map[string]fakeResponse{
		"PUT " + base + "/v2/programs/747":    {200, `{"status":200,"code":0,"data":{}}`},
		"DELETE " + base + "/v2/programs/747": {200, `{"status":200,"code":0,"data":{}}`},
	})

	if err := cli.UpdateCspmComplianceProgram("747", &CspmComplianceProgram{Name: "Renamed", Description: "New"}); err != nil {
		t.Fatalf("update program: %v", err)
	}
	if got := (*requests)[0].Body; got != `{"description":"New","name":"Renamed"}` {
		t.Fatalf("unexpected update payload %s", got)
	}
	if err := cli.DeleteCspmComplianceProgram("747"); err != nil {
		t.Fatalf("delete program: %v", err)
	}
}

func TestCspmComplianceControl_Lifecycle(t *testing.T) {
	base := consts.SaasEu1TokenUrl
	cli, requests := newCspmTestClient(t, map[string]fakeResponse{
		"POST " + base + "/v2/controls":                 {201, `{"status":201,"code":0,"data":{"id":3675,"name":"Control 1","description":"Control description","created":"2026-12-03T11:24:28.208Z","program_id":747}}`},
		"PUT " + base + "/v2/controls/3675":             {200, `{"status":200,"code":0,"data":{}}`},
		"GET " + base + "/v2/controls/3675?expand=test": {200, `{"status":200,"code":0,"data":{"id":3675,"name":"Control 1","description":"Control description","program_id":747,"tests":[{"id":1335,"title":"Plugin A"},{"test_id":125}]}}`},
		"DELETE " + base + "/v2/controls/3675":          {200, `{"status":200,"code":0,"data":{}}`},
	})

	control := &CspmComplianceControl{Name: "Control 1", Description: "Control description", ProgramId: 747}
	if err := cli.CreateCspmComplianceControl(control); err != nil {
		t.Fatalf("create control: %v", err)
	}
	if control.Id != 3675 {
		t.Fatalf("unexpected control id %d", control.Id)
	}
	if err := cli.AddCspmComplianceControlTest("3675", 1335); err != nil {
		t.Fatalf("add test: %v", err)
	}
	if err := cli.RemoveCspmComplianceControlTest("3675", 873); err != nil {
		t.Fatalf("remove test: %v", err)
	}
	if err := cli.UpdateCspmComplianceControl("3675", &CspmComplianceControl{Name: "Control 1b", Description: "d"}); err != nil {
		t.Fatalf("update control: %v", err)
	}

	got, err := cli.GetCspmComplianceControl("3675")
	if err != nil {
		t.Fatalf("get control: %v", err)
	}
	if got.ProgramId != 747 || !reflect.DeepEqual(got.TestIds(), []int{1335, 125}) || got.Tests[0].Title != "Plugin A" {
		t.Fatalf("unexpected control %+v", got)
	}
	if err := cli.DeleteCspmComplianceControl("3675"); err != nil {
		t.Fatalf("delete control: %v", err)
	}

	wantBodies := []string{
		`{"description":"Control description","name":"Control 1","program_id":747}`,
		`{"action":"adding","test_id":1335}`,
		`{"action":"removing","test_id":873}`,
		`{"description":"d","name":"Control 1b"}`,
		``,
		``,
	}
	if len(*requests) != len(wantBodies) {
		t.Fatalf("expected %d requests, got %d", len(wantBodies), len(*requests))
	}
	for i, want := range wantBodies {
		if got := (*requests)[i].Body; got != want {
			t.Fatalf("request %d: expected body %s, got %s", i, want, got)
		}
	}
}

func TestCspmComplianceControl_NotFound(t *testing.T) {
	base := consts.SaasEu1TokenUrl
	cli, _ := newCspmTestClient(t, map[string]fakeResponse{
		"GET " + base + "/v2/controls/1?expand=test": {404, `{"status":404,"message":"Not found"}`},
	})
	_, err := cli.GetCspmComplianceControl("1")
	if !errors.Is(err, ErrCspmComplianceNotFound) {
		t.Fatalf("expected not found error, got %v", err)
	}
}

func TestCspmCompliance_RequiresSaas(t *testing.T) {
	cli, err := NewClientWithTokenAuth("https://aqua.example.test", "user", "password", true, nil)
	if err != nil {
		t.Fatalf("create client: %v", err)
	}
	if _, err := cli.GetCspmCompliancePrograms(); err == nil || !strings.Contains(err.Error(), "SaaS") {
		t.Fatalf("expected SaaS-only error, got %v", err)
	}
}
