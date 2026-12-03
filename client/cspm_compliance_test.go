package client

import (
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/aquasecurity/terraform-provider-aquasec/consts"
)

// The IDs below are fake: they only tie the canned API responses together.

type cspmRoute struct {
	status int
	body   string
}

// cspmRoutes answers requests by "METHOD URL" and fails the test on any other request.
func cspmRoutes(t *testing.T, routes map[string]cspmRoute) func(cspmRequest) (int, string) {
	return func(req cspmRequest) (int, string) {
		route, ok := routes[req.method+" "+req.url]
		if !ok {
			t.Errorf("unexpected request %s %s", req.method, req.url)
			return http.StatusInternalServerError, `{}`
		}
		return route.status, route.body
	}
}

const cspmProgramsListBody = `{"status":200,"code":0,"data":[
 {"id":10,"name":"Custom program","description":"Sample description","free":false,"account_id":5,"default":false,
  "groups":[{"id":1,"name":"Default","programs_groups":{"enabled":true}}],
  "controls":[{"id":20,"name":"Control 1","description":"Control description","program_id":10}],
  "type":"default_program"},
 {"id":1,"name":"PCI","description":"","free":false,"account_id":null,"default":true,"controls":[],"type":"pci"}
]}`

func TestCspmComplianceProgram_CreateAndGet(t *testing.T) {
	base := consts.SaasDevTokenUrl
	cli, requests := newCspmTestClient(t, cspmRoutes(t, map[string]cspmRoute{
		"POST " + base + "/v2/programs":                           {http.StatusCreated, `{"status":201,"code":0,"data":{"id":10,"name":"Custom program","description":"Sample description","created":"2026-12-03T11:23:56.588Z"}}`},
		"GET " + base + "/v2/programs?expand=control&global=true": {http.StatusOK, cspmProgramsListBody},
	}))

	program := &CspmComplianceProgram{Name: "Custom program", Description: "Sample description"}
	if err := cli.CreateCspmComplianceProgram(program); err != nil {
		t.Fatalf("create program: %v", err)
	}
	if program.Id != 10 || program.Created != "2026-12-03T11:23:56.588Z" {
		t.Fatalf("unexpected created program %+v", program)
	}
	wantBody := map[string]interface{}{"name": "Custom program", "description": "Sample description"}
	if got := (*requests)[0].body; !reflect.DeepEqual(got, wantBody) {
		t.Fatalf("unexpected create payload %v", got)
	}

	got, err := cli.GetCspmComplianceProgram("10")
	if err != nil {
		t.Fatalf("get program: %v", err)
	}
	if got.Name != "Custom program" || got.AccountId != 5 || got.Type != "default_program" || len(got.Controls) != 1 || got.Controls[0].Id != 20 {
		t.Fatalf("unexpected program %+v", got)
	}

	_, err = cli.GetCspmComplianceProgram("999")
	if !errors.Is(err, ErrCspmComplianceNotFound) {
		t.Fatalf("expected not found error, got %v", err)
	}
}

func TestCspmComplianceProgram_UpdateAndDelete(t *testing.T) {
	base := consts.SaasDevTokenUrl
	cli, requests := newCspmTestClient(t, cspmRoutes(t, map[string]cspmRoute{
		"PUT " + base + "/v2/programs/10":    {http.StatusOK, `{"status":200,"code":0,"data":{}}`},
		"DELETE " + base + "/v2/programs/10": {http.StatusOK, `{"status":200,"code":0,"data":{}}`},
	}))

	if err := cli.UpdateCspmComplianceProgram("10", &CspmComplianceProgram{Name: "Renamed", Description: "New"}); err != nil {
		t.Fatalf("update program: %v", err)
	}
	wantBody := map[string]interface{}{"name": "Renamed", "description": "New"}
	if got := (*requests)[0].body; !reflect.DeepEqual(got, wantBody) {
		t.Fatalf("unexpected update payload %v", got)
	}
	if err := cli.DeleteCspmComplianceProgram("10"); err != nil {
		t.Fatalf("delete program: %v", err)
	}
}

func TestCspmComplianceControl_Lifecycle(t *testing.T) {
	base := consts.SaasDevTokenUrl
	cli, requests := newCspmTestClient(t, cspmRoutes(t, map[string]cspmRoute{
		"POST " + base + "/v2/controls":               {http.StatusCreated, `{"status":201,"code":0,"data":{"id":20,"name":"Control 1","description":"Control description","created":"2026-12-03T11:24:28.208Z","program_id":10}}`},
		"PUT " + base + "/v2/controls/20":             {http.StatusOK, `{"status":200,"code":0,"data":{}}`},
		"GET " + base + "/v2/controls/20?expand=test": {http.StatusOK, `{"status":200,"code":0,"data":{"id":20,"name":"Control 1","description":"Control description","program_id":10,"tests":[{"id":31,"title":"Plugin A"},{"test_id":32}]}}`},
		"DELETE " + base + "/v2/controls/20":          {http.StatusOK, `{"status":200,"code":0,"data":{}}`},
	}))

	control := &CspmComplianceControl{Name: "Control 1", Description: "Control description", ProgramId: 10}
	if err := cli.CreateCspmComplianceControl(control); err != nil {
		t.Fatalf("create control: %v", err)
	}
	if control.Id != 20 {
		t.Fatalf("unexpected control id %d", control.Id)
	}
	if err := cli.AddCspmComplianceControlTest("20", 31); err != nil {
		t.Fatalf("add test: %v", err)
	}
	if err := cli.RemoveCspmComplianceControlTest("20", 33); err != nil {
		t.Fatalf("remove test: %v", err)
	}
	if err := cli.UpdateCspmComplianceControl("20", &CspmComplianceControl{Name: "Control 1b", Description: "d"}); err != nil {
		t.Fatalf("update control: %v", err)
	}

	got, err := cli.GetCspmComplianceControl("20")
	if err != nil {
		t.Fatalf("get control: %v", err)
	}
	if got.ProgramId != 10 || !reflect.DeepEqual(got.TestIds(), []int{31, 32}) || got.Tests[0].Title != "Plugin A" {
		t.Fatalf("unexpected control %+v", got)
	}
	if err := cli.DeleteCspmComplianceControl("20"); err != nil {
		t.Fatalf("delete control: %v", err)
	}

	// JSON numbers decode as float64.
	wantBodies := []map[string]interface{}{
		{"name": "Control 1", "description": "Control description", "program_id": float64(10)},
		{"action": "adding", "test_id": float64(31)},
		{"action": "removing", "test_id": float64(33)},
		{"name": "Control 1b", "description": "d"},
		nil,
		nil,
	}
	if len(*requests) != len(wantBodies) {
		t.Fatalf("expected %d requests, got %d", len(wantBodies), len(*requests))
	}
	for i, want := range wantBodies {
		if got := (*requests)[i].body; !reflect.DeepEqual(got, want) {
			t.Fatalf("request %d: expected body %v, got %v", i, want, got)
		}
	}
}

func TestCspmComplianceControl_NotFound(t *testing.T) {
	base := consts.SaasDevTokenUrl
	cli, _ := newCspmTestClient(t, cspmRoutes(t, map[string]cspmRoute{
		"GET " + base + "/v2/controls/1?expand=test": {http.StatusNotFound, `{"status":404,"message":"Not found"}`},
	}))
	_, err := cli.GetCspmComplianceControl("1")
	if !errors.Is(err, ErrCspmComplianceNotFound) {
		t.Fatalf("expected not found error, got %v", err)
	}
}

func TestCspmCompliance_ErrorIncludesAPIMessage(t *testing.T) {
	base := consts.SaasDevTokenUrl
	cli, _ := newCspmTestClient(t, cspmRoutes(t, map[string]cspmRoute{
		"DELETE " + base + "/v2/programs/null": {422, `{"status":422,"code":1,"message":"Invalid request","errors":[{"field":"data.id","message":"pattern mismatch"}]}`},
	}))
	err := cli.DeleteCspmComplianceProgram("null")
	if err == nil || !strings.Contains(err.Error(), "Invalid request") {
		t.Fatalf("expected API message in error, got %v", err)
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
