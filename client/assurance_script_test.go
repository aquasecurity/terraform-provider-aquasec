package client

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/parnurzeal/gorequest"
	"golang.org/x/time/rate"
)

// SLK-158349: create and update must send the script type to the API.
func TestAssuranceScript_TypeInPayload(t *testing.T) {
	var gotCreate []AssuranceScript
	var gotUpdate AssuranceScript
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodPost:
			if err := json.Unmarshal(body, &gotCreate); err != nil {
				t.Errorf("create payload: %v", err)
			}
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`[{"script_id":"42","name":"s","type":"Host"}]`))
		case http.MethodPut:
			if err := json.Unmarshal(body, &gotUpdate); err != nil {
				t.Errorf("update payload: %v", err)
			}
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	cli := &Client{url: srv.URL, clientType: Csp, gorequest: gorequest.New(), limiter: rate.NewLimiter(10, 3)}

	script := &AssuranceScript{Name: "s", Engine: "yaml", Snippet: "controls:", Type: "Host"}
	if err := cli.CreateAssuranceScript(script); err != nil {
		t.Fatalf("CreateAssuranceScript: %v", err)
	}
	if len(gotCreate) != 1 || gotCreate[0].Type != "Host" {
		t.Fatalf("create payload type: got %+v", gotCreate)
	}
	if script.ScriptID != "42" || script.Type != "Host" {
		t.Fatalf("create response not applied: %+v", script)
	}

	if err := cli.UpdateAssuranceScript(script); err != nil {
		t.Fatalf("UpdateAssuranceScript: %v", err)
	}
	if gotUpdate.Type != "Host" {
		t.Fatalf("update payload type: got %q", gotUpdate.Type)
	}
}
