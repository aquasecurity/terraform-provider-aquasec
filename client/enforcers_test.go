package client

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/parnurzeal/gorequest"
	"golang.org/x/time/rate"
)

func TestUpdateEnforcerGroup(t *testing.T) {
	tests := []struct {
		name    string
		status  int
		wantErr string
	}{
		{"accepted", http.StatusOK, ""},
		{"rejected by the server", http.StatusBadRequest, "eBPF is not supported here"},
		{"server error", http.StatusInternalServerError, "status: 500"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var body string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				body = string(b)
				w.WriteHeader(tt.status)
				w.Write([]byte(`{"message":"eBPF is not supported here"}`))
			}))
			defer srv.Close()

			cli := &Client{url: srv.URL, gorequest: gorequest.New(), limiter: rate.NewLimiter(10, 3)}
			err := cli.UpdateEnforcerGroup(EnforcerGroup{ID: "g", ContainerNetworkEbpfProtection: true})

			if tt.wantErr == "" && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("expected an error containing %q, got %v", tt.wantErr, err)
			}
			for _, field := range []string{`"container_network_ebpf_protection":true`, `"host_network_ebpf_protection":false`} {
				if !strings.Contains(body, field) {
					t.Errorf("payload is missing %s", field)
				}
			}
		})
	}
}

func TestUpdateEnforcerGroup_ServerUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()

	cli := &Client{url: srv.URL, gorequest: gorequest.New(), limiter: rate.NewLimiter(10, 3)}
	if err := cli.UpdateEnforcerGroup(EnforcerGroup{ID: "g"}); err == nil {
		t.Fatal("expected an error when the server is unreachable")
	}
}
