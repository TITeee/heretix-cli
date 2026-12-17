package management

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRunsURLKeepsThePathPrefix(t *testing.T) {
	got, err := RunsURL("https://heretix.example.com/console/?x=1")
	if err != nil || got != "https://heretix.example.com/console/api/remediation/runs" {
		t.Fatalf("got %q, %v", got, err)
	}
	if _, err := RunsURL("ftp://x"); err == nil {
		t.Fatal("want an error for a non-http URL")
	}
}

func TestReportRunPostsTheSummary(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/remediation/runs" || r.Header.Get("Authorization") != "Bearer hx_t" {
			http.Error(w, `{"error":"bad"}`, 400)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(201)
		_, _ = w.Write([]byte(`{"recorded":true}`))
	}))
	defer srv.Close()
	c := &Client{HTTP: srv.Client(), BaseURL: srv.URL, Token: "hx_t", UserAgent: "test"}

	r := RunReport{Hostname: "web-01", Run: "r1", Result: "all-fixed"}
	r.Steps = []RunReportStep{{SourcePackage: "openssl", Status: "applied", Result: "fixed"}}
	if err := c.ReportRun(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if got["schema"] != float64(1) || got["hostname"] != "web-01" || got["result"] != "all-fixed" {
		t.Fatalf("body: %v", got)
	}
}

func TestReportRunReturnsTheRefusal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/remediation/runs" {
			http.Error(w, `{"error":"Forbidden"}`, 403)
			return
		}
	}))
	defer srv.Close()
	c := &Client{HTTP: srv.Client(), BaseURL: srv.URL, Token: "hx_t", UserAgent: "test"}
	var api *APIError
	if err := c.ReportRun(context.Background(), RunReport{Hostname: "h"}); !errors.As(err, &api) || api.Status != 403 || api.Message != "Forbidden" {
		t.Fatalf("got %v", err)
	}

	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/login", http.StatusFound)
	}))
	defer redirect.Close()
	c.BaseURL, c.HTTP = redirect.URL, redirect.Client()
	if err := c.ReportRun(context.Background(), RunReport{Hostname: "h"}); !errors.As(err, &api) || api.Location != "/login" {
		t.Fatalf("got %v", err)
	}
}
