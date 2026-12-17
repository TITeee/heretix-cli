package management

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPlanURL(t *testing.T) {
	got, err := PlanURL("https://example.com/heretix/", "web-01")
	if err != nil || got != "https://example.com/heretix/api/remediation/plan?hostname=web-01" {
		t.Fatalf("PlanURL = %q, %v", got, err)
	}
	if got, _ := PlanURL("http://localhost:3000/?x=1", "a b"); got != "http://localhost:3000/api/remediation/plan?hostname=a+b" {
		t.Errorf("hostname is not escaped: %q", got)
	}
	if _, err := PlanURL("ftp://x", "h"); err == nil {
		t.Error("a URL that is not http(s) should fail")
	}
}

func TestClientPlan(t *testing.T) {
	serve := func(status int, body string, check func(*http.Request)) *Client {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if check != nil {
				check(r)
			}
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}))
		t.Cleanup(srv.Close)
		return &Client{HTTP: srv.Client(), BaseURL: srv.URL, Token: "hx_secret", UserAgent: "test"}
	}

	t.Run("reads a plan with the token", func(t *testing.T) {
		c := serve(200, `{"schema":1,"asset":{"id":"a1","hostname":"web-01"},"alertCount":5,"kevCount":2,"steps":[{"key":"k","sourcePackage":"openssl","manager":"apt","packages":["libssl3"],"fix":{"debSourceVersion":"3.0.15-1","targets":[]},"findings":{"total":3,"kev":1,"maxSeverity":"high"},"reboot":false,"restart":{"known":true,"services":["nginx.service"],"processes":[]}}]}`,
			func(r *http.Request) {
				if r.URL.Path != "/api/remediation/plan" || r.URL.Query().Get("hostname") != "web-01" {
					t.Errorf("request = %s", r.URL)
				}
				if got := r.Header.Get("Authorization"); got != "Bearer hx_secret" {
					t.Errorf("Authorization = %q", got)
				}
			})
		plan, err := c.Plan(context.Background(), "web-01")
		if err != nil {
			t.Fatal(err)
		}
		if plan.AlertCount != 5 || plan.KEVCount != 2 || len(plan.Steps) != 1 || plan.Steps[0].Packages[0] != "libssl3" ||
			plan.Steps[0].Fix.DebSourceVersion == nil || *plan.Steps[0].Fix.DebSourceVersion != "3.0.15-1" || plan.Steps[0].Findings.KEV != 1 {
			t.Errorf("plan = %+v", plan)
		}
	})

	t.Run("reports a refusal with the server's words", func(t *testing.T) {
		_, err := serve(403, `{"error":"API token lacks the required scope: remediate"}`, nil).Plan(context.Background(), "web-01")
		if err == nil || !strings.Contains(err.Error(), "lacks the required scope: remediate") {
			t.Errorf("err = %v", err)
		}
	})

	t.Run("does not follow a redirect to the login page", func(t *testing.T) {
		c := serve(307, ``, nil)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/login", http.StatusTemporaryRedirect)
		}))
		defer srv.Close()
		c.BaseURL, c.HTTP = srv.URL, srv.Client()
		_, err := c.Plan(context.Background(), "web-01")
		var api *APIError
		if err == nil || !strings.Contains(err.Error(), "redirect") {
			t.Errorf("err = %v (%T %v)", err, err, api)
		}
	})

	t.Run("refuses a plan of another schema, and a body that is no plan", func(t *testing.T) {
		if _, err := serve(200, `{"schema":2,"asset":{"hostname":"web-01"}}`, nil).Plan(context.Background(), "web-01"); err == nil || !strings.Contains(err.Error(), "schema 2") {
			t.Errorf("err = %v", err)
		}
		if _, err := serve(200, `<html>login</html>`, nil).Plan(context.Background(), "web-01"); err == nil || !strings.Contains(err.Error(), "is the URL heretix-management's") {
			t.Errorf("err = %v", err)
		}
	})
}
