package management

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// RunReportSchema is the version of the run report heretix-management reads.
const RunReportSchema = 1

// RunReport is what remediate tells heretix-management of a run: a summary only.
// The log and the commands' output stay on the host. heretix-management keeps one that
// applied something as one line of its audit log, and of the last one why updates were left out.
type RunReport struct {
	Schema     int    `json:"schema"`
	Hostname   string `json:"hostname"`
	Run        string `json:"run"`
	CLIVersion string `json:"cliVersion"`
	Result     string `json:"result"`
	ExitCode   int    `json:"exitCode"`
	// CheckOnly is true when the run applied nothing.
	CheckOnly bool `json:"checkOnly,omitempty"`
	// RepositoriesAsked is true when NotOffered was found out for every step.
	RepositoriesAsked bool            `json:"repositoriesAsked,omitempty"`
	Steps             []RunReportStep `json:"steps"`
	Alerts            struct {
		Before RunReportCounts  `json:"before"`
		After  *RunReportCounts `json:"after,omitempty"`
	} `json:"alerts"`
	Restart struct {
		Services  []string `json:"services"`
		Processes []string `json:"processes"`
	} `json:"restart"`
	Reboot bool `json:"reboot"`
}

// RunReportStep is one update and how it went, named by its source package (the plan's step key
// is heretix-management's own grouping key, not a name).
type RunReportStep struct {
	SourcePackage string `json:"sourcePackage"`
	Status        string `json:"status"`
	Result        string `json:"result,omitempty"`
	// NotOffered: the repositories do not offer the fix; Newest is what they have instead. Needs is
	// the version the plan asks for, given with a step that is not offered, failed or is not fixed.
	NotOffered bool   `json:"notOffered,omitempty"`
	Newest     string `json:"newest,omitempty"`
	Needs      string `json:"needs,omitempty"`
	Findings   struct {
		Total int `json:"total"`
		KEV   int `json:"kev"`
	} `json:"findings"`
}

// RunReportCounts are the asset's open findings, and how many of them are known to be exploited.
type RunReportCounts struct {
	Open int `json:"open"`
	KEV  int `json:"kev"`
}

// RunsURL is where a run is reported, under baseURL (which may carry a path prefix).
func RunsURL(baseURL string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil {
		return "", fmt.Errorf("invalid URL %q: %w", baseURL, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("invalid URL %q: want http(s)://host[:port][/path]", baseURL)
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/api/remediation/runs"
	u.RawQuery = ""
	return u.String(), nil
}

// ReportRun sends a run's summary. Redirects are not followed, as for Plan: one to a login page
// means the URL or the token is wrong.
func (c *Client) ReportRun(ctx context.Context, report RunReport) error {
	endpoint, err := RunsURL(c.BaseURL)
	if err != nil {
		return err
	}
	report.Schema = RunReportSchema
	body, err := json.Marshal(report)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.UserAgent)

	client := *c.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return &APIError{Status: resp.StatusCode, Location: resp.Header.Get("Location")}
	}
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(respBody, &e)
		return &APIError{Status: resp.StatusCode, Message: e.Error}
	}
	return nil
}
