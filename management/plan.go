package management

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// PlanSchema is the version of the plan's shape this client reads. heretix-management raises it
// when a change would be misread by an older cli; the cli then refuses the plan, and says so.
const PlanSchema = 1

// Plan is heretix-management's OS-update plan of one host, as data (GET /api/remediation/plan): the
// packages to upgrade and the version each must reach, with no command in it.
type Plan struct {
	Schema      int       `json:"schema"`
	Asset       PlanAsset `json:"asset"`
	GeneratedAt string    `json:"generatedAt"`
	AlertCount  int       `json:"alertCount"`
	KEVCount    int       `json:"kevCount"`
	Steps       []Step    `json:"steps"`
	// TakesChecks is true when heretix-management also takes the report of a run that applied
	// nothing, and shows why an update was left out (after 0.20.0).
	TakesChecks bool `json:"takesChecks"`
	NotApplied  struct {
		Dependencies             int `json:"dependencies"`
		Products                 int `json:"products"`
		NoFix                    int `json:"noFix"`
		OSUpdatesWithoutPackages int `json:"osUpdatesWithoutPackages"`
	} `json:"notApplied"`
}

// PlanAsset is the asset a plan is for.
type PlanAsset struct {
	ID        string `json:"id"`
	Hostname  string `json:"hostname"`
	Name      string `json:"name"`
	OSName    string `json:"osName"`
	AssetType string `json:"assetType"`
	ScannedAt string `json:"scannedAt"`
}

// Step is one OS update: the packages built from one source package, upgraded together.
type Step struct {
	Key           string `json:"key"`
	SourcePackage string `json:"sourcePackage"`
	// Manager is "apt", "dnf" or "apk".
	Manager   string        `json:"manager"`
	Packages  []string      `json:"packages"`
	Installed []StepPackage `json:"installed"`
	Fix       StepFix       `json:"fix"`
	Findings  struct {
		Total       int    `json:"total"`
		KEV         int    `json:"kev"`
		MaxSeverity string `json:"maxSeverity"`
	} `json:"findings"`
	Reboot  bool `json:"reboot"`
	Restart struct {
		Known     bool     `json:"known"`
		Services  []string `json:"services"`
		Processes []string `json:"processes"`
	} `json:"restart"`
	Checks  []StepCheck `json:"checks"`
	LeftOut []string    `json:"leftOut"`
}

// StepPackage is a package as it was installed when the plan was made.
type StepPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// StepFix says what the update must reach: on Debian and Ubuntu the source version every binary
// must reach; elsewhere the version, by the installed version it replaces.
type StepFix struct {
	DebSourceVersion *string `json:"debSourceVersion"`
	Targets          []struct {
		From    string `json:"from"`
		Version string `json:"version"`
	} `json:"targets"`
}

// StepCheck is one of the plan's own warnings about a step.
type StepCheck struct {
	Level string `json:"level"`
	Text  string `json:"text"`
}

// PlanURL returns the plan endpoint under baseURL, for one host. The path must be exactly
// /api/remediation/plan: heretix-management lets an access token through on that path only.
func PlanURL(baseURL, hostname string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil {
		return "", fmt.Errorf("invalid URL %q: %w", baseURL, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("invalid URL %q: want http(s)://host[:port][/path]", baseURL)
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/api/remediation/plan"
	u.RawQuery = url.Values{"hostname": {hostname}}.Encode()
	return u.String(), nil
}

// Plan reads the host's OS-update plan. It needs a token with the "remediate" scope.
func (c *Client) Plan(ctx context.Context, hostname string) (*Plan, error) {
	endpoint, err := PlanURL(c.BaseURL, hostname)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.UserAgent)

	client := *c.HTTP
	// A request the token is not accepted on is redirected to the login page: report it, do not follow.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, &APIError{Status: resp.StatusCode, Location: resp.Header.Get("Location")}
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(body, &e)
		return nil, &APIError{Status: resp.StatusCode, Message: e.Error}
	}
	var plan Plan
	if err := json.Unmarshal(body, &plan); err != nil || plan.Asset.Hostname == "" {
		return nil, fmt.Errorf("unexpected response (HTTP %d) — is the URL heretix-management's?", resp.StatusCode)
	}
	if plan.Schema != PlanSchema {
		return nil, fmt.Errorf("heretix-management sent a plan of schema %d; this heretix-cli reads schema %d: update the one that is older", plan.Schema, PlanSchema)
	}
	return &plan, nil
}
