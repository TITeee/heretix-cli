package report

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/TITeee/heretix-cli/checker"
	"github.com/TITeee/heretix-cli/detector"
	"github.com/TITeee/heretix-cli/inventory"
	"github.com/TITeee/heretix-cli/termsafe"
)

func isMalwareID(externalID string) bool {
	return strings.HasPrefix(externalID, "MAL-")
}

// osPackageSources are inventory.Package.Source values written by an OS
// package collector (collector/dpkg.go, rpm.go, apk.go) -- the only place
// SourcePackage carries a real "one upstream project split into many binary
// packages" relationship. Everywhere else (npm, pip, ...) the same package
// name can legitimately appear at different versions from different
// locations in a single scan, and those must never be folded together just
// because they share a name.
var osPackageSources = map[string]bool{"dpkg": true, "rpm": true, "apk-db": true}

// Options configures PrintTable.
type Options struct {
	// RuntimeOnly drops findings on packages classified as non-runtime
	// (kernel headers, build toolchain) instead of tagging them. The default
	// reports everything, so nothing disappears unless it was asked for.
	RuntimeOnly bool
}

// reportRow is one printed line: a single vulnerability in a single source
// package. Findings that several binary packages of one source package share
// collapse into one row, with extraPkgs counting the ones folded in.
type reportRow struct {
	ecosystem    string
	pkg          string
	sourcePkg    string
	version      string
	versionMixed bool
	sourceDisp   string
	dbSource     string
	vulnID       string
	summary      string
	cvss         float64
	epss         float64
	severity     string
	approximate  bool
	kev          bool
	malware      bool
	category     string
	// devOnly marks a language package resolved only through dev/test
	// dependencies (Scope "excluded" with no non-runtime Category). Shown,
	// not hidden: dev dependencies still run on developer machines and CI.
	devOnly   bool
	extraPkgs int
}

// buildRows flattens the per-package check results into printable rows,
// resolving each result back to its collected package so that the source
// package and non-runtime category are available.
//
// The same CVE reported against several binary packages built from one source
// package is one finding, not several: binutils alone ships as eight binary
// packages on Debian 13, so a single binutils CVE would otherwise be counted
// eight times.
func buildRows(inv *inventory.Inventory, result *checker.CheckResult, opts Options) []reportRow {
	meta := make(map[string]inventory.Package, len(inv.Packages))
	for _, p := range inv.Packages {
		meta[p.Name+"\t"+p.Version+"\t"+p.Ecosystem] = p
	}

	var rows []reportRow
	index := make(map[string]int)
	for _, r := range result.Results {
		m := meta[r.Package+"\t"+r.Version+"\t"+r.Ecosystem]
		if opts.RuntimeOnly && m.Category != "" {
			continue
		}
		sourcePkg := m.SourcePackage
		if sourcePkg == "" {
			sourcePkg = r.Package
		}

		sourceDisp := r.Source
		if r.Location != "" {
			sourceDisp = r.Location
		}
		sourceDisp = truncate(termsafe.Text(sourceDisp), 20)

		for _, v := range r.Vulnerabilities {
			vulnID := v.ExternalID
			if vulnID == "" {
				vulnID = v.ID
			}
			// Only collapse across a real OS source-package relationship.
			// Elsewhere, group by this exact installed package so that two
			// different versions of, say, npm's picomatch never fold together
			// just because SourcePackage falls back to the package's own name.
			groupKey := sourcePkg
			if !osPackageSources[m.Source] {
				groupKey = r.Package + "\x00" + r.Version + "\x00" + r.Location
			}
			key := r.Ecosystem + "\t" + groupKey + "\t" + vulnID
			if i, ok := index[key]; ok {
				rows[i].extraPkgs++
				rows[i].kev = rows[i].kev || v.IsKev
				rows[i].approximate = rows[i].approximate || r.ApproximateMatch
				// A source package can produce both runtime and non-runtime
				// binary packages (glibc: libc6 is runtime, libc6-dev is
				// build), and the same CVE is often reported against all of
				// them. If any member affected by this CVE is a runtime
				// package, the row must not carry a non-runtime tag -- doing
				// so would let --runtime-only silently drop a finding that
				// does affect something that runs.
				if m.Category == "" {
					rows[i].category = ""
				}
				if !isDevOnly(m) {
					rows[i].devOnly = false
				}
				if termsafe.Text(r.Version) != rows[i].version {
					rows[i].versionMixed = true
				}
				continue
			}

			// Sources (plural) is the authoritative record of which search
			// path actually matched; Source (singular) is only a display
			// preference (e.g. always "nvd" when the CVE has NVD metadata,
			// even when a vendor advisory is what matched) -- see checker.go.
			dbSource := strings.Join(v.Sources, ",")
			if dbSource == "" {
				dbSource = v.Source
			}
			if dbSource == "" {
				dbSource = "osv"
			}

			index[key] = len(rows)
			rows = append(rows, reportRow{
				ecosystem:   termsafe.Text(r.Ecosystem),
				pkg:         termsafe.Text(r.Package),
				sourcePkg:   termsafe.Text(sourcePkg),
				version:     termsafe.Text(r.Version),
				sourceDisp:  sourceDisp,
				dbSource:    termsafe.Text(dbSource),
				vulnID:      termsafe.Text(vulnID),
				summary:     termsafe.Text(strings.Join(strings.Fields(v.Summary), " ")),
				cvss:        v.CvssScore,
				epss:        v.EpssScore,
				severity:    v.Severity,
				approximate: r.ApproximateMatch,
				kev:         v.IsKev,
				malware:     isMalwareID(vulnID),
				category:    m.Category,
				devOnly:     isDevOnly(m),
			})
		}
	}
	return rows
}

// isDevOnly reports whether p is a dev/test-only language dependency.
// Non-runtime OS packages also carry Scope "excluded", but they are tagged
// K/B through Category instead.
func isDevOnly(p inventory.Package) bool {
	return p.Scope == "excluded" && p.Category == ""
}

// HasFindings reports whether any finding remains after applying opts (in
// particular RuntimeOnly). CI/CD gating (cmd/check.go, cmd/scan.go's exit
// code) must use this instead of raw result.Results: an inventory with
// findings only on kernel-header or build-toolchain packages has a non-empty
// result.Results but, under RuntimeOnly, nothing to fail the build over.
func HasFindings(inv *inventory.Inventory, result *checker.CheckResult, opts Options) bool {
	return len(buildRows(inv, result, opts)) > 0
}

// PrintTable writes a human-readable vulnerability report to w.
func PrintTable(w io.Writer, inv *inventory.Inventory, result *checker.CheckResult, source string) {
	PrintTableWithOptions(w, inv, result, source, Options{})
}

// PrintTableWithOptions is PrintTable with reporting options applied.
func PrintTableWithOptions(w io.Writer, inv *inventory.Inventory, result *checker.CheckResult, source string, opts Options) {
	fmt.Fprintln(w, "Vulnerability Check Report")
	fmt.Fprintln(w, "==========================")
	fmt.Fprintf(w, "Source:     %s\n", termsafe.Text(source))
	fmt.Fprintf(w, "Host:       %s\n", termsafe.Text(result.Hostname))

	// Count packages by source type
	sourceCounts := make(map[string]int)
	for _, p := range inv.Packages {
		sourceCounts[p.Source]++
	}
	countParts := []string{}
	for src, cnt := range sourceCounts {
		countParts = append(countParts, fmt.Sprintf("%s: %d", termsafe.Text(src), cnt))
	}
	fmt.Fprintf(w, "Packages:   %d checked (%s)\n", len(inv.Packages), strings.Join(countParts, ", "))
	fmt.Fprintln(w)

	rows := buildRows(inv, result, opts)

	// Count vulnerabilities
	totalVulns := 0
	malwareCount := 0
	kevCount := 0
	kernelCount, buildCount, devCount := 0, 0, 0
	critical, high, medium, low, unrated := 0, 0, 0, 0, 0
	vulnPkgs := map[string]bool{}

	for _, r := range rows {
		vulnPkgs[r.ecosystem+"\t"+r.sourcePkg] = true
		switch r.category {
		case "kernel":
			kernelCount++
		case "build":
			buildCount++
		}
		if r.devOnly {
			devCount++
		}
		if r.malware {
			malwareCount++
			continue
		}
		totalVulns++
		if r.kev {
			kevCount++
		}
		switch checker.SeverityTier(r.severity, r.cvss) {
		case checker.TierCritical:
			critical++
		case checker.TierHigh:
			high++
		case checker.TierMedium:
			medium++
		case checker.TierLow:
			low++
		default:
			unrated++
		}
	}
	totalVulnPkgs := len(vulnPkgs)

	if totalVulns == 0 && malwareCount == 0 {
		if len(result.Errors) > 0 {
			fmt.Fprintln(w, "Errors:")
			for _, e := range result.Errors {
				fmt.Fprintf(w, "  - %s\n", termsafe.Text(e))
			}
			fmt.Fprintln(w)
		}
		fmt.Fprintln(w, "No vulnerabilities or malware found.")
		return
	}

	// Print header. PACKAGE is wider than a bare package name needs (20, not
	// 15) because a collapsed row's "sourcepkg(N pkgs)" display runs longer
	// than any single binary package name it replaces.
	fmt.Fprintf(w, "   %-11s %-21s %-10s %-20s %-4s  %-20s %5s  %5s  %s\n",
		"ECOSYSTEM", "PACKAGE", "VERSION", "SOURCE", "DB", "VULN ID", "CVSS", "EPSS", "SUMMARY")
	fmt.Fprintf(w, "   %-11s %-21s %-10s %-20s %-4s  %-20s %5s  %5s  %s\n",
		strings.Repeat("─", 10),
		strings.Repeat("─", 20),
		strings.Repeat("─", 9),
		strings.Repeat("─", 20),
		strings.Repeat("─", 3),
		strings.Repeat("─", 19),
		strings.Repeat("─", 4),
		strings.Repeat("─", 4),
		strings.Repeat("─", 14))

	hasApproximate := false
	hasKev := false
	hasMalware := false
	hasCollapsed := false
	hasMixedVersion := false
	for _, r := range rows {
		// Column 1 is what makes a finding urgent, column 2 is what makes it
		// (ir)relevant to this image; they are independent, so each gets its
		// own character rather than competing for one.
		marker := ' '
		switch {
		case r.malware:
			marker = '#'
			hasMalware = true
		case r.kev:
			marker = '!'
			hasKev = true
		case r.approximate:
			marker = '~'
			hasApproximate = true
		}
		categoryMark := ' '
		switch r.category {
		case "kernel":
			categoryMark = 'K'
		case "build":
			categoryMark = 'B'
		}
		if r.devOnly {
			categoryMark = 'D'
		}

		// A collapsed row names the source package, not an arbitrary one of its
		// binary packages: most multi-binary sources have no binary package
		// sharing the source's own name (glibc -> libc6/libc6-dev/..., no
		// package literally named "glibc"), so there is no principled way to
		// pick one binary name to stand for the group. The source package name
		// is always meaningful and always available, since it is the key this
		// row was collapsed on.
		pkgDisplay := r.pkg
		if r.extraPkgs > 0 {
			pkgDisplay = fmt.Sprintf("%s(%d pkgs)", r.sourcePkg, r.extraPkgs+1)
			hasCollapsed = true
		}
		summary := truncate(r.summary, 40)
		cvssDisplay := "-"
		if r.cvss > 0 {
			cvssDisplay = fmt.Sprintf("%.1f", r.cvss)
		}
		epssDisplay := "-"
		if r.epss > 0 {
			epssDisplay = fmt.Sprintf("%.3f", r.epss)
		}
		// A collapsed group's binary packages usually share one version, since
		// they are built together -- but not always (util-linux's binary
		// packages carry different version strings across a Debian source
		// rename). Showing one of them as if it applied to the whole group
		// would misstate which version is actually affected.
		versionDisplay := r.version
		if r.versionMixed {
			versionDisplay = "multiple"
			hasMixedVersion = true
		}
		fmt.Fprintf(w, "%c%c %-11s %-21s %-10s %-20s %-4s  %-20s %5s  %5s  %s\n",
			marker, categoryMark, r.ecosystem, truncate(pkgDisplay, 20), truncate(versionDisplay, 9),
			r.sourceDisp, r.dbSource, truncate(r.vulnID, 19), cvssDisplay, epssDisplay, summary)
	}

	if hasApproximate || hasKev || hasMalware || kernelCount > 0 || buildCount > 0 || devCount > 0 || hasCollapsed || hasMixedVersion {
		fmt.Fprintln(w)
		if hasMalware {
			fmt.Fprintln(w, "# = malicious package (OSSF Malicious Packages)")
		}
		if hasKev {
			fmt.Fprintln(w, "! = in CISA Known Exploited Vulnerabilities (KEV) catalog")
		}
		if hasApproximate {
			fmt.Fprintln(w, "~ = approximate match (version could not be normalized, showing all vulnerabilities for this package)")
		}
		if kernelCount > 0 {
			fmt.Fprintln(w, "K = kernel headers (the host kernel runs, not this package's code)")
		}
		if buildCount > 0 {
			fmt.Fprintln(w, "B = build toolchain (compiler, linker or development headers left from a build stage)")
		}
		if devCount > 0 {
			fmt.Fprintln(w, "D = dev/test-only dependency (not in a production build, but runs on developer machines and CI)")
		}
		if hasCollapsed {
			fmt.Fprintln(w, "(N pkgs) = the same vulnerability in N binary packages built from this source package (PACKAGE names the source package)")
		}
		if hasMixedVersion {
			fmt.Fprintln(w, "multiple = the binary packages in this row do not share one version")
		}
		fmt.Fprintln(w, "DB = data source (osv = Open Source Vulnerabilities, nvd = NIST NVD, advisory = Vendor Advisory)")
		fmt.Fprintln(w, "EPSS = Exploit Prediction Scoring System probability (0.000–1.000)")
	}

	fmt.Fprintln(w)
	totalFindings := totalVulns + malwareCount
	fmt.Fprintf(w, "Summary: %d packages with %d findings", totalVulnPkgs, totalFindings)
	extras := []string{}
	if malwareCount > 0 {
		extras = append(extras, fmt.Sprintf("%d malware", malwareCount))
	}
	if kevCount > 0 {
		extras = append(extras, fmt.Sprintf("%d KEV", kevCount))
	}
	if len(extras) > 0 {
		fmt.Fprintf(w, " (%s)", strings.Join(extras, ", "))
	}
	fmt.Fprintln(w)
	if malwareCount > 0 {
		fmt.Fprintf(w, "  Malware:          %d\n", malwareCount)
	}
	fmt.Fprintf(w, "  Critical:         %d\n", critical)
	fmt.Fprintf(w, "  High:             %d\n", high)
	fmt.Fprintf(w, "  Medium:           %d\n", medium)
	fmt.Fprintf(w, "  Low:              %d\n", low)
	if unrated > 0 {
		fmt.Fprintf(w, "  N/A (unrated):    %d\n", unrated)
	}
	if kernelCount > 0 || buildCount > 0 {
		parts := []string{}
		if kernelCount > 0 {
			parts = append(parts, fmt.Sprintf("kernel %d", kernelCount))
		}
		if buildCount > 0 {
			parts = append(parts, fmt.Sprintf("build %d", buildCount))
		}
		fmt.Fprintf(w, "  Non-runtime:      %d (%s)\n", kernelCount+buildCount, strings.Join(parts, ", "))
		fmt.Fprintln(w, "  (counted above; re-run with --runtime-only to exclude them)")
	}
	if devCount > 0 {
		fmt.Fprintf(w, "  Dev/test-only:    %d (counted above)\n", devCount)
	}

	if len(result.Errors) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "Errors:")
		for _, e := range result.Errors {
			fmt.Fprintf(w, "  - %s\n", termsafe.Text(e))
		}
	}
}

// jsonPackageResult is checker.PackageResult enriched with the same
// classification metadata PrintTable uses to group and tag rows. It lives
// here rather than as fields on checker.PackageResult itself since that type
// is also used outside reporting and carries no dependency on inventory
// classification.
type jsonPackageResult struct {
	checker.PackageResult
	// SourcePackage/Category mirror inventory.Package's fields of the same
	// name -- see collector.classifyNonRuntime. Category is "" for a normal
	// runtime package.
	SourcePackage string `json:"sourcePackage,omitempty"`
	Category      string `json:"category,omitempty"`
	// Scope mirrors inventory.Package.Scope: "excluded" for a dev/test-only
	// dependency (or a non-runtime OS package, which also has a Category).
	Scope string `json:"scope,omitempty"`
}

// jsonSummary carries derived counts a script would otherwise have to
// recompute itself.
type jsonSummary struct {
	// AggregatedFindings is len(buildRows(...)): the number of rows
	// PrintTable would show for the same result and options -- one per
	// (source package, vulnerability) rather than one per binary package.
	AggregatedFindings int `json:"aggregatedFindings"`
	// UncheckedPackages is how many packages were in a batch search that
	// failed even after retries, so their findings are missing. 0 means the
	// check was complete.
	UncheckedPackages int `json:"uncheckedPackages"`
}

// PrintJSON writes the check result and local findings as JSON to w. Each
// result carries sourcePackage/category, and opts.RuntimeOnly drops results
// on non-runtime packages the same way PrintTable does -- so a script
// consuming --format json sees the same picture as the table and the CI exit
// code (report.HasFindings), instead of always the unfiltered raw result.
//
// Results keep full per-binary-package granularity (unlike the table, which
// collapses a shared source package into one row): a script may want to know
// exactly which binary packages are affected, and can group by
// sourcePackage itself using the field this now carries. summary.aggregatedFindings
// gives the collapsed count without requiring that regrouping.
func PrintJSON(w io.Writer, inv *inventory.Inventory, result *checker.CheckResult, findings []detector.Finding, opts Options) error {
	meta := make(map[string]inventory.Package, len(inv.Packages))
	for _, p := range inv.Packages {
		meta[p.Name+"\t"+p.Version+"\t"+p.Ecosystem] = p
	}

	results := make([]jsonPackageResult, 0, len(result.Results))
	for _, r := range result.Results {
		m := meta[r.Package+"\t"+r.Version+"\t"+r.Ecosystem]
		if opts.RuntimeOnly && m.Category != "" {
			continue
		}
		results = append(results, jsonPackageResult{
			PackageResult: r,
			SourcePackage: m.SourcePackage,
			Category:      m.Category,
			Scope:         m.Scope,
		})
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	out := struct {
		Hostname      string              `json:"hostname"`
		Results       []jsonPackageResult `json:"results"`
		Errors        []string            `json:"errors,omitempty"`
		Coverage      checker.Coverage    `json:"coverage"`
		Summary       jsonSummary         `json:"summary"`
		LocalFindings []detector.Finding  `json:"localFindings,omitempty"`
	}{
		Hostname:      result.Hostname,
		Results:       results,
		Errors:        result.Errors,
		Coverage:      result.Coverage,
		Summary:       jsonSummary{AggregatedFindings: len(buildRows(inv, result, opts)), UncheckedPackages: result.Unchecked},
		LocalFindings: findings,
	}
	return enc.Encode(out)
}

// PrintFindings writes local security findings (GlassWorm, Dependency Confusion)
// to w in a human-readable table format.
func PrintFindings(w io.Writer, findings []detector.Finding) {
	if len(findings) == 0 {
		return
	}

	findings = slices.Clone(findings)
	for i, f := range findings {
		findings[i].File, findings[i].Detail = termsafe.Text(f.File), termsafe.Text(f.Detail)
	}

	// TYPE and FILE are sized to their longest value rather than truncated:
	// the file path is what a reviewer acts on, so cutting it would lose the
	// one thing the row is for, and fixed widths misaligned every row whose
	// type ("malicious-install") or path ran past them.
	typeW, fileW := len("TYPE"), len("FILE")
	for _, f := range findings {
		typeW = max(typeW, utf8.RuneCountInString(f.Type))
		fileW = max(fileW, utf8.RuneCountInString(f.File))
	}
	rowFmt := fmt.Sprintf("%%s %%-%ds %%-%ds %%4s  %%-8s  %%s\n", typeW, fileW)

	fmt.Fprintln(w)
	fmt.Fprintln(w, "Local Security Findings")
	fmt.Fprintln(w, "=======================")
	fmt.Fprintf(w, rowFmt, " ", "TYPE", "FILE", "LINE", "SEVERITY", "DETAIL")
	fmt.Fprintf(w, rowFmt, " ",
		strings.Repeat("─", typeW),
		strings.Repeat("─", fileW),
		strings.Repeat("─", 4),
		strings.Repeat("─", 8),
		strings.Repeat("─", 20))

	typePrefixes := map[string]string{
		"glassworm":          "G",
		"dep-confusion":      "D",
		"malicious-install":  "M",
		"cicd-poisoning":     "C",
		"hardcoded-secrets":  "S",
		"lockfile-integrity": "L",
	}
	typeCounts := make(map[string]int)

	for _, f := range findings {
		typeCounts[f.Type]++
		prefix := typePrefixes[f.Type]
		if prefix == "" {
			prefix = "?"
		}

		lineStr := "-"
		if f.Line > 0 {
			lineStr = fmt.Sprintf("%d", f.Line)
		}

		fmt.Fprintf(w, rowFmt, prefix, f.Type, f.File, lineStr, f.Severity, truncate(f.Detail, 60))
	}

	fmt.Fprintln(w)
	legends := []struct{ typ, label string }{
		{"glassworm", "G = GlassWorm (invisible/zero-width character injection)"},
		{"dep-confusion", "D = Dependency Confusion (private package resolvable from public registry)"},
		{"malicious-install", "M = Malicious Install (malicious lifecycle script or setup.py)"},
		{"cicd-poisoning", "C = CI/CD Poisoning (pipeline script injection or tampering)"},
		{"hardcoded-secrets", "S = Hardcoded Secrets (credentials or tokens in source code)"},
		{"lockfile-integrity", "L = Lock File Integrity (tampered or inconsistent lock file)"},
	}
	for _, l := range legends {
		if typeCounts[l.typ] > 0 {
			fmt.Fprintln(w, l.label)
		}
	}

	fmt.Fprintf(w, "\nLocal findings: %d", len(findings))
	extras := []string{}
	for _, l := range legends {
		if typeCounts[l.typ] > 0 {
			extras = append(extras, fmt.Sprintf("%d %s", typeCounts[l.typ], l.typ))
		}
	}
	if len(extras) > 0 {
		fmt.Fprintf(w, " (%s)", strings.Join(extras, ", "))
	}
	fmt.Fprintln(w)
}

// PrintFindingsJSON writes only local findings as JSON to w.
func PrintFindingsJSON(w io.Writer, findings []detector.Finding) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	out := struct {
		LocalFindings []detector.Finding `json:"localFindings"`
	}{
		LocalFindings: findings,
	}
	return enc.Encode(out)
}

// truncate shortens s to at most max characters, ending in "...". It counts
// runes, not bytes, so it never splits a multi-byte character (an em dash in
// a finding's detail, non-ASCII text in an advisory summary) — and runes are
// also what fmt's %-Ns padding counts, so truncated columns stay aligned.
func truncate(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max-3]) + "..."
}
