// Package trivy runs the Trivy Kubernetes scanner when the binary is installed.
package trivy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/deepak-muley/k8s-cluster-posture/internal/catalog"
	"github.com/deepak-muley/k8s-cluster-posture/internal/collect"
	"github.com/deepak-muley/k8s-cluster-posture/internal/model"
	"github.com/deepak-muley/k8s-cluster-posture/internal/runexec"
)

// Options configures one Trivy invocation.
// The kube context comes from the process environment, the same way kubectl does.
type Options struct {
	Kubeconfig string
	Namespace  string
	Scanners   string
	Timeout    time.Duration
	SkipImages bool
	Parallel   int
	Severity   string
	Runner     runexec.Runner
}

// Invocation is one `trivy k8s` command.
// Config checks do not download images. The image command does, and that is the slow scan.
type Invocation struct {
	Name       string
	Scanners   string
	Timeout    time.Duration
	SkipImages bool
	Parallel   int
	Severity   string
}

// Invocations is the order the CLI runs trivy.
// Config runs first so its findings survive when image scanning is killed.
// configTimeout and imageTimeout are the trivy --timeout values.
func Invocations(configTimeout, imageTimeout time.Duration) []Invocation {
	return []Invocation{
		{Name: "config", Scanners: "misconfig,secret,rbac", Timeout: configTimeout, SkipImages: true},
		// --parallel 1 keeps image scans off Trivy's default of 5. Those
		// workers lock the same filesystem cache. On macOS the lock is not
		// reentrant, and each extra worker fails with "cache may be in use
		// by another process".
		{Name: "images", Scanners: "vuln,secret", Timeout: imageTimeout, Parallel: 1},
	}
}

// Options copies base and applies this invocation's scanners and timeout.
func (inv Invocation) Options(base Options) Options {
	base.Scanners = inv.Scanners
	base.Timeout = inv.Timeout
	base.SkipImages = inv.SkipImages
	base.Parallel = inv.Parallel
	base.Severity = inv.Severity
	return base
}

// Part is one invocation's findings and collector status.
type Part struct {
	Name     string
	Findings []model.Finding
	Vulns    []model.Vulnerability
	Status   model.Collector
}

// Collect runs `trivy k8s` and converts failures into findings.
// A missing binary is a skipped collector, not a scan failure.
// Vulnerabilities are the image CVEs, one row per CVE, package version, and workload.
func Collect(ctx context.Context, opt Options) ([]model.Finding, []model.Vulnerability, model.Collector) {
	runner := opt.Runner
	if runner == nil {
		runner = runexec.Local{}
	}
	path, err := runner.LookPath("trivy")
	if err != nil {
		return nil, nil, model.Collector{Name: "trivy", Status: "skipped", Detail: "trivy not found on PATH"}
	}
	stdout, stderr, runErr := runner.Run(ctx, path, args(opt), nil)
	findings, vulns, parseErr := Parse(extractJSON(stdout))
	if parseErr != nil {
		detail := parseErr.Error()
		if runErr != nil {
			detail = runErr.Error() + ": " + detail
		}
		if tail := tailText(stderr, 400); tail != "" {
			detail += ": " + tail
		}
		return nil, nil, model.Collector{Name: "trivy", Status: "error", Detail: detail}
	}
	status := model.Collector{Name: "trivy", Status: "ran"}
	if runErr != nil {
		status.Detail = "trivy exited non-zero; JSON findings were parsed"
	}
	return findings, vulns, status
}

// Combine merges invocation results.
// A config success is kept when the image command fails. The same control on
// the same resource is kept once, preferring the longer evidence string.
func Combine(parts []Part) ([]model.Finding, []model.Vulnerability, model.Collector) {
	status := model.Collector{Name: "trivy", Status: "ran"}
	if len(parts) == 0 {
		return nil, nil, model.Collector{Name: "trivy", Status: "error", Detail: "no trivy scans ran"}
	}
	seen := map[string]int{}
	var findings []model.Finding
	var vulns []model.Vulnerability
	var details []string
	ran := false
	allSkipped := true
	for _, part := range parts {
		if part.Status.Status != "skipped" {
			allSkipped = false
		}
		if part.Status.Status == "ran" {
			ran = true
		}
		if detail := partDetail(part); detail != "" {
			details = append(details, detail)
		}
		for _, finding := range part.Findings {
			key := finding.ControlID + "\x00" + finding.Resource
			if i, ok := seen[key]; ok {
				if len(finding.Evidence) > len(findings[i].Evidence) {
					findings[i] = finding
				}
				continue
			}
			seen[key] = len(findings)
			findings = append(findings, finding)
		}
		vulns = append(vulns, part.Vulns...)
	}
	if allSkipped {
		status.Status = "skipped"
		status.Detail = parts[0].Status.Detail
		return nil, nil, status
	}
	if !ran {
		status.Status = "error"
	}
	status.Detail = strings.Join(details, "; ")
	return findings, dedupeVulns(vulns), status
}

func partDetail(part Part) string {
	if part.Status.Status == "skipped" || part.Status.Detail == "" {
		return ""
	}
	if part.Name == "" {
		return part.Status.Detail
	}
	return part.Name + ": " + part.Status.Detail
}

func args(opt Options) []string {
	// Config uses misconfig, secret, and rbac with --skip-images, so it does
	// not download container images. The image command scans vulnerabilities
	// and secrets inside images. Image CVEs land in the report as TRIVY-VULN.
	// RBAC checks are misconfigurations on Role, RoleBinding, ClusterRole,
	// and ClusterRoleBinding. The node OS image is not part of this scan.
	// --disable-node-collector skips the privileged node-collector Job.
	// That Job's active deadline is about five minutes and is not the
	// client --timeout. On kind it usually dies with DeadlineExceeded
	// while pulling ghcr.io/aquasecurity/node-collector, and Trivy then
	// exits with no JSON, dropping the other results. Node filesystem
	// checks are host facts this scanner leaves not_assessable.
	// --list-all-pkgs=false keeps package inventories out of the JSON.
	// The report only records vulnerabilities.
	timeout := opt.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Minute
	}
	scanners := opt.Scanners
	if scanners == "" {
		scanners = "misconfig,secret,rbac"
	}
	out := []string{
		"k8s",
		"--timeout", formatTimeout(timeout),
		"--disable-node-collector",
		"--no-progress",
		"--list-all-pkgs=false",
		"--format", "json",
		"--report", "all",
		"--scanners", scanners,
	}
	if opt.SkipImages {
		out = append(out, "--skip-images")
	}
	if opt.Parallel > 0 {
		out = append(out, "--parallel", fmt.Sprintf("%d", opt.Parallel))
	}
	if opt.Kubeconfig != "" {
		out = append(out, "--kubeconfig", opt.Kubeconfig)
	}
	if opt.Namespace != "" {
		out = append(out, "--include-namespaces", opt.Namespace)
	}
	return out
}

func formatTimeout(d time.Duration) string {
	if d > 0 && d%time.Minute == 0 {
		return fmt.Sprintf("%dm", int(d/time.Minute))
	}
	return d.String()
}

// Command is the trivy invocation Collect will run.
func Command(opt Options) string {
	return runexec.Format("trivy", args(opt))
}

// SummaryInvocations are terminal commands for the Trivy scans and each scanner.
// The scan entries match what posture scan runs. The scanner entries run one
// scanner at a time. None of them pass --format json.
func SummaryInvocations(configTimeout, imageTimeout time.Duration) []Invocation {
	return []Invocation{
		{Name: "scan config", Scanners: "misconfig,secret,rbac", Timeout: configTimeout, SkipImages: true},
		{Name: "scan images", Scanners: "vuln,secret", Timeout: imageTimeout, Parallel: 1},
		{Name: "scanner misconfig", Scanners: "misconfig", Timeout: configTimeout, SkipImages: true},
		{Name: "scanner secret", Scanners: "secret", Timeout: configTimeout, SkipImages: true},
		{Name: "scanner rbac", Scanners: "rbac", Timeout: configTimeout, SkipImages: true},
		{Name: "scanner vuln", Scanners: "vuln", Timeout: imageTimeout, Parallel: 1},
		{Name: "scanner image-secret", Scanners: "secret", Timeout: imageTimeout, Parallel: 1},
	}
}

// CVESummaryInvocations lists image CVEs one CVSS band at a time.
// Trivy severity labels use the CVSS v3 ranges the report uses: critical is
// 9.0-10.0, high is 7.0-8.9, medium is 4.0-6.9, and low is 0.1-3.9.
func CVESummaryInvocations(imageTimeout time.Duration) []Invocation {
	return []Invocation{
		{Name: "cve critical (CVSS 9.0-10.0)", Scanners: "vuln", Timeout: imageTimeout, Parallel: 1, Severity: "CRITICAL"},
		{Name: "cve high (CVSS 7.0-8.9)", Scanners: "vuln", Timeout: imageTimeout, Parallel: 1, Severity: "HIGH"},
		{Name: "cve medium (CVSS 4.0-6.9)", Scanners: "vuln", Timeout: imageTimeout, Parallel: 1, Severity: "MEDIUM"},
		{Name: "cve low (CVSS 0.1-3.9)", Scanners: "vuln", Timeout: imageTimeout, Parallel: 1, Severity: "LOW"},
	}
}

// SummaryCommand is the terminal form of one Trivy invocation.
// It uses --report summary and does not pass --format json.
func SummaryCommand(opt Options) string {
	return runexec.Format("trivy", summaryArgs(opt))
}

func summaryArgs(opt Options) []string {
	timeout := opt.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Minute
	}
	scanners := opt.Scanners
	if scanners == "" {
		scanners = "misconfig,secret,rbac"
	}
	out := []string{
		"k8s",
		"--timeout", formatTimeout(timeout),
		"--disable-node-collector",
	}
	if opt.SkipImages {
		out = append(out, "--skip-images")
	}
	if opt.Parallel > 0 {
		out = append(out, "--parallel", fmt.Sprintf("%d", opt.Parallel))
	}
	if opt.Severity != "" {
		out = append(out, "--severity", opt.Severity)
	}
	out = append(out, "--report", "summary", "--scanners", scanners)
	if opt.Kubeconfig != "" {
		out = append(out, "--kubeconfig", opt.Kubeconfig)
	}
	if opt.Namespace != "" {
		out = append(out, "--include-namespaces", opt.Namespace)
	}
	return out
}

type report struct {
	SchemaVersion int        `json:"SchemaVersion"`
	ClusterName   string     `json:"ClusterName"`
	Resources     []resource `json:"Resources"`
	Results       []result   `json:"Results"`
}

type resource struct {
	Namespace string   `json:"Namespace"`
	Kind      string   `json:"Kind"`
	Name      string   `json:"Name"`
	Results   []result `json:"Results"`
}

type result struct {
	Target            string             `json:"Target"`
	Misconfigurations []misconfiguration `json:"Misconfigurations"`
	Vulnerabilities   []vulnerability    `json:"Vulnerabilities"`
	Secrets           []secretFinding    `json:"Secrets"`
}

type misconfiguration struct {
	ID         string `json:"ID"`
	Title      string `json:"Title"`
	Message    string `json:"Message"`
	Severity   string `json:"Severity"`
	PrimaryURL string `json:"PrimaryURL"`
	Status     string `json:"Status"`
	Resolution string `json:"Resolution"`
}

type cvssScoreSet struct {
	V2Score float64 `json:"V2Score"`
	V3Score float64 `json:"V3Score"`
}

type vulnerability struct {
	VulnerabilityID  string                  `json:"VulnerabilityID"`
	PkgName          string                  `json:"PkgName"`
	InstalledVersion string                  `json:"InstalledVersion"`
	FixedVersion     string                  `json:"FixedVersion"`
	Severity         string                  `json:"Severity"`
	Title            string                  `json:"Title"`
	PrimaryURL       string                  `json:"PrimaryURL"`
	CVSS             map[string]cvssScoreSet `json:"CVSS"`
}

type secretFinding struct {
	RuleID   string `json:"RuleID"`
	Title    string `json:"Title"`
	Severity string `json:"Severity"`
	Category string `json:"Category"`
}

// Parse converts a Trivy cluster JSON report into findings and image CVEs.
func Parse(data []byte) ([]model.Finding, []model.Vulnerability, error) {
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return nil, nil, errors.New("trivy returned empty output")
	}
	var rep report
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, nil, fmt.Errorf("trivy JSON: %w", err)
	}
	if rep.Resources == nil && rep.Results == nil && rep.SchemaVersion == 0 && rep.ClusterName == "" {
		return nil, nil, errors.New("trivy JSON did not match the cluster report schema")
	}
	var findings []model.Finding
	var vulns []model.Vulnerability
	if len(rep.Resources) == 0 && len(rep.Results) > 0 {
		f, v := findingsFromResult("", "", "", rep.Results)
		findings = append(findings, f...)
		vulns = append(vulns, v...)
	}
	for _, res := range rep.Resources {
		f, v := findingsFromResult(res.Namespace, res.Kind, res.Name, res.Results)
		findings = append(findings, f...)
		vulns = append(vulns, v...)
	}
	return findings, dedupeVulns(vulns), nil
}

func findingsFromResult(namespace, kind, name string, results []result) ([]model.Finding, []model.Vulnerability) {
	ref := resourceRef(namespace, kind, name)
	var out []model.Finding
	var vulns []vulnerability
	var secrets []secretFinding
	for _, result := range results {
		for _, mis := range result.Misconfigurations {
			if !strings.EqualFold(mis.Status, "FAIL") {
				continue
			}
			evidence := mis.Message
			if evidence == "" {
				evidence = mis.Title
			}
			finding := model.Finding{
				Title:       mis.Title,
				Status:      model.StatusFail,
				Severity:    collect.ParseSeverity(mis.Severity),
				Resource:    ref,
				Scope:       scopeOf(namespace),
				Evidence:    evidence,
				DocURL:      mis.PrimaryURL,
				Remediation: mis.Resolution,
				Source:      model.SourceTrivy,
			}
			id := mis.ID
			if id == "" {
				id = "MISCONFIG"
			}
			if mapped := trivyControlID(mis); mapped != "" {
				finding = collect.ApplyMappedControl(finding, "TRIVY-"+id, mapped)
			} else {
				finding = collect.ApplyMappedControl(finding, "TRIVY-"+id, mis.Title)
			}
			out = append(out, finding)
		}
		vulns = append(vulns, result.Vulnerabilities...)
		secrets = append(secrets, result.Secrets...)
	}
	if len(vulns) > 0 {
		out = append(out, vulnFinding(ref, namespace, vulns))
	}
	if len(secrets) > 0 {
		out = append(out, secretSummary(ref, namespace, secrets))
	}
	return out, imageVulnerabilities(ref, vulns)
}

func trivyControlID(mis misconfiguration) string {
	switch mis.ID {
	case "KSV001":
		return "privilege escalation"
	case "KSV003":
		return "capabilities"
	case "KSV009":
		return "host network"
	case "KSV012":
		return "run as non-root"
	case "KSV013":
		return "image tag latest"
	case "KSV016":
		return "memory limit"
	case "KSV017":
		return "privileged container"
	case "KSV023":
		text := strings.ToLower(mis.Title + " " + mis.Message)
		if strings.Contains(text, "docker.sock") || strings.Contains(text, "containerd.sock") {
			return "docker.sock host path"
		}
		return "host path"
	default:
		return ""
	}
}

func imageVulnerabilities(ref string, vulns []vulnerability) []model.Vulnerability {
	var out []model.Vulnerability
	for _, vuln := range vulns {
		if vuln.VulnerabilityID == "" {
			continue
		}
		out = append(out, model.Vulnerability{
			ID:               vuln.VulnerabilityID,
			Title:            vuln.Title,
			Severity:         knownSeverity(vuln.Severity),
			Score:            cvssScore(vuln),
			Package:          vuln.PkgName,
			InstalledVersion: vuln.InstalledVersion,
			FixedVersion:     vuln.FixedVersion,
			Resource:         ref,
			URL:              vuln.PrimaryURL,
		})
	}
	return out
}

// cvssScore prefers the NVD v3 score, then any vendor v3 score, then v2.
func cvssScore(vuln vulnerability) float64 {
	if nvd, ok := vuln.CVSS["nvd"]; ok && nvd.V3Score > 0 {
		return nvd.V3Score
	}
	var best float64
	for _, info := range vuln.CVSS {
		if info.V3Score > best {
			best = info.V3Score
		}
	}
	if best > 0 {
		return best
	}
	for _, info := range vuln.CVSS {
		if info.V2Score > best {
			best = info.V2Score
		}
	}
	return best
}

func knownSeverity(raw string) model.Severity {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical", "high", "medium", "low":
		return collect.ParseSeverity(raw)
	default:
		return ""
	}
}

func dedupeVulns(in []model.Vulnerability) []model.Vulnerability {
	type key struct {
		id, pkg, ver, res string
	}
	best := map[key]model.Vulnerability{}
	var order []key
	for _, vuln := range in {
		k := key{vuln.ID, vuln.Package, vuln.InstalledVersion, vuln.Resource}
		prev, ok := best[k]
		if !ok {
			order = append(order, k)
			best[k] = vuln
			continue
		}
		if vuln.Score > prev.Score {
			best[k] = vuln
		}
	}
	out := make([]model.Vulnerability, 0, len(order))
	for _, k := range order {
		out = append(out, best[k])
	}
	return out
}

func vulnFinding(ref, namespace string, vulns []vulnerability) model.Finding {
	counts := map[model.Severity]int{}
	var samples []string
	highest := model.SeverityInfo
	for _, vuln := range vulns {
		sev := collect.ParseSeverity(vuln.Severity)
		counts[sev]++
		if model.SeverityRank(sev) > model.SeverityRank(highest) {
			highest = sev
		}
		if len(samples) < 5 && vuln.VulnerabilityID != "" {
			samples = append(samples, vuln.VulnerabilityID+" "+vuln.PkgName)
		}
	}
	evidence := fmt.Sprintf("critical=%d high=%d medium=%d low=%d",
		counts[model.SeverityCritical], counts[model.SeverityHigh], counts[model.SeverityMedium], counts[model.SeverityLow])
	if len(samples) > 0 {
		evidence += "; examples: " + strings.Join(samples, ", ")
	}
	return model.Finding{
		ControlID:   "TRIVY-VULN",
		Domain:      catalog.DomainEcosystem,
		Title:       "Image vulnerabilities",
		Status:      model.StatusFail,
		Severity:    highest,
		Resource:    ref,
		Scope:       scopeOf(namespace),
		Evidence:    evidence,
		Remediation: "Rebuild the image with patched packages and pin it by digest.",
		Source:      model.SourceTrivy,
	}
}

func secretSummary(ref, namespace string, secrets []secretFinding) model.Finding {
	highest := model.SeverityInfo
	var parts []string
	for _, secret := range secrets {
		sev := collect.ParseSeverity(secret.Severity)
		if model.SeverityRank(sev) > model.SeverityRank(highest) {
			highest = sev
		}
		label := secret.RuleID
		if secret.Title != "" {
			if label != "" {
				label += ": " + secret.Title
			} else {
				label = secret.Title
			}
		}
		if label == "" {
			label = secret.Category
		}
		if label != "" {
			parts = append(parts, label)
		}
	}
	return model.Finding{
		ControlID:   "TRIVY-SECRET",
		Domain:      catalog.DomainEcosystem,
		Title:       "Secret material in scanned objects",
		Status:      model.StatusFail,
		Severity:    highest,
		Resource:    ref,
		Scope:       scopeOf(namespace),
		Evidence:    strings.Join(parts, ", "),
		Remediation: "Remove the credential from the image or manifest and rotate it.",
		Source:      model.SourceTrivy,
	}
}

func resourceRef(namespace, kind, name string) string {
	if kind == "" && name == "" {
		return ""
	}
	if namespace == "" {
		return kind + "/" + name
	}
	return namespace + "/" + kind + "/" + name
}

func scopeOf(namespace string) model.Scope {
	switch namespace {
	case "":
		return model.ScopeCluster
	case "kube-system", "kube-public", "kube-node-lease":
		return model.ScopePlatform
	default:
		return model.ScopeWorkload
	}
}

func extractJSON(raw []byte) []byte {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] == '{' || raw[0] == '[' {
		return raw
	}
	start := bytes.IndexByte(raw, '{')
	end := bytes.LastIndexByte(raw, '}')
	if start >= 0 && end > start {
		return raw[start : end+1]
	}
	return raw
}

func tailText(raw []byte, n int) string {
	s := strings.TrimSpace(string(raw))
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}
