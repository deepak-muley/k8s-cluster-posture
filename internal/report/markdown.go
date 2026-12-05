package report

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/deepak-muley/k8s-cluster-posture/internal/catalog"
	"github.com/deepak-muley/k8s-cluster-posture/internal/model"
)

// Markdown renders the human report.
// The contents index is first. Image CVEs, grouped by CVSS severity, follow
// it and come before the cluster summary and control sections.
func Markdown(rep model.Report) string {
	var body strings.Builder
	slugs := newSlugger()
	// The preview slugs the title and the contents heading before the body.
	slugs.slug("Kubernetes security posture")
	slugs.slug("Contents")
	var heads []heading

	writeCVEs(&body, &heads, slugs, rep)
	writeCluster(&body, &heads, slugs, rep)
	writeCollectors(&body, &heads, slugs, rep)
	writeSummary(&body, &heads, slugs, rep)

	grouped := groupFindings(rep.Findings)
	for _, domain := range domainSequence(grouped) {
		title := catalog.DomainTitle[domain]
		if title == "" {
			title = domain
		}
		note := ""
		if n := countStatus(grouped[domain], model.StatusFail); n > 0 {
			note = countLabel(n, "fail", "fail")
		}
		writeHeading(&body, &heads, slugs, 2, title, note)
		writeDomain(&body, &heads, slugs, grouped[domain])
	}
	if len(rep.Findings) == 0 {
		body.WriteString("\nNo findings.\n")
	}

	var b strings.Builder
	b.WriteString("# Kubernetes security posture\n\n")
	b.WriteString("Point-in-time read-only scan. `not assessable` means the API does not show the fact. It is neither a pass nor a failure.\n\n")
	fmt.Fprintf(&b, "Generated: %s\n\n", rep.GeneratedAt.UTC().Format("2006-01-02T15:04:05Z"))
	writeIndex(&b, heads)
	b.WriteString(body.String())
	return b.String()
}

type heading struct {
	Level int
	Title string
	ID    string
	Note  string
}

func writeIndex(b *strings.Builder, heads []heading) {
	b.WriteString("## Contents\n\n")
	for _, h := range heads {
		indent := strings.Repeat("  ", h.Level-2)
		line := fmt.Sprintf("%s- [%s](#%s)", indent, h.Title, h.ID)
		if h.Note != "" {
			line += " — " + h.Note
		}
		b.WriteString(line + "\n")
	}
	b.WriteString("\n")
}

func writeHeading(b *strings.Builder, heads *[]heading, slugs *slugger, level int, title, note string) {
	id := slugs.slug(title)
	*heads = append(*heads, heading{Level: level, Title: title, ID: id, Note: note})
	if b.Len() > 0 {
		b.WriteString("\n")
	}
	fmt.Fprintf(b, "%s %s\n\n", strings.Repeat("#", level), title)
}

func writeCluster(b *strings.Builder, heads *[]heading, slugs *slugger, rep model.Report) {
	writeHeading(b, heads, slugs, 2, "Cluster", "")
	fmt.Fprintf(b, "- Context: %s\n", dash(rep.Cluster.Context))
	fmt.Fprintf(b, "- Server: %s\n", dash(rep.Cluster.Server))
	fmt.Fprintf(b, "- Version: %s\n", dash(rep.Cluster.Version))
	fmt.Fprintf(b, "- Nodes: %d\n", rep.Cluster.Nodes)
	fmt.Fprintf(b, "- Namespaces: %d\n", rep.Cluster.Namespaces)
	cni := dash(rep.Cluster.CNI)
	if rep.Cluster.CNIEnforcesNetworkPolicy != "" {
		cni += " (NetworkPolicy enforcement: " + rep.Cluster.CNIEnforcesNetworkPolicy + ")"
	}
	fmt.Fprintf(b, "- CNI: %s\n", cni)
	if rep.Cluster.ListErrors != "" {
		fmt.Fprintf(b, "- List errors: %s\n", rep.Cluster.ListErrors)
	}
}

func writeCollectors(b *strings.Builder, heads *[]heading, slugs *slugger, rep model.Report) {
	writeHeading(b, heads, slugs, 2, "Collectors", "")
	if len(rep.Collectors) == 0 {
		b.WriteString("No collectors recorded.\n")
	}
	for _, c := range rep.Collectors {
		line := "- " + c.Name + ": " + c.Status
		if c.Detail != "" {
			line += " — " + c.Detail
		}
		b.WriteString(line + "\n")
	}
}

func writeSummary(b *strings.Builder, heads *[]heading, slugs *slugger, rep model.Report) {
	writeHeading(b, heads, slugs, 2, "Summary", "")
	b.WriteString("| Domain | Fail | Pass | Not assessable | Error |\n")
	b.WriteString("| --- | ---: | ---: | ---: | ---: |\n")
	var fail, pass, na, errs int
	for _, row := range rep.Summary {
		fmt.Fprintf(b, "| %s | %d | %d | %d | %d |\n", row.Title, row.Fail, row.Pass, row.NotAssessable, row.Error)
		fail += row.Fail
		pass += row.Pass
		na += row.NotAssessable
		errs += row.Error
	}
	fmt.Fprintf(b, "| Total | %d | %d | %d | %d |\n", fail, pass, na, errs)
}

func writeDomain(b *strings.Builder, heads *[]heading, slugs *slugger, findings []model.Finding) {
	byControl := map[string][]model.Finding{}
	var order []string
	for _, f := range findings {
		if _, ok := byControl[f.ControlID]; !ok {
			order = append(order, f.ControlID)
		}
		byControl[f.ControlID] = append(byControl[f.ControlID], f)
	}
	for _, id := range order {
		rows := byControl[id]
		var fails, others, passes []model.Finding
		for _, f := range rows {
			switch f.Status {
			case model.StatusFail:
				fails = append(fails, f)
			case model.StatusPass:
				passes = append(passes, f)
			default:
				others = append(others, f)
			}
		}
		if len(fails) == 0 && len(others) == 0 {
			continue
		}
		title := rows[0].Title
		note := controlNote(fails, others)
		writeHeading(b, heads, slugs, 3, id+" "+title, note)
		for _, f := range append(fails, others...) {
			fmt.Fprintf(b, "- **%s** (%s", f.Status, f.Severity)
			if f.Resource != "" {
				fmt.Fprintf(b, ", `%s`", f.Resource)
			}
			if f.Scope != "" {
				fmt.Fprintf(b, ", %s", f.Scope)
			}
			b.WriteString(")\n")
			if f.Evidence != "" {
				fmt.Fprintf(b, "  - Evidence: %s\n", f.Evidence)
			}
			if f.Remediation != "" {
				fmt.Fprintf(b, "  - Remediation: %s\n", f.Remediation)
			}
			if f.DocURL != "" {
				fmt.Fprintf(b, "  - Docs: %s\n", f.DocURL)
			}
			fmt.Fprintf(b, "  - Source: %s", f.Source)
			if len(f.Agreements) > 0 {
				parts := make([]string, len(f.Agreements))
				for i, src := range f.Agreements {
					parts[i] = string(src)
				}
				fmt.Fprintf(b, " (also reported by %s)", strings.Join(parts, ", "))
			}
			b.WriteString("\n")
		}
		b.WriteString("\n")
		_ = passes
	}
	var passed []string
	for _, id := range order {
		onlyPass := true
		evidence := ""
		for _, f := range byControl[id] {
			if f.Status != model.StatusPass {
				onlyPass = false
				break
			}
			if evidence == "" {
				evidence = f.Evidence
			}
		}
		if onlyPass {
			title := byControl[id][0].Title
			if evidence != "" {
				passed = append(passed, fmt.Sprintf("- %s %s — %s", id, title, evidence))
			} else {
				passed = append(passed, fmt.Sprintf("- %s %s", id, title))
			}
		}
	}
	if len(passed) > 0 {
		writeHeading(b, heads, slugs, 3, "Passed", "")
		b.WriteString(strings.Join(passed, "\n"))
		b.WriteString("\n")
	}
}

func controlNote(fails, others []model.Finding) string {
	if len(fails) > 0 {
		return countLabel(len(fails), "fail", "fail")
	}
	if len(others) == 0 {
		return ""
	}
	status := string(others[0].Status)
	same := true
	for _, f := range others[1:] {
		if string(f.Status) != status {
			same = false
			break
		}
	}
	if same {
		return countLabel(len(others), status, status)
	}
	return countLabel(len(others), "other", "other")
}

func countStatus(findings []model.Finding, status model.Status) int {
	n := 0
	for _, f := range findings {
		if f.Status == status {
			n++
		}
	}
	return n
}

func countLabel(n int, singular, plural string) string {
	if n == 1 {
		return "1 " + singular
	}
	return fmt.Sprintf("%d %s", n, plural)
}

type cveGroup struct {
	title string
	rows  []cveRow
}

type cveRow struct {
	id        string
	title     string
	url       string
	score     float64
	packages  []string
	workloads []string
}

func writeCVEs(b *strings.Builder, heads *[]heading, slugs *slugger, rep model.Report) {
	groups := groupCVEs(rep.Vulnerabilities)
	total := 0
	for _, g := range groups {
		total += len(g.rows)
	}
	note := ""
	if total > 0 {
		note = countLabel(total, "CVE", "CVEs")
	}
	writeHeading(b, heads, slugs, 2, "CVEs by CVSS", note)
	if total == 0 {
		msg := "No image CVEs were collected."
		if detail := trivyCollectorNote(rep); detail != "" {
			msg += " Trivy: " + detail + "."
		}
		b.WriteString(msg + "\n")
		return
	}
	b.WriteString("Distinct image CVEs, grouped by CVSS v3 score. The score is the NVD v3 score when Trivy reports one, otherwise the highest vendor score. A CVE is listed once.\n\n")
	for _, g := range groups {
		if len(g.rows) == 0 {
			continue
		}
		writeHeading(b, heads, slugs, 3, g.title, countLabel(len(g.rows), "CVE", "CVEs"))
		writeCVETable(b, g.rows)
	}
}

func trivyCollectorNote(rep model.Report) string {
	for _, c := range rep.Collectors {
		if c.Name != "trivy" || c.Status == "ran" {
			continue
		}
		if c.Detail != "" {
			return c.Status + " — " + c.Detail
		}
		if c.Status != "" {
			return c.Status
		}
	}
	return ""
}

func groupCVEs(vulns []model.Vulnerability) []cveGroup {
	type acc struct {
		row  cveRow
		pkgs map[string]struct{}
		wlds map[string]struct{}
		sev  model.Severity
	}
	byID := map[string]*acc{}
	for _, vuln := range vulns {
		if vuln.ID == "" {
			continue
		}
		a := byID[vuln.ID]
		if a == nil {
			a = &acc{
				row:  cveRow{id: vuln.ID, title: vuln.Title, url: vuln.URL, score: vuln.Score},
				pkgs: map[string]struct{}{},
				wlds: map[string]struct{}{},
				sev:  vuln.Severity,
			}
			byID[vuln.ID] = a
		}
		if vuln.Score > a.row.score {
			a.row.score = vuln.Score
		}
		if model.SeverityRank(vuln.Severity) > model.SeverityRank(a.sev) {
			a.sev = vuln.Severity
		}
		if a.row.title == "" {
			a.row.title = vuln.Title
		}
		if a.row.url == "" {
			a.row.url = vuln.URL
		}
		if label := packageLabel(vuln); label != "" {
			a.pkgs[label] = struct{}{}
		}
		if vuln.Resource != "" {
			a.wlds[vuln.Resource] = struct{}{}
		}
	}
	order := []struct {
		key   model.Severity
		title string
	}{
		{model.SeverityCritical, "Critical (CVSS 9.0-10.0)"},
		{model.SeverityHigh, "High (CVSS 7.0-8.9)"},
		{model.SeverityMedium, "Medium (CVSS 4.0-6.9)"},
		{model.SeverityLow, "Low (CVSS 0.1-3.9)"},
		{"unknown", "Unscored"},
	}
	buckets := map[model.Severity][]cveRow{}
	for _, a := range byID {
		a.row.packages = sortedKeys(a.pkgs)
		a.row.workloads = sortedKeys(a.wlds)
		key := cvssGroup(a.row.score, a.sev)
		buckets[key] = append(buckets[key], a.row)
	}
	out := make([]cveGroup, len(order))
	for i, spec := range order {
		out[i].title = spec.title
		out[i].rows = buckets[spec.key]
		sort.Slice(out[i].rows, func(a, b int) bool {
			if out[i].rows[a].score != out[i].rows[b].score {
				return out[i].rows[a].score > out[i].rows[b].score
			}
			return out[i].rows[a].id < out[i].rows[b].id
		})
	}
	return out
}

func cvssGroup(score float64, severity model.Severity) model.Severity {
	switch {
	case score >= 9.0:
		return model.SeverityCritical
	case score >= 7.0:
		return model.SeverityHigh
	case score >= 4.0:
		return model.SeverityMedium
	case score > 0:
		return model.SeverityLow
	}
	switch severity {
	case model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow:
		return severity
	default:
		return "unknown"
	}
}

func packageLabel(vuln model.Vulnerability) string {
	label := vuln.Package
	if vuln.InstalledVersion != "" {
		if label != "" {
			label += " "
		}
		label += vuln.InstalledVersion
	}
	if vuln.FixedVersion != "" {
		label += " (fixed " + vuln.FixedVersion + ")"
	}
	return label
}

func writeCVETable(b *strings.Builder, rows []cveRow) {
	b.WriteString("| CVE | Score | Title | Package | Workloads |\n")
	b.WriteString("| --- | ---: | --- | --- | --- |\n")
	for _, row := range rows {
		id := cell(row.id)
		if row.url != "" {
			id = "[" + row.id + "](" + row.url + ")"
		}
		fmt.Fprintf(b, "| %s | %s | %s | %s | %s |\n",
			id,
			formatScore(row.score),
			cell(row.title),
			cell(strings.Join(row.packages, ", ")),
			cell(strings.Join(row.workloads, ", ")),
		)
	}
	b.WriteString("\n")
}

func formatScore(score float64) string {
	if score <= 0 {
		return "—"
	}
	return strconv.FormatFloat(score, 'f', 1, 64)
}

func cell(value string) string {
	value = strings.ReplaceAll(value, "\n", " ")
	value = strings.ReplaceAll(value, "|", "\\|")
	if value == "" {
		return "—"
	}
	return value
}

func sortedKeys(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for key := range set {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

func groupFindings(findings []model.Finding) map[string][]model.Finding {
	out := map[string][]model.Finding{}
	for _, f := range findings {
		out[f.Domain] = append(out[f.Domain], f)
	}
	return out
}

func domainSequence(grouped map[string][]model.Finding) []string {
	var out []string
	seen := map[string]bool{}
	for _, domain := range catalog.DomainOrder {
		if len(grouped[domain]) > 0 {
			out = append(out, domain)
			seen[domain] = true
		}
	}
	for domain := range grouped {
		if !seen[domain] {
			out = append(out, domain)
		}
	}
	return out
}

func dash(value string) string {
	if value == "" {
		return "—"
	}
	return value
}

// slugger matches github-slugger, which is what the Markdown preview uses
// for heading links. The same heading text later in the report gets -1, -2.
type slugger struct {
	seen map[string]int
}

func newSlugger() *slugger {
	return &slugger{seen: map[string]int{}}
}

var slugPunct = regexp.MustCompile("[" +
	"\\x{2000}-\\x{206F}\\x{2E00}-\\x{2E7F}" +
	"\\\\'\"!#$%&()*+,./:;<=>?@\\[\\]^`{|}~" +
	"]")

func (s *slugger) slug(title string) string {
	base := strings.ToLower(strings.TrimSpace(title))
	base = slugPunct.ReplaceAllString(base, "")
	base = strings.ReplaceAll(base, " ", "-")
	n := s.seen[base]
	s.seen[base] = n + 1
	if n == 0 {
		return base
	}
	return fmt.Sprintf("%s-%d", base, n)
}
