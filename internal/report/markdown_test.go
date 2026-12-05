package report

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deepak-muley/k8s-cluster-posture/internal/catalog"
	"github.com/deepak-muley/k8s-cluster-posture/internal/model"
)

func TestMarkdownIncludesFailuresAndSummary(t *testing.T) {
	findings := []model.Finding{
		catalog.Fail("RBAC-001", "ClusterRoleBinding/admin", model.ScopeCluster, "alice is bound to cluster-admin"),
		catalog.Pass("RBAC-002", "no wildcard roles"),
		catalog.NotAssessable("AUTH-001", "not an API object"),
	}
	rep := model.Report{
		GeneratedAt: time.Date(2026, 11, 11, 17, 0, 0, 0, time.UTC),
		Cluster:     model.Cluster{Context: "dev", Server: "https://127.0.0.1:6443", Version: "v1.32.0", Nodes: 3, Namespaces: 4, CNI: "cilium", CNIEnforcesNetworkPolicy: "yes"},
		Collectors:  []model.Collector{{Name: "native", Status: "ran"}, {Name: "trivy", Status: "skipped", Detail: "trivy not found on PATH"}},
		Findings:    findings,
		Summary:     catalog.Summarize(findings),
	}
	md := Markdown(rep)
	for _, want := range []string{
		"# Kubernetes security posture",
		"## Contents",
		"[CVEs by CVSS](#cves-by-cvss)",
		"[Cluster](#cluster)",
		"[API access and RBAC](#api-access-and-rbac) — 1 fail",
		"[RBAC-001 Cluster-admin bindings](#rbac-001-cluster-admin-bindings) — 1 fail",
		"[AUTH-001 system:masters membership](#auth-001-systemmasters-membership) — 1 not_assessable",
		"Context: dev",
		"cilium",
		"trivy: skipped",
		"API access and RBAC",
		"RBAC-001",
		"ClusterRoleBinding/admin",
		"alice is bound to cluster-admin",
		"### Passed",
		"RBAC-002",
		"not_assessable",
		"No image CVEs were collected. Trivy: skipped — trivy not found on PATH.",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q\n%s", want, md)
		}
	}
	contents := strings.Index(md, "## Contents")
	cves := strings.Index(md, "## CVEs by CVSS")
	cluster := strings.Index(md, "## Cluster")
	if contents < 0 || cves < 0 || cluster < 0 || contents > cves || cves > cluster {
		t.Fatalf("section order contents=%d cves=%d cluster=%d", contents, cves, cluster)
	}
	if strings.Index(md, "[CVEs by CVSS](#cves-by-cvss)") > strings.Index(md, "[Cluster](#cluster)") {
		t.Fatal("contents lists cluster before CVEs")
	}
}

func TestMarkdownCVEsGroupedFirst(t *testing.T) {
	rep := model.Report{
		GeneratedAt: time.Date(2026, 11, 11, 17, 0, 0, 0, time.UTC),
		Vulnerabilities: []model.Vulnerability{
			{ID: "CVE-2024-0002", Title: "low bug", Severity: model.SeverityLow, Score: 3.1, Package: "libc", InstalledVersion: "1", FixedVersion: "2", Resource: "ns/Pod/a", URL: "https://example.test/cve-2024-0002"},
			{ID: "CVE-2024-0001", Title: "bad openssl", Severity: model.SeverityCritical, Score: 9.8, Package: "openssl", InstalledVersion: "1.1.1", FixedVersion: "3.0.13", Resource: "ns/Pod/web"},
			{ID: "CVE-2024-0001", Title: "bad openssl", Severity: model.SeverityHigh, Score: 7.5, Package: "openssl", InstalledVersion: "1.1.1", FixedVersion: "3.0.13", Resource: "ns/Pod/api"},
			{ID: "CVE-2024-0003", Title: "high bug", Severity: model.SeverityHigh, Score: 7.5, Package: "curl", Resource: "ns/Pod/web"},
		},
	}
	md := Markdown(rep)
	crit := strings.Index(md, "### Critical (CVSS 9.0-10.0)")
	high := strings.Index(md, "### High (CVSS 7.0-8.9)")
	low := strings.Index(md, "### Low (CVSS 0.1-3.9)")
	cluster := strings.Index(md, "## Cluster")
	if crit < 0 || high < 0 || low < 0 || !(crit < high && high < low && low < cluster) {
		t.Fatalf("order crit=%d high=%d low=%d cluster=%d\n%s", crit, high, low, cluster, md)
	}
	for _, want := range []string{
		"[CVEs by CVSS](#cves-by-cvss) — 3 CVEs",
		"[Critical (CVSS 9.0-10.0)](#critical-cvss-90-100) — 1 CVE",
		"[High (CVSS 7.0-8.9)](#high-cvss-70-89) — 1 CVE",
		"ns/Pod/api, ns/Pod/web",
		"openssl 1.1.1 (fixed 3.0.13)",
		"| 9.8 |",
		"[CVE-2024-0002](https://example.test/cve-2024-0002)",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q\n%s", want, md)
		}
	}
	if strings.Contains(md, "### Medium") {
		t.Fatal("empty severity group was written")
	}
}

func TestOutputDirSanitizesContext(t *testing.T) {
	got := OutputDir("dev/cluster:1", time.Date(2026, 11, 11, 1, 2, 3, 0, time.UTC))
	if got != filepath.Join("reports", "posture-report-dev-cluster-1-20261111T010203Z") {
		t.Fatalf("got %s", got)
	}
}
