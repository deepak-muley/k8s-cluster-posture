package trivy

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/deepak-muley/k8s-cluster-posture/internal/model"
)

func TestParseClusterReport(t *testing.T) {
	raw := []byte(`{
	  "SchemaVersion": 2,
	  "ClusterName": "demo",
	  "Resources": [
	    {
	      "Namespace": "default",
	      "Kind": "Pod",
	      "Name": "web",
	      "Results": [
	        {
	          "Misconfigurations": [
	            {"ID": "KSV017", "Title": "Privileged", "Message": "container is privileged", "Severity": "CRITICAL", "Status": "FAIL"},
	            {"ID": "KSV001", "Title": "allowPrivilegeEscalation", "Severity": "HIGH", "Status": "PASS"},
	            {"ID": "KSV099", "Title": "Custom check", "Message": "example", "Severity": "LOW", "Status": "FAIL", "Resolution": "fix it"}
	          ],
	          "Vulnerabilities": [
	            {"VulnerabilityID": "CVE-2024-0001", "PkgName": "openssl", "InstalledVersion": "1.1.1", "FixedVersion": "3.0.13", "Severity": "HIGH", "Title": "openssl", "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2024-0001", "CVSS": {"redhat": {"V3Score": 5.0}, "nvd": {"V3Score": 7.5}}}
	          ],
	          "Secrets": [
	            {"RuleID": "aws-access-key", "Title": "AWS access key", "Severity": "CRITICAL", "Match": "should-not-appear"}
	          ]
	        }
	      ]
	    },
	    {
	      "Kind": "ClusterRole",
	      "Name": "deployer",
	      "Results": [
	        {
	          "Misconfigurations": [
	            {"ID": "KSV048", "Title": "Role uses a wildcard verb", "Message": "verbs include *", "Severity": "HIGH", "Status": "FAIL"},
	            {"ID": "KSV041", "Title": "Manage secrets", "Message": "secrets are manageable", "Severity": "MEDIUM", "Status": "FAIL", "PrimaryURL": "https://avd.aquasec.com/misconfig/ksv041"}
	          ]
	        }
	      ]
	    }
	  ]
	}`)
	findings, vulns, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]model.Finding{}
	for _, f := range findings {
		seen[f.ControlID] = f
	}
	if seen["PSS-001"].Resource != "default/Pod/web" || seen["PSS-001"].Source != model.SourceTrivy {
		t.Fatalf("privileged mapping = %+v", seen["PSS-001"])
	}
	if _, ok := seen["PSS-002"]; ok {
		t.Fatal("PASS misconfiguration was imported")
	}
	if seen["TRIVY-KSV099"].Domain != "ecosystem" || seen["TRIVY-KSV099"].Severity != model.SeverityLow {
		t.Fatalf("unmapped = %+v", seen["TRIVY-KSV099"])
	}
	if seen["TRIVY-VULN"].Evidence == "" || seen["TRIVY-SECRET"].Evidence == "" {
		t.Fatalf("aggregates = %#v %#v", seen["TRIVY-VULN"], seen["TRIVY-SECRET"])
	}
	if contains(seen["TRIVY-SECRET"].Evidence, "should-not-appear") {
		t.Fatal("secret match text leaked into the report")
	}
	if seen["RBAC-002"].Resource != "ClusterRole/deployer" || seen["RBAC-002"].Source != model.SourceTrivy {
		t.Fatalf("rbac wildcard = %+v", seen["RBAC-002"])
	}
	if seen["TRIVY-KSV041"].Resource != "ClusterRole/deployer" || seen["TRIVY-KSV041"].DocURL == "" {
		t.Fatalf("unmapped rbac = %+v", seen["TRIVY-KSV041"])
	}
	if len(vulns) != 1 || vulns[0].ID != "CVE-2024-0001" || vulns[0].Score != 7.5 || vulns[0].FixedVersion != "3.0.13" {
		t.Fatalf("vulns = %+v", vulns)
	}
	if vulns[0].Resource != "default/Pod/web" || vulns[0].URL == "" {
		t.Fatalf("vuln location = %+v", vulns[0])
	}
}

func TestParseRejectsUnknownJSON(t *testing.T) {
	if _, _, err := Parse([]byte(`{"hello":true}`)); err == nil {
		t.Fatal("expected schema error")
	}
}

func TestCollectSkipsMissingBinary(t *testing.T) {
	_, _, status := Collect(context.Background(), Options{Runner: fakeRunner{pathErr: errors.New("not found")}})
	if status.Status != "skipped" {
		t.Fatalf("status = %+v", status)
	}
}

func TestCommandOmitsContext(t *testing.T) {
	base := Options{Namespace: "shop", Kubeconfig: "/tmp/my config"}
	invocations := Invocations(15*time.Minute, 35*time.Minute)
	if len(invocations) != 2 || invocations[0].Name != "config" || invocations[1].Name != "images" {
		t.Fatalf("invocations = %+v", invocations)
	}
	config := Command(invocations[0].Options(base))
	images := Command(invocations[1].Options(base))
	for _, want := range []string{
		"trivy k8s ",
		"--timeout 15m",
		"--disable-node-collector",
		"--no-progress",
		"--list-all-pkgs=false",
		"--skip-images",
		"--scanners misconfig,secret,rbac",
		"--kubeconfig '/tmp/my config'",
		"--include-namespaces shop",
	} {
		if !contains(config, want) {
			t.Fatalf("config command %q missing %q", config, want)
		}
	}
	if contains(config, "--quiet") || contains(config, "--context") || contains(config, "vuln") || contains(config, "kind-") || contains(config, "--parallel") {
		t.Fatalf("config command = %s", config)
	}
	for _, want := range []string{
		"--timeout 35m",
		"--parallel 1",
		"--scanners vuln,secret",
		"--kubeconfig '/tmp/my config'",
		"--include-namespaces shop",
	} {
		if !contains(images, want) {
			t.Fatalf("images command %q missing %q", images, want)
		}
	}
	if contains(images, "--skip-images") || contains(images, "--quiet") || contains(images, "--context") || contains(images, "misconfig") {
		t.Fatalf("images command = %s", images)
	}
}

func TestCombineKeepsConfigWhenImagesFail(t *testing.T) {
	findings, vulns, status := Combine([]Part{
		{
			Name: "config",
			Findings: []model.Finding{{
				ControlID: "PSS-001",
				Resource:  "default/Pod/web",
				Evidence:  "short",
			}, {
				ControlID: "TRIVY-SECRET",
				Resource:  "default/Pod/web",
				Evidence:  "manifest key",
			}},
			Status: model.Collector{Name: "trivy", Status: "ran"},
		},
		{
			Name: "images",
			Findings: []model.Finding{{
				ControlID: "TRIVY-SECRET",
				Resource:  "default/Pod/web",
				Evidence:  "manifest key, image key",
			}},
			Vulns: []model.Vulnerability{{
				ID:       "CVE-2024-0001",
				Package:  "openssl",
				Resource: "default/Pod/web",
			}},
			Status: model.Collector{Name: "trivy", Status: "error", Detail: "signal: killed: trivy returned empty output"},
		},
	})
	if status.Status != "ran" || !contains(status.Detail, "images: signal: killed") {
		t.Fatalf("status = %+v", status)
	}
	if len(vulns) != 1 || vulns[0].ID != "CVE-2024-0001" {
		t.Fatalf("vulns = %+v", vulns)
	}
	seen := map[string]model.Finding{}
	for _, finding := range findings {
		seen[finding.ControlID] = finding
	}
	if seen["PSS-001"].Evidence != "short" {
		t.Fatalf("config finding dropped: %+v", findings)
	}
	if seen["TRIVY-SECRET"].Evidence != "manifest key, image key" {
		t.Fatalf("secret evidence = %q", seen["TRIVY-SECRET"].Evidence)
	}
}

type fakeRunner struct {
	pathErr error
}

func (f fakeRunner) LookPath(string) (string, error) {
	if f.pathErr != nil {
		return "", f.pathErr
	}
	return "trivy", nil
}

func (f fakeRunner) Run(context.Context, string, []string, []string) ([]byte, []byte, error) {
	return nil, nil, nil
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 || indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
