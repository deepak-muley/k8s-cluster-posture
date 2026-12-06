package cli

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestControlsPrintsCatalog(t *testing.T) {
	var out bytes.Buffer
	cmd := NewRoot(&out, &out)
	cmd.SetArgs([]string{"controls"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{"RBAC-001", "SEC-004", "https://kubernetes.io/docs/concepts/security/pod-security-standards/"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %s\n%s", want, text)
		}
	}
}

func TestHelpDescribesScan(t *testing.T) {
	var stdout, stderr bytes.Buffer
	cmd := NewRoot(&stdout, &stderr)
	cmd.SetArgs([]string{"help", "scan"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	text := stdout.String()
	for _, want := range []string{"--kubeconfig", "--fail-on", "--skip-tools", "--trivy-config-timeout", "--trivy-image-timeout", "default is 15m", "default is 35m", "90m, or 2h", "report.json", "not assessable", "Examples:"} {
		if !strings.Contains(text, want) {
			t.Fatalf("scan help missing %q\n%s", want, text)
		}
	}
}

func TestScanDeadlineFollowsTrivyTimeouts(t *testing.T) {
	if got := scanDeadline(30*time.Minute, 90*time.Minute); got != 127*time.Minute {
		t.Fatalf("deadline = %s", got)
	}
	if got := scanDeadline(time.Minute, time.Minute); got != 20*time.Minute {
		t.Fatalf("short deadline = %s", got)
	}
}

func TestTrivyTimeoutRejectsZero(t *testing.T) {
	cmd := NewRoot(&bytes.Buffer{}, &bytes.Buffer{})
	cmd.SetArgs([]string{"scan", "--trivy-config-timeout", "0s"})
	err := cmd.Execute()
	var exit *ExitError
	if !errors.As(err, &exit) || exit.Code != 2 {
		t.Fatalf("err = %v", err)
	}
}

func TestCommandListPrintsSummaryCommands(t *testing.T) {
	var out bytes.Buffer
	cmd := NewRoot(&out, &out)
	cmd.SetArgs([]string{"command-list", "--namespace", "shop", "--kubeconfig", "/tmp/my config", "--trivy-image-timeout", "90m"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"# native\n",
		"kubectl --kubeconfig '/tmp/my config' get pods -n shop",
		"kubectl --kubeconfig '/tmp/my config' get nodes",
		"# trivy scan images\n",
		"trivy k8s --timeout 15m --disable-node-collector --skip-images --report summary --scanners misconfig,secret,rbac --kubeconfig '/tmp/my config' --include-namespaces shop",
		"trivy k8s --timeout 90m --disable-node-collector --parallel 1 --report summary --scanners vuln,secret --kubeconfig '/tmp/my config' --include-namespaces shop",
		"# trivy scanner misconfig\n",
		"--scanners misconfig ",
		"# trivy scanner secret\n",
		"# trivy scanner rbac\n",
		"# trivy scanner vuln\n",
		"--scanners vuln ",
		"# trivy scanner image-secret\n",
		"# trivy cve critical (CVSS 9.0-10.0)\n",
		"trivy k8s --timeout 90m --disable-node-collector --parallel 1 --severity CRITICAL --report summary --scanners vuln --kubeconfig '/tmp/my config' --include-namespaces shop",
		"# trivy cve high (CVSS 7.0-8.9)\n",
		"--severity HIGH ",
		"# trivy cve medium (CVSS 4.0-6.9)\n",
		"--severity MEDIUM ",
		"# trivy cve low (CVSS 0.1-3.9)\n",
		"--severity LOW ",
		"# kubescape scan\n",
		"kubescape scan framework nsa,mitre,cis-v1.12.0,soc2 --kubeconfig '/tmp/my config' --include-namespaces shop",
		"# kubescape nsa\n",
		"kubescape scan framework nsa --kubeconfig",
		"# kubescape mitre\n",
		"# kubescape cis-v1.12.0\n",
		"# kubescape soc2\n",
		"kubescape scan framework soc2 --kubeconfig",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q\n%s", want, text)
		}
	}
	if strings.Contains(text, "--format") || strings.Contains(text, "json") {
		t.Fatalf("command list includes json output flags\n%s", text)
	}
}

func TestHelpMentionsCommands(t *testing.T) {
	var stdout, stderr bytes.Buffer
	cmd := NewRoot(&stdout, &stderr)
	cmd.SetArgs([]string{"--help"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	text := stdout.String()
	for _, want := range []string{"commands", "command-list", "--format json", "--report summary", "CVSS 9.0-10.0"} {
		if !strings.Contains(text, want) {
			t.Fatalf("root help missing %q\n%s", want, text)
		}
	}
}

func TestFailOnRejectsUnknownSeverity(t *testing.T) {
	cmd := NewRoot(&bytes.Buffer{}, &bytes.Buffer{})
	cmd.SetArgs([]string{"scan", "--fail-on", "low"})
	err := cmd.Execute()
	var exit *ExitError
	if !errors.As(err, &exit) || exit.Code != 2 {
		t.Fatalf("err = %v", err)
	}
}
