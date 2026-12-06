// Package cli is the posture command line.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/deepak-muley/k8s-cluster-posture/internal/catalog"
	"github.com/deepak-muley/k8s-cluster-posture/internal/cluster"
	"github.com/deepak-muley/k8s-cluster-posture/internal/collect"
	"github.com/deepak-muley/k8s-cluster-posture/internal/collect/kubescape"
	native "github.com/deepak-muley/k8s-cluster-posture/internal/collect/native"
	"github.com/deepak-muley/k8s-cluster-posture/internal/collect/trivy"
	"github.com/deepak-muley/k8s-cluster-posture/internal/model"
	"github.com/deepak-muley/k8s-cluster-posture/internal/report"
	"github.com/deepak-muley/k8s-cluster-posture/internal/runexec"
)

// ExitError is a process status with a message.
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string {
	if e == nil || e.Err == nil {
		return ""
	}
	return e.Err.Error()
}

func (e *ExitError) Unwrap() error { return e.Err }

// Execute runs the CLI against os.Args.
func Execute() error {
	return NewRoot(os.Stdout, os.Stderr).Execute()
}

// NewRoot builds the cobra command. stdout receives normal output.
func NewRoot(stdout, stderr io.Writer) *cobra.Command {
	root := &cobra.Command{
		Use:   "posture",
		Short: "Read-only Kubernetes security posture scanner",
		Long: `posture scans a live Kubernetes cluster and writes a security report.

The scan is read-only. It uses the current kubeconfig, checks the Kubernetes
security topics that the API can show, and runs trivy and kubescape when those
binaries are on PATH. A missing tool is skipped. The report is report.json and
report.md.

Findings use four statuses. pass and fail are assessed results. not_assessable
means the API cannot show the fact, which is common on managed control planes.
error means a list was forbidden or failed. not_assessable is neither a pass
nor a failure.

posture commands prints every kubectl list, every Trivy scanner, every CVSS
band of image CVEs, and every Kubescape framework as a terminal summary.
posture command-list is the same command. Those commands do not pass
--format json. Trivy uses --report summary. Critical CVEs are CVSS 9.0-10.0.

Exit status:
  0  the scan finished
  1  --fail-on matched a failing finding
  2  the API was unreachable, the arguments were invalid, or the report was not written`,
		Example: `  posture scan
  posture scan --context dev --namespace shop --fail-on high
  posture scan --skip-tools --output ./out
  posture commands
  posture command-list
  posture controls
  posture help scan`,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetOut(stdout)
	root.SetErr(stderr)

	var kubeconfig, contextName, namespace, output, failOn string
	var skipTools bool
	var trivyConfigTimeout, trivyImageTimeout time.Duration

	scan := &cobra.Command{
		Use:   "scan",
		Short: "Scan the current kubeconfig cluster and write a report",
		Long: `Scan the cluster selected by kubeconfig and write report.json and report.md.

Native checks cover RBAC, service accounts, Secrets, Pod Security, network
policy, admission, images, quotas, and control-plane arguments when the
kube-apiserver Pod spec is visible. Trivy runs two commands when it is
installed. The config command scans misconfigurations, Secrets, and RBAC
without downloading images. The image command scans image vulnerabilities
and image secrets and is allowed longer to finish. Config findings are kept
when the image command is killed. The node-collector Job is disabled, so a
kind cluster does not fail the scan when that Job hits its deadline.
Kubescape runs the NSA, MITRE, CIS Kubernetes v1.12, and SOC 2 frameworks
when kubescape is installed. Image CVEs are TRIVY-VULN findings in the same
report. The log prints every kubectl, trivy, and kubescape command.

--trivy-config-timeout limits the misconfig, secret, and RBAC command. The
default is 15m. --trivy-image-timeout limits the image vulnerability and
secret command. The default is 35m. Both accept a Go duration such as 30m,
90m, or 2h. The trivy --timeout printed in the log uses that value. The scan
waits for both commands, so a longer flag is not cut short by the scanner.

The default output directory is reports/posture-report-<context>-<UTC timestamp>/.
Progress is written to stderr while the scan runs. Platform namespaces are tagged
platform in the report. A control the API cannot answer is reported as not assessable.

Apply deploy/rbac/readonly-clusterrole.yaml to the identity that runs the scan.
Listing Secrets returns their data. The scanner keeps only name, namespace, and type.`,
		Example: `  posture scan
  posture scan --kubeconfig ~/.kube/config --context dev
  posture scan --namespace shop --output ./out --skip-tools
  posture scan --fail-on critical
  posture scan --trivy-config-timeout 30m --trivy-image-timeout 90m`,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			threshold, err := parseFailOn(failOn)
			if err != nil {
				return &ExitError{Code: 2, Err: err}
			}
			configTimeout, err := parsePositiveDuration("--trivy-config-timeout", trivyConfigTimeout)
			if err != nil {
				return &ExitError{Code: 2, Err: err}
			}
			imageTimeout, err := parsePositiveDuration("--trivy-image-timeout", trivyImageTimeout)
			if err != nil {
				return &ExitError{Code: 2, Err: err}
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), scanDeadline(configTimeout, imageTimeout))
			defer cancel()
			return runScan(ctx, cmd.OutOrStdout(), cmd.ErrOrStderr(), scanConfig{
				Kubeconfig:         kubeconfig,
				Context:            contextName,
				Namespace:          namespace,
				Output:             output,
				SkipTools:          skipTools,
				FailOn:             threshold,
				TrivyConfigTimeout: configTimeout,
				TrivyImageTimeout:  imageTimeout,
				Now:                time.Now(),
			})
		},
	}
	scan.Flags().StringVar(&kubeconfig, "kubeconfig", "", "kubeconfig file (default: KUBECONFIG, then ~/.kube/config)")
	scan.Flags().StringVar(&contextName, "context", "", "kubeconfig context (default: the current context)")
	scan.Flags().StringVar(&namespace, "namespace", "", "limit namespaced objects to this namespace; cluster-scoped checks still run")
	scan.Flags().StringVar(&output, "output", "", "directory for report.json and report.md (default: reports/posture-report-<context>-<timestamp>)")
	scan.Flags().BoolVar(&skipTools, "skip-tools", false, "do not run trivy or kubescape")
	scan.Flags().StringVar(&failOn, "fail-on", "", "exit 1 when a failing finding is at this severity or above: high or critical")
	scan.Flags().DurationVar(&trivyConfigTimeout, "trivy-config-timeout", 15*time.Minute, "limit for the trivy misconfig, secret, and RBAC command (30m, 90m, 2h)")
	scan.Flags().DurationVar(&trivyImageTimeout, "trivy-image-timeout", 35*time.Minute, "limit for the trivy image vulnerability and secret command (30m, 90m, 2h)")

	controls := &cobra.Command{
		Use:   "controls",
		Short: "Print the native control catalog",
		Long: `Print every native control: id, domain, severity, title, documentation URL, and what the check looks for.

Controls that the API often cannot answer include a "not assessable when" line.
Trivy and Kubescape add extra findings at scan time. Those ids are not part of this catalog.`,
		Example:      `  posture controls`,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := io.WriteString(cmd.OutOrStdout(), catalog.FormatControls())
			return err
		},
	}
	commandsCmd := &cobra.Command{
		Use:     "commands",
		Aliases: []string{"command-list"},
		Short:   "Print the terminal commands for every collector and scanner",
		Long: `Print the commands a scan runs, in a form you can read in a terminal.

Native checks are kubectl lists. Trivy uses --report summary. Kubescape prints
its compliance score and control table. None of these commands pass --format json.

The trivy "scan" lines are the two commands posture scan runs. The trivy
"scanner" lines run one scanner at a time: misconfig, secret, rbac, vuln, and
image secrets. The trivy "cve" lines list image CVEs for one CVSS band:
critical is 9.0-10.0, high is 7.0-8.9, medium is 4.0-6.9, and low is 0.1-3.9.
Kubescape is printed once for the full framework set and once for each framework.

--trivy-config-timeout and --trivy-image-timeout change the trivy --timeout
values. --kubeconfig and --namespace are added when those flags are set.`,
		Example: `  posture commands
  posture command-list
  posture commands --namespace shop --trivy-image-timeout 90m`,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			configTimeout, err := parsePositiveDuration("--trivy-config-timeout", trivyConfigTimeout)
			if err != nil {
				return &ExitError{Code: 2, Err: err}
			}
			imageTimeout, err := parsePositiveDuration("--trivy-image-timeout", trivyImageTimeout)
			if err != nil {
				return &ExitError{Code: 2, Err: err}
			}
			_, err = io.WriteString(cmd.OutOrStdout(), formatCommandList(commandListConfig{
				Kubeconfig:         kubeconfig,
				Namespace:          namespace,
				TrivyConfigTimeout: configTimeout,
				TrivyImageTimeout:  imageTimeout,
			}))
			return err
		},
	}
	commandsCmd.Flags().StringVar(&kubeconfig, "kubeconfig", "", "kubeconfig file (default: KUBECONFIG, then ~/.kube/config)")
	commandsCmd.Flags().StringVar(&namespace, "namespace", "", "limit namespaced objects to this namespace; cluster-scoped checks still run")
	commandsCmd.Flags().DurationVar(&trivyConfigTimeout, "trivy-config-timeout", 15*time.Minute, "limit for the trivy misconfig, secret, and RBAC command (30m, 90m, 2h)")
	commandsCmd.Flags().DurationVar(&trivyImageTimeout, "trivy-image-timeout", 35*time.Minute, "limit for the trivy image vulnerability and secret command (30m, 90m, 2h)")

	root.AddCommand(scan, commandsCmd, controls)
	return root
}

type commandListConfig struct {
	Kubeconfig         string
	Namespace          string
	TrivyConfigTimeout time.Duration
	TrivyImageTimeout  time.Duration
}

func formatCommandList(cfg commandListConfig) string {
	var b strings.Builder
	readOpt := cluster.Options{Kubeconfig: cfg.Kubeconfig, Namespace: cfg.Namespace}
	b.WriteString("# native\n")
	for _, line := range cluster.ReadCommands(readOpt) {
		b.WriteString(line + "\n")
	}
	b.WriteString("\n")
	base := trivy.Options{Kubeconfig: cfg.Kubeconfig, Namespace: cfg.Namespace}
	for _, inv := range trivy.SummaryInvocations(cfg.TrivyConfigTimeout, cfg.TrivyImageTimeout) {
		fmt.Fprintf(&b, "# trivy %s\n%s\n\n", inv.Name, trivy.SummaryCommand(inv.Options(base)))
	}
	for _, inv := range trivy.CVESummaryInvocations(cfg.TrivyImageTimeout) {
		fmt.Fprintf(&b, "# trivy %s\n%s\n\n", inv.Name, trivy.SummaryCommand(inv.Options(base)))
	}
	ks := kubescape.Options{Kubeconfig: cfg.Kubeconfig, Namespace: cfg.Namespace}
	fmt.Fprintf(&b, "# kubescape scan\n%s\n\n", kubescape.SummaryCommand(ks, ""))
	for _, framework := range kubescape.FrameworkList() {
		fmt.Fprintf(&b, "# kubescape %s\n%s\n\n", framework, kubescape.SummaryCommand(ks, framework))
	}
	return b.String()
}

type scanConfig struct {
	Kubeconfig         string
	Context            string
	Namespace          string
	Output             string
	SkipTools          bool
	FailOn             model.Severity
	TrivyConfigTimeout time.Duration
	TrivyImageTimeout  time.Duration
	Now                time.Time
}

// scanDeadline is long enough for the API lists and both trivy commands.
// The commands run one after the other, and each gets one extra minute so
// trivy can exit on its own --timeout. Kubescape runs alongside them.
func scanDeadline(configTimeout, imageTimeout time.Duration) time.Duration {
	budget := configTimeout + imageTimeout + 7*time.Minute
	if budget < 20*time.Minute {
		return 20 * time.Minute
	}
	return budget
}

func parseFailOn(raw string) (model.Severity, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "none":
		return "", nil
	case string(model.SeverityHigh):
		return model.SeverityHigh, nil
	case string(model.SeverityCritical):
		return model.SeverityCritical, nil
	default:
		return "", fmt.Errorf("--fail-on must be high or critical")
	}
}

func parsePositiveDuration(name string, d time.Duration) (time.Duration, error) {
	if d <= 0 {
		return 0, fmt.Errorf("%s must be greater than 0", name)
	}
	return d, nil
}

func runScan(ctx context.Context, stdout, stderr io.Writer, cfg scanConfig) error {
	log := newLogger(stderr)
	log.printf("reading kubeconfig")
	client, restCfg, contextName, err := cluster.Connect(cfg.Kubeconfig, cfg.Context)
	if err != nil {
		return &ExitError{Code: 2, Err: err}
	}
	log.printf("context %s, server %s", contextName, restCfg.Host)
	readOpt := cluster.Options{
		Context:    contextName,
		Kubeconfig: cfg.Kubeconfig,
		Server:     restCfg.Host,
		Namespace:  cfg.Namespace,
		Progress:   func(msg string) { log.printf("%s", msg) },
	}
	log.printf("native: %s", cluster.VersionCommand(readOpt))
	log.printf("listing API objects")
	snap, err := cluster.Take(ctx, client, readOpt)
	if err != nil {
		return &ExitError{Code: 2, Err: err}
	}
	log.printf("kubernetes %s, %d nodes, %d namespaces, %d pods, cni %s", snap.Version, len(snap.Nodes), len(snap.Namespaces), len(snap.Pods), snap.CNI)
	if msg := cluster.ErrorSummary(snap); msg != "" {
		log.printf("some lists failed: %s", msg)
	}

	var (
		nativeFindings []model.Finding
		trivyFindings  []model.Finding
		trivyVulns     []model.Vulnerability
		ksFindings     []model.Finding
		trivyStatus    model.Collector
		ksStatus       model.Collector
	)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		started := time.Now()
		log.printf("native checks started")
		nativeFindings = native.Run(snap)
		log.printf("native checks finished in %s, %d findings", time.Since(started).Round(time.Millisecond), len(nativeFindings))
	}()
	if cfg.SkipTools {
		trivyStatus = model.Collector{Name: "trivy", Status: "skipped", Detail: "disabled with --skip-tools"}
		ksStatus = model.Collector{Name: "kubescape", Status: "skipped", Detail: "disabled with --skip-tools"}
		log.printf("trivy skipped")
		log.printf("kubescape skipped")
	} else {
		wg.Add(2)
		go func() {
			defer wg.Done()
			base := trivy.Options{
				Kubeconfig: cfg.Kubeconfig,
				Namespace:  cfg.Namespace,
			}
			invocations := trivy.Invocations(cfg.TrivyConfigTimeout, cfg.TrivyImageTimeout)
			opts := make([]trivy.Options, len(invocations))
			for i, inv := range invocations {
				opts[i] = inv.Options(base)
				log.printf("trivy %s command: %s", inv.Name, trivy.Command(opts[i]))
			}
			var parts []trivy.Part
			for i, inv := range invocations {
				if err := ctx.Err(); err != nil {
					parts = append(parts, trivy.Part{
						Name:   inv.Name,
						Status: model.Collector{Name: "trivy", Status: "error", Detail: err.Error()},
					})
					log.printf("trivy %s skipped, scan deadline reached", inv.Name)
					continue
				}
				// One extra minute lets trivy exit on its own --timeout and
				// print that error before the process is killed.
				tctx, cancel := context.WithTimeout(ctx, inv.Timeout+time.Minute)
				log.printf("trivy %s started", inv.Name)
				tctx = runexec.WithStderr(tctx, &prefixWriter{dst: log, prefix: "trivy " + inv.Name})
				stop := heartbeat(tctx, log, "trivy "+inv.Name)
				findings, vulns, status := trivy.Collect(tctx, opts[i])
				stop()
				cancel()
				log.printf("trivy %s %s, %d findings, %d vulnerabilities", inv.Name, collectorDetail(status), len(findings), len(vulns))
				parts = append(parts, trivy.Part{Name: inv.Name, Findings: findings, Vulns: vulns, Status: status})
				if status.Status == "skipped" {
					break
				}
			}
			trivyFindings, trivyVulns, trivyStatus = trivy.Combine(parts)
		}()
		go func() {
			defer wg.Done()
			tctx, cancel := context.WithTimeout(ctx, 12*time.Minute)
			defer cancel()
			log.printf("kubescape started (nsa, mitre, cis-v1.12.0, soc2)")
			log.printf("kubescape command: %s", kubescape.Command(kubescape.Options{
				Kubeconfig: cfg.Kubeconfig,
				Namespace:  cfg.Namespace,
			}))
			tctx = runexec.WithStderr(tctx, &prefixWriter{dst: log, prefix: "kubescape"})
			stop := heartbeat(tctx, log, "kubescape")
			defer stop()
			ksFindings, ksStatus = kubescape.Collect(tctx, kubescape.Options{
				Kubeconfig: cfg.Kubeconfig,
				Namespace:  cfg.Namespace,
			})
			log.printf("kubescape %s, %d findings", collectorDetail(ksStatus), len(ksFindings))
		}()
	}
	wg.Wait()

	log.printf("writing report")

	findings := collect.Merge(nativeFindings, trivyFindings, ksFindings)
	rep := model.Report{
		GeneratedAt: cfg.Now.UTC(),
		Cluster: model.Cluster{
			Context:                  snap.Context,
			Server:                   snap.Server,
			Version:                  snap.Version,
			Nodes:                    len(snap.Nodes),
			Namespaces:               len(snap.Namespaces),
			CNI:                      snap.CNI,
			CNIEnforcesNetworkPolicy: snap.CNIEnforces,
			ListErrors:               cluster.ErrorSummary(snap),
		},
		Collectors: []model.Collector{
			{Name: "native", Status: "ran"},
			trivyStatus,
			ksStatus,
		},
		Vulnerabilities: trivyVulns,
		Findings:        findings,
	}
	rep.Summary = catalog.Summarize(findings)

	dir := cfg.Output
	if dir == "" {
		dir = report.OutputDir(contextName, cfg.Now)
	}
	if err := report.Write(dir, rep); err != nil {
		return &ExitError{Code: 2, Err: err}
	}
	fmt.Fprintf(stdout, "wrote %s\n", dir)
	fmt.Fprintf(stdout, "%s\n", countLine(rep.Summary))
	if cfg.FailOn != "" && model.FailsAtOrAbove(findings, cfg.FailOn) {
		return &ExitError{Code: 1, Err: errors.New("findings at or above " + string(cfg.FailOn))}
	}
	return nil
}

func countLine(rows []model.DomainCount) string {
	var fail, na, errs int
	for _, row := range rows {
		fail += row.Fail
		na += row.NotAssessable
		errs += row.Error
	}
	return fmt.Sprintf("failures: %d, not assessable: %d, errors: %d", fail, na, errs)
}

func collectorDetail(status model.Collector) string {
	if status.Detail == "" {
		return status.Status
	}
	return status.Status + ": " + status.Detail
}

func heartbeat(ctx context.Context, log *logger, name string) func() {
	stop := make(chan struct{})
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		started := time.Now()
		for {
			select {
			case <-stop:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				log.printf("%s still running (%s)", name, time.Since(started).Round(time.Second))
			}
		}
	}()
	return func() { close(stop) }
}
