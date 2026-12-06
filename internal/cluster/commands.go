package cluster

import "github.com/deepak-muley/k8s-cluster-posture/internal/runexec"

// ReadKeys is every API list the native checks read, in scan order.
func ReadKeys() []string {
	return []string{
		"namespaces",
		"nodes",
		"pods",
		"services",
		"serviceaccounts",
		"secrets",
		"roles",
		"rolebindings",
		"clusterroles",
		"clusterrolebindings",
		"networkpolicies",
		"validatingwebhookconfigurations",
		"mutatingwebhookconfigurations",
		"validatingadmissionpolicies",
		"resourcequotas",
		"limitranges",
		"runtimeclasses",
	}
}

// ReadCommands is the kubectl equivalent of the version read and every native list.
func ReadCommands(opt Options) []string {
	out := []string{VersionCommand(opt)}
	for _, key := range ReadKeys() {
		out = append(out, ReadCommand(opt, key))
	}
	return out
}

// VersionCommand is the kubectl equivalent of the API version read.
func VersionCommand(opt Options) string {
	return runexec.Format("kubectl", append(kubectlPrefix(opt), "version"))
}

// ReadCommand is the kubectl equivalent of one native list.
// Namespaced resources use -A, or -n when a namespace filter is set.
func ReadCommand(opt Options, key string) string {
	args := append(kubectlPrefix(opt), "get", key)
	if namespacedRead(key) {
		if opt.Namespace != "" {
			args = append(args, "-n", opt.Namespace)
		} else {
			args = append(args, "-A")
		}
	}
	return runexec.Format("kubectl", args)
}

func kubectlPrefix(opt Options) []string {
	var args []string
	if opt.Kubeconfig != "" {
		args = append(args, "--kubeconfig", opt.Kubeconfig)
	}
	return args
}

func namespacedRead(key string) bool {
	switch key {
	case "pods", "services", "serviceaccounts", "secrets", "roles", "rolebindings",
		"networkpolicies", "resourcequotas", "limitranges":
		return true
	default:
		return false
	}
}
