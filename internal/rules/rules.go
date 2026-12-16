package rules

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/zcolter/portcullis/internal/compose"
	"gopkg.in/yaml.v3"
)

type Severity int

const (
	Low Severity = iota + 1
	Medium
	High
)

func (s Severity) String() string {
	switch s {
	case High:
		return "HIGH"
	case Medium:
		return "MEDIUM"
	default:
		return "LOW"
	}
}

func ParseSeverity(s string) (Severity, error) {
	switch strings.ToLower(s) {
	case "high":
		return High, nil
	case "medium", "med":
		return Medium, nil
	case "low":
		return Low, nil
	}
	return 0, fmt.Errorf("unknown severity %q (want low, medium, high)", s)
}

type Rule struct {
	ID          string
	Title       string
	Description string
	Severity    Severity
	Remediation string
	check       func(compose.Service) []hit
}

type hit struct {
	line int
	msg  string
}

type Finding struct {
	RuleID      string   `json:"rule_id"`
	Title       string   `json:"title"`
	Severity    Severity `json:"-"`
	SeverityStr string   `json:"severity"`
	File        string   `json:"file"`
	Line        int      `json:"line"`
	Service     string   `json:"service"`
	Message     string   `json:"message"`
	Remediation string   `json:"remediation"`
}

var (
	secretKey      = regexp.MustCompile(`(?i)(pass(word|wd)?|secret|token|api_?key|private_?key|credentials?)`)
	interpolated   = regexp.MustCompile(`^\$\{?[A-Za-z_][A-Za-z0-9_]*`)
	dangerousCaps  = map[string]bool{"ALL": true, "SYS_ADMIN": true, "SYS_PTRACE": true, "SYS_MODULE": true, "NET_ADMIN": true, "DAC_READ_SEARCH": true, "SYS_RAWIO": true}
	sensitivePaths = []string{"/", "/etc", "/root", "/proc", "/sys", "/boot", "/dev", "/var/lib/docker", "/home"}
)

var All = []Rule{
	{
		ID: "PC001", Title: "Docker socket mounted", Severity: High,
		Description: "Anything that can talk to the Docker socket can start a privileged container and take over the host.",
		Remediation: "Use a socket proxy (e.g. tecnativa/docker-socket-proxy) with only the API calls the service needs.",
		check: func(s compose.Service) []hit {
			var out []hit
			for _, v := range volumes(s) {
				if strings.HasSuffix(v.source, "docker.sock") {
					out = append(out, hit{v.line, fmt.Sprintf("mounts %s (root on the host)", v.source)})
				}
			}
			return out
		},
	},
	{
		ID: "PC002", Title: "Privileged container", Severity: High,
		Description: "A privileged container gets every capability and all host devices. Escaping it is trivial.",
		Remediation: "Remove privileged: true and grant only the specific capabilities or devices required.",
		check: func(s compose.Service) []hit {
			if n := s.Get("privileged"); n != nil && n.Value == "true" {
				return []hit{{n.Line, "privileged: true"}}
			}
			return nil
		},
	},
	{
		ID: "PC003", Title: "Host network namespace", Severity: Medium,
		Description: "The container shares the host's network stack, so it can bind any host port and reach services listening on localhost.",
		Remediation: "Use a bridge network and publish only the needed ports.",
		check: func(s compose.Service) []hit {
			if n := s.Get("network_mode"); n != nil && n.Value == "host" {
				return []hit{{n.Line, "network_mode: host"}}
			}
			return nil
		},
	},
	{
		ID: "PC004", Title: "Host PID or IPC namespace", Severity: High,
		Description: "Sharing the host PID or IPC namespace lets the container see and signal host processes and read their shared memory.",
		Remediation: "Remove pid: host / ipc: host unless the service is a monitoring agent that truly needs it.",
		check: func(s compose.Service) []hit {
			var out []hit
			for _, k := range []string{"pid", "ipc"} {
				if n := s.Get(k); n != nil && n.Value == "host" {
					out = append(out, hit{n.Line, fmt.Sprintf("shares host %s namespace", strings.ToUpper(k))})
				}
			}
			return out
		},
	},
	{
		ID: "PC005", Title: "Dangerous capability added", Severity: High,
		Description: "These capabilities (SYS_ADMIN, NET_ADMIN, SYS_PTRACE and friends) are common container escape paths.",
		Remediation: "Drop the capability or replace it with a narrower one.",
		check: func(s compose.Service) []hit {
			var out []hit
			if n := s.Get("cap_add"); n != nil {
				for _, c := range n.Content {
					name := strings.TrimPrefix(strings.ToUpper(c.Value), "CAP_")
					if dangerousCaps[name] {
						out = append(out, hit{c.Line, fmt.Sprintf("adds capability %s", name)})
					}
				}
			}
			return out
		},
	},
	{
		ID: "PC006", Title: "Hardcoded secret in environment", Severity: Medium,
		Description: "Secrets written into the compose file end up in git, backups and docker inspect output.",
		Remediation: "Move the value to an .env file kept out of git, or use Docker secrets, and reference it as ${VAR}.",
		check: func(s compose.Service) []hit {
			var out []hit
			for _, e := range env(s) {
				if secretKey.MatchString(e.key) && e.value != "" && !interpolated.MatchString(e.value) {
					out = append(out, hit{e.line, fmt.Sprintf("%s is hardcoded", e.key)})
				}
			}
			return out
		},
	},
	{
		ID: "PC007", Title: "Port published on all interfaces", Severity: Medium,
		Description: "A port with no host IP binds 0.0.0.0, and Docker's iptables rules skip ufw, so it is reachable from the whole network.",
		Remediation: "Bind to a specific address, e.g. \"127.0.0.1:8080:80\", or put the service behind a reverse proxy.",
		check: func(s compose.Service) []hit {
			var out []hit
			for _, p := range ports(s) {
				if p.published && (p.hostIP == "" || p.hostIP == "0.0.0.0" || p.hostIP == "::") {
					out = append(out, hit{p.line, fmt.Sprintf("port %q bound to all interfaces", p.raw)})
				}
			}
			return out
		},
	},
	{
		ID: "PC008", Title: "Unpinned image", Severity: Low,
		Description: "A missing or :latest tag means a pull can silently change what you run.",
		Remediation: "Pin to a version tag, ideally with a digest (image: nginx:1.27@sha256:...), and let Renovate or Dependabot bump it.",
		check: func(s compose.Service) []hit {
			n := s.Get("image")
			if n == nil || strings.Contains(n.Value, "@sha256:") {
				return nil
			}
			ref := n.Value[strings.LastIndex(n.Value, "/")+1:]
			if !strings.Contains(ref, ":") || strings.HasSuffix(ref, ":latest") {
				return []hit{{n.Line, fmt.Sprintf("%s is not pinned", n.Value)}}
			}
			return nil
		},
	},
	{
		ID: "PC009", Title: "Sensitive host path mounted", Severity: High,
		Description: "Mounting /, /etc, /proc, the Docker data dir and similar paths hands the container control of the host.",
		Remediation: "Mount only the specific subdirectory needed, read-only (:ro) where possible.",
		check: func(s compose.Service) []hit {
			var out []hit
			for _, v := range volumes(s) {
				src := strings.TrimRight(v.source, "/")
				if src == "" && v.source == "/" {
					src = "/"
				}
				for _, p := range sensitivePaths {
					if src == p {
						out = append(out, hit{v.line, fmt.Sprintf("mounts host path %s", v.source)})
					}
				}
			}
			return out
		},
	},
	{
		ID: "PC010", Title: "Security profile disabled", Severity: High,
		Description: "Turning off seccomp, AppArmor or SELinux removes the kernel-level guardrails between the container and the host.",
		Remediation: "Remove the unconfined seccomp/apparmor override or supply a custom profile.",
		check: func(s compose.Service) []hit {
			var out []hit
			if n := s.Get("security_opt"); n != nil {
				for _, o := range n.Content {
					v := strings.ReplaceAll(o.Value, "=", ":")
					if v == "seccomp:unconfined" || v == "apparmor:unconfined" || v == "label:disable" {
						out = append(out, hit{o.Line, fmt.Sprintf("security_opt %s", o.Value)})
					}
				}
			}
			return out
		},
	},
	{
		ID: "PC011", Title: "Privilege escalation not blocked", Severity: Low,
		Description: "Without no-new-privileges, setuid binaries inside the container can still raise privileges.",
		Remediation: "Add security_opt: [\"no-new-privileges:true\"].",
		check: func(s compose.Service) []hit {
			if n := s.Get("security_opt"); n != nil {
				for _, o := range n.Content {
					if strings.ReplaceAll(o.Value, "=", ":") == "no-new-privileges:true" {
						return nil
					}
				}
			}
			return []hit{{s.Line, "no-new-privileges not set"}}
		},
	},
}

func ByID(id string) (Rule, bool) {
	for _, r := range All {
		if r.ID == id {
			return r, true
		}
	}
	return Rule{}, false
}

func Check(f *compose.File) []Finding {
	var out []Finding
	for _, s := range f.Services {
		for _, r := range All {
			if s.Ignore[r.ID] {
				continue
			}
			for _, h := range r.check(s) {
				out = append(out, Finding{
					RuleID: r.ID, Title: r.Title, Severity: r.Severity, SeverityStr: r.Severity.String(),
					File: f.Path, Line: h.line, Service: s.Name, Message: h.msg, Remediation: r.Remediation,
				})
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		return out[i].Line < out[j].Line
	})
	return out
}

type volume struct {
	source string
	line   int
}

func volumes(s compose.Service) []volume {
	n := s.Get("volumes")
	if n == nil {
		return nil
	}
	var out []volume
	for _, v := range n.Content {
		switch v.Kind {
		case yaml.ScalarNode:
			if src, _, ok := strings.Cut(v.Value, ":"); ok {
				out = append(out, volume{src, v.Line})
			}
		case yaml.MappingNode:
			if t := compose.Lookup(v, "type"); t != nil && t.Value != "bind" {
				continue
			}
			if src := compose.Lookup(v, "source"); src != nil {
				out = append(out, volume{src.Value, src.Line})
			}
		}
	}
	return out
}

type envVar struct {
	key, value string
	line       int
}

func env(s compose.Service) []envVar {
	n := s.Get("environment")
	if n == nil {
		return nil
	}
	var out []envVar
	switch n.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			out = append(out, envVar{n.Content[i].Value, n.Content[i+1].Value, n.Content[i].Line})
		}
	case yaml.SequenceNode:
		for _, e := range n.Content {
			k, v, _ := strings.Cut(e.Value, "=")
			out = append(out, envVar{k, v, e.Line})
		}
	}
	return out
}

type port struct {
	raw       string
	hostIP    string
	published bool
	line      int
}

func ports(s compose.Service) []port {
	n := s.Get("ports")
	if n == nil {
		return nil
	}
	var out []port
	for _, p := range n.Content {
		switch p.Kind {
		case yaml.ScalarNode:
			out = append(out, parseShortPort(p.Value, p.Line))
		case yaml.MappingNode:
			pp := port{raw: "target " + valueOf(compose.Lookup(p, "target")), line: p.Line}
			pp.published = compose.Lookup(p, "published") != nil
			pp.hostIP = valueOf(compose.Lookup(p, "host_ip"))
			out = append(out, pp)
		}
	}
	return out
}

// "80", "8080:80", "127.0.0.1:8080:80", "[::1]:8080:80"
func parseShortPort(raw string, line int) port {
	p := port{raw: raw, line: line, published: true}
	spec, _, _ := strings.Cut(raw, "/")
	if strings.HasPrefix(spec, "[") {
		if end := strings.Index(spec, "]"); end > 0 {
			p.hostIP = spec[1:end]
			return p
		}
	}
	parts := strings.Split(spec, ":")
	if len(parts) >= 3 {
		p.hostIP = parts[0]
	}
	return p
}

func valueOf(n *yaml.Node) string {
	if n == nil {
		return ""
	}
	return n.Value
}
