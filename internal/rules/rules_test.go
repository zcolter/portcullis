package rules

import (
	"testing"

	"github.com/zcolter/labguard/internal/compose"
)

func check(t *testing.T, yml string) map[string]int {
	t.Helper()
	f, err := compose.Parse("test.yml", []byte(yml))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, fd := range Check(f) {
		got[fd.RuleID]++
	}
	return got
}

func TestRules(t *testing.T) {
	tests := []struct {
		name string
		yml  string
		want string
		hit  bool
	}{
		{"socket short", "services:\n  a:\n    volumes: [\"/var/run/docker.sock:/var/run/docker.sock\"]", "LG001", true},
		{"socket long", "services:\n  a:\n    volumes:\n      - type: bind\n        source: /run/docker.sock\n        target: /s", "LG001", true},
		{"named volume", "services:\n  a:\n    volumes: [\"data:/data\"]", "LG001", false},
		{"privileged", "services:\n  a:\n    privileged: true", "LG002", true},
		{"not privileged", "services:\n  a:\n    privileged: false", "LG002", false},
		{"host network", "services:\n  a:\n    network_mode: host", "LG003", true},
		{"host pid", "services:\n  a:\n    pid: host", "LG004", true},
		{"sys_admin", "services:\n  a:\n    cap_add: [CAP_SYS_ADMIN]", "LG005", true},
		{"benign cap", "services:\n  a:\n    cap_add: [CHOWN]", "LG005", false},
		{"secret map", "services:\n  a:\n    environment:\n      DB_PASSWORD: s3cret", "LG006", true},
		{"secret list", "services:\n  a:\n    environment: [\"API_KEY=abc\"]", "LG006", true},
		{"secret interpolated", "services:\n  a:\n    environment:\n      DB_PASSWORD: ${DB_PASSWORD}", "LG006", false},
		{"non-secret", "services:\n  a:\n    environment:\n      TZ: America/New_York", "LG006", false},
		{"port all", "services:\n  a:\n    ports: [\"8080:80\"]", "LG007", true},
		{"port container only", "services:\n  a:\n    ports: [\"80\"]", "LG007", true},
		{"port loopback", "services:\n  a:\n    ports: [\"127.0.0.1:8080:80\"]", "LG007", false},
		{"port ipv6 loopback", "services:\n  a:\n    ports: [\"[::1]:8080:80\"]", "LG007", false},
		{"port long no ip", "services:\n  a:\n    ports:\n      - target: 80\n        published: 8080", "LG007", true},
		{"port long ip", "services:\n  a:\n    ports:\n      - target: 80\n        published: 8080\n        host_ip: 10.0.0.2", "LG007", false},
		{"latest", "services:\n  a:\n    image: nginx:latest", "LG008", true},
		{"no tag", "services:\n  a:\n    image: nginx", "LG008", true},
		{"registry port no tag", "services:\n  a:\n    image: registry.lan:5000/nginx", "LG008", true},
		{"pinned", "services:\n  a:\n    image: nginx:1.27", "LG008", false},
		{"digest", "services:\n  a:\n    image: nginx@sha256:abc", "LG008", false},
		{"root mount", "services:\n  a:\n    volumes: [\"/:/host\"]", "LG009", true},
		{"etc mount", "services:\n  a:\n    volumes: [\"/etc/:/e:ro\"]", "LG009", true},
		{"subdir mount", "services:\n  a:\n    volumes: [\"/srv/media:/media\"]", "LG009", false},
		{"seccomp off", "services:\n  a:\n    security_opt: [\"seccomp=unconfined\"]", "LG010", true},
		{"nnp missing", "services:\n  a:\n    image: x:1", "LG011", true},
		{"nnp set", "services:\n  a:\n    security_opt: [\"no-new-privileges:true\"]", "LG011", false},
		{"ignored", "services:\n  a:\n    privileged: true\n    x-labguard-ignore: [LG002]", "LG002", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := check(t, tt.yml)[tt.want] > 0
			if got != tt.hit {
				t.Errorf("%s fired=%v, want %v", tt.want, got, tt.hit)
			}
		})
	}
}

func TestLineNumbers(t *testing.T) {
	f, err := compose.Parse("x.yml", []byte("services:\n  a:\n    image: x:1\n    privileged: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, fd := range Check(f) {
		if fd.RuleID == "LG002" && fd.Line != 4 {
			t.Errorf("LG002 line = %d, want 4", fd.Line)
		}
	}
}

func TestSortedBySeverity(t *testing.T) {
	f, _ := compose.Parse("x.yml", []byte("services:\n  a:\n    image: nginx\n    privileged: true\n"))
	got := Check(f)
	for i := 1; i < len(got); i++ {
		if got[i].Severity > got[i-1].Severity {
			t.Fatalf("findings not sorted by severity: %+v", got)
		}
	}
}
