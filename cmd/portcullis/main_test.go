package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExamples(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"scan", "../../examples/homelab"}, &out, &errOut); code != 1 {
		t.Errorf("insecure example exit = %d, want 1\n%s", code, out.String())
	}
	out.Reset()
	if code := run([]string{"scan", "--fail-on", "low", "../../examples/hardened"}, &out, &errOut); code != 0 {
		t.Errorf("hardened example exit = %d, want 0\n%s", code, out.String())
	}
}

func TestExclude(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"scan", "--exclude", "homelab/**", "../../examples"}, &out, &errOut); code != 0 {
		t.Errorf("exit = %d, want 0 with homelab excluded\n%s", code, out.String())
	}
	if code := run([]string{"scan", "--exclude", "[", "."}, &out, &errOut); code != 2 {
		t.Errorf("bad pattern exit = %d, want 2", code)
	}
}

func TestFlagsAfterPaths(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"scan", "../../examples/homelab", "--format", "json", "--fail-on", "none"}, &out, &errOut); code != 0 || !strings.HasPrefix(out.String(), "[") {
		t.Errorf("exit = %d, want 0 with JSON output\n%s%s", code, out.String(), errOut.String())
	}
	out.Reset()
	if code := run([]string{"scan", "../../examples/hardened", "--fail-on", "low", "../../examples/homelab", "--exclude", "homelab/**"}, &out, &errOut); code != 1 {
		t.Errorf("mixed flags/paths exit = %d, want 1 (homelab still scanned)", code)
	}
	errOut.Reset()
	if code := run([]string{"scan", "--fail-on", "none", "--", "--format"}, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "--format") {
		t.Errorf("after --, args should be paths: exit = %d, stderr %q", code, errOut.String())
	}
}

func TestBadFormatNoOutputFile(t *testing.T) {
	out := filepath.Join(t.TempDir(), "r.txt")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"scan", "--format", "bogus", "--output", out, "../../examples"}, &stdout, &stderr); code != 2 {
		t.Errorf("exit = %d, want 2", code)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Errorf("--output file should not be created on a bad format (stat err %v)", err)
	}
}

func TestNoFilesWarning(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"scan", t.TempDir()}, &out, &errOut); code != 0 || !strings.Contains(errOut.String(), "warning: no compose files found") {
		t.Errorf("exit = %d, stderr %q", code, errOut.String())
	}
	errOut.Reset()
	run([]string{"scan", "--fail-on", "none", "../../examples"}, &out, &errOut)
	if strings.Contains(errOut.String(), "warning") {
		t.Errorf("unexpected warning: %q", errOut.String())
	}
}

func TestHelp(t *testing.T) {
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"help"}, 0, "portcullis scan"},
		{[]string{"-h"}, 0, "portcullis scan"},
		{[]string{"--help"}, 0, "portcullis scan"},
		{[]string{"help", "scan"}, 0, "-fail-on"},
		{[]string{"help", "rules"}, 0, "portcullis rules"},
		{[]string{"help", "rules"}, 0, "-format"},
		{[]string{"help", "version"}, 0, "portcullis version"},
		{[]string{"help", "bogus"}, 2, ""},
		{nil, 2, ""},
	} {
		var out, errOut bytes.Buffer
		code := run(tc.args, &out, &errOut)
		if code != tc.code || !strings.Contains(out.String(), tc.want) {
			t.Errorf("%v: exit=%d stdout=%q", tc.args, code, out.String())
		}
	}
}

func TestSARIF(t *testing.T) {
	var out, errOut bytes.Buffer
	run([]string{"scan", "--format", "sarif", "--fail-on", "none", "../../examples/homelab"}, &out, &errOut)
	var doc struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []json.RawMessage `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Version != "2.1.0" || len(doc.Runs) != 1 || len(doc.Runs[0].Results) == 0 {
		t.Errorf("unexpected SARIF: %s", out.String())
	}
}

func TestBadArgs(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"scan", "--fail-on", "nope"}, &out, &errOut); code != 2 {
		t.Errorf("exit = %d, want 2", code)
	}
	if code := run([]string{"bogus"}, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "unknown command") {
		t.Errorf("exit = %d, want 2", code)
	}
}

func TestRulesCommand(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"rules"}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "PC011") {
		t.Errorf("rules: exit=%d out=%q", code, out.String())
	}
	out.Reset()
	if code := run([]string{"rules", "pc001"}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "Fix: ") || strings.Contains(out.String(), "PC002") {
		t.Errorf("rules pc001: exit=%d out=%q", code, out.String())
	}
	out.Reset()
	if code := run([]string{"rules", "PC001", "--format", "json"}, &out, &errOut); code != 0 {
		t.Fatalf("rules json exit = %d", code)
	}
	var rs []struct{ ID, Description, Remediation string }
	if err := json.Unmarshal(out.Bytes(), &rs); err != nil || len(rs) != 1 || rs[0].ID != "PC001" || rs[0].Description == "" {
		t.Errorf("rules json: err=%v %s", err, out.String())
	}
	for _, args := range [][]string{{"rules", "PC999"}, {"rules", "--format", "sarif"}} {
		if code := run(args, &out, &errOut); code != 2 {
			t.Errorf("%v: exit = %d, want 2", args, code)
		}
	}
}
