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

func TestSkipOnly(t *testing.T) {
	ruleIDs := func(args ...string) (map[string]bool, int) {
		var out, errOut bytes.Buffer
		code := run(append([]string{"scan", "--format", "json", "--fail-on", "none"}, args...), &out, &errOut)
		var fs []struct {
			RuleID string `json:"rule_id"`
		}
		_ = json.Unmarshal(out.Bytes(), &fs)
		got := map[string]bool{}
		for _, f := range fs {
			got[f.RuleID] = true
		}
		return got, code
	}
	all, _ := ruleIDs("../../examples/homelab")
	if !all["PC001"] || !all["PC002"] {
		t.Fatalf("homelab example should hit PC001 and PC002: %v", all)
	}

	got, code := ruleIDs("--skip", "PC001,pc002", "../../examples/homelab")
	if code != 0 || got["PC001"] || got["PC002"] || len(got) != len(all)-2 {
		t.Errorf("--skip: exit=%d rules=%v", code, got)
	}
	got, code = ruleIDs("--only", "PC001", "--only", "PC002", "../../examples/homelab")
	if code != 0 || len(got) != 2 || !got["PC001"] || !got["PC002"] {
		t.Errorf("--only: exit=%d rules=%v", code, got)
	}

	var out, errOut bytes.Buffer
	if code := run([]string{"scan", "--only", "PC001", "--fail-on", "low", "../../examples/hardened"}, &out, &errOut); code != 0 {
		t.Errorf("--only on hardened example exit = %d, want 0", code)
	}
	for _, args := range [][]string{
		{"--skip", "PC999"},
		{"--only", "nope"},
		{"--skip", "PC001", "--only", "PC002"},
	} {
		errOut.Reset()
		if code := run(append([]string{"scan"}, append(args, "../../examples/homelab")...), &out, &errOut); code != 2 || errOut.Len() == 0 {
			t.Errorf("%v: exit = %d, want 2 with an error", args, code)
		}
	}
}
