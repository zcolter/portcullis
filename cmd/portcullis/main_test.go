package main

import (
	"bytes"
	"encoding/json"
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
