package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/zcolter/portcullis/internal/rules"
)

var sample = []rules.Finding{{RuleID: "PC002", Title: "Privileged container", Severity: rules.High, SeverityStr: "HIGH", File: "a/compose.yml", Line: 4, Service: "web", Message: "privileged"}}

func TestFormats(t *testing.T) {
	for _, format := range []string{"text", "json", "sarif", "markdown"} {
		var b bytes.Buffer
		if err := Write(&b, format, "test", sample); err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		if !strings.Contains(b.String(), "PC002") {
			t.Errorf("%s output missing rule id:\n%s", format, b.String())
		}
	}
	if err := Write(&bytes.Buffer{}, "xml", "test", sample); err == nil {
		t.Error("expected error for unknown format")
	}
}

func TestEmpty(t *testing.T) {
	var b bytes.Buffer
	Write(&b, "json", "test", nil)
	if strings.TrimSpace(b.String()) != "[]" {
		t.Errorf("empty json = %q, want []", b.String())
	}
	b.Reset()
	Write(&b, "sarif", "test", nil)
	var doc map[string]any
	if err := json.Unmarshal(b.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `"results": []`) {
		t.Error("SARIF results must be an empty array, not null")
	}
}

func TestSARIFRulesHaveSecuritySeverity(t *testing.T) {
	var b bytes.Buffer
	Write(&b, "sarif", "test", nil)
	if strings.Count(b.String(), "security-severity") != len(rules.All) {
		t.Error("every rule needs a security-severity property for GitHub code scanning")
	}
}
