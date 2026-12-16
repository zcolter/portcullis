package report

import (
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/zcolter/portcullis/internal/rules"
)

func Write(w io.Writer, format, version string, findings []rules.Finding) error {
	switch format {
	case "text":
		return text(w, findings)
	case "json":
		return jsonOut(w, findings)
	case "sarif":
		return sarif(w, version, findings)
	case "markdown":
		return markdown(w, findings)
	}
	return CheckFormat(format)
}

func CheckFormat(format string) error {
	switch format {
	case "text", "json", "sarif", "markdown":
		return nil
	}
	return fmt.Errorf("unknown format %q (want text, json, sarif, markdown)", format)
}

func text(w io.Writer, findings []rules.Finding) error {
	if len(findings) == 0 {
		_, err := fmt.Fprintln(w, "no findings")
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, f := range findings {
		fmt.Fprintf(tw, "%s\t%s\t%s:%d\t%s\t%s\n", f.SeverityStr, f.RuleID, f.File, f.Line, f.Service, f.Message)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	_, err := fmt.Fprintf(w, "\n%d finding(s)\n", len(findings))
	return err
}

var badge = map[rules.Severity]string{rules.High: "**HIGH**", rules.Medium: "MEDIUM", rules.Low: "low"}

func markdown(w io.Writer, findings []rules.Finding) error {
	if len(findings) == 0 {
		_, err := fmt.Fprintln(w, "portcullis: no findings")
		return err
	}
	fmt.Fprintf(w, "portcullis: %d finding(s)\n\n| Severity | Rule | Location | Service | Issue |\n|---|---|---|---|---|\n", len(findings))
	for _, f := range findings {
		fmt.Fprintf(w, "| %s | %s | `%s:%d` | %s | %s |\n", badge[f.Severity], f.RuleID, f.File, f.Line, f.Service, strings.ReplaceAll(f.Message, "|", "\\|"))
	}
	return nil
}

func jsonOut(w io.Writer, findings []rules.Finding) error {
	if findings == nil {
		findings = []rules.Finding{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(findings)
}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	ShortDescription sarifText      `json:"shortDescription"`
	FullDescription  sarifText      `json:"fullDescription"`
	Help             sarifText      `json:"help"`
	DefaultConfig    sarifConfig    `json:"defaultConfiguration"`
	Properties       map[string]any `json:"properties"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifConfig struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifText       `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifLocation struct {
	PhysicalLocation struct {
		ArtifactLocation struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
		Region struct {
			StartLine int `json:"startLine"`
		} `json:"region"`
	} `json:"physicalLocation"`
}

// github code scanning buckets: >=7 high, >=4 medium
var securityScores = map[rules.Severity]string{rules.High: "8.0", rules.Medium: "5.5", rules.Low: "3.0"}

func level(s rules.Severity) string {
	switch s {
	case rules.High:
		return "error"
	case rules.Medium:
		return "warning"
	}
	return "note"
}

func sarif(w io.Writer, version string, findings []rules.Finding) error {
	driver := sarifDriver{Name: "portcullis", Version: version, InformationURI: "https://github.com/zcolter/portcullis"}
	for _, r := range rules.All {
		driver.Rules = append(driver.Rules, sarifRule{
			ID: r.ID, Name: r.Title,
			ShortDescription: sarifText{r.Title},
			FullDescription:  sarifText{r.Description},
			Help:             sarifText{r.Remediation},
			DefaultConfig:    sarifConfig{level(r.Severity)},
			Properties:       map[string]any{"security-severity": securityScores[r.Severity], "tags": []string{"security", "docker-compose"}},
		})
	}
	results := []sarifResult{}
	for _, f := range findings {
		var loc sarifLocation
		loc.PhysicalLocation.ArtifactLocation.URI = filepath.ToSlash(f.File)
		loc.PhysicalLocation.Region.StartLine = f.Line
		results = append(results, sarifResult{
			RuleID:    f.RuleID,
			Level:     level(f.Severity),
			Message:   sarifText{fmt.Sprintf("%s: %s", f.Service, f.Message)},
			Locations: []sarifLocation{loc},
		})
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs:    []sarifRun{{Tool: sarifTool{driver}, Results: results}},
	})
}
