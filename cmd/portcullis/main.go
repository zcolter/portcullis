package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/zcolter/portcullis/internal/compose"
	"github.com/zcolter/portcullis/internal/report"
	"github.com/zcolter/portcullis/internal/rules"
)

var version = "dev"

const usage = `portcullis - security linter for homelab docker-compose files

Usage:
  portcullis scan [flags] [path ...]          scan files or directories (default ".")
  portcullis rules [--format json] [ID ...]   list rules, or show details for some
  portcullis version
  portcullis help [command]                   show help

Run "portcullis help scan" for scan flags.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "scan":
		return scan(args[1:], stdout, stderr)
	case "rules":
		return listRules(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		return help(args[1:], stdout, stderr)
	case "version", "--version":
		fmt.Fprintln(stdout, version)
		return 0
	}
	fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
	return 2
}

func help(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stdout, usage)
		return 0
	}
	switch args[0] {
	case "scan":
		return scan([]string{"-h"}, stdout, stdout)
	case "rules":
		return listRules([]string{"-h"}, stdout, stdout)
	case "version":
		fmt.Fprintln(stdout, "Usage: portcullis version\n\nPrints the portcullis version.")
		return 0
	}
	fmt.Fprintf(stderr, "unknown help topic %q\n", args[0])
	return 2
}

func listRules(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rules", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "output format: text, json")
	fs.Usage = func() {
		fmt.Fprint(stderr, "Usage: portcullis rules [--format json] [ID ...]\n\nLists every rule. Name rule IDs to see why each one matters and how to fix it.\n\nFlags:\n")
		fs.PrintDefaults()
	}
	ids, err := parseInterspersed(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *format != "text" && *format != "json" {
		fmt.Fprintf(stderr, "unknown format %q (want text, json)\n", *format)
		return 2
	}

	selected := rules.All
	if len(ids) > 0 {
		selected = nil
		for _, id := range ids {
			r, ok := rules.ByID(strings.ToUpper(id))
			if !ok {
				fmt.Fprintf(stderr, "unknown rule %q\n", id)
				return 2
			}
			selected = append(selected, r)
		}
	}

	if *format == "json" {
		type ruleJSON struct {
			ID          string `json:"id"`
			Title       string `json:"title"`
			Severity    string `json:"severity"`
			Description string `json:"description"`
			Remediation string `json:"remediation"`
		}
		out := make([]ruleJSON, 0, len(selected))
		for _, r := range selected {
			out = append(out, ruleJSON{r.ID, r.Title, r.Severity.String(), r.Description, r.Remediation})
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			return 2
		}
		return 0
	}

	if len(ids) > 0 {
		for i, r := range selected {
			if i > 0 {
				fmt.Fprintln(stdout)
			}
			fmt.Fprintf(stdout, "%s  %s  %s\n\n%s\n\nFix: %s\n", r.ID, r.Severity, r.Title, r.Description, r.Remediation)
		}
		return 0
	}
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	for _, r := range selected {
		fmt.Fprintf(tw, "%s\t%s\t%s\n", r.ID, r.Severity, r.Title)
	}
	if err := tw.Flush(); err != nil {
		return 2
	}
	return 0
}

func scan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "output format: text, json, sarif, markdown")
	failOn := fs.String("fail-on", "medium", "exit 1 if any finding is at or above this severity: low, medium, high, none")
	output := fs.String("output", "", "write report to this file instead of stdout")
	var exclude multiFlag
	fs.Var(&exclude, "exclude", "skip paths matching this glob (** for any depth), repeatable")
	var skip, only multiFlag
	fs.Var(&skip, "skip", "comma-separated rule IDs to turn off, repeatable")
	fs.Var(&only, "only", "comma-separated rule IDs to run, all others off, repeatable")
	fs.Usage = func() {
		fmt.Fprint(stderr, "Usage: portcullis scan [flags] [path ...]\n\nScans files or directories (default \".\") for compose files.\n\nFlags:\n")
		fs.PrintDefaults()
	}
	paths, err := parseInterspersed(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if err := report.CheckFormat(*format); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}

	enabled, err := selectRules(skip, only)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}

	threshold := rules.Severity(0)
	if *failOn != "none" {
		s, err := rules.ParseSeverity(*failOn)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		threshold = s
	}

	if len(paths) == 0 {
		paths = []string{"."}
	}
	files, err := compose.Discover(paths, exclude)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if len(files) == 0 {
		fmt.Fprintf(stderr, "warning: no compose files found in %s\n", strings.Join(paths, " "))
	}

	var findings []rules.Finding
	for _, p := range files {
		f, err := compose.Load(p)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		for _, fd := range rules.Check(f) {
			if enabled[fd.RuleID] {
				findings = append(findings, fd)
			}
		}
	}

	out := stdout
	if *output != "" {
		fh, err := os.Create(*output)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		defer fh.Close()
		out = fh
	}
	if err := report.Write(out, *format, version, findings); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	fmt.Fprintf(stderr, "scanned %d file(s)\n", len(files))

	if threshold > 0 {
		for _, f := range findings {
			if f.Severity >= threshold {
				return 1
			}
		}
	}
	return 0
}

// parseInterspersed lets flags come after paths; anything after "--" is a path.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if n := len(args) - len(rest); n > 0 && args[n-1] == "--" {
			return append(pos, rest...), nil
		}
		if len(rest) == 0 {
			return pos, nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

// selectRules returns the set of rule IDs to report on.
func selectRules(skip, only []string) (map[string]bool, error) {
	if len(skip) > 0 && len(only) > 0 {
		return nil, errors.New("use --skip or --only, not both")
	}
	ids := func(vals []string) (map[string]bool, error) {
		set := map[string]bool{}
		for _, v := range vals {
			for _, id := range strings.Split(v, ",") {
				id = strings.ToUpper(strings.TrimSpace(id))
				if id == "" {
					continue
				}
				if _, ok := rules.ByID(id); !ok {
					return nil, fmt.Errorf("unknown rule %q (see portcullis rules)", id)
				}
				set[id] = true
			}
		}
		return set, nil
	}
	skipSet, err := ids(skip)
	if err != nil {
		return nil, err
	}
	onlySet, err := ids(only)
	if err != nil {
		return nil, err
	}
	enabled := map[string]bool{}
	for _, r := range rules.All {
		if len(only) > 0 {
			enabled[r.ID] = onlySet[r.ID]
		} else {
			enabled[r.ID] = !skipSet[r.ID]
		}
	}
	return enabled, nil
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }
