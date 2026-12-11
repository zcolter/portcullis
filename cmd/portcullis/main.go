package main

import (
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
  portcullis scan [flags] [path ...]   scan files or directories (default ".")
  portcullis rules                     list all rules
  portcullis version

Scan flags:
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
		tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
		for _, r := range rules.All {
			fmt.Fprintf(tw, "%s\t%s\t%s\n", r.ID, r.Severity, r.Title)
		}
		if err := tw.Flush(); err != nil {
			return 2
		}
		return 0
	case "version", "--version":
		fmt.Fprintln(stdout, version)
		return 0
	}
	fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
	return 2
}

func scan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "output format: text, json, sarif, markdown")
	failOn := fs.String("fail-on", "medium", "exit 1 if any finding is at or above this severity: low, medium, high, none")
	output := fs.String("output", "", "write report to this file instead of stdout")
	var exclude multiFlag
	fs.Var(&exclude, "exclude", "skip paths matching this glob (** for any depth), repeatable")
	fs.Usage = func() { fmt.Fprint(stderr, usage); fs.PrintDefaults() }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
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

	paths := fs.Args()
	if len(paths) == 0 {
		paths = []string{"."}
	}
	files, err := compose.Discover(paths, exclude)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}

	var findings []rules.Finding
	for _, p := range files {
		f, err := compose.Load(p)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		findings = append(findings, rules.Check(f)...)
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

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }
