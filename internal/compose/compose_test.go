package compose

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestDiscover(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"docker-compose.yml", "compose.yaml", "compose.prod.yml", "values.yml", ".git/compose.yml", "sub/docker-compose.override.yaml"} {
		p := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte("services: {}\n"), 0o644)
	}
	got, err := Discover([]string{dir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var rel []string
	for _, p := range got {
		r, _ := filepath.Rel(dir, p)
		rel = append(rel, filepath.ToSlash(r))
	}
	want := []string{"compose.prod.yml", "compose.yaml", "docker-compose.yml", "sub/docker-compose.override.yaml"}
	if !reflect.DeepEqual(rel, want) {
		t.Errorf("got %v, want %v", rel, want)
	}
}

func TestDiscoverExclude(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"compose.yml", "compose.override.yml", "examples/compose.yml", "examples/deep/nested/compose.yml", "stacks/a/compose.yml", "stacks/a/compose.override.yml", "stacks/b/compose.yml"} {
		p := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte("services: {}\n"), 0o644)
	}
	rel := func(got []string) []string {
		var out []string
		for _, p := range got {
			r, _ := filepath.Rel(dir, p)
			out = append(out, filepath.ToSlash(r))
		}
		return out
	}
	for _, tc := range []struct {
		exclude, want []string
	}{
		{[]string{"examples/**"}, []string{"compose.override.yml", "compose.yml", "stacks/a/compose.override.yml", "stacks/a/compose.yml", "stacks/b/compose.yml"}},
		{[]string{"**/*.override.yml"}, []string{"compose.yml", "examples/compose.yml", "examples/deep/nested/compose.yml", "stacks/a/compose.yml", "stacks/b/compose.yml"}},
		{[]string{"./stacks/*/compose.yml", "**/deep"}, []string{"compose.override.yml", "compose.yml", "examples/compose.yml", "stacks/a/compose.override.yml"}},
		{[]string{"stacks"}, []string{"compose.override.yml", "compose.yml", "examples/compose.yml", "examples/deep/nested/compose.yml"}},
	} {
		got, err := Discover([]string{dir}, tc.exclude)
		if err != nil {
			t.Fatal(err)
		}
		if r := rel(got); !reflect.DeepEqual(r, tc.want) {
			t.Errorf("exclude %v: got %v, want %v", tc.exclude, r, tc.want)
		}
	}

	explicit := filepath.Join(dir, "examples", "compose.yml")
	got, err := Discover([]string{explicit}, []string{"examples/**", "**/compose.yml"})
	if err != nil || len(got) != 1 || got[0] != explicit {
		t.Errorf("explicit file should still be scanned, got %v, %v", got, err)
	}

	if _, err := Discover([]string{dir}, []string{"[bad"}); err == nil {
		t.Error("expected error on bad pattern")
	}
}

func TestParse(t *testing.T) {
	f, err := Parse("x.yml", []byte("services:\n  web:\n    image: nginx\n    x-portcullis-ignore: [PC008]\n  db:\n    image: postgres\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Services) != 2 || f.Services[0].Name != "web" || f.Services[1].Line != 5 {
		t.Fatalf("unexpected services: %+v", f.Services)
	}
	if !f.Services[0].Ignore["PC008"] {
		t.Error("ignore list not parsed")
	}
}

func TestParseEdgeCases(t *testing.T) {
	for _, in := range []string{"", "version: '3'\n", "services: []\n"} {
		f, err := Parse("x.yml", []byte(in))
		if err != nil || len(f.Services) != 0 {
			t.Errorf("Parse(%q) = %v, %v", in, f, err)
		}
	}
	if _, err := Parse("x.yml", []byte("services: [")); err == nil {
		t.Error("expected error on invalid YAML")
	}
}
