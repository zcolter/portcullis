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
	got, err := Discover([]string{dir})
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
