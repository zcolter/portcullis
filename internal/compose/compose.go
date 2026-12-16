package compose

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

var composeName = regexp.MustCompile(`^(docker-)?compose(\.[\w-]+)?\.ya?ml$`)

type File struct {
	Path     string
	Services []Service
}

type Service struct {
	Name   string
	Line   int
	Node   *yaml.Node
	Ignore map[string]bool
}

func (s Service) Get(key string) *yaml.Node {
	return Lookup(s.Node, key)
}

func Lookup(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func Load(path string) (*File, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(path, data)
}

func Parse(path string, data []byte) (*File, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	f := &File{Path: path}
	if len(doc.Content) == 0 {
		return f, nil
	}
	services := Lookup(doc.Content[0], "services")
	if services == nil || services.Kind != yaml.MappingNode {
		return f, nil
	}
	for i := 0; i+1 < len(services.Content); i += 2 {
		k, v := services.Content[i], services.Content[i+1]
		svc := Service{Name: k.Value, Line: k.Line, Node: v, Ignore: map[string]bool{}}
		if ig := Lookup(v, "x-portcullis-ignore"); ig != nil {
			for _, id := range ig.Content {
				svc.Ignore[id.Value] = true
			}
		}
		f.Services = append(f.Services, svc)
	}
	return f, nil
}

// Discover finds compose files under paths. Exclude globs (with ** for any
// depth) match slash paths relative to each scanned directory; files passed
// explicitly are always kept.
func Discover(paths, exclude []string) ([]string, error) {
	for _, pat := range exclude {
		if _, err := path.Match(pat, ""); err != nil {
			return nil, fmt.Errorf("bad --exclude pattern %q: %w", pat, err)
		}
	}
	seen := map[string]bool{}
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			seen[p] = true
			continue
		}
		err = filepath.WalkDir(p, func(fp string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && (d.Name() == ".git" || d.Name() == "node_modules") {
				return filepath.SkipDir
			}
			if fp != p {
				rel, err := filepath.Rel(p, fp)
				if err != nil {
					return err
				}
				if excluded(filepath.ToSlash(rel), exclude) {
					if d.IsDir() {
						return filepath.SkipDir
					}
					return nil
				}
			}
			if !d.IsDir() && composeName.MatchString(d.Name()) {
				seen[fp] = true
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return out, nil
}

func excluded(rel string, patterns []string) bool {
	for _, pat := range patterns {
		if matchGlob(strings.Split(strings.TrimPrefix(pat, "./"), "/"), strings.Split(rel, "/")) {
			return true
		}
	}
	return false
}

func matchGlob(pat, name []string) bool {
	if len(pat) == 0 {
		return len(name) == 0
	}
	if pat[0] == "**" {
		for i := 0; i <= len(name); i++ {
			if matchGlob(pat[1:], name[i:]) {
				return true
			}
		}
		return false
	}
	if len(name) == 0 {
		return false
	}
	ok, _ := path.Match(pat[0], name[0])
	return ok && matchGlob(pat[1:], name[1:])
}
