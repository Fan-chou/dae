package repolint

import (
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

var docPathRefRe = regexp.MustCompile(`\bdocs/[A-Za-z0-9_./-]+\.md\b`)

// TestSingleGoPackagePerDirectory prevents tracked non-module directories from
// mixing multiple Go package declarations (which breaks `go vet ./...` and
// `go test ./...` on clean checkouts).
func TestSingleGoPackagePerDirectory(t *testing.T) {
	root := repoRoot(t)
	cmd := exec.Command("git", "ls-files", "--", "*.go")
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git ls-files *.go: %v", err)
	}

	// Collect nested go.mod directories so submodule roots stay independent.
	modCmd := exec.Command("git", "ls-files", "--", "*go.mod")
	modCmd.Dir = root
	modOut, err := modCmd.Output()
	if err != nil {
		t.Fatalf("git ls-files *go.mod: %v", err)
	}
	nestedMods := make(map[string]bool)
	for _, line := range strings.Split(strings.TrimSpace(string(modOut)), "\n") {
		line = filepath.ToSlash(strings.TrimSpace(line))
		if line == "" || line == "go.mod" {
			continue
		}
		nestedMods[filepath.ToSlash(filepath.Dir(line))] = true
	}

	dirPkgs := make(map[string]map[string][]string)
	fset := token.NewFileSet()
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		rel := filepath.ToSlash(strings.TrimSpace(line))
		if rel == "" {
			continue
		}
		// Skip files inside nested Go modules.
		inNested := false
		for modDir := range nestedMods {
			if rel == modDir || strings.HasPrefix(rel, modDir+"/") {
				inNested = true
				break
			}
		}
		if inNested {
			continue
		}
		abs := filepath.Join(root, filepath.FromSlash(rel))
		if _, err := os.Stat(abs); err != nil {
			continue
		}
		parsed, err := parser.ParseFile(fset, abs, nil, parser.PackageClauseOnly)
		if err != nil {
			t.Errorf("%s: parse package clause: %v", rel, err)
			continue
		}
		dir := filepath.ToSlash(filepath.Dir(rel))
		pkgName := parsed.Name.Name
		if dirPkgs[dir] == nil {
			dirPkgs[dir] = make(map[string][]string)
		}
		dirPkgs[dir][pkgName] = append(dirPkgs[dir][pkgName], filepath.Base(rel))
	}

	for dir, pkgs := range dirPkgs {
		if len(pkgs) <= 1 {
			continue
		}
		// Allow standard Go pair: `foo` and `foo_test`.
		if len(pkgs) == 2 {
			names := make([]string, 0, 2)
			for name := range pkgs {
				names = append(names, name)
			}
			sort.Strings(names)
			if names[1] == names[0]+"_test" {
				continue
			}
		}
		t.Errorf("directory %s contains conflicting tracked Go packages: %v", dir, pkgs)
	}
}

// TestInternalDocReferencesExist ensures tracked Go files and tool/root READMEs
// do not leave dangling references to removed docs/*.md files.
func TestInternalDocReferencesExist(t *testing.T) {
	root := repoRoot(t)
	cmd := exec.Command("git", "ls-files", "--", "*.go", "README.md", "tools/*/README.md")
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git ls-files: %v", err)
	}

	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		rel := filepath.ToSlash(strings.TrimSpace(line))
		if rel == "" || strings.HasPrefix(rel, "tools/repolint/") {
			continue
		}
		abs := filepath.Join(root, filepath.FromSlash(rel))
		data, err := os.ReadFile(abs)
		if err != nil {
			continue
		}
		for _, match := range docPathRefRe.FindAllString(string(data), -1) {
			// Skip template placeholders containing wildcard segments like sprint-N.
			if strings.Contains(match, "-N/") {
				continue
			}
			target := filepath.Join(root, filepath.FromSlash(match))
			if _, err := os.Stat(target); err != nil {
				t.Errorf("%s references missing doc %s", rel, match)
			}
		}
	}
}

// TestNoProseGoCacheCursorRule verifies Go cache pinning remains enforced by
// executable hooks and hack/env.sh rather than duplicated in .cursor/rules/*.mdc.
func TestNoProseGoCacheCursorRule(t *testing.T) {
	root := repoRoot(t)
	rulesDir := filepath.Join(root, ".cursor", "rules")
	entries, err := os.ReadDir(rulesDir)
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		t.Fatalf("read .cursor/rules: %v", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".mdc") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(rulesDir, entry.Name()))
		if err != nil {
			t.Fatalf("read .cursor/rules/%s: %v", entry.Name(), err)
		}
		text := string(data)
		if strings.Contains(text, "hack/env.sh") || strings.Contains(text, "GOCACHE") || strings.Contains(text, "GOTMPDIR") {
			t.Errorf(".cursor/rules/%s duplicates Go cache pinning prose already enforced by hack/env.sh and .cursor/hooks/pin-go-cache.py", entry.Name())
		}
	}
}
