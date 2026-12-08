/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package repolint

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// Violation describes a single repository naming or policy infraction.
type Violation struct {
	Path    string
	Line    int
	Rule    string
	Message string
}

func (v Violation) String() string {
	if v.Line > 0 {
		return fmt.Sprintf("%s:%d [%s] %s", v.Path, v.Line, v.Rule, v.Message)
	}
	return fmt.Sprintf("%s [%s] %s", v.Path, v.Rule, v.Message)
}

var (
	// Frozen build-system or external contracts exempt from filename pattern checks.
	frozenFileExceptions = map[string]bool{
		"control/bpf_bug_verification_test.go": true,
	}

	// Byte-exact wire/binary fixtures whose embedded domain strings are locked to raw hex payloads.
	wireFixtureCommentExceptions = map[string]bool{
		"control/dns_tcp_ingress_corpus_test.go": true,
		"control/tcp_tls_corpus_test.go":         true,
	}

	// Self-referential test files that intentionally contain negative policy fixtures.
	selfPolicyTestFiles = map[string]bool{
		"tools/repolint/policy_test.go":   true,
		"tools/repolint/naming_policy.go": true,
	}

	reFilenameForbidden = regexp.MustCompile(`(?i)(?:^|[_\-/])(phase\d+[a-z]?|stage\d+[a-z]?|sprint\d+|round\d+|wave\d+|hotfix|blocker|bug\d+|issue\d+|pr\d+|helper\d+|p[0-2])(?:[_\-.]|$)|_fix_test\.go$|(?i)(?:^|[_\-/])(ab_test|ab_bench|test_ab_|recovered_from_)`)

	reTokenMilestone = regexp.MustCompile(`^(?i)(phase\d+[a-z]?|stage\d+[a-z]?|sprint\d+|round\d+|wave\d+)$`)
	reTokenProcess   = regexp.MustCompile(`^(?i)(hotfix|blocker|bug\d+|issue\d+|pr\d+|helper\d+)$`)
	reTokenPriority  = regexp.MustCompile(`^(?i)p[0-2]$`)

	reCommentHistory = regexp.MustCompile(`(?i)\b(?:added|introduced|fixed|evaluated|recovered|moved|ported|landed|removed|deferred|pending)\s+(?:in|from|during)\s+(?:phase|stage|sprint|round|wave)\s*\d+[a-z]?\b|\b(?:sprint\s+\d+\s+(?:issue|t|m)[- ]?\d+|phase\s*\d+[a-z]?\s*:|stage\s*\d+[a-z]?\s*:|round\s*\d+\s*:)`)
)

// CheckRepoNaming walks source, test, script, and fixture files under root and
// reports filename, Go AST identifier, and process-history comment violations.
func CheckRepoNaming(root string) ([]Violation, error) {
	var violations []Violation

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)

		if d.IsDir() {
			if shouldSkipDir(rel, d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}

		if shouldSkipFile(rel) {
			return nil
		}

		if isNamingCheckedExt(rel) && !frozenFileExceptions[rel] {
			if m := reFilenameForbidden.FindString(filepath.Base(rel)); m != "" {
				violations = append(violations, Violation{
					Path:    rel,
					Rule:    "naming.filename",
					Message: fmt.Sprintf("filename encodes milestone, priority, or patch label %q; name by domain responsibility", strings.Trim(m, "_-/")),
				})
			}
		}

		if strings.HasSuffix(rel, ".go") && !selfPolicyTestFiles[rel] {
			src, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			fileViolations, parseErr := CheckGoSource(rel, src)
			if parseErr != nil {
				return parseErr
			}
			violations = append(violations, fileViolations...)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Slice(violations, func(i, j int) bool {
		if violations[i].Path != violations[j].Path {
			return violations[i].Path < violations[j].Path
		}
		if violations[i].Line != violations[j].Line {
			return violations[i].Line < violations[j].Line
		}
		return violations[i].Message < violations[j].Message
	})
	return violations, nil
}

// CheckGoSource parses a single Go source file and checks declarations and
// comments against domain-driven naming rules.
func CheckGoSource(relPath string, src []byte) ([]Violation, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, relPath, src, parser.ParseComments)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", relPath, err)
	}

	var violations []Violation
	checkIdent := func(ident *ast.Ident, kind string) {
		if ident == nil || ident.Name == "" || ident.Name == "_" {
			return
		}
		if reason := checkIdentifierName(ident.Name, kind); reason != "" {
			violations = append(violations, Violation{
				Path:    relPath,
				Line:    fset.Position(ident.Pos()).Line,
				Rule:    "naming.identifier",
				Message: fmt.Sprintf("%s %q %s", kind, ident.Name, reason),
			})
		}
	}

	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.FuncDecl:
			kind := "func"
			if isTestFuncName(node.Name.Name) {
				kind = "test"
			}
			checkIdent(node.Name, kind)
		case *ast.TypeSpec:
			checkIdent(node.Name, "type")
		case *ast.ValueSpec:
			for _, name := range node.Names {
				checkIdent(name, "value")
			}
		case *ast.Field:
			for _, name := range node.Names {
				checkIdent(name, "field")
			}
		}
		return true
	})

	if !wireFixtureCommentExceptions[relPath] {
		for _, cg := range file.Comments {
			for _, c := range cg.List {
				if m := reCommentHistory.FindString(c.Text); m != "" {
					violations = append(violations, Violation{
						Path:    relPath,
						Line:    fset.Position(c.Pos()).Line,
						Rule:    "naming.comment",
						Message: fmt.Sprintf("comment narrates milestone/process history %q; explain domain invariant instead", m),
					})
				}
			}
		}
	}

	return violations, nil
}

func checkIdentifierName(name, kind string) string {
	tokens := splitIdentifierTokens(name)
	lowerTokens := make([]string, len(tokens))
	for i, tok := range tokens {
		lowerTokens[i] = strings.ToLower(tok)
	}

	for i, tok := range lowerTokens {
		if reTokenMilestone.MatchString(tok) {
			return fmt.Sprintf("encodes milestone/iteration token %q", tokens[i])
		}
		if reTokenProcess.MatchString(tok) {
			return fmt.Sprintf("encodes process/patch label %q", tokens[i])
		}
		if reTokenPriority.MatchString(tok) {
			// Flag P0/P1/P2 on test, function, and type declarations while avoiding
			// mathematical constant names such as wyHashP0..wyHashP2.
			if kind == "test" || kind == "func" || kind == "type" {
				return fmt.Sprintf("encodes priority label %q", tokens[i])
			}
		}
		if tok == "ab" && i+1 < len(lowerTokens) {
			next := lowerTokens[i+1]
			if next == "test" || next == "bench" || next == "metric" || next == "comparison" || next == "regression" {
				return fmt.Sprintf("encodes comparison experiment label %q", tokens[i]+tokens[i+1])
			}
		}
		if tok == "recovered" && i+1 < len(lowerTokens) && lowerTokens[i+1] == "from" {
			return "encodes recovery history label \"recovered_from\""
		}
	}

	if kind == "test" && len(lowerTokens) > 1 && lowerTokens[len(lowerTokens)-1] == "fix" {
		return "ends with patch label \"Fix\"; name by the contract under test"
	}
	return ""
}

// splitIdentifierTokens splits CamelCase and snake_case Go identifiers into
// semantic word/acronym tokens (e.g. "HTTP2ClientP0Test" -> ["HTTP2","Client","P0","Test"],
// "BpfHostABI" -> ["Bpf","Host","ABI"], "SS2022Cipher" -> ["SS2022","Cipher"]).
func splitIdentifierTokens(s string) []string {
	var out []string
	for _, part := range strings.Split(s, "_") {
		if part == "" {
			continue
		}
		runes := []rune(part)
		start := 0
		for i := 1; i < len(runes); i++ {
			prev := runes[i-1]
			cur := runes[i]
			var next rune
			if i+1 < len(runes) {
				next = runes[i+1]
			}

			split := false
			switch {
			// lower/digit -> Upper starts a new token (e.g. "fooBar", "phase1Test", "HTTP2Client")
			case (unicode.IsLower(prev) || unicode.IsDigit(prev)) && unicode.IsUpper(cur):
				split = true
			// Acronym boundary: Upper + Upper + lower (e.g. "ABComparison" -> "AB", "Comparison")
			case unicode.IsUpper(prev) && unicode.IsUpper(cur) && next != 0 && unicode.IsLower(next):
				split = true
			}
			if split {
				out = append(out, string(runes[start:i]))
				start = i
			}
		}
		out = append(out, string(runes[start:]))
	}
	return out
}

func isTestFuncName(name string) bool {
	return strings.HasPrefix(name, "Test") || strings.HasPrefix(name, "Benchmark") || strings.HasPrefix(name, "Fuzz")
}

func shouldSkipDir(rel, base string) bool {
	switch base {
	case ".git", "node_modules", "vendor", ".gocache", ".gotmp", ".gomodcache", ".gopath", "build", "tmp", "prof", "data":
		return true
	}
	if rel == "docs/research" {
		return true
	}
	return false
}

func shouldSkipFile(rel string) bool {
	base := filepath.Base(rel)
	if strings.HasSuffix(base, ".pb.go") ||
		strings.HasSuffix(base, "_bpfel.go") ||
		strings.HasSuffix(base, "_bpfeb.go") ||
		strings.HasSuffix(base, "_bpfel_test.go") ||
		strings.HasSuffix(base, "_bpfeb_test.go") ||
		base == "ebpf_generated.go" ||
		base == "checkpatch.pl" {
		return true
	}
	return false
}

func isNamingCheckedExt(rel string) bool {
	switch filepath.Ext(rel) {
	case ".go", ".c", ".h", ".sh", ".py", ".dae":
		return true
	default:
		return false
	}
}
