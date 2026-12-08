/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package repolint

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

var reBuildSystemPath = regexp.MustCompile(`(?:\./)?((?:control|cmd|common|component|config|pkg|trace|scripts|hack|tools)/[A-Za-z0-9_./-]+\.(?:go|c|h|sh|pl|py|mk))`)

// CheckBuildSystemRefs parses Makefile and GitHub workflow definitions and
// verifies that every referenced repository source or script file exists.
// This catches accidental deletion or renaming of build-tag-gated files (such
// as control/bpf_bug_verification_test.go) that Go import graphs cannot see.
func CheckBuildSystemRefs(root string) ([]Violation, error) {
	scanFiles := []string{filepath.Join(root, "Makefile")}
	workflowDir := filepath.Join(root, ".github", "workflows")
	entries, err := os.ReadDir(workflowDir)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".yaml") {
			scanFiles = append(scanFiles, filepath.Join(workflowDir, name))
		}
	}

	seen := make(map[string]bool)
	var violations []Violation

	for _, absFile := range scanFiles {
		data, readErr := os.ReadFile(absFile)
		if readErr != nil {
			return nil, readErr
		}
		relSource, err := filepath.Rel(root, absFile)
		if err != nil {
			return nil, err
		}
		relSource = filepath.ToSlash(relSource)

		lines := strings.Split(string(data), "\n")
		for idx, line := range lines {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") {
				continue
			}
			for _, m := range reBuildSystemPath.FindAllStringSubmatch(line, -1) {
				target := m[1]
				if isGeneratedBuildArtifact(target) {
					continue
				}
				key := relSource + "->" + target
				if seen[key] {
					continue
				}
				seen[key] = true

				fullTarget := filepath.Join(root, filepath.FromSlash(target))
				if _, statErr := os.Stat(fullTarget); statErr != nil {
					violations = append(violations, Violation{
						Path:    relSource,
						Line:    idx + 1,
						Rule:    "build.missing_reference",
						Message: fmt.Sprintf("referenced path %q does not exist", target),
					})
				}
			}
		}
	}

	sort.Slice(violations, func(i, j int) bool {
		if violations[i].Path != violations[j].Path {
			return violations[i].Path < violations[j].Path
		}
		return violations[i].Line < violations[j].Line
	})
	return violations, nil
}

func isGeneratedBuildArtifact(rel string) bool {
	return strings.Contains(rel, "bpf_bpf") ||
		strings.Contains(rel, "bpftest_") ||
		strings.Contains(rel, "bpf_arm64_") ||
		strings.Contains(rel, "bpf_x86_") ||
		strings.HasSuffix(rel, "ebpf_generated.go")
}
