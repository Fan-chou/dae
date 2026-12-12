/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package config_parser

import (
	"strings"
	"unicode"
)

// rewriteBareQnameInFilterBlocks turns `qname(...)` inside `filter { }` into
// `qname(...) -> skip` so the dae-config grammar (which requires an outbound)
// can parse the FakeIP filter form from the design doc.
func rewriteBareQnameInFilterBlocks(src string) string {
	const needle = "filter"
	var out strings.Builder
	start := 0
	for j := 0; j < len(src); j++ {
		if end := filterLiteralEnd(src, j); end != j {
			j = end
			continue
		}
		if !strings.HasPrefix(src[j:], needle) {
			continue
		}
		if j > 0 && isFilterIdentChar(rune(src[j-1])) {
			continue
		}
		k := j + len(needle)
		if k < len(src) && isFilterIdentChar(rune(src[k])) {
			continue
		}
		for k < len(src) && unicode.IsSpace(rune(src[k])) {
			k++
		}
		if k >= len(src) || src[k] != '{' {
			continue
		}
		end, ok := matchBrace(src, k)
		if !ok {
			break
		}
		out.WriteString(src[start : k+1])
		out.WriteString(rewriteBareQnameLines(src[k+1 : end]))
		out.WriteByte('}')
		start, j = end+1, end
	}
	if start == 0 {
		return src
	}
	out.WriteString(src[start:])
	return out.String()
}

func isFilterIdentChar(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_'
}

// Return the last byte of a quoted value or a line comment.
func filterLiteralEnd(src string, i int) int {
	switch src[i] {
	case '#':
		if off := strings.IndexByte(src[i:], '\n'); off >= 0 {
			return i + off
		}
		return len(src) - 1
	case '\'', '"':
		for j := i + 1; j < len(src); j++ {
			if src[j] == '\\' {
				j++
				continue
			}
			if src[j] == src[i] {
				return j
			}
		}
		return len(src) - 1
	}
	return i
}

func matchBrace(src string, open int) (int, bool) {
	depth := 0
	for i := open; i < len(src); i++ {
		if end := filterLiteralEnd(src, i); end != i {
			i = end
			continue
		}
		switch src[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i, true
			}
		}
	}
	return 0, false
}

func rewriteBareQnameLines(body string) string {
	lines := strings.Split(body, "\n")
	for i, line := range lines {
		comment := ""
		for j := 0; j < len(line); j++ {
			if line[j] == '#' {
				comment = " " + line[j:]
				line = line[:j]
				break
			}
			j = filterLiteralEnd(line, j)
		}
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		core := strings.TrimRight(trim, ";")
		if !isBareQnameCall(core) {
			continue
		}
		indent := line[:len(line)-len(strings.TrimLeft(line, " \t"))]
		lines[i] = indent + core + " -> skip" + comment
	}
	return strings.Join(lines, "\n")
}

func isBareQnameCall(s string) bool {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "!") {
		s = strings.TrimSpace(s[1:])
	}
	if !strings.HasPrefix(s, "qname(") || !strings.HasSuffix(s, ")") {
		return false
	}
	depth := 0
	for i := 0; i < len(s); i++ {
		if end := filterLiteralEnd(s, i); end != i {
			i = end
			continue
		}
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				return false
			}
			if depth == 0 && i != len(s)-1 {
				return false
			}
		}
	}
	return depth == 0
}
