// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package proxy

import (
	"strings"
	"unicode"
)

// The mechanical filter of D50 (filter_hidden_mentions): texts that name a
// hidden tool or prompt in backquotes — whole-word match inside inline code
// spans, the rule of D28/D37 — lose the paragraphs or list items
// (instructions) or the sentences or list items (descriptions) that do so.
// Unquoted mentions are not detected.

// mentions reports whether text names one of hidden inside backquotes.
func mentions(text string, hidden map[string]bool) bool {
	if len(hidden) == 0 {
		return false
	}
	parts := strings.Split(text, "`")
	for i := 1; i < len(parts); i += 2 { // odd parts are inside backquotes
		s := parts[i]
		for j := 0; j < len(s); {
			if !isNameChar(s[j]) {
				j++
				continue
			}
			k := j
			for k < len(s) && isNameChar(s[k]) {
				k++
			}
			if hidden[s[j:k]] {
				return true
			}
			j = k
		}
	}
	return false
}

// filterParagraphs removes the paragraphs and list items of an instructions
// text that mention a hidden name.
func filterParagraphs(text string, hidden map[string]bool) string {
	return filterBlocks(text, hidden, func(lead string) string {
		if mentions(lead, hidden) {
			return ""
		}
		return lead
	})
}

// filterSentences removes the sentences and list items of a description that
// mention a hidden name.
func filterSentences(text string, hidden map[string]bool) string {
	return filterBlocks(text, hidden, func(lead string) string {
		var kept []string
		for _, s := range sentences(lead) {
			if !mentions(s, hidden) {
				kept = append(kept, s)
			}
		}
		return strings.TrimSpace(strings.Join(kept, ""))
	})
}

// filterBlocks splits text into paragraphs (separated by blank lines); each
// paragraph into its lead text and list items. List items that mention a
// hidden name are dropped; the lead is passed to filterLead. A paragraph
// whose lead is dropped loses its list items as well, since they belong to
// it.
func filterBlocks(text string, hidden map[string]bool, filterLead func(string) string) string {
	if !mentions(text, hidden) {
		return text
	}
	var out []string
	for _, para := range paragraphs(text) {
		lead, items := splitItems(para)
		if strings.TrimSpace(lead) != "" {
			if lead = filterLead(lead); lead == "" {
				continue
			}
		}
		var kept []string
		for _, it := range items {
			if !mentions(it, hidden) {
				kept = append(kept, it)
			}
		}
		if lead == "" && len(kept) == 0 {
			continue
		}
		block := strings.Join(kept, "\n")
		if lead != "" {
			block = strings.TrimRight(lead, "\n")
			if len(kept) > 0 {
				block += "\n" + strings.Join(kept, "\n")
			}
		}
		out = append(out, block)
	}
	return strings.Join(out, "\n\n")
}

// paragraphs splits text at blank lines.
func paragraphs(text string) []string {
	var out []string
	var cur []string
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" {
			if len(cur) > 0 {
				out = append(out, strings.Join(cur, "\n"))
				cur = nil
			}
			continue
		}
		cur = append(cur, line)
	}
	if len(cur) > 0 {
		out = append(out, strings.Join(cur, "\n"))
	}
	return out
}

// splitItems splits a paragraph into the lines before its first list item
// and its list items (each with its continuation lines).
func splitItems(para string) (lead string, items []string) {
	var leadLines []string
	for _, line := range strings.Split(para, "\n") {
		switch {
		case isListItem(line):
			items = append(items, line)
		case len(items) > 0:
			items[len(items)-1] += "\n" + line // continuation
		default:
			leadLines = append(leadLines, line)
		}
	}
	return strings.Join(leadLines, "\n"), items
}

// isListItem reports whether line starts a Markdown list item ("- ", "* ",
// "+ " or "1. ").
func isListItem(line string) bool {
	s := strings.TrimLeft(line, " \t")
	if len(s) >= 2 && strings.ContainsRune("-*+", rune(s[0])) && s[1] == ' ' {
		return true
	}
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return i > 0 && i+1 < len(s) && (s[i] == '.' || s[i] == ')') && s[i+1] == ' '
}

// sentences splits text into sentences, each with its trailing whitespace;
// sentence ends ('.', '!', '?' followed by whitespace) inside backquotes do
// not count.
func sentences(text string) []string {
	var out []string
	start, inCode := 0, false
	for i := 0; i < len(text); i++ {
		switch c := text[i]; {
		case c == '`':
			inCode = !inCode
		case !inCode && (c == '.' || c == '!' || c == '?') && (i+1 == len(text) || unicode.IsSpace(rune(text[i+1]))):
			j := i + 1
			for j < len(text) && unicode.IsSpace(rune(text[j])) {
				j++
			}
			out = append(out, text[start:j])
			start, i = j, j-1
		}
	}
	if start < len(text) {
		out = append(out, text[start:])
	}
	return out
}
