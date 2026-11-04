// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package proxy

import "testing"

func TestMentions(t *testing.T) {
	hidden := map[string]bool{"delete": true, "drop-all": true}
	for text, want := range map[string]bool{
		"Use `delete` with care.": true,
		"Use delete with care.":   false, // unquoted
		"`deleteAll` is fine":     false, // whole word only
		"`x.delete(y)`":           false, // another name (D37: "." is part of names)
		"`delete(y)`":             true,
		"`drop-all`":              true,
		"`a` and `b`":             false,
	} {
		if got := mentions(text, hidden); got != want {
			t.Errorf("mentions(%q) = %v", text, got)
		}
	}
}

func TestFilterParagraphs(t *testing.T) {
	hidden := map[string]bool{"delete": true}
	in := "Intro text.\n\nUse `read` to read.\nThen `delete` to remove.\n\nTools:\n- `read`: reads\n- `delete`: removes\n  carefully\n- `list`\n\n`delete` overview:\n- `read`\n\nClosing."
	want := "Intro text.\n\nTools:\n- `read`: reads\n- `list`\n\nClosing."
	if got := filterParagraphs(in, hidden); got != want {
		t.Errorf("filterParagraphs =\n%q\nwant\n%q", got, want)
	}
	if got := filterParagraphs("nothing `hidden` here\n\n\nkept as is", hidden); got != "nothing `hidden` here\n\n\nkept as is" {
		t.Errorf("text without mentions changed: %q", got)
	}
}

func TestFilterSentences(t *testing.T) {
	hidden := map[string]bool{"delete": true}
	for in, want := range map[string]string{
		"Reads a file. Call `delete` afterwards. Returns text.": "Reads a file. Returns text.",
		"Reads `a.b`. Then `delete`!":                           "Reads `a.b`.",
		"Only `delete`.":                                        "",
		"Options:\n1. `read`\n2. `delete`":                      "Options:\n1. `read`",
		"Use `x. delete` inside code. Fine.":                    "Fine.",
	} {
		if got := filterSentences(in, hidden); got != want {
			t.Errorf("filterSentences(%q) = %q, want %q", in, got, want)
		}
	}
}
