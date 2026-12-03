package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestCLIReference keeps docs/reference/cli.md in line with the usage
// strings: the synopsis holds every usage line as wsm prints it, every
// command has a section, and every flag a usage names is in the page.
func TestCLIReference(t *testing.T) {
	data, err := os.ReadFile("../../docs/reference/cli.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(data)
	_, synopsis, found := strings.Cut(doc, "## Synopsis")
	if !found {
		t.Fatal("cli.md has no Synopsis section")
	}
	synopsis, _, _ = strings.Cut(synopsis, "\n## ")
	lines := map[string]bool{}
	for _, l := range strings.Split(synopsis, "\n") {
		lines[strings.TrimSpace(l)] = true
	}
	flag := regexp.MustCompile(`--[a-z][a-z0-9-]*`)
	for name, c := range commands() {
		if !lines["wsm "+c.usage] {
			t.Errorf("the synopsis lacks the usage line of %s:\nwsm %s", name, c.usage)
		}
		if !strings.Contains(doc, "\n## "+name+"\n") {
			t.Errorf("cli.md has no section ## %s", name)
		}
		for _, f := range flag.FindAllString(c.usage, -1) {
			if strings.Count(doc, f) < 2 {
				t.Errorf("flag %s of %s appears only in the synopsis", f, name)
			}
		}
	}
	// No stale usage lines: each line in the synopsis is a command's.
	usages := map[string]bool{}
	for _, c := range commands() {
		usages["wsm "+c.usage] = true
	}
	for l := range lines {
		if strings.HasPrefix(l, "wsm ") && !usages[l] {
			t.Errorf("the synopsis has a line no command prints: %s", l)
		}
	}
}
