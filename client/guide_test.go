package client

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// All code in docs/client-library.md is also in one of the test files, so that it compiles.
func TestGuide(t *testing.T) {
	guide, err := os.ReadFile("../docs/client-library.md")
	if err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob("example*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	// Without indentation, alignment and empty lines.
	normalize := func(code string) string {
		var lines []string
		for line := range strings.Lines(code) {
			if fields := strings.Fields(line); len(fields) > 0 {
				lines = append(lines, strings.Join(fields, " "))
			}
		}
		return strings.Join(lines, "\n") + "\n"
	}
	var examples strings.Builder
	for _, name := range files {
		code, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		examples.WriteString(normalize(string(code)))
	}
	text := strings.ReplaceAll(string(guide), "\r\n", "\n") // Git on Windows may change them
	blocks := strings.Split(text, "```go\n")[1:]
	if len(blocks) < 15 {
		t.Errorf("only %d examples", len(blocks))
	}
	for _, block := range blocks {
		code, _, _ := strings.Cut(block, "```")
		if strings.HasPrefix(code, "import ") {
			continue
		}
		if !strings.Contains(examples.String(), normalize(code)) {
			t.Errorf("this is not in %v:\n%s", files, code)
		}
	}
}
