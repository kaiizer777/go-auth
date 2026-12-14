package handler

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// openAPIPathMethods parses the paths section of openapi.yaml by
// indentation: two spaces for a path, four for a method under it.
func openAPIPathMethods(t *testing.T, content string) map[string]bool {
	t.Helper()

	ops := map[string]bool{}
	inPaths := false
	var path string
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if !inPaths {
			if line == "paths:" {
				inPaths = true
			}
			continue
		}
		if line != "" && line[0] != ' ' {
			break
		}
		switch {
		case strings.HasPrefix(line, "  /") &&
			!strings.HasPrefix(line, "    "):
			path = strings.TrimSuffix(strings.TrimSpace(line), ":")
		case strings.HasPrefix(line, "    ") && path != "":
			method := strings.ToUpper(
				strings.TrimSuffix(strings.TrimSpace(line), ":"))
			switch method {
			case "GET", "POST", "PUT", "PATCH", "DELETE",
				"HEAD", "OPTIONS":
				key := method + " " + path
				if ops[key] {
					t.Errorf("duplicate OpenAPI operation %s", key)
				}
				ops[key] = true
			}
		}
	}
	return ops
}

func TestOpenAPIPathMethodsLineEndings(t *testing.T) {
	lines := []string{
		"openapi: 3.0.0",
		"paths:",
		"  /auth/session:",
		"    get:",
		"    delete:",
		"",
		"  /health:",
		"    get:",
		"components:",
		"  /ignored:",
		"    get:",
		"",
	}
	lf := strings.Join(lines, "\n")
	crlf := strings.ReplaceAll(lf, "\n", "\r\n")
	mixed := lines[0] + "\r\n" + lines[1] + "\n" +
		strings.Join(lines[2:], "\r\n")

	cases := []struct {
		name    string
		content string
	}{
		{name: "LF", content: lf},
		{name: "CRLF", content: crlf},
		{name: "mixed", content: mixed},
	}
	want := map[string]bool{
		"GET /auth/session":    true,
		"DELETE /auth/session": true,
		"GET /health":          true,
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := openAPIPathMethods(t, tc.content)
			if len(got) != len(want) {
				t.Fatalf("ops = %v, want %v", got, want)
			}
			for key := range want {
				if !got[key] {
					t.Fatalf("ops = %v, want %v", got, want)
				}
			}
		})
	}
}

func TestOpenAPISurfaceMatchesRouteSurface(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "openapi.yaml"))
	if err != nil {
		t.Fatalf("read openapi.yaml: %v", err)
	}
	got := openAPIPathMethods(t, string(raw))

	want := map[string]bool{}
	for _, entry := range routeSurfaceEntries() {
		want[entry.method+" "+entry.path] = true
	}

	var missing, extra []string
	for key := range want {
		if !got[key] {
			missing = append(missing, key)
		}
	}
	for key := range got {
		if !want[key] {
			extra = append(extra, key)
		}
	}
	slices.Sort(missing)
	slices.Sort(extra)
	for _, key := range missing {
		t.Errorf("OpenAPI missing route surface operation %s", key)
	}
	for _, key := range extra {
		t.Errorf("OpenAPI has operation outside route surface %s", key)
	}
	if len(got) != len(want) {
		t.Errorf("OpenAPI operations = %d, route surface = %d",
			len(got), len(want))
	}
}
