package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const cleanedChangelogHeader = `# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
`

func TestInsertSection(t *testing.T) {
	t.Parallel()

	sampleSection := "## [v0.4.0] - 2026-12-07\n\n### Added\n\n- New feature"

	tests := []struct {
		name    string
		doc     string
		version string
		want    string
		wantErr string
	}{
		{
			name:    "header-only changelog",
			doc:     cleanedChangelogHeader,
			version: "v0.4.0",
			want:    cleanedChangelogHeader + "\n" + sampleSection + "\n",
		},
		{
			name:    "header-only with extra trailing blank lines",
			doc:     "# Changelog\n\n   \n\t\n",
			version: "v0.4.0",
			want:    "# Changelog\n\n" + sampleSection + "\n",
		},
		{
			name:    "header-only without trailing newline",
			doc:     "# Changelog",
			version: "v0.4.0",
			want:    "# Changelog\n\n" + sampleSection + "\n",
		},
		{
			name:    "existing version section below header",
			doc:     "# Changelog\n\n## [v0.3.0] - 2026-12-01\n\n### Fixed\n\n- Old fix\n",
			version: "v0.4.0",
			want:    "# Changelog\n\n" + sampleSection + "\n\n## [v0.3.0] - 2026-12-01\n\n### Fixed\n\n- Old fix\n",
		},
		{
			name:    "version section on line 1 without header",
			doc:     "## [v0.3.0] - 2026-12-01\n\n- Old fix\n",
			version: "v0.4.0",
			want:    sampleSection + "\n\n## [v0.3.0] - 2026-12-01\n\n- Old fix\n",
		},
		{
			name:    "leading blank lines before first version section",
			doc:     "\n\n## [v0.3.0] - 2026-12-01\n\n- Old fix\n",
			version: "v0.4.0",
			want:    sampleSection + "\n\n## [v0.3.0] - 2026-12-01\n\n- Old fix\n",
		},
		{
			name:    "CRLF header-only normalized",
			doc:     "# Changelog\r\n\r\nIntro line.\r\n",
			version: "v0.4.0",
			want:    "# Changelog\n\nIntro line.\n\n" + sampleSection + "\n",
		},
		{
			name:    "CRLF existing version normalized",
			doc:     "# Changelog\r\n\r\n## [v0.3.0] - 2026-12-01\r\n\r\n- Old fix\r\n",
			version: "v0.4.0",
			want:    "# Changelog\n\n" + sampleSection + "\n\n## [v0.3.0] - 2026-12-01\n\n- Old fix\n",
		},
		{
			name:    "prefix-similar version not treated as duplicate",
			doc:     "# Changelog\n\n## [v0.4.0-rc1] - 2026-12-01\n\n- Pre-release\n",
			version: "v0.4.0",
			want:    "# Changelog\n\n" + sampleSection + "\n\n## [v0.4.0-rc1] - 2026-12-01\n\n- Pre-release\n",
		},
		{
			name:    "duplicate version rejected",
			doc:     "# Changelog\n\n## [v0.4.0] - 2026-12-01\n\n- Already released\n",
			version: "v0.4.0",
			wantErr: "version v0.4.0 already exists",
		},
		{
			name:    "duplicate version with CRLF rejected",
			doc:     "# Changelog\r\n\r\n## [v0.4.0]\r\n",
			version: "v0.4.0",
			wantErr: "version v0.4.0 already exists",
		},
		{
			name:    "empty document rejected",
			doc:     "",
			version: "v0.4.0",
			wantErr: "changelog is empty",
		},
		{
			name:    "whitespace-only document rejected",
			doc:     " \t\r\n  \n",
			version: "v0.4.0",
			wantErr: "changelog is empty",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := insertSection(tt.doc, tt.version, sampleSection)
			if tt.wantErr != "" {
				if err == nil {
					t.Fatalf("insertSection() error = nil, want %q", tt.wantErr)
				}
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("insertSection() error = %q, want substring %q", err.Error(), tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("insertSection() unexpected error: %v", err)
			}
			if got != tt.want {
				t.Fatalf("insertSection() mismatch:\ngot:\n%q\nwant:\n%q", got, tt.want)
			}
		})
	}
}

func TestBullet(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "plain single line",
			input: "Add session cleanup",
			want:  "- Add session cleanup",
		},
		{
			name:  "existing bullet prefix stripped",
			input: "  - Add session cleanup  ",
			want:  "- Add session cleanup",
		},
		{
			name:  "multiline with blank line and indentation",
			input: "- First line\n\n  Second line\n   Third line  \n",
			want:  "- First line\n  Second line\n  Third line",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := bullet(tt.input); got != tt.want {
				t.Fatalf("bullet() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestBuildSection(t *testing.T) {
	t.Parallel()

	entries := map[string][]string{
		"patch": {"Fix token check"},
		"major": {"- Drop legacy field\nUse new field"},
		"minor": {"Add proxy resolver", "Add token GC"},
	}

	got := buildSection("v0.4.0", "2026-12-07", entries)
	want := strings.Join([]string{
		"## [v0.4.0] - 2026-12-07",
		"### Breaking Changes\n\n- Drop legacy field\n  Use new field",
		"### Added\n\n- Add proxy resolver\n\n- Add token GC",
		"### Fixed\n\n- Fix token check",
	}, "\n\n")

	if got != want {
		t.Fatalf("buildSection() mismatch:\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestBuildSectionSkipsEmptyBuckets(t *testing.T) {
	t.Parallel()

	entries := map[string][]string{
		"patch": {"Fix edge case"},
	}

	got := buildSection("v0.4.1", "2026-12-07", entries)
	want := "## [v0.4.1] - 2026-12-07\n\n### Fixed\n\n- Fix edge case"
	if got != want {
		t.Fatalf("buildSection() = %q, want %q", got, want)
	}
}

func TestCollectEntries(t *testing.T) {
	t.Parallel()

	t.Run("missing changeset directory returns empty", func(t *testing.T) {
		t.Parallel()

		root := t.TempDir()
		entries, sources, err := collectEntries(root)
		if err != nil {
			t.Fatalf("collectEntries() unexpected error: %v", err)
		}
		if len(entries) != 0 || len(sources) != 0 {
			t.Fatalf("collectEntries() = (%v, %v), want empty", entries, sources)
		}
	})

	t.Run("collects sorted entries trims BOM and ignores non-entry files", func(t *testing.T) {
		t.Parallel()

		root := t.TempDir()
		writeFixtureFile(t, filepath.Join(root, ".changeset", "README.md"), []byte("docs"))
		writeFixtureFile(t, filepath.Join(root, ".changeset", "major", ".gitkeep"), nil)
		writeFixtureFile(t, filepath.Join(root, ".changeset", "major", "README.md"), []byte("ignore"))
		writeFixtureFile(t, filepath.Join(root, ".changeset", "major", "empty.md"), []byte("  \n\t "))
		writeFixtureFile(t, filepath.Join(root, ".changeset", "major", "b-second.md"), []byte("Second major"))
		writeFixtureFile(t, filepath.Join(root, ".changeset", "major", "a-first.md"), []byte("\uFEFF  First major  \n"))
		writeFixtureFile(t, filepath.Join(root, ".changeset", "patch", "fix.md"), []byte("Patch fix"))
		if err := os.MkdirAll(filepath.Join(root, ".changeset", "minor", "nested.md"), 0o750); err != nil {
			t.Fatalf("MkdirAll() error: %v", err)
		}

		entries, sources, err := collectEntries(root)
		if err != nil {
			t.Fatalf("collectEntries() unexpected error: %v", err)
		}

		wantEntries := map[string][]string{
			"major": {"First major", "Second major"},
			"patch": {"Patch fix"},
		}
		if !reflect.DeepEqual(entries, wantEntries) {
			t.Fatalf("entries = %#v, want %#v", entries, wantEntries)
		}

		wantSources := []string{
			"major/a-first.md",
			"major/b-second.md",
			"patch/fix.md",
		}
		if !reflect.DeepEqual(sources, wantSources) {
			t.Fatalf("sources = %#v, want %#v", sources, wantSources)
		}
	})

	t.Run("rejects frontmatter entry", func(t *testing.T) {
		t.Parallel()

		root := t.TempDir()
		writeFixtureFile(
			t,
			filepath.Join(root, ".changeset", "patch", "frontmatter.md"),
			[]byte("---\ntitle: x\n---\nFix the thing."),
		)

		_, _, err := collectEntries(root)
		if err == nil {
			t.Fatal("collectEntries() error = nil, want frontmatter error")
		}
		if !strings.Contains(err.Error(), "frontmatter") ||
			!strings.Contains(err.Error(), "frontmatter.md") {
			t.Fatalf("collectEntries() error = %q, want path and frontmatter", err.Error())
		}
	})

	t.Run("rejects BOM-prefixed frontmatter entry", func(t *testing.T) {
		t.Parallel()

		root := t.TempDir()
		writeFixtureFile(
			t,
			filepath.Join(root, ".changeset", "patch", "bom.md"),
			[]byte("\uFEFF---\ntitle: x\n---\nFix the thing."),
		)

		_, _, err := collectEntries(root)
		if err == nil {
			t.Fatal("collectEntries() error = nil, want frontmatter error")
		}
		if !strings.Contains(err.Error(), "frontmatter") {
			t.Fatalf("collectEntries() error = %q, want frontmatter error", err.Error())
		}
	})

	t.Run("rejects unclosed leading delimiter", func(t *testing.T) {
		t.Parallel()

		root := t.TempDir()
		writeFixtureFile(
			t,
			filepath.Join(root, ".changeset", "patch", "unclosed.md"),
			[]byte("---\nFix the thing."),
		)

		_, _, err := collectEntries(root)
		if err == nil {
			t.Fatal("collectEntries() error = nil, want frontmatter error")
		}
		if !strings.Contains(err.Error(), "frontmatter") {
			t.Fatalf("collectEntries() error = %q, want frontmatter error", err.Error())
		}
	})

	t.Run("accepts delimiter mid-body", func(t *testing.T) {
		t.Parallel()

		root := t.TempDir()
		body := "Fix the thing.\n---\nMore detail."
		writeFixtureFile(
			t,
			filepath.Join(root, ".changeset", "patch", "mid.md"),
			[]byte(body),
		)

		entries, sources, err := collectEntries(root)
		if err != nil {
			t.Fatalf("collectEntries() unexpected error: %v", err)
		}
		if got := entries["patch"]; len(got) != 1 || got[0] != body {
			t.Fatalf("entries[patch] = %#v, want %q", got, body)
		}
		if len(sources) != 1 || sources[0] != "patch/mid.md" {
			t.Fatalf("sources = %#v, want patch/mid.md", sources)
		}
	})

	t.Run("rejects invalid UTF-8 entry", func(t *testing.T) {
		t.Parallel()

		root := t.TempDir()
		writeFixtureFile(t, filepath.Join(root, ".changeset", "patch", "bad.md"), []byte{0xff, 0xfe, 0x00})

		_, _, err := collectEntries(root)
		if err == nil {
			t.Fatal("collectEntries() error = nil, want UTF-8 error")
		}
		if !strings.Contains(err.Error(), "not valid UTF-8") {
			t.Fatalf("collectEntries() error = %q, want UTF-8 error", err.Error())
		}
	})
}

func TestRunHeaderOnlyAndSubsequentRelease(t *testing.T) {
	root := t.TempDir()
	writeFixtureFile(t, filepath.Join(root, changelogName), []byte(cleanedChangelogHeader))
	writeFixtureFile(t, filepath.Join(root, ".changeset", "README.md"), []byte("readme"))
	writeFixtureFile(t, filepath.Join(root, ".changeset", "minor", ".gitkeep"), nil)
	writeFixtureFile(t, filepath.Join(root, ".changeset", "minor", "feat.md"), []byte("Add feature A"))
	writeFixtureFile(t, filepath.Join(root, ".changeset", "patch", "bug.md"), []byte("Fix bug B"))

	t.Chdir(root)

	firstTime := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	if err := run([]string{"v0.4.0"}, firstTime); err != nil {
		t.Fatalf("first run() error: %v", err)
	}

	gotFirst := readChangelog(t, root)
	wantFirst := cleanedChangelogHeader + "\n" +
		"## [v0.4.0] - 2026-12-07\n\n" +
		"### Added\n\n- Add feature A\n\n" +
		"### Fixed\n\n- Fix bug B\n"
	if gotFirst != wantFirst {
		t.Fatalf("changelog after first run mismatch:\ngot:\n%s\nwant:\n%s", gotFirst, wantFirst)
	}

	for _, rel := range []string{"minor/feat.md", "patch/bug.md"} {
		if _, statErr := os.Stat(filepath.Join(root, ".changeset", rel)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("consumed entry %s still exists (statErr=%v)", rel, statErr)
		}
	}
	for _, keep := range []string{"README.md", filepath.Join("minor", ".gitkeep")} {
		if _, statErr := os.Stat(filepath.Join(root, ".changeset", keep)); statErr != nil {
			t.Fatalf("non-entry file %s missing: %v", keep, statErr)
		}
	}

	writeFixtureFile(t, filepath.Join(root, ".changeset", "major", "break.md"), []byte("Remove old API"))
	secondTime := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	if err := run([]string{"v0.5.0"}, secondTime); err != nil {
		t.Fatalf("second run() error: %v", err)
	}

	gotSecond := readChangelog(t, root)
	wantSecond := cleanedChangelogHeader + "\n" +
		"## [v0.5.0] - 2026-12-08\n\n" +
		"### Breaking Changes\n\n- Remove old API\n\n" +
		"## [v0.4.0] - 2026-12-07\n\n" +
		"### Added\n\n- Add feature A\n\n" +
		"### Fixed\n\n- Fix bug B\n"
	if gotSecond != wantSecond {
		t.Fatalf("changelog after second run mismatch:\ngot:\n%s\nwant:\n%s", gotSecond, wantSecond)
	}
}

func TestRunErrorsPreserveState(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	t.Run("invalid arguments and versions", func(t *testing.T) {
		root := t.TempDir()
		writeFixtureFile(t, filepath.Join(root, changelogName), []byte(cleanedChangelogHeader))
		t.Chdir(root)

		cases := []struct {
			args    []string
			wantErr string
		}{
			{args: nil, wantErr: "usage:"},
			{args: []string{"v0.4.0", "extra"}, wantErr: "usage:"},
			{args: []string{"0.4.0"}, wantErr: "invalid version"},
			{args: []string{"v04.0.0"}, wantErr: "invalid version"},
			{args: []string{"v0.4.0-rc1"}, wantErr: "invalid version"},
		}
		for _, tc := range cases {
			err := run(tc.args, now)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("run(%v) error = %v, want %q", tc.args, err, tc.wantErr)
			}
		}
	})

	t.Run("no changeset entries leaves changelog intact", func(t *testing.T) {
		root := t.TempDir()
		writeFixtureFile(t, filepath.Join(root, changelogName), []byte(cleanedChangelogHeader))
		writeFixtureFile(t, filepath.Join(root, ".changeset", "patch", ".gitkeep"), nil)
		t.Chdir(root)

		err := run([]string{"v0.4.0"}, now)
		if err == nil || !strings.Contains(err.Error(), "no changeset entries found") {
			t.Fatalf("run() error = %v, want no changeset entries error", err)
		}

		if got := readChangelog(t, root); got != cleanedChangelogHeader {
			t.Fatalf("changelog modified on error: %q", got)
		}
	})

	t.Run("frontmatter entry preserves changelog and entry", func(t *testing.T) {
		root := t.TempDir()
		entryPath := filepath.Join(root, ".changeset", "patch", "fix.md")
		writeFixtureFile(t, filepath.Join(root, changelogName), []byte(cleanedChangelogHeader))
		writeFixtureFile(
			t,
			entryPath,
			[]byte("---\ntitle: x\n---\nShould remain"),
		)
		t.Chdir(root)

		err := run([]string{"v0.4.0"}, now)
		if err == nil || !strings.Contains(err.Error(), "frontmatter") {
			t.Fatalf("run() error = %v, want frontmatter error", err)
		}

		if got := readChangelog(t, root); got != cleanedChangelogHeader {
			t.Fatalf("changelog modified on frontmatter error: %q", got)
		}
		if _, statErr := os.Stat(entryPath); statErr != nil {
			t.Fatalf("changeset entry deleted despite frontmatter error: %v", statErr)
		}
	})

	t.Run("duplicate version preserves changelog and changeset entry", func(t *testing.T) {
		root := t.TempDir()
		existing := cleanedChangelogHeader + "\n## [v0.4.0] - 2026-12-01\n\n- Existing\n"
		entryPath := filepath.Join(root, ".changeset", "patch", "fix.md")
		writeFixtureFile(t, filepath.Join(root, changelogName), []byte(existing))
		writeFixtureFile(t, entryPath, []byte("Should remain"))
		t.Chdir(root)

		err := run([]string{"v0.4.0"}, now)
		if err == nil || !strings.Contains(err.Error(), "version v0.4.0 already exists") {
			t.Fatalf("run() error = %v, want duplicate version error", err)
		}

		if got := readChangelog(t, root); got != existing {
			t.Fatalf("changelog modified on duplicate error: %q", got)
		}
		if _, statErr := os.Stat(entryPath); statErr != nil {
			t.Fatalf("changeset entry deleted despite insert failure: %v", statErr)
		}
	})
}

func readChangelog(t *testing.T, root string) string {
	t.Helper()
	data, err := fs.ReadFile(os.DirFS(root), changelogName)
	if err != nil {
		t.Fatalf("ReadFile(%s) error: %v", changelogName, err)
	}
	return string(data)
}

func writeFixtureFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatalf("MkdirAll(%s) error: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("WriteFile(%s) error: %v", path, err)
	}
}
