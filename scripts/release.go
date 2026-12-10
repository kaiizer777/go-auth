// Command release compiles pending .changeset entries into a new CHANGELOG.md
// section and deletes the entries it consumed.
//
// Usage:
//
//	go run scripts/release.go v0.4.0
package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const changelogName = "CHANGELOG.md"

var versionPattern = regexp.MustCompile(`^v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$`)

type bucket struct {
	dir     string
	heading string
}

// Order here is also the order of the generated subsections.
var buckets = []bucket{
	{dir: "major", heading: "Breaking Changes"},
	{dir: "minor", heading: "Added"},
	{dir: "patch", heading: "Fixed"},
}

func main() {
	if err := run(os.Args[1:], time.Now()); err != nil {
		fmt.Fprintln(os.Stderr, "release:", err)
		os.Exit(1)
	}
}

func run(args []string, now time.Time) error {
	if len(args) != 1 {
		return errors.New("usage: go run scripts/release.go vX.Y.Z")
	}
	version := args[0]
	if !versionPattern.MatchString(version) {
		return fmt.Errorf("invalid version %q: expected vX.Y.Z with no leading zeros, pre-release, or build metadata", version)
	}

	root, err := repoRoot()
	if err != nil {
		return err
	}

	entries, sources, err := collectEntries(root)
	if err != nil {
		return err
	}
	if len(sources) == 0 {
		return fmt.Errorf("no changeset entries found under %s", filepath.Join(root, ".changeset"))
	}

	changelogPath := filepath.Join(root, changelogName)
	doc, err := fs.ReadFile(os.DirFS(root), changelogName)
	if err != nil {
		return fmt.Errorf("read %s: %w", changelogPath, err)
	}

	section := buildSection(version, now.Format("2006-01-02"), entries)
	updated, err := insertSection(string(doc), version, section)
	if err != nil {
		return fmt.Errorf("%s: %w", changelogPath, err)
	}

	if err := writeFileAtomic(changelogPath, []byte(updated)); err != nil {
		return fmt.Errorf("write %s: %w", changelogPath, err)
	}

	cleanupErr := removeEntries(filepath.Join(root, ".changeset"), sources)

	rel, err := filepath.Rel(root, changelogPath)
	if err != nil {
		rel = changelogPath
	}
	fmt.Printf("Added %s section to %s from %d changeset entr%s.\n",
		version, rel, len(sources), plural(len(sources)))

	if cleanupErr != nil {
		return fmt.Errorf("changelog updated but changeset cleanup failed: %w", cleanupErr)
	}
	return nil
}

func plural(n int) string {
	if n == 1 {
		return "y"
	}
	return "ies"
}

// repoRoot walks up from the working directory, then falls back to the
// directory containing this source file.
func repoRoot() (string, error) {
	cwd, err := os.Getwd()
	if err == nil {
		if root, ok := findUp(cwd); ok {
			return root, nil
		}
	}

	if _, file, _, ok := runtime.Caller(0); ok {
		if root, ok := findUp(filepath.Dir(filepath.Dir(file))); ok {
			return root, nil
		}
	}

	return "", fmt.Errorf("cannot find repository root: no %s in %q or its parents", changelogName, cwd)
}

func findUp(dir string) (string, bool) {
	for {
		if info, err := os.Stat(filepath.Join(dir, changelogName)); err == nil && !info.IsDir() {
			return dir, true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", false
		}
		dir = parent
	}
}

// collectEntries returns non-empty changeset files per bucket plus the paths to
// delete once the changelog has been written. Entries are read through an
// os.Root so a symlink cannot pull content from outside .changeset.
func collectEntries(root string) (entries map[string][]string, sources []string, err error) {
	changesetDir := filepath.Join(root, ".changeset")
	changesetRoot, err := os.OpenRoot(changesetDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, nil
		}
		return nil, nil, fmt.Errorf("open %s: %w", changesetDir, err)
	}
	defer func() {
		if closeErr := changesetRoot.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close %s: %w", changesetDir, closeErr))
		}
	}()

	changesetFS := changesetRoot.FS()
	entries = make(map[string][]string, len(buckets))

	for _, b := range buckets {
		dir := filepath.Join(changesetDir, b.dir)
		names, err := fs.ReadDir(changesetFS, b.dir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, nil, fmt.Errorf("read %s: %w", dir, err)
		}

		slices.SortFunc(names, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
		for _, entry := range names {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".md") || entry.Name() == "README.md" {
				continue
			}
			rel := b.dir + "/" + entry.Name()
			path := filepath.Join(dir, entry.Name())
			raw, err := fs.ReadFile(changesetFS, rel)
			if err != nil {
				return nil, nil, fmt.Errorf("read %s: %w", path, err)
			}
			if !utf8.Valid(raw) {
				return nil, nil, fmt.Errorf("%s: not valid UTF-8 (save the entry as UTF-8)", path)
			}
			text := strings.TrimSpace(strings.TrimPrefix(string(raw), "\uFEFF"))
			if text == "" {
				continue
			}
			if firstLine, _, _ := strings.Cut(text, "\n"); strings.TrimSpace(firstLine) == "---" {
				return nil, nil, fmt.Errorf("%s: starts with YAML frontmatter (---); changeset entries must be description only, remove the frontmatter block", path)
			}
			entries[b.dir] = append(entries[b.dir], text)
			sources = append(sources, rel)
		}
	}

	return entries, sources, nil
}

// removeEntries deletes consumed entries through an os.Root so cleanup cannot
// follow a symlinked bucket or entry outside .changeset.
func removeEntries(changesetDir string, sources []string) (err error) {
	if len(sources) == 0 {
		return nil
	}

	changesetRoot, err := os.OpenRoot(changesetDir)
	if err != nil {
		return fmt.Errorf("open %s: %w", changesetDir, err)
	}
	defer func() {
		if closeErr := changesetRoot.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close %s: %w", changesetDir, closeErr))
		}
	}()

	var removeErrs []error
	for _, rel := range sources {
		if err := changesetRoot.Remove(rel); err != nil && !errors.Is(err, os.ErrNotExist) {
			removeErrs = append(removeErrs, fmt.Errorf("delete %s: %w", filepath.Join(changesetDir, rel), err))
		}
	}
	return errors.Join(removeErrs...)
}

func buildSection(version, date string, entries map[string][]string) string {
	blocks := []string{fmt.Sprintf("## [%s] - %s", version, date)}

	for _, bucket := range buckets {
		items := entries[bucket.dir]
		if len(items) == 0 {
			continue
		}
		lines := make([]string, 0, len(items)+1)
		lines = append(lines, "### "+bucket.heading)
		for _, item := range items {
			lines = append(lines, bullet(item))
		}
		blocks = append(blocks, strings.Join(lines, "\n\n"))
	}

	return strings.Join(blocks, "\n\n")
}

// bullet renders an entry's first line as the list item and indents the rest as
// continuations of that item.
func bullet(text string) string {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	first := strings.TrimPrefix(strings.TrimSpace(lines[0]), "- ")

	var b strings.Builder
	b.WriteString("- ")
	b.WriteString(strings.TrimSpace(first))

	for _, line := range lines[1:] {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		b.WriteString("\n  ")
		b.WriteString(line)
	}

	return b.String()
}

// insertSection puts the new section above the newest existing version section,
// or after the header when none exists, refusing to duplicate an existing version.
func insertSection(doc, version, section string) (string, error) {
	normalized := strings.ReplaceAll(doc, "\r\n", "\n")
	if strings.TrimSpace(normalized) == "" {
		return "", errors.New("changelog is empty; expected a header or version section")
	}

	lines := strings.Split(normalized, "\n")
	versionPrefix := "## [" + version + "]"
	for _, line := range lines {
		if strings.HasPrefix(line, versionPrefix) {
			return "", fmt.Errorf("version %s already exists", version)
		}
	}

	for i, line := range lines {
		if !strings.HasPrefix(line, "## [") {
			continue
		}
		tail := strings.Join(lines[i:], "\n")
		head := strings.TrimRight(strings.Join(lines[:i], "\n"), " \t\n")
		if head == "" {
			return section + "\n\n" + tail, nil
		}
		return head + "\n\n" + section + "\n\n" + tail, nil
	}

	head := strings.TrimRight(normalized, " \t\n")
	return head + "\n\n" + section + "\n", nil
}

// writeFileAtomic writes to a temp file in the target directory and renames it
// over the target, so a failed write cannot truncate the changelog.
func writeFileAtomic(path string, data []byte) (err error) {
	dir := filepath.Dir(path)
	info, statErr := os.Stat(path)

	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err = tmp.Write(data); err != nil {
		return errors.Join(err, tmp.Close())
	}
	if err = tmp.Sync(); err != nil {
		return errors.Join(err, tmp.Close())
	}
	if err = tmp.Close(); err != nil {
		return err
	}

	mode := os.FileMode(0o644)
	if statErr == nil {
		mode = info.Mode().Perm()
	}
	if err = os.Chmod(tmpName, mode); err != nil {
		return err
	}
	if err = os.Rename(tmpName, path); err != nil {
		return err
	}

	return nil
}
