// Command verify-published-adapters builds the published db/gorm and
// db/mongo adapter modules in replace-free copies outside the repository,
// against the tagged root module version pinned in their committed
// go.mod files.
//
// Run it at release time only, after the root tag exists and the
// committed adapter requires have been bumped to that version:
//
//	go run ./scripts/verify-published-adapters vX.Y.Z
//
// --prepare-only stops after copying, dropping the root replace in the
// copy, and asserting the committed requires. It never builds.
package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
)

var versionPattern = regexp.MustCompile(
	`^v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$`,
)

var adapterDirs = []string{"db/gorm", "db/mongo"}

type preparedAdapter struct {
	name           string
	copyDir        string
	requireVersion string
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "verify-published-adapters:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	prepareOnly, version, err := parseArgs(args)
	if err != nil {
		return err
	}

	root, err := repoRoot()
	if err != nil {
		return err
	}

	prepared, cleanup, err := prepareAdapters(root, version)
	if err != nil {
		return err
	}
	defer cleanup()

	if prepareOnly {
		for _, adapter := range prepared {
			fmt.Printf("prepared %s at %s (root require %s)\n",
				adapter.name, adapter.copyDir, adapter.requireVersion)
		}
		return nil
	}

	for _, adapter := range prepared {
		if err := buildAdapter(adapter); err != nil {
			return err
		}
		fmt.Printf("built %s against root %s\n", adapter.name, version)
	}

	return nil
}

func parseArgs(args []string) (bool, string, error) {
	prepareOnly := false
	var positional []string

	for _, arg := range args {
		switch {
		case arg == "--prepare-only":
			if prepareOnly {
				return false, "", errors.New("duplicate --prepare-only flag")
			}
			prepareOnly = true
		case strings.HasPrefix(arg, "-"):
			return false, "", fmt.Errorf("unknown flag %q: usage: "+
				"go run ./scripts/verify-published-adapters "+
				"[--prepare-only] vX.Y.Z", arg)
		default:
			positional = append(positional, arg)
		}
	}

	if len(positional) != 1 {
		return false, "", errors.New("usage: go run " +
			"./scripts/verify-published-adapters [--prepare-only] vX.Y.Z")
	}

	if err := validateVersion(positional[0]); err != nil {
		return false, "", err
	}

	return prepareOnly, positional[0], nil
}

func validateVersion(version string) error {
	if !versionPattern.MatchString(version) {
		return fmt.Errorf("invalid version %q: expected vX.Y.Z with no "+
			"leading zeros, pre-release, or build metadata", version)
	}
	return nil
}

// repoRoot mirrors scripts/release.go: walk up from the working
// directory for CHANGELOG.md, then fall back to this source file.
func repoRoot() (string, error) {
	cwd, err := os.Getwd()
	if err == nil {
		if root, ok := findUp(cwd); ok {
			return root, nil
		}
	}

	if _, file, _, ok := runtime.Caller(0); ok {
		start := filepath.Dir(filepath.Dir(file))
		if root, ok := findUp(start); ok {
			return root, nil
		}
	}

	return "", fmt.Errorf("cannot find repository root: no CHANGELOG.md "+
		"in %q or its parents", cwd)
}

func findUp(dir string) (string, bool) {
	for {
		path := filepath.Join(dir, "CHANGELOG.md")
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			// Adapters must sit under the same root.
			gormMod := filepath.Join(dir, "db", "gorm", "go.mod")
			mongoMod := filepath.Join(dir, "db", "mongo", "go.mod")
			if _, err := os.Stat(gormMod); err == nil {
				if _, err := os.Stat(mongoMod); err == nil {
					return dir, true
				}
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", false
		}
		dir = parent
	}
}

// prepareAdapters copies every adapter into one temp directory outside
// root, asserts each committed root require exactly, and drops only the
// root replace in each copy. On any failure the temp directory is
// removed and no build has run.
func prepareAdapters(root, expectedVersion string) (
	[]preparedAdapter, func(), error,
) {
	if err := validateVersion(expectedVersion); err != nil {
		return nil, nil, err
	}

	rootModule, err := readRootModule(root)
	if err != nil {
		return nil, nil, err
	}

	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, nil, fmt.Errorf("resolve repository root: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = resolved
	}

	tempBase, err := os.MkdirTemp("", "verify-published-adapters-*")
	if err != nil {
		return nil, nil, fmt.Errorf("create temp directory: %w", err)
	}
	cleanup := func() { _ = os.RemoveAll(tempBase) }

	absTemp, err := filepath.Abs(tempBase)
	if err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("resolve temp directory: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(absTemp); err == nil {
		absTemp = resolved
	}
	if isWithin(absRoot, absTemp) {
		cleanup()
		return nil, nil, fmt.Errorf("temp directory %q is inside "+
			"repository %q; refusing to prepare there", absTemp, absRoot)
	}

	prepared := make([]preparedAdapter, 0, len(adapterDirs))
	for _, dir := range adapterDirs {
		adapter, err := prepareAdapter(
			absRoot, tempBase, dir, rootModule, expectedVersion)
		if err != nil {
			cleanup()
			return nil, nil, err
		}
		prepared = append(prepared, adapter)
	}

	return prepared, cleanup, nil
}

func prepareAdapter(root, tempBase, dir, rootModule, expected string) (
	preparedAdapter, error,
) {
	var none preparedAdapter

	srcDir := filepath.Join(root, filepath.FromSlash(dir))
	srcModPath := filepath.Join(srcDir, "go.mod")

	// #nosec G304 -- path is repoRoot()-validated root joined with hardcoded adapter dir (db/gorm|db/mongo); no user input reaches it.
	srcMod, err := os.ReadFile(srcModPath)
	if err != nil {
		return none, fmt.Errorf("read %s: %w", srcModPath, err)
	}

	requireVersion, err := parseRootRequire(string(srcMod), rootModule)
	if err != nil {
		return none, fmt.Errorf("%s: %w", srcModPath, err)
	}
	if requireVersion != expected {
		return none, fmt.Errorf("%s requires %s %s, expected %s: bump "+
			"the committed require to %s before verifying",
			srcModPath, rootModule, requireVersion, expected, expected)
	}

	copyDir := filepath.Join(tempBase, filepath.Base(dir))
	if err := copyTree(srcDir, copyDir); err != nil {
		return none, fmt.Errorf("copy %s to %s: %w", srcDir, copyDir, err)
	}

	stripped := stripRootReplace(string(srcMod), rootModule)
	if hasRootReplace(stripped, rootModule) {
		return none, fmt.Errorf("%s: root replace still present in "+
			"prepared copy; refusing to build", copyDir)
	}

	keptVersion, err := parseRootRequire(stripped, rootModule)
	if err != nil {
		return none, fmt.Errorf("prepared %s: %w", copyDir, err)
	}
	if keptVersion != expected {
		return none, fmt.Errorf("prepared %s requires %s %s, "+
			"expected %s", copyDir, rootModule, keptVersion, expected)
	}

	copyModPath := filepath.Join(copyDir, "go.mod")
	if err := os.WriteFile(copyModPath, []byte(stripped), 0o600); err != nil {
		return none, fmt.Errorf("write %s: %w", copyModPath, err)
	}

	return preparedAdapter{
		name:           dir,
		copyDir:        copyDir,
		requireVersion: keptVersion,
	}, nil
}

// buildAdapter is the release-time proof step. It runs only in full
// mode, after every adapter has passed prepareAdapters.
func buildAdapter(adapter preparedAdapter) error {
	cmd := exec.Command("go", "build", "-mod=mod", "./...")
	cmd.Dir = adapter.copyDir
	cmd.Env = childProcessEnv(os.Environ())

	output, err := cmd.CombinedOutput()
	if err != nil {
		text := strings.TrimSpace(string(output))
		if text == "" {
			return fmt.Errorf("build %s: %w", adapter.copyDir, err)
		}
		return fmt.Errorf("build %s: %w: %s", adapter.copyDir, err, text)
	}

	return nil
}

// A single space, not empty: the go tool falls through to the
// persisted go/env file on empty values, so removal or "" would
// let a persisted GOFLAGS (e.g. -modfile) reload in the child.
func childProcessEnv(env []string) []string {
	out := envWithout(env, "GOWORK", "GOFLAGS")
	return append(out, "GOWORK=off", "GOFLAGS= ")
}

func envWithout(env []string, keys ...string) []string {
	out := make([]string, 0, len(env))
	for _, entry := range env {
		key, _, _ := strings.Cut(entry, "=")
		skip := false
		for _, k := range keys {
			if strings.EqualFold(key, k) {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		out = append(out, entry)
	}

	return out
}

// unquoteModToken mirrors the go.mod parser's lexer: a double-quoted
// span is one token even when a version is glued directly after the
// closing quote ("root"v1.2.3), so only the quoted prefix unquotes;
// the glued remainder is the next lexer token, not part of this one.
// Tokens that fail Unquote pass through raw.
func unquoteModToken(tok string) string {
	identity, _ := unquoteModTokenRest(tok)
	return identity
}

// unquoteModTokenRest also returns the text after the closing quote
// (the glued remainder, "" for spaced/unquoted tokens). Callers that
// compare module identity must use only the identity result.
func unquoteModTokenRest(tok string) (string, string) {
	if !strings.HasPrefix(tok, "\"") {
		return tok, ""
	}
	for i := 1; i < len(tok); i++ {
		switch tok[i] {
		case '\\':
			i++
		case '"':
			if unquoted, err := strconv.Unquote(tok[:i+1]); err == nil {
				return unquoted, tok[i+1:]
			}
			return tok, ""
		}
	}
	return tok, ""
}

// versionAfterModule recovers the version after a module token: the
// glued remainder when present, else the spaced field at idx. A //
// comment is never a version. A glued comment ends the remainder.
func versionAfterModule(
	remainder string, fields []string, idx int,
) (string, bool) {
	if remainder != "" {
		if cut := strings.Index(remainder, "//"); cut >= 0 {
			remainder = remainder[:cut]
		}
		return remainder, remainder != ""
	}
	if idx >= len(fields) {
		return "", false
	}
	version := fields[idx]
	if cut := strings.Index(version, "//"); cut >= 0 {
		version = version[:cut]
	}
	return version, version != ""
}

func readRootModule(root string) (string, error) {
	path := filepath.Join(root, "go.mod")
	// #nosec G304 -- root is repoRoot()-validated (or a test temp dir); filename is the fixed literal go.mod.
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", path, err)
	}

	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "module" {
			return unquoteModToken(fields[1]), nil
		}
	}

	return "", fmt.Errorf("%s: no module directive found", path)
}

func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if !isWithin(dst, target) {
			return fmt.Errorf("refusing to copy %q outside destination %q", path, dst)
		}

		if entry.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("refusing to copy symlink %q", path)
		}

		if entry.IsDir() {
			return os.MkdirAll(target, 0o750)
		}

		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("refusing to copy non-regular file %q", path)
		}

		// #nosec G304 G122 -- path comes from WalkDir rooted at the validated adapter source dir; symlinks and non-regular files are refused above.
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
			return err
		}
		// #nosec G703 -- target is dst joined with a WalkDir-relative path and containment-checked with isWithin above; dst is a fresh MkdirTemp tree.
		if err := os.WriteFile(target, data, 0o600); err != nil {
			return err
		}
		return os.Chmod(target, 0o600)
	})
}

func isWithin(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// parseRootRequire returns the committed version pinned for rootModule
// in a require directive, single-line or block form.
func parseRootRequire(content, rootModule string) (string, error) {
	var found string
	seen := false
	inBlock := false

	record := func(version string) error {
		if seen {
			return fmt.Errorf("duplicate require for %s", rootModule)
		}
		seen = true
		found = version
		return nil
	}

	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)

		if inBlock {
			if isBlockCloser(trimmed) {
				inBlock = false
				continue
			}
			fields := strings.Fields(trimmed)
			if len(fields) > 0 {
				identity, rest := unquoteModTokenRest(fields[0])
				if identity == rootModule {
					if version, ok := versionAfterModule(
						rest, fields, 1,
					); ok {
						if err := record(version); err != nil {
							return "", err
						}
					}
				}
			}
			continue
		}

		if isBlockOpener(trimmed, "require") {
			if !isSelfClosedEmptyBlock(trimmed, "require") {
				inBlock = true
			}
			continue
		}

		fields := strings.Fields(trimmed)
		if len(fields) >= 2 && fields[0] == "require" {
			identity, rest := unquoteModTokenRest(fields[1])
			if identity == rootModule {
				if version, ok := versionAfterModule(
					rest, fields, 2,
				); ok {
					if err := record(version); err != nil {
						return "", err
					}
				}
			}
		}
	}

	if !seen {
		return "", fmt.Errorf("no require for %s found", rootModule)
	}

	return found, nil
}

func hasRootReplace(content, rootModule string) bool {
	inBlock := false

	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)

		if inBlock {
			if isBlockCloser(trimmed) {
				inBlock = false
				continue
			}
			fields := strings.Fields(trimmed)
			if len(fields) > 0 && unquoteModToken(fields[0]) == rootModule {
				return true
			}
			continue
		}

		if isBlockOpener(trimmed, "replace") {
			if !isSelfClosedEmptyBlock(trimmed, "replace") {
				inBlock = true
			}
			continue
		}

		fields := strings.Fields(trimmed)
		if len(fields) >= 2 && fields[0] == "replace" &&
			unquoteModToken(fields[1]) == rootModule {
			return true
		}
	}

	return false
}

// stripRootReplace removes only replace directives naming rootModule:
// the single-line form and lines inside a replace block. A replace
// block left empty is dropped whole; other replaces are kept verbatim.
func stripRootReplace(content, rootModule string) string {
	lines := strings.Split(content, "\n")

	var out []string
	inBlock := false
	blockKind := ""
	var replaceBuffer []string
	replaceKept := false

	flushReplace := func(closer string) {
		if replaceKept {
			out = append(out, replaceBuffer...)
			out = append(out, closer)
		}
		replaceBuffer = nil
		replaceKept = false
	}

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)

		if inBlock && blockKind == "replace" {
			if isBlockCloser(trimmed) {
				flushReplace(line)
				inBlock = false
				blockKind = ""
				continue
			}
			fields := strings.Fields(trimmed)
			if len(fields) > 0 && unquoteModToken(fields[0]) == rootModule {
				continue
			}
			replaceBuffer = append(replaceBuffer, line)
			replaceKept = true
			continue
		}

		if inBlock {
			out = append(out, line)
			if isBlockCloser(trimmed) {
				inBlock = false
				blockKind = ""
			}
			continue
		}

		if isSelfClosedEmptyBlock(trimmed, "replace") {
			continue
		}

		if isBlockOpener(trimmed, "replace") {
			inBlock = true
			blockKind = "replace"
			replaceBuffer = []string{line}
			replaceKept = false
			continue
		}

		for _, kind := range []string{"require", "exclude", "retract"} {
			if isBlockOpener(trimmed, kind) &&
				!isSelfClosedEmptyBlock(trimmed, kind) {
				inBlock = true
				blockKind = kind
				break
			}
		}
		if inBlock {
			out = append(out, line)
			continue
		}

		fields := strings.Fields(trimmed)
		if len(fields) >= 2 && fields[0] == "replace" &&
			unquoteModToken(fields[1]) == rootModule {
			continue
		}

		out = append(out, line)
	}

	if inBlock && blockKind == "replace" && replaceKept {
		out = append(out, replaceBuffer...)
	}

	return strings.Join(out, "\n")
}

// isBlockOpener, isBlockCloser, and isSelfClosedEmptyBlock are the
// only block-boundary checks. All three go.mod scanners use them so
// opener/closer recognition cannot diverge between stripping,
// guarding, and require parsing. Fields tokenisation covers
// `replace (`, `replace(`, tab-separated openers, trailing comments,
// and attached-comment forms such as `)// comment`, all accepted
// by `go mod edit`.
func isBlockOpener(trimmed, directive string) bool {
	fields := strings.Fields(trimmed)
	if len(fields) == 0 {
		return false
	}
	if fields[0] == directive {
		return len(fields) >= 2 &&
			strings.HasPrefix(fields[1], "(")
	}
	return strings.HasPrefix(fields[0], directive+"(")
}

// isSelfClosedEmptyBlock reports whether an opener line also closes
// it, as in `replace ()`: a `)` after the opener and before any `//`
// comment. A `)` inside a comment is comment text, so
// `replace ( // )` still opens a block awaiting its closer.
func isSelfClosedEmptyBlock(trimmed, directive string) bool {
	if !isBlockOpener(trimmed, directive) {
		return false
	}

	seenOpener := false
	for _, field := range strings.Fields(trimmed) {
		code, _, hasComment := strings.Cut(field, "//")
		for i := 0; i < len(code); i++ {
			switch code[i] {
			case '(':
				seenOpener = true
			case ')':
				if seenOpener {
					return true
				}
			}
		}
		if hasComment {
			break
		}
	}

	return false
}

func isBlockCloser(trimmed string) bool {
	fields := strings.Fields(trimmed)
	return len(fields) > 0 && strings.HasPrefix(fields[0], ")")
}
