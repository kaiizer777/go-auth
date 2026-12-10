package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const testRootModule = "github.com/kaiizer777/go-auth"

func TestPrepareAdaptersDropsRootReplaceAndPreservesRequire(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	writeFixture(t, filepath.Join(root, "go.mod"),
		"module "+testRootModule+"\n\ngo 1.26.0\n")

	gormMod := "module github.com/kaiizer777/go-auth/db/gorm\n\n" +
		"go 1.26.0\n\n" +
		"require (\n" +
		"\tgithub.com/kaiizer777/go-auth v1.2.3\n" +
		"\texample.com/other v1.0.0\n" +
		")\n\n" +
		"replace example.com/other => ../other\n\n" +
		"replace github.com/kaiizer777/go-auth => ../..\n"
	writeFixture(t, filepath.Join(root, "db", "gorm", "go.mod"), gormMod)
	writeFixture(t, filepath.Join(root, "db", "gorm", "adapter.go"),
		"package gorm\n")

	mongoMod := "module github.com/kaiizer777/go-auth/db/mongo\n\n" +
		"go 1.26.0\n\n" +
		"require github.com/kaiizer777/go-auth v1.2.3\n\n" +
		"replace (\n" +
		"\tgithub.com/kaiizer777/go-auth => ../..\n" +
		"\texample.com/other => ../other\n" +
		")\n"
	writeFixture(t, filepath.Join(root, "db", "mongo", "go.mod"), mongoMod)
	writeFixture(t, filepath.Join(root, "db", "mongo", "adapter.go"),
		"package mongo\n")

	for _, dir := range adapterDirs {
		modPath := filepath.Join(root, filepath.FromSlash(dir), "go.mod")
		// #nosec G302 -- fault injection: make temp-dir fixture world-readable to prove production downgrades it to owner-only; content is non-sensitive test data.
		if err := os.Chmod(modPath, 0o644); err != nil {
			t.Fatalf("Chmod(%s) error: %v", modPath, err)
		}
	}

	prepared, cleanup, err := prepareAdapters(root, "v1.2.3")
	if err != nil {
		t.Fatalf("prepareAdapters() error: %v", err)
	}
	if len(prepared) != 2 {
		t.Fatalf("prepared = %d adapters, want 2", len(prepared))
	}

	for _, adapter := range prepared {
		if adapter.requireVersion != "v1.2.3" {
			t.Fatalf("%s require = %q, want v1.2.3",
				adapter.name, adapter.requireVersion)
		}
		if isWithin(root, adapter.copyDir) {
			t.Fatalf("%s copy %q is inside the repository",
				adapter.name, adapter.copyDir)
		}

		data, err := os.ReadFile(filepath.Join(adapter.copyDir, "go.mod"))
		if err != nil {
			t.Fatalf("read prepared go.mod: %v", err)
		}
		if hasRootReplace(string(data), testRootModule) {
			t.Fatalf("%s prepared go.mod still has a root replace:\n%s",
				adapter.name, data)
		}
		version, err := parseRootRequire(string(data), testRootModule)
		if err != nil || version != "v1.2.3" {
			t.Fatalf("%s prepared require = %q, %v; want v1.2.3",
				adapter.name, version, err)
		}
		if !strings.Contains(string(data), "example.com/other =>") {
			t.Fatalf("%s prepared go.mod lost an unrelated replace:\n%s",
				adapter.name, data)
		}
		if _, err := os.Stat(filepath.Join(adapter.copyDir, "adapter.go")); err != nil {
			t.Fatalf("%s copy is missing adapter.go: %v", adapter.name, err)
		}
		if runtime.GOOS != "windows" {
			info, err := os.Stat(filepath.Join(adapter.copyDir, "go.mod"))
			if err != nil {
				t.Fatalf("stat prepared go.mod: %v", err)
			}
			if got := info.Mode().Perm(); got != 0o600 {
				t.Fatalf("%s prepared go.mod mode = %v, want 0600", adapter.name, got)
			}
		}
	}

	copies := make([]string, 0, len(prepared))
	for _, adapter := range prepared {
		copies = append(copies, adapter.copyDir)
	}
	cleanup()
	for _, dir := range copies {
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Fatalf("temp copy %q not cleaned up (stat err = %v)", dir, err)
		}
	}

	for name, want := range map[string]string{
		"db/gorm/go.mod":  gormMod,
		"db/mongo/go.mod": mongoMod,
	} {
		// #nosec G304 -- test reads back its own fixture files (db/gorm|db/mongo go.mod) under t.TempDir().
		got, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
		if err != nil {
			t.Fatalf("read source %s: %v", name, err)
		}
		if string(got) != want {
			t.Fatalf("source %s mutated:\ngot:\n%s\nwant:\n%s",
				name, got, want)
		}
	}
}

func TestPrepareAdaptersRejectsMismatchedRequire(t *testing.T) {
	t.Parallel()

	for _, mismatch := range []string{"db/gorm", "db/mongo"} {
		t.Run(mismatch, func(t *testing.T) {
			t.Parallel()

			root := t.TempDir()
			writeFixture(t, filepath.Join(root, "go.mod"),
				"module "+testRootModule+"\n\ngo 1.26.0\n")

			for _, dir := range adapterDirs {
				version := "v1.2.3"
				if dir == mismatch {
					version = "v0.4.0"
				}
				mod := "module example.com/" + filepath.Base(dir) + "\n\n" +
					"go 1.26.0\n\n" +
					"require " + testRootModule + " " + version + "\n\n" +
					"replace " + testRootModule + " => ../..\n"
				writeFixture(t,
					filepath.Join(root, filepath.FromSlash(dir), "go.mod"), mod)
			}

			prepared, _, err := prepareAdapters(root, "v1.2.3")
			if err == nil {
				t.Fatalf("prepareAdapters() = %v, want mismatch error", prepared)
			}
			if prepared != nil {
				t.Fatalf("prepareAdapters() prepared = %v, want nil", prepared)
			}
			want := "requires " + testRootModule + " v0.4.0, expected v1.2.3"
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("prepareAdapters() error = %q, want %q",
					err.Error(), want)
			}
		})
	}
}

func TestPrepareAdaptersRefusesTempInsideRepo(t *testing.T) {
	root := t.TempDir()
	inside := filepath.Join(root, "tmp")
	if err := os.MkdirAll(inside, 0o750); err != nil {
		t.Fatalf("MkdirAll() error: %v", err)
	}
	setTempDirEnv(t, inside)

	writeFixture(t, filepath.Join(root, "go.mod"),
		"module "+testRootModule+"\n\ngo 1.26.0\n")
	for _, dir := range adapterDirs {
		mod := "module example.com/x\n\nrequire " +
			testRootModule + " v1.2.3\n"
		writeFixture(t,
			filepath.Join(root, filepath.FromSlash(dir), "go.mod"), mod)
	}

	_, _, err := prepareAdapters(root, "v1.2.3")
	if err == nil || !strings.Contains(err.Error(), "inside repository") {
		t.Fatalf("prepareAdapters() error = %v, want inside-repository refusal", err)
	}
}

func TestValidateVersion(t *testing.T) {
	t.Parallel()

	valid := []string{"v0.4.0", "v1.2.3", "v10.20.30"}
	for _, version := range valid {
		if err := validateVersion(version); err != nil {
			t.Fatalf("validateVersion(%q) error: %v", version, err)
		}
	}

	invalid := []string{
		"", "1.2.3", "v1.2", "v01.2.3", "v1.02.3", "v1.2.3-rc1",
		"v1.2.3+meta", "v1.2.3; rm -rf /", "v1.2.3\nv9.9.9",
		" v1.2.3", "v1.2.3 ",
	}
	for _, version := range invalid {
		if err := validateVersion(version); err == nil {
			t.Fatalf("validateVersion(%q) = nil, want error", version)
		}
	}
}

func TestParseArgs(t *testing.T) {
	t.Parallel()

	prepareOnly, version, err := parseArgs([]string{"v1.2.3"})
	if err != nil || prepareOnly || version != "v1.2.3" {
		t.Fatalf("parseArgs(valid) = (%v, %q, %v)", prepareOnly, version, err)
	}

	prepareOnly, version, err = parseArgs([]string{"--prepare-only", "v1.2.3"})
	if err != nil || !prepareOnly || version != "v1.2.3" {
		t.Fatalf("parseArgs(prepare-only) = (%v, %q, %v)", prepareOnly, version, err)
	}

	bad := [][]string{
		nil,
		{"v1.2.3", "extra"},
		{"--unknown", "v1.2.3"},
		{"--prepare-only", "--prepare-only", "v1.2.3"},
		{"1.2.3"},
	}
	for _, args := range bad {
		if _, _, err := parseArgs(args); err == nil {
			t.Fatalf("parseArgs(%v) = nil error, want error", args)
		}
	}
}

func TestStripRootReplace(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		content  string
		contains []string
		excludes []string
	}{
		{
			name: "single-line root dropped, other kept",
			content: "replace example.com/other => ../other\n" +
				"replace " + testRootModule + " => ../..\n",
			contains: []string{"replace example.com/other => ../other"},
			excludes: []string{testRootModule + " =>"},
		},
		{
			name: "block with other kept",
			content: "replace (\n" +
				"\t" + testRootModule + " => ../..\n" +
				"\texample.com/other => ../other\n" +
				")\n",
			contains: []string{"example.com/other => ../other"},
			excludes: []string{testRootModule + " =>"},
		},
		{
			name: "block with only root dropped whole",
			content: "replace (\n" +
				"\t" + testRootModule + " => ../..\n" +
				")\n",
			excludes: []string{"replace (", testRootModule},
		},
		{
			name:     "prefixed module is not the root",
			content:  "replace " + testRootModule + "/db/gorm => ../gorm\n",
			contains: []string{testRootModule + "/db/gorm => ../gorm"},
		},
		{
			name: "requires untouched",
			content: "require (\n" +
				"\t" + testRootModule + " v1.2.3\n" +
				")\n",
			contains: []string{testRootModule + " v1.2.3"},
		},
		{
			name: "no-space opener keeps other",
			content: "replace(\n" +
				"\t" + testRootModule + " => ../..\n" +
				"\texample.com/other => ../other\n" +
				")\n",
			contains: []string{"example.com/other => ../other"},
			excludes: []string{testRootModule + " =>"},
		},
		{
			name: "tab opener keeps other",
			content: "replace\t(\n" +
				"\t" + testRootModule + " => ../..\n" +
				"\texample.com/other => ../other\n" +
				")\n",
			contains: []string{"example.com/other => ../other"},
			excludes: []string{testRootModule + " =>"},
		},
		{
			name: "opener trailing comment keeps other",
			content: "replace ( // comment\n" +
				"\t" + testRootModule + " => ../..\n" +
				"\texample.com/other => ../other\n" +
				")\n",
			contains: []string{"example.com/other => ../other"},
			excludes: []string{testRootModule + " =>"},
		},
		{
			name: "no-space opener attached comment keeps other",
			content: "replace(// comment\n" +
				"\t" + testRootModule + " => ../..\n" +
				"\texample.com/other => ../other\n" +
				")\n",
			contains: []string{"example.com/other => ../other"},
			excludes: []string{testRootModule + " =>"},
		},
		{
			name: "only-root closer comment before require",
			content: "replace (\n" +
				"\t" + testRootModule + " => ../..\n" +
				") // trailing\n" +
				"require (\n" +
				"\t" + testRootModule + " v1.2.3\n" +
				")\n",
			contains: []string{testRootModule + " v1.2.3"},
			excludes: []string{testRootModule + " =>", "replace ("},
		},
		{
			name: "kept block closer comment before require",
			content: "replace (\n" +
				"\t" + testRootModule + " => ../..\n" +
				"\texample.com/other => ../other\n" +
				") // trailing\n" +
				"require (\n" +
				"\t" + testRootModule + " v1.2.3\n" +
				")\n",
			contains: []string{
				"example.com/other => ../other",
				testRootModule + " v1.2.3",
			},
			excludes: []string{testRootModule + " =>"},
		},
		{
			name: "closer attached comment before require",
			content: "replace (\n" +
				"\t" + testRootModule + " => ../..\n" +
				")// trailing\n" +
				"require (\n" +
				"\t" + testRootModule + " v1.2.3\n" +
				")\n",
			contains: []string{testRootModule + " v1.2.3"},
			excludes: []string{testRootModule + " =>", "replace ("},
		},
		{
			name: "other block closer comment before replace",
			content: "exclude (\n" +
				"\texample.com/other v1.0.0\n" +
				") // trailing\n" +
				"replace (\n" +
				"\t" + testRootModule + " => ../..\n" +
				"\texample.com/other => ../other\n" +
				")\n",
			contains: []string{
				"example.com/other v1.0.0",
				"example.com/other => ../other",
			},
			excludes: []string{testRootModule + " =>"},
		},
		{
			name: "single-line tab replace dropped",
			content: "replace\t" + testRootModule + "\t=>\t../..\n" +
				"replace example.com/other => ../other\n",
			contains: []string{"example.com/other => ../other"},
			excludes: []string{testRootModule + " =>"},
		},
		{
			name: "empty replace block before single-line root after require",
			content: "require " + testRootModule + " v1.2.3\n" +
				"replace ()\n" +
				"replace " + testRootModule + " => /tmp/absroot\n",
			contains: []string{testRootModule + " v1.2.3"},
			excludes: []string{"replace ()", testRootModule + " =>"},
		},
		{
			name: "empty replace block spaced parens before root",
			content: "require " + testRootModule + " v1.2.3\n" +
				"replace ( )\n" +
				"replace " + testRootModule + " => /tmp/absroot\n",
			contains: []string{testRootModule + " v1.2.3"},
			excludes: []string{testRootModule + " =>"},
		},
		{
			name: "empty replace block no-space before root",
			content: "replace()\n" +
				"replace " + testRootModule + " => /tmp/absroot\n",
			excludes: []string{testRootModule + " =>"},
		},
		{
			name: "empty replace block tab before root",
			content: "replace\t()\n" +
				"replace\t" + testRootModule + "\t=>\t/tmp/absroot\n",
			excludes: []string{testRootModule},
		},
		{
			name: "empty replace block trailing comment before root",
			content: "replace () // comment\n" +
				"replace " + testRootModule + " => /tmp/absroot\n",
			excludes: []string{testRootModule + " =>"},
		},
		{
			name: "empty require block before replace block",
			content: "require ()\n" +
				"replace (\n" +
				"\t" + testRootModule + " => ../..\n" +
				"\texample.com/other => ../other\n" +
				")\n",
			contains: []string{
				"require ()",
				"example.com/other => ../other",
			},
			excludes: []string{testRootModule + " =>"},
		},
		{
			name: "empty exclude block before root replace",
			content: "exclude ()\n" +
				"replace " + testRootModule + " => /tmp/absroot\n",
			contains: []string{"exclude ()"},
			excludes: []string{testRootModule + " =>"},
		},
		{
			name: "empty retract block before root replace",
			content: "retract ()\n" +
				"replace " + testRootModule + " => /tmp/absroot\n",
			contains: []string{"retract ()"},
			excludes: []string{testRootModule + " =>"},
		},
		{
			name: "opener comment paren does not close block",
			content: "replace ( // )\n" +
				"\t" + testRootModule + " => ../..\n" +
				"\texample.com/other => ../other\n" +
				")\n",
			contains: []string{"example.com/other => ../other"},
			excludes: []string{testRootModule + " =>"},
		},
		{
			name: "single-line quoted root dropped",
			content: "replace \"" + testRootModule + "\" => ../..\n" +
				"replace example.com/other => ../other\n",
			contains: []string{"replace example.com/other => ../other"},
			excludes: []string{"\"" + testRootModule + "\""},
		},
		{
			name: "block quoted root dropped, other kept",
			content: "replace (\n" +
				"\t\"" + testRootModule + "\" => ../..\n" +
				"\texample.com/other => ../other\n" +
				")\n",
			contains: []string{"example.com/other => ../other"},
			excludes: []string{"\"" + testRootModule + "\""},
		},
		{
			name:     "quoted versioned root dropped",
			content:  "replace \"" + testRootModule + "\" v1.2.3 => ../..\n",
			excludes: []string{"\"" + testRootModule + "\""},
		},
		{
			name:     "quoted prefixed module kept",
			content:  "replace \"" + testRootModule + "/db/gorm\" => ../gorm\n",
			contains: []string{"\"" + testRootModule + "/db/gorm\" => ../gorm"},
		},
		{
			name:     "quoted RHS with space root dropped",
			content:  "replace " + testRootModule + " => \"./some dir\"\n",
			excludes: []string{testRootModule + " =>"},
		},
		{
			name:     "quoted RHS with space other kept",
			content:  "replace example.com/other => \"./some dir\"\n",
			contains: []string{"example.com/other => \"./some dir\""},
		},
		{
			name:     "escaped quoted root dropped",
			content:  "replace \"github.com/kaiizer777/go-\\x61uth\" => ../..\n",
			excludes: []string{"\"github.com/kaiizer777/go-\\x61uth\""},
		},
		{
			name: "single-line glued quoted versioned root dropped",
			content: "replace \"" + testRootModule + "\"v1.2.3 => ../..\n" +
				"replace example.com/other => ../other\n",
			contains: []string{"replace example.com/other => ../other"},
			excludes: []string{"\"" + testRootModule + "\"v1.2.3"},
		},
		{
			name: "block glued quoted versioned root dropped, other kept",
			content: "replace (\n" +
				"\t\"" + testRootModule + "\"v1.2.3 => ../..\n" +
				"\texample.com/other => ../other\n" +
				")\n",
			contains: []string{"example.com/other => ../other"},
			excludes: []string{"\"" + testRootModule + "\"v1.2.3"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := stripRootReplace(tt.content, testRootModule)
			for _, want := range tt.contains {
				if !strings.Contains(got, want) {
					t.Fatalf("stripped = %q, want substring %q", got, want)
				}
			}
			for _, unwanted := range tt.excludes {
				if strings.Contains(got, unwanted) {
					t.Fatalf("stripped = %q, must not contain %q", got, unwanted)
				}
			}
			if hasRootReplace(got, testRootModule) {
				t.Fatalf("stripped = %q, still has a root replace", got)
			}
		})
	}
}

func TestParseRootRequire(t *testing.T) {
	t.Parallel()

	block := "require (\n\t" + testRootModule +
		" v1.2.3 // indirect\n)\n"
	if version, err := parseRootRequire(block, testRootModule); err != nil ||
		version != "v1.2.3" {
		t.Fatalf("block form = (%q, %v), want v1.2.3", version, err)
	}

	single := "require " + testRootModule + " v1.2.3\n"
	if version, err := parseRootRequire(single, testRootModule); err != nil ||
		version != "v1.2.3" {
		t.Fatalf("single form = (%q, %v), want v1.2.3", version, err)
	}

	quotedSingle := "require \"" + testRootModule + "\" v1.2.3\n"
	if version, err := parseRootRequire(quotedSingle, testRootModule); err != nil ||
		version != "v1.2.3" {
		t.Fatalf("quoted single form = (%q, %v), want v1.2.3", version, err)
	}

	quotedBlock := "require (\n\t\"" + testRootModule + "\" v1.2.3\n)\n"
	if version, err := parseRootRequire(quotedBlock, testRootModule); err != nil ||
		version != "v1.2.3" {
		t.Fatalf("quoted block form = (%q, %v), want v1.2.3", version, err)
	}

	gluedSingle := "require \"" + testRootModule + "\"v1.2.3\n"
	if version, err := parseRootRequire(gluedSingle, testRootModule); err != nil ||
		version != "v1.2.3" {
		t.Fatalf("glued single form = (%q, %v), want v1.2.3", version, err)
	}

	gluedBlock := "require (\n\t\"" + testRootModule + "\"v1.2.3\n)\n"
	if version, err := parseRootRequire(gluedBlock, testRootModule); err != nil ||
		version != "v1.2.3" {
		t.Fatalf("glued block form = (%q, %v), want v1.2.3", version, err)
	}

	gluedCommentSingle := "require \"" + testRootModule +
		"\"v1.2.3 // indirect\n"
	if version, err := parseRootRequire(
		gluedCommentSingle, testRootModule,
	); err != nil || version != "v1.2.3" {
		t.Fatalf("glued comment single form = (%q, %v), want v1.2.3",
			version, err)
	}

	gluedCommentBlock := "require (\n\t\"" + testRootModule +
		"\"v1.2.3 // indirect\n)\n"
	if version, err := parseRootRequire(
		gluedCommentBlock, testRootModule,
	); err != nil || version != "v1.2.3" {
		t.Fatalf("glued comment block form = (%q, %v), want v1.2.3",
			version, err)
	}

	gluedAttachedComment := "require \"" + testRootModule +
		"\"v1.2.3//indirect\n"
	if version, err := parseRootRequire(
		gluedAttachedComment, testRootModule,
	); err != nil || version != "v1.2.3" {
		t.Fatalf("glued attached-comment form = (%q, %v), want v1.2.3",
			version, err)
	}

	commentOnly := "require \"" + testRootModule + "\"// indirect\n"
	if _, err := parseRootRequire(commentOnly, testRootModule); err == nil {
		t.Fatal("glued comment-only require = nil error, want error")
	}

	if _, err := parseRootRequire("require example.com/other v1.0.0\n",
		testRootModule); err == nil {
		t.Fatal("missing require = nil error, want error")
	}

	dup := single + single
	if _, err := parseRootRequire(dup, testRootModule); err == nil {
		t.Fatal("duplicate require = nil error, want error")
	}
}

func TestHasRootReplace(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		content string
		want    bool
	}{
		{
			name: "no-space opener",
			content: "replace(\n\t" + testRootModule +
				" => ../..\n)\n",
			want: true,
		},
		{
			name: "tab opener absolute path",
			content: "replace\t(\n\t" + testRootModule +
				" => /tmp/root\n) // trailing\n",
			want: true,
		},
		{
			name: "opener trailing comment",
			content: "replace( // comment\n\t" + testRootModule +
				" => ../..\n)\n",
			want: true,
		},
		{
			name: "single-line tab",
			content: "replace\t" + testRootModule +
				"\t=>\t../..\n",
			want: true,
		},
		{
			name: "other block closer comment before require",
			content: "replace (\n" +
				"\texample.com/other => ../other\n" +
				") // trailing\n" +
				"require (\n\t" + testRootModule + " v1.2.3\n)\n",
			want: false,
		},
		{
			name: "closer attached comment before require",
			content: "replace(\n" +
				"\texample.com/other => ../other\n" +
				")// trailing\n" +
				"require (\n\t" + testRootModule + " v1.2.3\n)\n",
			want: false,
		},
		{
			name:    "prefixed module is not the root",
			content: "replace " + testRootModule + "/db/gorm => ../gorm\n",
			want:    false,
		},
		{
			name: "require block only",
			content: "require (\n\t" + testRootModule +
				" v1.2.3\n) // trailing\n",
			want: false,
		},
		{
			name: "empty replace block before single-line root after require",
			content: "require " + testRootModule + " v1.2.3\n" +
				"replace ()\n" +
				"replace " + testRootModule + " => /tmp/absroot\n",
			want: true,
		},
		{
			name: "empty replace block spaced parens before root",
			content: "replace ( )\nreplace " + testRootModule +
				" => /tmp/absroot\n",
			want: true,
		},
		{
			name: "empty replace block no-space before root",
			content: "replace()\nreplace " + testRootModule +
				" => /tmp/absroot\n",
			want: true,
		},
		{
			name: "empty replace block tab before root",
			content: "replace\t()\nreplace " + testRootModule +
				" => /tmp/absroot\n",
			want: true,
		},
		{
			name: "empty replace block trailing comment before root",
			content: "replace () // comment\nreplace " +
				testRootModule + " => /tmp/absroot\n",
			want: true,
		},
		{
			name: "empty require block before replace block",
			content: "require ()\nreplace (\n\t" + testRootModule +
				" => ../..\n)\n",
			want: true,
		},
		{
			name:    "empty replace block alone",
			content: "replace ()\n",
			want:    false,
		},
		{
			name: "opener comment paren does not close block",
			content: "replace ( // )\n\t" + testRootModule +
				" => ../..\n)\n",
			want: true,
		},
		{
			name:    "single-line quoted root",
			content: "replace \"" + testRootModule + "\" => ../..\n",
			want:    true,
		},
		{
			name: "block quoted root",
			content: "replace (\n\t\"" + testRootModule +
				"\" => ../..\n)\n",
			want: true,
		},
		{
			name:    "quoted versioned root",
			content: "replace \"" + testRootModule + "\" v1.2.3 => ../..\n",
			want:    true,
		},
		{
			name:    "escaped quoted root",
			content: "replace \"github.com/kaiizer777/go-\\x61uth\" => ../..\n",
			want:    true,
		},
		{
			name: "single-line glued quoted versioned root",
			content: "replace \"" + testRootModule +
				"\"v1.2.3 => ../..\n",
			want: true,
		},
		{
			name: "block glued quoted versioned root",
			content: "replace (\n\t\"" + testRootModule +
				"\"v1.2.3 => ../..\n)\n",
			want: true,
		},
		{
			name:    "quoted prefixed module is not the root",
			content: "replace \"" + testRootModule + "/db/gorm\" => ../gorm\n",
			want:    false,
		},
		{
			name:    "quoted RHS with space other module",
			content: "replace example.com/other => \"./some dir\"\n",
			want:    false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := hasRootReplace(tt.content, testRootModule); got != tt.want {
				t.Fatalf("hasRootReplace() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestParseRootRequireBlockForms(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		content string
	}{
		{
			name: "no-space opener",
			content: "require(\n\t" + testRootModule +
				" v1.2.3\n)\n",
		},
		{
			name: "tab opener",
			content: "require\t(\n\t" + testRootModule +
				" v1.2.3\n)\n",
		},
		{
			name: "opener trailing comment",
			content: "require ( // comment\n\t" + testRootModule +
				" v1.2.3\n)\n",
		},
		{
			name: "closer comment before replace block",
			content: "require (\n\t" + testRootModule + " v1.2.3\n" +
				") // trailing\n" +
				"replace (\n\t" + testRootModule + " => ../..\n)\n",
		},
		{
			name: "closer attached comment before replace block",
			content: "require (\n\t" + testRootModule + " v1.2.3\n" +
				")// trailing\n" +
				"replace(\n\t" + testRootModule + " => ../..\n)\n",
		},
		{
			name: "no-space replace block before require",
			content: "replace(\n\t" + testRootModule + " => ../..\n" +
				") // trailing\n" +
				"require (\n\t" + testRootModule + " v1.2.3\n)\n",
		},
		{
			name: "empty require block before single-line require",
			content: "require ()\nrequire " + testRootModule +
				" v1.2.3\n",
		},
		{
			name: "empty require block spaced parens before block",
			content: "require ( )\nrequire (\n\t" +
				testRootModule + " v1.2.3\n)\n",
		},
		{
			name: "empty require block no-space before require",
			content: "require()\nrequire " + testRootModule +
				" v1.2.3\n",
		},
		{
			name: "empty require block tab before require",
			content: "require\t()\nrequire " + testRootModule +
				" v1.2.3\n",
		},
		{
			name: "empty require block trailing comment before require",
			content: "require () // comment\nrequire " +
				testRootModule + " v1.2.3\n",
		},
		{
			name: "empty require block before replace block",
			content: "require ()\nrequire " + testRootModule +
				" v1.2.3\n" +
				"replace (\n\t" + testRootModule + " => ../..\n)\n",
		},
		{
			name: "opener comment paren does not close block",
			content: "require ( // )\n\t" + testRootModule +
				" v1.2.3\n)\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			version, err := parseRootRequire(tt.content, testRootModule)
			if err != nil || version != "v1.2.3" {
				t.Fatalf("parseRootRequire() = (%q, %v), want v1.2.3",
					version, err)
			}
		})
	}
}

func TestPrepareAdaptersCleansTempOnFailure(t *testing.T) {
	root := t.TempDir()
	tmpControl := t.TempDir()

	writeFixture(t, filepath.Join(root, "go.mod"),
		"module "+testRootModule+"\n\ngo 1.26.0\n")
	for _, dir := range adapterDirs {
		version := "v1.2.3"
		if dir == "db/mongo" {
			version = "v0.4.0"
		}
		mod := "module example.com/x\n\n" +
			"require " + testRootModule + " " + version + "\n\n" +
			"replace " + testRootModule + " => ../..\n"
		writeFixture(t,
			filepath.Join(root, filepath.FromSlash(dir), "go.mod"), mod)
		writeFixture(t,
			filepath.Join(root, filepath.FromSlash(dir), "adapter.go"),
			"package x\n")
	}

	setTempDirEnv(t, tmpControl)

	if _, _, err := prepareAdapters(root, "v1.2.3"); err == nil {
		t.Fatal("prepareAdapters() = nil error, want mismatch error")
	}

	entries, err := os.ReadDir(tmpControl)
	if err != nil {
		t.Fatalf("ReadDir(TMPDIR) error: %v", err)
	}
	if len(entries) != 0 {
		names := make([]string, 0, len(entries))
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		t.Fatalf("temp dir not cleaned up on failure: %v", names)
	}
}

func TestCopyTreeRefusesSymlink(t *testing.T) {
	t.Parallel()

	src := t.TempDir()
	writeFixture(t, filepath.Join(src, "go.mod"),
		"module example.com/x\n")
	link := filepath.Join(src, "link.go")
	if err := os.Symlink(filepath.Join(src, "go.mod"), link); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}

	dst := filepath.Join(t.TempDir(), "out")
	err := copyTree(src, dst)
	if err == nil || !strings.Contains(err.Error(), "refusing to copy symlink") {
		t.Fatalf("copyTree() error = %v, want symlink refusal", err)
	}
}

func TestCopyTreeCopiesFilesOwnerOnly(t *testing.T) {
	t.Parallel()

	if runtime.GOOS == "windows" {
		t.Skip("file modes are coarse on Windows")
	}

	src := t.TempDir()
	writeFixture(t, filepath.Join(src, "go.mod"), "module example.com/x\n")
	writeFixture(t, filepath.Join(src, "sub", "adapter.go"), "package x\n")
	for _, rel := range []string{"go.mod", filepath.Join("sub", "adapter.go")} {
		// #nosec G302 -- fault injection: make temp-dir fixture world-readable to prove copyTree downgrades it to owner-only; content is non-sensitive test data.
		if err := os.Chmod(filepath.Join(src, rel), 0o644); err != nil {
			t.Fatalf("Chmod(%s) error: %v", rel, err)
		}
	}

	dst := filepath.Join(t.TempDir(), "out")
	if err := copyTree(src, dst); err != nil {
		t.Fatalf("copyTree() error: %v", err)
	}
	for _, rel := range []string{"go.mod", filepath.Join("sub", "adapter.go")} {
		info, err := os.Stat(filepath.Join(dst, rel))
		if err != nil {
			t.Fatalf("stat copied %s: %v", rel, err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("copied %s mode = %v, want 0600", rel, got)
		}
	}
}

func TestChildProcessEnv(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		env  []string
	}{
		{
			name: "hostile inherited values",
			env: []string{
				"GOFLAGS=-modfile=/x.mod",
				"GOFLAGS=-modfile=/y.mod",
				"GOWORK=/ws/go.work",
				"UNRELATED=keep",
			},
		},
		{
			name: "case-variant hostile inherited values",
			env: []string{
				"GoFlags=-modfile=/x.mod",
				"gOwOrK=/ws/go.work",
				"UNRELATED=keep",
			},
		},
		{
			name: "unset keys",
			env:  []string{"UNRELATED=keep"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := childProcessEnv(tt.env)

			goflags, gowork, unrelated := 0, 0, 0
			for _, entry := range got {
				key, _, _ := strings.Cut(entry, "=")
				switch {
				case strings.EqualFold(key, "GOFLAGS"):
					goflags++
					if entry != "GOFLAGS= " {
						t.Fatalf("env %v has %q, want only GOFLAGS= (space)", got, entry)
					}
				case strings.EqualFold(key, "GOWORK"):
					gowork++
					if entry != "GOWORK=off" {
						t.Fatalf("env %v has %q, want only GOWORK=off", got, entry)
					}
				case entry == "UNRELATED=keep":
					unrelated++
				}
				if strings.Contains(entry, "-modfile") {
					t.Fatalf("env %v leaks %q", got, entry)
				}
			}
			if goflags != 1 || gowork != 1 || unrelated != 1 {
				t.Fatalf("env = %v, want one GOFLAGS= , one GOWORK=off, unrelated kept", got)
			}
		})
	}
}

func TestReadRootModuleQuoted(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	writeFixture(t, filepath.Join(root, "go.mod"),
		"module \""+testRootModule+"\"\n\ngo 1.26.0\n")

	got, err := readRootModule(root)
	if err != nil || got != testRootModule {
		t.Fatalf("readRootModule() = (%q, %v), want %q", got, err, testRootModule)
	}
}

// setTempDirEnv points os.TempDir() at dir on every platform:
// Unix reads TMPDIR, Windows GetTempPath reads TMP then TEMP.
func setTempDirEnv(t *testing.T, dir string) {
	t.Helper()
	t.Setenv("TMPDIR", dir)
	t.Setenv("TMP", dir)
	t.Setenv("TEMP", dir)
}

func writeFixture(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatalf("MkdirAll() error: %v", err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile() error: %v", err)
	}
}
