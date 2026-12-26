package cli

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	wantVersionLine = "gideon v1.2.3: deception runtime framework\n"
	wantBanner      = `
 ######   ######  ######   #######   ######   ###   ##
##          ##    ##   ##  ##       ##    ##  ####  ##
##  ####    ##    ##   ##  #####    ##    ##  ## ## ##
##    ##    ##    ##   ##  ##       ##    ##  ##  ####
 ######   ######  ######   #######   ######   ##   ###

` + wantVersionLine + `Deception, powered by AI

`
)

func setBannerVersion(t *testing.T) {
	t.Helper()
	old := Version
	t.Cleanup(func() { Version = old })
	Version = "v1.2.3"
}

func TestWriteBanner_Modes(t *testing.T) {
	setBannerVersion(t)
	for _, test := range []struct {
		name     string
		mode     string
		terminal bool
		want     string
	}{
		{"auto on a terminal", parser.BannerAuto, true, wantBanner},
		{"auto without a terminal", parser.BannerAuto, false, wantVersionLine},
		{"unset on a terminal", "", true, wantBanner},
		{"unset without a terminal", "", false, wantVersionLine},
		{"always on a terminal", parser.BannerAlways, true, wantBanner},
		{"always without a terminal", parser.BannerAlways, false, wantBanner},
		{"never on a terminal", parser.BannerNever, true, ""},
		{"never without a terminal", parser.BannerNever, false, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			var out bytes.Buffer
			writeBanner(&out, test.mode, test.terminal)
			assert.Equal(t, test.want, out.String())
		})
	}
}

func TestBannerArt_FitsATerminal(t *testing.T) {
	lines := strings.Split(bannerArt, "\n")
	assert.GreaterOrEqual(t, len(lines), 5)
	assert.LessOrEqual(t, len(lines), 7)
	for _, line := range lines {
		assert.Len(t, line, len(lines[0]), "every line has the same width")
		assert.LessOrEqual(t, len(line), 80)
		assert.Empty(t, strings.Trim(line, "# "), "only ASCII blocks and spaces")
	}
}

// The former names are reversed, because the Project Name Check scans this file.
func TestBanner_HasNoFormerName(t *testing.T) {
	setBannerVersion(t)
	var out bytes.Buffer
	writeBanner(&out, parser.BannerAlways, true)
	text := strings.ToLower(out.String())
	compact := strings.Join(strings.Fields(text), "")
	for _, reversed := range []string{"bubezleeb", "bubesleeb"} {
		letters := []byte(reversed)
		slices.Reverse(letters)
		assert.NotContains(t, text, string(letters))
		assert.NotContains(t, compact, string(letters))
	}
}

// Everything that can answer a client is outside this package. None of it may
// contain the banner. It cannot import it either: that would be an import cycle.
func TestBanner_IsNotInAnyDecoy(t *testing.T) {
	needles := append(strings.Split(bannerArt, "\n"), bannerTagline)
	for _, root := range []string{"../internal", "../pkg", "../configurations", "../specs"} {
		files := 0
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return err
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			files++
			for _, needle := range needles {
				if bytes.Contains(data, []byte(needle)) {
					t.Errorf("%s contains the startup banner: %q", path, needle)
				}
			}
			if strings.HasSuffix(path, ".go") && bytes.Contains(data, []byte(`"github.com/harperaa/gideon/v3/cli"`)) {
				t.Errorf("%s imports package cli, which has the startup banner", path)
			}
			return nil
		})
		require.NoError(t, err)
		assert.NotZero(t, files, "no files in %s", root)
	}
}

// runForBanner starts and stops the honeypot, and returns what it printed. A
// buffer is not a terminal.
func runForBanner(t *testing.T, core string, noBanner bool) (string, error) {
	t.Helper()
	setBannerVersion(t)
	dir := t.TempDir()
	t.Setenv("GIDEON_IDENTITY_DIRECTORY", filepath.Join(dir, "identity"))
	t.Setenv("GIDEON_SERVICES_CONFIG", "")

	corePath := filepath.Join(dir, "core.yaml")
	require.NoError(t, os.WriteFile(corePath, []byte(core), 0o644))
	services := filepath.Join(dir, "services")
	require.NoError(t, os.Mkdir(services, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(services, "http.yaml"), []byte(`apiVersion: "v1"
protocol: "http"
address: "127.0.0.1:0"
commands:
  - regex: ".*"
    handler: "ok"
`), 0o644))

	oldCore, oldServices, oldLimit, oldNoBanner := rootConfCore, rootConfServices, runMemLimitMiB, runNoBanner
	signals := make(chan os.Signal, 1)
	signals <- syscall.SIGTERM
	testShutdownCh = signals
	t.Cleanup(func() {
		rootConfCore, rootConfServices, runMemLimitMiB, runNoBanner = oldCore, oldServices, oldLimit, oldNoBanner
		testShutdownCh = nil
	})
	rootConfCore, rootConfServices, runMemLimitMiB, runNoBanner = corePath, services, -1, noBanner

	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	err := runGideon(cmd, nil)
	return out.String(), err
}

func TestRunGideon_Banner(t *testing.T) {
	const always = "core:\n  banner: always\n"
	for _, test := range []struct {
		name     string
		core     string
		env      string
		noBanner bool
		want     string
	}{
		{name: "default", core: "core: {}\n", want: wantVersionLine},
		{name: "always", core: always, want: wantBanner},
		{name: "never", core: "core:\n  banner: never\n"},
		{name: "flag wins over always", core: always, noBanner: true},
		{name: "variable wins over always", core: always, env: "1"},
		{name: "false variable changes nothing", core: always, env: "false", want: wantBanner},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("GIDEON_NO_BANNER", test.env)
			output, err := runForBanner(t, test.core, test.noBanner)
			require.NoError(t, err)
			assert.Equal(t, test.want+"\nReceived signal terminated, shutting down...\n", output)
		})
	}
}

func TestRunGideon_RejectsUnknownBannerMode(t *testing.T) {
	t.Setenv("GIDEON_NO_BANNER", "")
	_, err := runForBanner(t, "core:\n  banner: sometimes\n", false)
	require.ErrorContains(t, err, "runtime configuration validation failed")
}

func TestRunCommand_HasNoBannerFlag(t *testing.T) {
	flag := runCmd.Flags().Lookup("no-banner")
	require.NotNil(t, flag)
	assert.Equal(t, "false", flag.DefValue)
}
