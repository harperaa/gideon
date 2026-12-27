package identity

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/persona"
	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// syntheticSeed is obviously not random.
var syntheticSeed = strings.Repeat("0123456789abcdef", 4)

func clearEnv(t *testing.T) {
	t.Helper()
	t.Setenv(SeedEnv, "")
	t.Setenv(canaryKeyEnv, "")
}

func newDirectory(t *testing.T) string {
	t.Helper()
	clearEnv(t)
	return filepath.Join(t.TempDir(), "state", "identity")
}

func create(t *testing.T, dir string) *Install {
	t.Helper()
	install, err := Open(context.Background(), Options{Directory: dir, Create: true, Strict: true})
	require.NoError(t, err)
	t.Cleanup(func() { install.Close() })
	return install
}

// captureLog returns everything that is logged until the end of the test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buffer bytes.Buffer
	output, level := log.StandardLogger().Out, log.GetLevel()
	log.SetOutput(&buffer)
	log.SetLevel(log.TraceLevel)
	t.Cleanup(func() {
		log.SetOutput(output)
		log.SetLevel(level)
	})
	return &buffer
}

func skipRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root ignores permissions")
	}
}

func hostKey(t *testing.T, install *Install) string {
	t.Helper()
	signer, err := install.HostKey()
	require.NoError(t, err)
	return string(signer.PublicKey().Marshal())
}

func roleKey(t *testing.T, install *Install, role string) string {
	t.Helper()
	signer, err := install.HostKeyOf(role)
	require.NoError(t, err)
	return string(signer.PublicKey().Marshal())
}

func TestHostKeyOf(t *testing.T) {
	dir := newDirectory(t)
	first := create(t, dir)
	original := filepath.Join(dir, hostKeyPrefix+first.id()+pemSuffix)
	stored, err := os.ReadFile(original)
	require.NoError(t, err, "the file name that earlier versions use")
	key := hostKey(t, first)
	output := captureLog(t)
	bastion, build := roleKey(t, first, "bastion"), roleKey(t, first, "build")
	assert.Empty(t, output.String(), "nothing about a key is logged")
	assert.NotEqual(t, key, bastion)
	assert.NotEqual(t, build, bastion)
	assert.Equal(t, key, roleKey(t, first, ""))
	require.NoError(t, first.Close())

	keys, err := filepath.Glob(filepath.Join(dir, hostKeyPrefix+"*"))
	require.NoError(t, err)
	require.Len(t, keys, 3)
	for _, file := range keys {
		assert.NotContains(t, filepath.Base(file), "bastion")
		info, err := os.Stat(file)
		require.NoError(t, err)
		assert.Equal(t, fs.FileMode(0o600), info.Mode().Perm())
	}
	unchanged, err := os.ReadFile(original)
	require.NoError(t, err)
	assert.True(t, bytes.Equal(stored, unchanged), "the existing key is not touched")

	again := create(t, dir)
	assert.Equal(t, bastion, roleKey(t, again, "bastion"), "stable across restarts")
	assert.Equal(t, key, hostKey(t, again))
	require.NoError(t, again.Close())

	replaced, err := Reseed(context.Background(), Options{Directory: dir})
	require.NoError(t, err)
	defer replaced.Close()
	keys, err = filepath.Glob(filepath.Join(dir, hostKeyPrefix+"*"))
	require.NoError(t, err)
	assert.Len(t, keys, 1, "the old keys are gone")
	assert.NotEqual(t, bastion, roleKey(t, replaced, "bastion"))
}

func TestHostKeyOf_WithoutStorage(t *testing.T) {
	var none *Install
	signer, err := none.HostKeyOf("bastion")
	assert.NoError(t, err)
	assert.Nil(t, signer)

	skipRoot(t)
	dir := newDirectory(t)
	first := create(t, dir)
	key := hostKey(t, first)
	require.NoError(t, first.Close())
	require.NoError(t, os.Chmod(dir, 0o500))
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	readOnly, err := Open(context.Background(), Options{Directory: dir, Create: true})
	require.NoError(t, err)
	defer readOnly.Close()
	output := captureLog(t)
	bastion := roleKey(t, readOnly, "bastion")
	assert.Equal(t, bastion, roleKey(t, readOnly, "bastion"), "stable while the process runs")
	assert.NotEqual(t, key, bastion)
	assert.Equal(t, key, hostKey(t, readOnly))
	assert.Contains(t, output.String(), "cannot be stored")
}

func TestOpen_CreatesOnceAndPersists(t *testing.T) {
	dir := newDirectory(t)
	missing, err := Open(context.Background(), Options{Directory: dir})
	require.NoError(t, err)
	require.Nil(t, missing)
	_, err = os.Stat(dir)
	require.ErrorIs(t, err, fs.ErrNotExist, "reading creates nothing")

	first := create(t, dir)
	require.True(t, first.Stored())
	profile, key, baitSeed, salt := *first.Profile(), hostKey(t, first), first.BaitSeed(), first.MazeSalt()
	certificate, err := first.Certificate("host.placeholder.example", "Placeholder Company")
	require.NoError(t, err)
	require.NoError(t, first.Close())

	info, err := os.Stat(dir)
	require.NoError(t, err)
	assert.Equal(t, fs.FileMode(0o700), info.Mode().Perm())
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, 5, "seed, names, lock, host key and certificate")
	for _, entry := range entries {
		info, err := entry.Info()
		require.NoError(t, err)
		assert.Equal(t, fs.FileMode(0o600), info.Mode().Perm(), entry.Name())
	}

	for _, options := range []Options{{Directory: dir}, {Directory: dir, Create: true}} {
		again, err := Open(context.Background(), options)
		require.NoError(t, err)
		assert.Equal(t, profile, *again.Profile())
		assert.Equal(t, key, hostKey(t, again), "the host key survives a restart")
		assert.Equal(t, baitSeed, again.BaitSeed())
		assert.Equal(t, salt, again.MazeSalt())
		same, err := again.Certificate("host.placeholder.example", "Placeholder Company")
		require.NoError(t, err)
		assert.Equal(t, certificate.Certificate, same.Certificate)
		require.NoError(t, again.Close())
	}

	other := create(t, filepath.Join(t.TempDir(), "other"))
	assert.NotEqual(t, profile.Company, other.Profile().Company)
	assert.NotEqual(t, key, hostKey(t, other))
	assert.NotEqual(t, baitSeed, other.BaitSeed())
	assert.NotEqual(t, salt, other.MazeSalt())
}

func TestDerivation_IsDeterministic(t *testing.T) {
	clearEnv(t)
	t.Setenv(SeedEnv, syntheticSeed)
	open := func(personaName string) *Install {
		install, err := Open(context.Background(), Options{Directory: filepath.Join(t.TempDir(), "missing"), Persona: personaName})
		require.NoError(t, err)
		return install
	}
	one, two := open("healthcare"), open("healthcare")
	assert.Equal(t, one.Profile(), two.Profile())
	assert.Equal(t, one.Age(), two.Age())
	assert.Equal(t, one.BaitSeed(), two.BaitSeed())
	assert.Equal(t, "healthcare", one.Profile().Template)
	assert.Equal(t, persona.DefaultTemplate, open("").Profile().Template)
	assert.False(t, one.Stored())
	assert.Regexp(t, `^10\.\d+\.\d+\.0/24$`, one.Profile().Network)
	assert.GreaterOrEqual(t, one.Age(), 40*24*time.Hour)
	assert.Less(t, one.Age(), 740*24*time.Hour)

	assert.NotEqual(t, one.BaitSeed(), one.MazeSalt(), "every label gives another value")
	assert.NotContains(t, one.BaitSeed()+one.MazeSalt()+one.id(), syntheticSeed[:16])
}

func TestToolSeed(t *testing.T) {
	var none *Install
	assert.Empty(t, none.ToolSeed())

	clearEnv(t)
	t.Setenv(SeedEnv, syntheticSeed)
	install, err := Open(context.Background(), Options{Directory: filepath.Join(t.TempDir(), "missing")})
	require.NoError(t, err)
	again, err := Open(context.Background(), Options{Directory: filepath.Join(t.TempDir(), "missing")})
	require.NoError(t, err)
	assert.NotEmpty(t, install.ToolSeed())
	assert.Equal(t, install.ToolSeed(), again.ToolSeed())
	assert.NotEqual(t, install.ToolSeed(), install.MazeSalt())
	assert.NotContains(t, install.ToolSeed(), syntheticSeed[:16])
}

func TestNilInstall(t *testing.T) {
	var install *Install
	assert.Nil(t, install.Profile())
	assert.Empty(t, install.BaitSeed())
	assert.Empty(t, install.MazeSalt())
	assert.Zero(t, install.Age())
	assert.False(t, install.Stored())
	key, err := install.HostKey()
	assert.NoError(t, err)
	assert.Nil(t, key)
	assert.NoError(t, install.Close())
}

func TestParseSeed(t *testing.T) {
	want, err := hex.DecodeString(syntheticSeed)
	require.NoError(t, err)
	for name, text := range map[string]string{
		"hex":             syntheticSeed,
		"upper case":      strings.ToUpper(syntheticSeed),
		"file":            string(formatSeed(want)),
		"base64":          base64.StdEncoding.EncodeToString(want),
		"base64 unpadded": base64.RawStdEncoding.EncodeToString(want),
		"base64 URL":      base64.URLEncoding.EncodeToString(want),
	} {
		got, err := parseSeed(text)
		require.NoError(t, err, name)
		assert.Equal(t, want, got, name)
	}
	for name, text := range map[string]string{
		"empty":     "",
		"too short": syntheticSeed[:62],
		"too long":  syntheticSeed + "00",
		"no code":   "not a seed!",
		"zeros":     strings.Repeat("0", 64),
	} {
		_, err := parseSeed(text)
		require.Error(t, err, name)
		if text != "" {
			assert.NotContains(t, err.Error(), text, name)
		}
	}
}

func TestOpen_SeedFromEnvironment(t *testing.T) {
	dir := newDirectory(t)
	for _, value := range []string{"short", syntheticSeed[:40]} {
		t.Setenv(SeedEnv, value)
		_, err := Open(context.Background(), Options{Directory: dir})
		require.ErrorContains(t, err, SeedEnv+" is not valid")
		assert.NotContains(t, err.Error(), value)
	}

	t.Setenv(SeedEnv, syntheticSeed)
	t.Setenv(canaryKeyEnv, syntheticSeed)
	_, err := Open(context.Background(), Options{Directory: dir})
	require.ErrorContains(t, err, "must be different")
	t.Setenv(canaryKeyEnv, "")

	install := create(t, dir)
	assert.Equal(t, SeedEnv, install.Summary().SeedFrom)
	_, err = os.Stat(filepath.Join(dir, seedFile))
	assert.ErrorIs(t, err, fs.ErrNotExist, "the seed is not copied to a file")
	require.NoError(t, install.Close())

	_, err = Reseed(context.Background(), Options{Directory: dir})
	assert.ErrorContains(t, err, "change it there")
}

func TestOpen_RefusesUnsafeFiles(t *testing.T) {
	refused := func(t *testing.T, dir, want string) {
		t.Helper()
		for _, options := range []Options{{Directory: dir}, {Directory: dir, Create: true}} {
			_, err := Open(context.Background(), options)
			assert.ErrorContains(t, err, want)
		}
	}
	prepared := func(t *testing.T) (dir, seed string) {
		t.Helper()
		dir = newDirectory(t)
		require.NoError(t, create(t, dir).Close())
		return dir, filepath.Join(dir, seedFile)
	}

	t.Run("seed readable by others", func(t *testing.T) {
		for _, mode := range []fs.FileMode{0o640, 0o604, 0o644} {
			dir, seed := prepared(t)
			require.NoError(t, os.Chmod(seed, mode))
			refused(t, dir, "remove group and other access")
		}
	})
	t.Run("directory open to others", func(t *testing.T) {
		dir, _ := prepared(t)
		require.NoError(t, os.Chmod(dir, 0o755))
		refused(t, dir, "remove group and other access")
	})
	t.Run("seed is a link", func(t *testing.T) {
		dir, seed := prepared(t)
		target := filepath.Join(dir, "target")
		require.NoError(t, os.Rename(seed, target))
		require.NoError(t, os.Symlink("target", seed))
		refused(t, dir, seedFile)
	})
	t.Run("directory is a link", func(t *testing.T) {
		dir, _ := prepared(t)
		link := filepath.Join(t.TempDir(), "link")
		require.NoError(t, os.Symlink(dir, link))
		refused(t, link, "not a link")
	})
	t.Run("damaged seed", func(t *testing.T) {
		dir, seed := prepared(t)
		require.NoError(t, os.WriteFile(seed, []byte("damaged"), 0o600))
		refused(t, dir, "install.seed is damaged")
	})
	t.Run("damaged names", func(t *testing.T) {
		for _, content := range []string{"{", `{"format":"other"}`} {
			dir, _ := prepared(t)
			require.NoError(t, os.WriteFile(filepath.Join(dir, profileFile), []byte(content), 0o600))
			refused(t, dir, "identity.json is damaged")
		}
	})
	t.Run("damaged keys", func(t *testing.T) {
		dir := newDirectory(t)
		install := create(t, dir)
		_, err := install.Certificate("host", "")
		require.NoError(t, err)
		require.NoError(t, install.Close())
		keys, err := filepath.Glob(filepath.Join(dir, "*"+pemSuffix))
		require.NoError(t, err)
		require.Len(t, keys, 2)
		for _, key := range keys {
			require.NoError(t, os.WriteFile(key, []byte("damaged"), 0o600))
		}
		again, err := Open(context.Background(), Options{Directory: dir})
		require.NoError(t, err)
		defer again.Close()
		_, err = again.HostKey()
		assert.ErrorContains(t, err, "is damaged")
		_, err = again.Certificate("host", "")
		assert.ErrorContains(t, err, "is damaged")
	})
}

func TestOpen_WithoutWritableDirectory(t *testing.T) {
	skipRoot(t)
	readOnly := func(t *testing.T, dir string) {
		t.Helper()
		require.NoError(t, os.Chmod(dir, 0o500))
		t.Cleanup(func() { os.Chmod(dir, 0o700) })
	}
	options := func(dir string) Options { return Options{Directory: dir, Create: true} }

	t.Run("nothing stored", func(t *testing.T) {
		clearEnv(t)
		parent := t.TempDir()
		readOnly(t, parent)
		for _, dir := range []string{filepath.Join(parent, "identity"), parent} {
			output := captureLog(t)
			one, err := Open(context.Background(), options(dir))
			require.NoError(t, err)
			assert.Contains(t, output.String(), "change with every start")
			two, err := Open(context.Background(), options(dir))
			require.NoError(t, err)
			assert.NotEqual(t, one.BaitSeed(), two.BaitSeed())
			assert.Equal(t, hostKey(t, one), hostKey(t, one), "stable while the process runs")

			strict := options(dir)
			strict.Strict = true
			_, err = Open(context.Background(), strict)
			assert.ErrorIs(t, err, fs.ErrPermission)

			t.Setenv(SeedEnv, syntheticSeed)
			one, err = Open(context.Background(), options(dir))
			require.NoError(t, err)
			two, err = Open(context.Background(), options(dir))
			require.NoError(t, err)
			assert.Equal(t, one.Profile(), two.Profile())
			t.Setenv(SeedEnv, "")
		}
	})

	t.Run("complete identity", func(t *testing.T) {
		dir := newDirectory(t)
		first := create(t, dir)
		key, company := hostKey(t, first), first.Profile().Company
		require.NoError(t, first.Close())
		readOnly(t, dir)
		again, err := Open(context.Background(), options(dir))
		require.NoError(t, err)
		defer again.Close()
		assert.Equal(t, company, again.Profile().Company)
		assert.Equal(t, key, hostKey(t, again))
		_, err = again.Certificate("new.placeholder.example", "")
		assert.NoError(t, err, "a key that cannot be stored lasts until the process ends")
	})
}

func TestReseed(t *testing.T) {
	dir := newDirectory(t)
	_, err := Reseed(context.Background(), Options{Directory: dir})
	require.ErrorIs(t, err, ErrNotInitialized)

	running := create(t, dir)
	company, key, baitSeed := running.Profile().Company, hostKey(t, running), running.BaitSeed()
	_, err = running.Certificate("host", "")
	require.NoError(t, err)

	_, err = Reseed(context.Background(), Options{Directory: dir})
	require.ErrorIs(t, err, ErrRunning)

	second := create(t, dir)
	assert.Equal(t, company, second.Profile().Company, "nothing changed, and several processes can share it")
	require.NoError(t, second.Close())
	require.NoError(t, running.Close())

	replaced, err := Reseed(context.Background(), Options{Directory: dir})
	require.NoError(t, err)
	assert.NotEqual(t, company, replaced.Profile().Company)
	assert.NotEqual(t, key, hostKey(t, replaced))
	assert.NotEqual(t, baitSeed, replaced.BaitSeed())
	keys, err := filepath.Glob(filepath.Join(dir, "*"+pemSuffix))
	require.NoError(t, err)
	assert.Len(t, keys, 1, "the old keys are gone")
	company = replaced.Profile().Company
	require.NoError(t, replaced.Close())
	assert.Equal(t, company, create(t, dir).Profile().Company)

	require.NoError(t, os.MkdirAll(filepath.Join(filepath.Dir(dir), "empty"), 0o700))
	_, err = Reseed(context.Background(), Options{Directory: filepath.Join(filepath.Dir(dir), "empty")})
	assert.ErrorIs(t, err, ErrNotInitialized)
}

// While another process creates the files, Open waits for a limited time.
func TestOpen_WaitsForTheLock(t *testing.T) {
	dir := newDirectory(t)
	require.NoError(t, create(t, dir).Close())
	file, err := os.OpenFile(filepath.Join(dir, lockFile), os.O_RDWR, 0)
	require.NoError(t, err)
	defer file.Close()
	require.NoError(t, flock(file, true))

	maxWait = 50 * time.Millisecond
	t.Cleanup(func() { maxWait = defaultMaxWait })
	_, err = Open(context.Background(), Options{Directory: dir, Create: true})
	assert.ErrorIs(t, err, errBusy)
}

func TestCertificate(t *testing.T) {
	install := create(t, newDirectory(t))
	certificate, err := install.Certificate("db.placeholder.example", "Placeholder Company")
	require.NoError(t, err)
	leaf := certificate.Leaf
	assert.Equal(t, "db.placeholder.example", leaf.Subject.CommonName)
	assert.Equal(t, []string{"Placeholder Company"}, leaf.Subject.Organization)
	assert.Equal(t, []string{"db.placeholder.example"}, leaf.DNSNames)
	assert.Equal(t, x509.KeyUsageDigitalSignature, leaf.KeyUsage)
	assert.WithinDuration(t, time.Now().Add(-install.Age()), leaf.NotBefore, time.Minute, "dated back")
	assert.True(t, leaf.NotAfter.After(time.Now()))

	address, err := install.Certificate("192.0.2.1", "")
	require.NoError(t, err)
	assert.Len(t, address.Leaf.IPAddresses, 1)
	assert.Empty(t, address.Leaf.Subject.Organization)
}

// The seed must not appear anywhere, also not when somebody prints the struct.
func TestSeedIsNeverPrinted(t *testing.T) {
	output := captureLog(t)
	dir := newDirectory(t)
	install := create(t, dir)
	require.NoError(t, install.Close())
	replaced, err := Reseed(context.Background(), Options{Directory: dir})
	require.NoError(t, err)
	defer replaced.Close()

	content, err := os.ReadFile(filepath.Join(dir, seedFile))
	require.NoError(t, err)
	seed := strings.TrimPrefix(strings.TrimSpace(string(content)), seedPrefix)
	raw, err := hex.DecodeString(seed)
	require.NoError(t, err)

	printed := output.String()
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		printed += fmt.Sprintf(format, replaced)
		printed += fmt.Sprintf(format, replaced.Summary())
	}
	assert.NotEmpty(t, output.String())
	for _, secret := range []string{seed, string(raw), base64.StdEncoding.EncodeToString(raw), fmt.Sprint(raw)} {
		assert.NotContains(t, printed, secret)
	}
	assert.NotContains(t, output.String(), replaced.Profile().Company, "names are printed only on request")

	names, err := os.ReadFile(filepath.Join(dir, profileFile))
	require.NoError(t, err)
	assert.NotContains(t, string(names), seed)
}
