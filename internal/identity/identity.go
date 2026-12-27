// Package identity makes every installation look different.
//
// It keeps two things on the machine and nowhere else: the install seed, from
// which everything that needs no imagination is derived, and the profile, the
// names of the organization that the decoys belong to. A language model of the
// operator invents the names once. Without one they are derived from the seed.
//
// The canary key and the tokens of the operator are independent of the seed.
package identity

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/harperaa/gideon/v3/internal/safefile"
	log "github.com/sirupsen/logrus"
	"golang.org/x/crypto/ssh"
)

// DefaultDirectory holds the files of the installation.
const DefaultDirectory = "./state/identity"

// Names of the files. scripts/check-generated-identity.sh, .gitignore and
// .dockerignore know them too.
const (
	seedFile       = "install.seed"
	profileFile    = "identity.json"
	lockFile       = "install.lock"
	hostKeyPrefix  = "host-key-"
	tlsPrefix      = "tls-"
	pemSuffix      = ".identity.pem"
	fileMode       = 0o600
	maxFileBytes   = 64 << 10
	minAgeDays     = 40
	ageRangeDays   = 700
	lockRetry      = 100 * time.Millisecond
	defaultMaxWait = 90 * time.Second
)

var (
	errBusy = errors.New("another process uses it")
	// ErrRunning is returned by Reseed while gideon runs.
	ErrRunning = errors.New("gideon is running with this identity: stop it first")
	// ErrNotInitialized is returned by Reseed when there is nothing to replace.
	ErrNotInitialized = errors.New("this installation has no seed yet: run `gideon init`")
	// ErrNoModel is returned by Regenerate without a language model.
	ErrNoModel = errors.New("no language model is configured: enable core.analyst, or set GIDEON_ANALYST_ENABLED=true for this command")

	// maxWait bounds how long Open waits for another process that creates the
	// files. Tests change it.
	maxWait = defaultMaxWait
)

// Options says where the files are and how missing ones are made.
type Options struct {
	// Directory defaults to DefaultDirectory.
	Directory string
	// Create makes what is missing. Without it, Open only reads.
	Create bool
	// Strict makes it an error when the files cannot be stored.
	Strict bool
	// Persona is the selected persona. A built-in one gives the industry.
	Persona string
	// OwnNames means that the persona of the operator has all names itself, so
	// nobody needs to invent any.
	OwnNames bool
	// Model invents the names. Nil derives them from the seed.
	Model Model
}

func (o Options) directory() string {
	if strings.TrimSpace(o.Directory) == "" {
		return DefaultDirectory
	}
	return o.Directory
}

// Install is the identity of this installation. All methods accept nil, which
// is an installation without one, and are safe for concurrent use.
type Install struct {
	derive  derive
	profile *persona.Profile
	// source is empty while the names are not stored.
	source    Origin
	generator int
	// reason says why the language model gave no names.
	reason  string
	fromEnv bool
	// temporary means that nothing can be stored.
	temporary bool

	root *os.Root
	lock *os.File

	mu sync.Mutex
	// hostKeys has the loaded SSH host keys by role, see HostKeyOf.
	hostKeys     map[string]ssh.Signer
	certificates map[string]*tls.Certificate
}

// String keeps the content out of logs.
func (*Install) String() string { return "install identity" }

// GoString does the same for %#v.
func (*Install) GoString() string { return "install identity" }

// Open returns the identity of this installation. Without Create it returns nil
// when there is none, and changes nothing.
//
// With Create it never returns nil without an error. It makes the missing files, and holds a lock until Close, so that
// nobody can replace the identity of a running honeypot. When the directory
// cannot be written, Open still succeeds unless Strict is set: the values then
// come from the environment, or last until the process ends.
//
// It refuses files and directories that others can access, and links.
func Open(ctx context.Context, options Options) (*Install, error) {
	seed, err := seedFromEnv()
	if err != nil {
		return nil, err
	}
	dir := options.directory()
	fail := func(err error) (*Install, error) {
		return nil, fmt.Errorf("install identity in %s: %w", dir, err)
	}
	i := &Install{fromEnv: seed != nil, certificates: make(map[string]*tls.Certificate)}

	if options.Create {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			if options.Strict || !notWritable(err) {
				return fail(err)
			}
			if err := i.useTemporary(options, seed, err); err != nil {
				return fail(err)
			}
			return i, nil
		}
	}
	if i.root, err = openPrivate(dir); err != nil {
		// With Create, the directory existed a moment ago. A honeypot must not
		// start without an identity because somebody removed it.
		if options.Create || !errors.Is(err, fs.ErrNotExist) {
			return fail(err)
		}
		if seed == nil {
			return nil, nil
		}
		if err := i.adopt(options, seed); err != nil {
			return fail(err)
		}
		return i, nil
	}
	found, err := i.open(ctx, options, seed)
	if err != nil {
		return fail(errors.Join(err, i.Close()))
	}
	if !found {
		return nil, i.Close()
	}
	return i, nil
}

// openPrivate refuses a directory that others can access.
func openPrivate(dir string) (*os.Root, error) {
	if err := safefile.CheckPrivateDir(dir); err != nil {
		return nil, err
	}
	return os.OpenRoot(dir)
}

// open reads the files and creates what is missing. It reports whether there is
// an identity.
func (i *Install) open(ctx context.Context, options Options, seed []byte) (bool, error) {
	if !options.Create {
		if seed == nil {
			stored, err := i.readSeed()
			if errors.Is(err, fs.ErrNotExist) {
				return false, nil
			}
			if err != nil {
				return false, err
			}
			seed = stored
		}
		return true, i.adopt(options, seed)
	}

	exclusive, err := i.acquire(ctx)
	if err != nil {
		if options.Strict || !notWritable(err) {
			return false, err
		}
		if seed == nil {
			stored, readErr := i.readSeed()
			if readErr != nil && !errors.Is(readErr, fs.ErrNotExist) {
				return false, readErr
			}
			if stored != nil {
				// A complete identity on a read-only file system is fine.
				i.temporary = true
				return true, i.adopt(options, stored)
			}
		}
		return true, i.useTemporary(options, seed, err)
	}
	if seed == nil {
		seed, err = i.readSeed()
		switch {
		case err == nil:
		case !errors.Is(err, fs.ErrNotExist):
			return false, err
		case !exclusive:
			return false, fmt.Errorf("there is no seed, and %w", errBusy)
		default:
			seed = newSeed()
			if err := safefile.WriteAtomic(i.root, seedFile, formatSeed(seed), fileMode); err != nil {
				if options.Strict || !notWritable(err) {
					return false, err
				}
				return true, i.useTemporary(options, seed, err)
			}
			log.Info("Created a new install seed")
		}
	}
	return true, i.complete(ctx, options, seed, exclusive)
}

// complete reads the profile and the host key, or creates them while nobody
// else uses the directory. It leaves a shared lock.
func (i *Install) complete(ctx context.Context, options Options, seed []byte, exclusive bool) error {
	if err := i.adopt(options, seed); err != nil {
		return err
	}
	if !exclusive {
		return nil
	}
	if i.source == "" {
		if err := i.createProfile(ctx, options); err != nil {
			if options.Strict || !notWritable(err) {
				return err
			}
			i.temporary = true
		}
	}
	if _, err := i.HostKey(); err != nil {
		return err
	}
	if err := flock(i.lock, false); err != nil {
		return fmt.Errorf("keeping the lock: %w", err)
	}
	return nil
}

// acquire takes the lock. It is exclusive unless another process has it, and
// then shared.
func (i *Install) acquire(ctx context.Context) (exclusive bool, err error) {
	if i.lock, err = i.root.OpenFile(lockFile, os.O_RDWR|os.O_CREATE, fileMode); err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(ctx, maxWait)
	defer cancel()
	for {
		if err := flock(i.lock, true); !errors.Is(err, errBusy) {
			return err == nil, err
		}
		if err := flock(i.lock, false); !errors.Is(err, errBusy) {
			return false, err
		}
		select {
		case <-ctx.Done():
			return false, errBusy
		case <-time.After(lockRetry):
		}
	}
}

// useTemporary continues without storing anything. A seed from the environment
// still gives the same names with every start.
func (i *Install) useTemporary(options Options, seed []byte, cause error) error {
	i.temporary = true
	if seed == nil {
		log.Warnf("The install seed cannot be stored (%s): company, hosts and keys change with every start. "+
			"Make %s writable for gideon, or set %s", reason(cause), options.directory(), SeedEnv)
		seed = newSeed()
	} else {
		log.Warnf("The install identity cannot be stored (%s): names are derived from %s, and keys change with every start",
			reason(cause), SeedEnv)
	}
	return i.adopt(options, seed)
}

// adopt uses seed and the stored profile that belongs to it. Without one, the
// profile is derived and source stays empty.
func (i *Install) adopt(options Options, seed []byte) error {
	i.derive = newDerive(seed)
	if i.root != nil {
		stored, err := i.readProfile()
		if err != nil {
			return err
		}
		if stored != nil {
			i.source, i.generator, i.reason = stored.Source, stored.Generator, stored.Reason
			i.use(&stored.Profile)
			return nil
		}
	}
	template, err := persona.TemplateFor(options.Persona)
	if err != nil {
		return err
	}
	i.generator = persona.Generator
	i.use(persona.Invent(i.random("profile").IntN, template))
	return nil
}

// use sets the profile and the values that always come from the seed.
func (i *Install) use(profile *persona.Profile) {
	network := i.random("network")
	profile.Network = fmt.Sprintf("10.%d.%d.0/24", 1+network.IntN(254), network.IntN(256))
	profile.VersionSet = i.random("versions").IntN(1 << 20)
	profile.Install = i.text("content")
	i.profile = profile
}

func (i *Install) random(label string) *rand.Rand {
	return rand.New(rand.NewChaCha8([32]byte(i.derive(label))))
}

func (i *Install) text(label string) string {
	return hex.EncodeToString(i.derive(label))
}

// id recognizes the seed without revealing it.
func (i *Install) id() string { return i.text("id")[:16] }

// Close releases the lock and the directory.
func (i *Install) Close() error {
	if i == nil {
		return nil
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	var errs []error
	if i.lock != nil {
		errs = append(errs, i.lock.Close())
		i.lock = nil
	}
	if i.root != nil {
		errs = append(errs, i.root.Close())
		i.root = nil
		i.temporary = true
	}
	return errors.Join(errs...)
}

// Profile returns the names of the installation. It is read-only.
func (i *Install) Profile() *persona.Profile {
	if i == nil {
		return nil
	}
	return i.profile
}

// Stored reports whether the names are in the directory, and not only derived.
func (i *Install) Stored() bool {
	return i != nil && i.source != ""
}

// BaitSeed is the default seed of the bait templates.
func (i *Install) BaitSeed() string {
	if i == nil {
		return ""
	}
	return i.text("bait")
}

// MazeSalt makes the pages of the web maze different for each installation.
func (i *Install) MazeSalt() string {
	if i == nil {
		return ""
	}
	return i.text("maze")
}

// ToolSeed makes the tool chains of the MCP decoys different for each
// installation.
func (i *Install) ToolSeed() string {
	if i == nil {
		return ""
	}
	return i.text("tools")
}

// Age is how long the systems pretend to exist when the installation is
// created. It backdates certificates.
func (i *Install) Age() time.Duration {
	if i == nil {
		return 0
	}
	seconds := binary.BigEndian.Uint64(i.derive("age")) % (ageRangeDays * 24 * 3600)
	return minAgeDays*24*time.Hour + time.Duration(seconds)*time.Second
}

// Summary describes the identity to the operator. It has no secret.
type Summary struct {
	Profile *persona.Profile
	// Origin is who made the names.
	Origin Origin
	// NamesFrom and SeedFrom say where the names and the seed come from.
	NamesFrom, SeedFrom string
	// FallbackReason says why the language model gave no names. It is empty when
	// it was not asked, or gave them.
	FallbackReason string
	Age            time.Duration
}

// Origin says who made the names. Names that are not stored are derived.
func (i *Install) Origin() Origin {
	if i == nil || i.source == "" {
		return OriginFallback
	}
	return i.source
}

// Summary returns what an operator may see.
func (i *Install) Summary() Summary {
	s := Summary{Profile: i.profile, Origin: i.Origin(), SeedFrom: "seed file", FallbackReason: i.reason, Age: i.Age()}
	// scripts/check-generated-identity.sh knows how these texts begin.
	switch s.Origin {
	case OriginModel:
		s.NamesFrom = "language model"
	case OriginOverrides:
		s.NamesFrom = "your persona"
	default:
		s.NamesFrom = fmt.Sprintf("derived from the install seed, rules v%d", i.generator)
	}
	s.NamesFrom += fmt.Sprintf(" (%s)", s.Origin)
	if i.fromEnv {
		s.SeedFrom = SeedEnv
	}
	return s
}

// Reseed replaces the seed, the names and the keys. It refuses while another
// process uses them.
func Reseed(ctx context.Context, options Options) (*Install, error) {
	dir := options.directory()
	fail := func(err error) (*Install, error) {
		return nil, fmt.Errorf("install identity in %s: %w", dir, err)
	}
	if strings.TrimSpace(os.Getenv(SeedEnv)) != "" {
		return nil, fmt.Errorf("the seed comes from %s: change it there", SeedEnv)
	}
	if !locksSupported {
		return nil, errors.New("reseeding is not supported on this system")
	}
	options.Create, options.Strict = true, true

	i := &Install{certificates: make(map[string]*tls.Certificate)}
	var err error
	if i.root, err = openPrivate(dir); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ErrNotInitialized
		}
		return fail(err)
	}
	if err := i.reseed(ctx, options); err != nil {
		return fail(errors.Join(err, i.Close()))
	}
	return i, nil
}

// lockAlone takes the lock, and fails at once when another process has it.
func (i *Install) lockAlone() error {
	var err error
	if i.lock, err = i.root.OpenFile(lockFile, os.O_RDWR|os.O_CREATE, fileMode); err != nil {
		return err
	}
	if err := flock(i.lock, true); err != nil {
		if errors.Is(err, errBusy) {
			return ErrRunning
		}
		return err
	}
	return nil
}

// Regenerate replaces the names with new ones from the language model. The seed
// and the keys stay. It refuses while another process uses the identity, and
// changes nothing unless the model gives valid names.
func Regenerate(ctx context.Context, options Options) (*Install, error) {
	if options.Model == nil {
		return nil, ErrNoModel
	}
	if !locksSupported {
		return nil, errors.New("replacing the names is not supported on this system")
	}
	seed, err := seedFromEnv()
	if err != nil {
		return nil, err
	}
	dir := options.directory()
	fail := func(err error) (*Install, error) {
		return nil, fmt.Errorf("install identity in %s: %w", dir, err)
	}
	i := &Install{fromEnv: seed != nil, certificates: make(map[string]*tls.Certificate)}
	if i.root, err = openPrivate(dir); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ErrNotInitialized
		}
		return fail(err)
	}
	if err := i.regenerate(ctx, options, seed); err != nil {
		return fail(errors.Join(err, i.Close()))
	}
	return i, nil
}

func (i *Install) regenerate(ctx context.Context, options Options, seed []byte) error {
	if seed == nil {
		stored, err := i.readSeed()
		if errors.Is(err, fs.ErrNotExist) {
			return ErrNotInitialized
		}
		if err != nil {
			return err
		}
		seed = stored
	}
	if err := i.lockAlone(); err != nil {
		return err
	}
	if err := i.adopt(options, seed); err != nil {
		return err
	}
	template, err := persona.TemplateFor(options.Persona)
	if err != nil {
		return err
	}
	profile, err := askModel(ctx, options.Model, template)
	if err != nil {
		return fmt.Errorf("the language model gave no usable names, so nothing was changed: %w", err)
	}
	return i.storeProfile(profile, OriginModel, "")
}

func (i *Install) reseed(ctx context.Context, options Options) error {
	if _, err := i.root.Lstat(seedFile); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return ErrNotInitialized
		}
		return err
	}
	if err := i.lockAlone(); err != nil {
		return err
	}
	// The old names and keys go first: an interruption then leaves an
	// installation that creates new ones, and never a mix.
	entries, err := fs.ReadDir(i.root.FS(), ".")
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if name := entry.Name(); name == profileFile || strings.HasSuffix(name, pemSuffix) {
			if err := i.root.Remove(name); err != nil {
				return err
			}
		}
	}
	seed := newSeed()
	if err := safefile.WriteAtomic(i.root, seedFile, formatSeed(seed), fileMode); err != nil {
		return err
	}
	return i.complete(ctx, options, seed, true)
}

func (i *Install) readSeed() ([]byte, error) {
	data, err := i.readPrivate(seedFile)
	if err != nil {
		return nil, err
	}
	seed, err := parseSeed(string(data))
	if err != nil {
		return nil, fmt.Errorf("%s is damaged: %w", seedFile, err)
	}
	return seed, nil
}

// readPrivate reads a regular file that only its owner can access.
func (i *Install) readPrivate(name string) ([]byte, error) {
	info, err := i.root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: %w", name, safefile.ErrNotRegular)
	}
	if mode := info.Mode().Perm(); mode&0o077 != 0 {
		return nil, fmt.Errorf("%s has mode %04o: remove group and other access (0600)", name, mode)
	}
	data, err := safefile.ReadRegular(i.root, name, maxFileBytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return data, nil
}

// notWritable reports whether err means that this process may not write there.
func notWritable(err error) bool {
	return errors.Is(err, fs.ErrPermission) || errors.Is(err, syscall.EROFS)
}

// reason returns the cause without the path.
func reason(err error) string {
	var pathError *fs.PathError
	if errors.As(err, &pathError) {
		return pathError.Err.Error()
	}
	return err.Error()
}
