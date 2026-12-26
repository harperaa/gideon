// Package FTP implements an FTP decoy: a control channel that follows RFC 959
// closely enough for scanners and bots, passive data connections, and a fake
// file tree that exists only in memory.
//
// The package only ever accepts connections. Active mode (PORT, EPRT) is
// refused and the requested address is recorded, because opening a connection
// to an address chosen by a client would let it reach other hosts through the
// decoy.
package FTP

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/harperaa/gideon/v3/internal/artifacts"
	"github.com/harperaa/gideon/v3/internal/canary"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/tracer"
	log "github.com/sirupsen/logrus"
)

const (
	// handlerGrace bounds how long StopAll waits for sessions once their
	// connections were force-closed at the deadline.
	handlerGrace = 100 * time.Millisecond
	// defaultSessionTime applies when deadlineTimeoutSeconds is not set.
	defaultSessionTime = 10 * time.Minute
	// acceptRetryDelay keeps a failing accept, such as one that runs out of file
	// descriptors, from spinning.
	acceptRetryDelay = 50 * time.Millisecond
	// replyTimeout bounds replies sent outside the normal session deadlines.
	replyTimeout = 2 * time.Second

	defaultServerVersion = "(vsFTPd 3.0.5)"
)

// uploadCapturer is the part of *artifacts.Capturer that sessions use.
type uploadCapturer interface {
	ReadLimit(size int64) (limit int64, release func())
	Capture(sample artifacts.Sample) bool
}

// FTPStrategy serves every FTP service.
type FTPStrategy struct {
	mu      sync.Mutex
	servers map[string]*server
	// run holds what the sessions started since the last StopAll share. Each
	// StopAll takes it and the next Init starts a new one.
	run *runState
	// capture is nil unless artifact capture is enabled.
	capture uploadCapturer
	// canaries is nil unless canaries are enabled.
	canaries *canary.Detector
}

type runState struct {
	ctx      context.Context
	cancel   context.CancelFunc
	sessions sync.WaitGroup
	events   *eventQueue
}

// server is one listening service.
type server struct {
	conf         parser.GideonServiceConfiguration
	limits       parser.FTP
	firstPassive int
	lastPassive  int
	passiveIP    netip.Addr
	users        *regexp.Regexp
	passwords    *regexp.Regexp
	sessionTime  time.Duration
	idleTimeout  time.Duration
	dataTimeout  time.Duration
	tracer       tracer.Tracer
	capture      uploadCapturer
	canaries     *canary.Detector
	run          *runState

	listener net.Listener
	stopped  chan struct{}
	// dataSlots holds one token per open data connection of the service.
	dataSlots chan struct{}

	mu     sync.Mutex
	active int
	perIP  map[netip.Addr]int
	// files is the tree for filesDay, see tree.
	files    *filesystem
	filesDay string
}

// SetArtifactCapture makes services started from now on capture uploads.
func (ftpStrategy *FTPStrategy) SetArtifactCapture(capture *artifacts.Capturer) {
	ftpStrategy.mu.Lock()
	defer ftpStrategy.mu.Unlock()
	ftpStrategy.capture = capture
}

// SetCanaries makes services started from now on look for canaries.
func (ftpStrategy *FTPStrategy) SetCanaries(canaries *canary.Detector) {
	ftpStrategy.mu.Lock()
	defer ftpStrategy.mu.Unlock()
	ftpStrategy.canaries = canaries
}

func newServer(conf parser.GideonServiceConfiguration, tr tracer.Tracer) (*server, error) {
	limits := conf.FTP.WithDefaults()
	srv := &server{
		conf:        conf,
		limits:      limits,
		tracer:      tr,
		sessionTime: defaultSessionTime,
		idleTimeout: time.Duration(limits.IdleTimeoutSeconds) * time.Second,
		dataTimeout: time.Duration(limits.DataTimeoutSeconds) * time.Second,
		stopped:     make(chan struct{}),
		dataSlots:   make(chan struct{}, limits.MaxDataConnections),
		perIP:       make(map[netip.Addr]int),
	}
	if conf.DeadlineTimeoutSeconds > 0 {
		srv.sessionTime = time.Duration(conf.DeadlineTimeoutSeconds) * time.Second
	}

	var err error
	if srv.firstPassive, srv.lastPassive, err = limits.PassivePortRange(); err != nil {
		return nil, err
	}
	if limits.PassiveAddress != "" {
		if srv.passiveIP, err = netip.ParseAddr(limits.PassiveAddress); err != nil || !srv.passiveIP.Is4() {
			return nil, fmt.Errorf("passiveAddress %q is not an IPv4 address", limits.PassiveAddress)
		}
	}
	if srv.users, err = regexp.Compile(limits.UserRegex); err != nil {
		return nil, fmt.Errorf("invalid userRegex: %w", err)
	}
	// Without a password regex only anonymous logins are accepted.
	if conf.PasswordRegex != "" {
		if srv.passwords, err = regexp.Compile(conf.PasswordRegex); err != nil {
			return nil, fmt.Errorf("invalid passwordRegex: %w", err)
		}
	}
	now := time.Now()
	if srv.files, err = newFilesystem(limits.Files, conf.Live, now); err != nil {
		return nil, err
	}
	srv.filesDay = conf.Live.Day(now)
	return srv, nil
}

// tree returns the files that a new session sees. It is built again when the
// nightly jobs of the decoy host have run, because names and dates of files may
// follow them. Sessions that are open keep the tree they started with.
func (srv *server) tree(now time.Time) *filesystem {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if day := srv.conf.Live.Day(now); day != srv.filesDay {
		srv.filesDay = day
		files, err := newFilesystem(srv.limits.Files, srv.conf.Live, now)
		if err != nil {
			log.Errorf("error updating the FTP files, keeping the old ones: %s", err.Error())
		} else {
			srv.files = files
		}
	}
	return srv.files
}

// withPrompt returns the configuration with a line of text at the end of every
// readme file that has content. Its size follows from the content.
func withPrompt(conf *parser.FTP, prompt string) *parser.FTP {
	if conf == nil || prompt == "" {
		return conf
	}
	changed := *conf
	changed.Files = slices.Clone(conf.Files)
	for i := range changed.Files {
		file := &changed.Files[i]
		if file.Content != "" && strings.HasPrefix(strings.ToLower(path.Base(file.Path)), "readme") {
			file.Content = strings.TrimRight(file.Content, "\n") + "\n\n" + prompt + "\n"
		}
	}
	return &changed
}

func (ftpStrategy *FTPStrategy) Init(servConf parser.GideonServiceConfiguration, tr tracer.Tracer) error {
	ftpStrategy.mu.Lock()
	defer ftpStrategy.mu.Unlock()
	servConf.FTP = withPrompt(servConf.FTP, ftpStrategy.canaries.Prompt(canary.PromptFTP, servConf.Address))
	srv, err := newServer(servConf, tr)
	if err != nil {
		return err
	}

	if old, ok := ftpStrategy.servers[servConf.Address]; ok {
		delete(ftpStrategy.servers, servConf.Address)
		if err := old.stop(); err != nil {
			log.Errorf("error closing the previous FTP listener on %s: %s", servConf.Address, err.Error())
		}
	}

	if srv.listener, err = net.Listen("tcp", servConf.Address); err != nil {
		return err
	}
	if ftpStrategy.run == nil {
		run := &runState{events: newEventQueue(eventQueueSize)}
		run.ctx, run.cancel = context.WithCancel(context.Background())
		ftpStrategy.run = run
	}
	srv.run = ftpStrategy.run
	srv.capture = ftpStrategy.capture
	srv.canaries = ftpStrategy.canaries
	if srv.capture == nil {
		srv.capture = (*artifacts.Capturer)(nil)
	}
	if ftpStrategy.servers == nil {
		ftpStrategy.servers = make(map[string]*server)
	}
	ftpStrategy.servers[servConf.Address] = srv
	go srv.accept()
	return nil
}

// Stop closes the listener of a service. Its open sessions keep running until
// they end or StopAll closes them.
func (ftpStrategy *FTPStrategy) Stop(servConf parser.GideonServiceConfiguration) error {
	ftpStrategy.mu.Lock()
	defer ftpStrategy.mu.Unlock()
	srv, ok := ftpStrategy.servers[servConf.Address]
	if !ok {
		return nil
	}
	delete(ftpStrategy.servers, servConf.Address)
	return srv.stop()
}

// StopAll closes every listener, lets sessions end on their own until ctx is
// done, then closes the ones left. Reaching the deadline is not an error.
func (ftpStrategy *FTPStrategy) StopAll(ctx context.Context) error {
	ftpStrategy.mu.Lock()
	servers, run := ftpStrategy.servers, ftpStrategy.run
	ftpStrategy.servers, ftpStrategy.run = nil, nil
	ftpStrategy.mu.Unlock()

	var errs []error
	for _, srv := range servers {
		if err := srv.stop(); err != nil {
			errs = append(errs, err)
		}
	}
	if run != nil {
		// The accept loops are done, so no session can be added while we wait.
		ended := make(chan struct{})
		go func() {
			run.sessions.Wait()
			close(ended)
		}()
		// Canceling the run closes every connection of its sessions.
		stopCancel := context.AfterFunc(ctx, run.cancel)
		if !waitUntil(ctx, ended) {
			log.Warnf("FTP sessions still running %s after the shutdown deadline, not waiting for them", handlerGrace)
		}
		stopCancel()
		run.cancel()
		run.events.close(ctx)
	}
	if len(errs) > 0 {
		return fmt.Errorf("ftp stop errors: %w", errors.Join(errs...))
	}
	return nil
}

// stop closes the listener and waits for the accept loop.
func (srv *server) stop() error {
	if err := srv.listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		return err
	}
	<-srv.stopped
	return nil
}

func (srv *server) accept() {
	defer close(srv.stopped)
	for {
		conn, err := srv.listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			log.Errorf("error accepting FTP connection: %s", err.Error())
			time.Sleep(acceptRetryDelay)
			continue
		}
		peer := addrOf(conn.RemoteAddr())
		if refusal := srv.admit(peer); refusal != "" {
			// The reply fits in the empty send buffer, so this does not wait.
			_ = conn.SetWriteDeadline(time.Now().Add(replyTimeout))
			_, _ = conn.Write([]byte("421 " + refusal + "\r\n"))
			_ = conn.Close()
			log.Debugf("FTP connection from %s refused: %s", peer, refusal)
			continue
		}
		srv.run.sessions.Add(1)
		go func() {
			defer srv.run.sessions.Done()
			defer srv.leave(peer)
			defer func() {
				if r := recover(); r != nil {
					log.Errorf("panic in FTP handler: %v", r)
				}
			}()
			newSession(srv, conn).serve()
		}()
	}
}

// admit counts a new session, or returns why it is refused.
func (srv *server) admit(peer netip.Addr) (refusal string) {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.active >= srv.limits.MaxSessions {
		return "There are too many connected users, please try later."
	}
	if srv.perIP[peer] >= srv.limits.MaxSessionsPerIP {
		return "There are too many connections from your internet address."
	}
	srv.active++
	srv.perIP[peer]++
	return ""
}

func (srv *server) leave(peer netip.Addr) {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	srv.active--
	if srv.perIP[peer]--; srv.perIP[peer] <= 0 {
		delete(srv.perIP, peer)
	}
}

// login reports whether the credentials are accepted.
func (srv *server) login(user, password string) bool {
	if isAnonymous(user) {
		return srv.limits.Anonymous
	}
	return srv.passwords != nil && srv.users.MatchString(user) && srv.passwords.MatchString(password)
}

func isAnonymous(user string) bool {
	return strings.EqualFold(user, "anonymous") || strings.EqualFold(user, "ftp")
}

// banner is the text of the greeting.
func (srv *server) banner() string {
	if banner := strings.TrimSpace(srv.conf.Banner); banner != "" {
		return banner
	}
	if srv.conf.ServerVersion != "" {
		return srv.conf.ServerVersion
	}
	return defaultServerVersion
}

// addrOf returns the IP of a TCP address, with IPv4 always in its short form.
func addrOf(address net.Addr) netip.Addr {
	if tcp, ok := address.(*net.TCPAddr); ok {
		return tcp.AddrPort().Addr().Unmap()
	}
	return netip.Addr{}
}
