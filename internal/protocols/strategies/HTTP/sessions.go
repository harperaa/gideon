package HTTP

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"slices"
	"strings"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/plugins"
)

const (
	javaSessionCookie    = "JSESSIONID"
	phpSessionCookie     = "PHPSESSID"
	genericSessionCookie = "sid"

	// sessionIDSize is the number of random bytes in a session ID.
	sessionIDSize = 8
	// sessionNonceSize is the number of random bytes that make every cookie
	// value different, also those of one session.
	sessionNonceSize = 4
)

// javaServers are words that Server and X-Powered-By headers of Java servers
// contain, in lowercase.
var javaServers = []string{
	"tomcat", "coyote", "jetty", "jboss", "wildfly", "undertow", "glassfish", "payara", "weblogic", "websphere", "servlet", "jsp",
}

// sessionSecret is the root of the cookie keys. It lives as long as the
// process, so sessions survive a service that is stopped and started again.
var sessionSecret = randomBytes(sha256.Size)

type (
	connectionIDKey  struct{}
	clientSessionKey struct{}
)

// clientSession is the session that a request belongs to.
type clientSession struct {
	id string
	// cookie is set when the client has to get one with the response.
	cookie *sessionCookie
}

type sessionCookie struct{ name, value string }

// sessionOf returns the session of a request, which is empty unless the request
// passed through sessionTracker.track.
func sessionOf(request *http.Request) clientSession {
	session, _ := request.Context().Value(clientSessionKey{}).(clientSession)
	return session
}

// sessionTracker tells which requests come from the same client. It stores
// nothing: the cookie value is the encrypted session ID, so only values that
// this service issued are accepted.
type sessionTracker struct {
	// cookieName is empty when the service sends no session cookie.
	cookieName     string
	uppercase      bool
	block          cipher.Block
	trustedProxies []*net.IPNet
}

func newSessionTracker(servConf parser.GideonServiceConfiguration) *sessionTracker {
	name := sessionCookieName(servConf)
	// Every service has its own key: one that accepted the cookie of another
	// would show that they are the same program.
	mac := hmac.New(sha256.New, sessionSecret)
	mac.Write([]byte(servConf.Address + "\x00" + name))
	// It only fails for keys of another size.
	block, _ := aes.NewCipher(mac.Sum(nil))
	return &sessionTracker{
		cookieName:     name,
		uppercase:      name == javaSessionCookie, // as Tomcat writes them
		block:          block,
		trustedProxies: servConf.TrustedProxiesNets,
	}
}

// sessionCookieName returns the configured cookie name, or one that fits the
// software that the service pretends to be. It is empty for no cookie.
func sessionCookieName(servConf parser.GideonServiceConfiguration) string {
	switch servConf.SessionCookie {
	case "":
	case parser.SessionCookieNone:
		return ""
	default:
		return servConf.SessionCookie
	}

	software := []string{servConf.ServerVersion}
	for _, command := range append(slices.Clone(servConf.Commands), servConf.FallbackCommand) {
		if command.Plugin == plugins.MazePluginName {
			// Directory listings come from the web server, which has no sessions.
			return ""
		}
		if command.Plugin == plugins.DevServerPluginName {
			return javaSessionCookie
		}
		software = append(software, headerValue(command.Headers, "Server"), headerValue(command.Headers, "X-Powered-By"))
	}
	advertised := strings.ToLower(strings.Join(software, "\n"))
	switch {
	case slices.ContainsFunc(javaServers, func(word string) bool { return strings.Contains(advertised, word) }):
		return javaSessionCookie
	case strings.Contains(advertised, "php"):
		return phpSessionCookie
	}
	return genericSessionCookie
}

// withConnectionID gives a new connection the session ID of the requests on it
// that have no session cookie. It ends with the connection.
func withConnectionID(ctx context.Context, _ net.Conn) context.Context {
	return context.WithValue(ctx, connectionIDKey{}, newSessionID())
}

func newSessionID() string {
	return hex.EncodeToString(randomBytes(sessionIDSize))
}

// randomBytes never fails: rand.Read ends the process instead.
func randomBytes(size int) []byte {
	data := make([]byte, size)
	rand.Read(data)
	return data
}

// track finds the session of each request before next handles it.
func (t *sessionTracker) track(next http.HandlerFunc) http.HandlerFunc {
	return func(responseWriter http.ResponseWriter, request *http.Request) {
		next(responseWriter, request.WithContext(context.WithValue(request.Context(), clientSessionKey{}, t.session(request))))
	}
}

func (t *sessionTracker) session(request *http.Request) clientSession {
	if t.cookieName == "" {
		return clientSession{id: t.connectionID(request)}
	}
	for _, cookie := range request.CookiesNamed(t.cookieName) {
		if id, ok := t.open(cookie.Value); ok {
			return clientSession{id: id}
		}
	}
	// The cookie carries the ID of the connection, so this request belongs to
	// the same session as those that send the cookie back.
	id := t.connectionID(request)
	return clientSession{id: id, cookie: &sessionCookie{name: t.cookieName, value: t.seal(id)}}
}

// connectionID returns the ID of the connection. The connection of a trusted
// proxy carries requests of many clients, so there each request gets its own.
func (t *sessionTracker) connectionID(request *http.Request) string {
	host, _, err := net.SplitHostPort(request.RemoteAddr)
	if err != nil {
		host = request.RemoteAddr
	}
	if ip := net.ParseIP(host); ip == nil || !ipInNets(ip, t.trustedProxies) {
		if id, ok := request.Context().Value(connectionIDKey{}).(string); ok {
			return id
		}
	}
	return newSessionID()
}

// seal returns a new cookie value for a session. The plain text is one AES
// block: the ID, a nonce, and zeros that open checks.
func (t *sessionTracker) seal(id string) string {
	block := make([]byte, aes.BlockSize)
	// IDs only come from newSessionID and open, so they are valid.
	_, _ = hex.Decode(block, []byte(id))
	copy(block[sessionIDSize:], randomBytes(sessionNonceSize))
	t.block.Encrypt(block, block)
	return t.format(block)
}

// open returns the session ID in a cookie value, if this service issued it.
func (t *sessionTracker) open(value string) (string, bool) {
	if len(value) != hex.EncodedLen(aes.BlockSize) {
		return "", false
	}
	block, err := hex.DecodeString(value)
	if err != nil || t.format(block) != value {
		return "", false
	}
	t.block.Decrypt(block, block)
	for _, b := range block[sessionIDSize+sessionNonceSize:] {
		if b != 0 {
			return "", false
		}
	}
	return hex.EncodeToString(block[:sessionIDSize]), true
}

func (t *sessionTracker) format(block []byte) string {
	value := hex.EncodeToString(block)
	if t.uppercase {
		return strings.ToUpper(value)
	}
	return value
}

// setSessionCookie sends the cookie of a new session, unless the response sets
// a cookie with this name itself.
func setSessionCookie(responseWriter http.ResponseWriter, request *http.Request, headers []string) {
	cookie := sessionOf(request).cookie
	if cookie == nil || setsCookie(headers, cookie.name) {
		return
	}
	http.SetCookie(responseWriter, &http.Cookie{
		Name:     cookie.name,
		Value:    cookie.value,
		Path:     "/",
		HttpOnly: true,
		// Browsers drop secure cookies that arrive over plain HTTP.
		Secure: request.TLS != nil,
	})
}

// setsCookie reports whether configured headers set a cookie with this name.
func setsCookie(headers []string, name string) bool {
	return slices.ContainsFunc(headers, func(header string) bool {
		key, value, _ := strings.Cut(header, ":")
		cookie, _, _ := strings.Cut(value, "=")
		return strings.EqualFold(strings.TrimSpace(key), "Set-Cookie") && strings.TrimSpace(cookie) == name
	})
}
