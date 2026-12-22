// Package operatorauth checks the bearer token of the operator-only listeners.
package operatorauth

import (
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
	"strings"
)

// Authorized reports whether r carries token. The comparison takes the same
// time for every wrong token, whatever its length. The token is accepted only
// in the Authorization header, never in the URL, where it could end up in logs
// and browser history. An empty token authorizes nobody.
func Authorized(r *http.Request, token string) bool {
	scheme, sent, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
		return false
	}
	got, want := sha256.Sum256([]byte(strings.TrimSpace(sent))), sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(got[:], want[:]) == 1
}

// Deny answers a request that is not authorized.
func Deny(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="gideon"`)
	http.Error(w, "unauthorized", http.StatusUnauthorized)
}
