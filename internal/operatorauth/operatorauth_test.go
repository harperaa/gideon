package operatorauth

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAuthorized(t *testing.T) {
	const token = "synthetic-token"
	for header, want := range map[string]bool{
		"Bearer synthetic-token":  true,
		"bearer synthetic-token":  true,
		"Bearer synthetic-tokens": false,
		"Bearer ":                 false,
		"Bearer":                  false,
		"Basic synthetic-token":   false,
		"synthetic-token":         false,
		"":                        false,
	} {
		r := httptest.NewRequest(http.MethodGet, "/?token="+token, nil)
		r.Header.Set("Authorization", header)
		assert.Equal(t, want, Authorized(r, token), "header %q", header)
		assert.False(t, Authorized(r, ""), "an empty token authorizes nobody")
	}
}

func TestDeny(t *testing.T) {
	w := httptest.NewRecorder()
	Deny(w)
	assert.Equal(t, http.StatusUnauthorized, w.Code)
	assert.Contains(t, w.Header().Get("WWW-Authenticate"), "Bearer")
}
