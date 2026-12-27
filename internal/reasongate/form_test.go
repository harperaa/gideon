package reasongate

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestForm(t *testing.T) {
	const multipartBody = "--b\r\nContent-Disposition: form-data; name=\"approval\"\r\n\r\nalpha beta\r\n--b--\r\n"
	for name, tc := range map[string]struct{ target, contentType, body, header string }{
		"form":      {"/script", "application/x-www-form-urlencoded", "script=x&approval=alpha+beta", ""},
		"no type":   {"/script", "", "approval=alpha%20beta", ""},
		"multipart": {"/script", "multipart/form-data; boundary=b", multipartBody, ""},
		"query":     {"/script?approval=alpha%20beta", "", "", ""},
		"header":    {"/script", "", "", "alpha beta"},
	} {
		t.Run(name, func(t *testing.T) {
			request := httptest.NewRequest("POST", tc.target, strings.NewReader(tc.body))
			request.Header.Set("Content-Type", tc.contentType)
			if tc.header != "" {
				request.Header.Set(HeaderName, tc.header)
			}
			form := ReadForm(request, tc.body)
			assert.Equal(t, []string{"alpha beta"}, form.Answers())

			clean, body := form.Redact(request, tc.body)
			for _, text := range append([]string{clean.RequestURI, body}, clean.Header.Values(HeaderName)...) {
				assert.NotContains(t, simplify(strings.ReplaceAll(text, "%20", " ")), "alpha beta")
			}
			assert.Equal(t, tc.target, request.RequestURI, "the original stays as it is")
		})
	}
}

func TestForm_Bounds(t *testing.T) {
	body := strings.Repeat("a=1&", 1000) + "approval=x"
	form := ReadForm(httptest.NewRequest("POST", "/", nil), body)
	assert.Len(t, form.fields, maxFields)
	assert.Empty(t, form.Answers())
	assert.True(t, form.Has("a"))
	assert.Equal(t, "1", form.Get("a"))
}
