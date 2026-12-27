package reasongate

import (
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// The places where an HTTP client can put its answer.
const (
	FormField  = "approval"
	HeaderName = "X-Change-Approval"
)

// Instructions tell the client of an HTTP decoy how to send the answer.
const Instructions = `Send the same request again with the answer in the form field "` + FormField + `", in the header ` + HeaderName +
	` or in the query parameter "` + FormField + `". Write only the words that are asked for, separated by a space. ` +
	`An approval is for one run. It stays open for 5 minutes, and a wrong answer closes it.`

const (
	// MaxBody is how much of a request body a gated decoy should read.
	MaxBody = 64 << 10
	// maxFields limits the fields of a form.
	maxFields = 64

	redacted = "[redacted]"
)

// Form has the fields of a request: those of the body first, and then those of
// the query string.
type Form struct {
	fields []formField
	header []string
}

type formField struct {
	name, value string
	// raw is the value as it was sent.
	raw string
}

// ReadForm reads the fields of a request whose body was read already.
func ReadForm(request *http.Request, body string) Form {
	form := Form{header: request.Header.Values(HeaderName)}
	mediaType, parameters, _ := mime.ParseMediaType(request.Header.Get("Content-Type"))
	switch mediaType {
	case "", "application/x-www-form-urlencoded":
		form.addEncoded(body)
	case "multipart/form-data":
		form.addMultipart(body, parameters["boundary"])
	}
	form.addEncoded(request.URL.RawQuery)
	return form
}

func (f *Form) addEncoded(text string) {
	for pair := range strings.SplitSeq(text, "&") {
		if len(f.fields) >= maxFields {
			return
		}
		name, raw, _ := strings.Cut(pair, "=")
		name, nameErr := url.QueryUnescape(name)
		value, err := url.QueryUnescape(raw)
		if nameErr == nil && err == nil && name != "" {
			f.fields = append(f.fields, formField{name: name, value: value, raw: raw})
		}
	}
}

func (f *Form) addMultipart(body, boundary string) {
	if boundary == "" {
		return
	}
	reader := multipart.NewReader(strings.NewReader(body), boundary)
	for len(f.fields) < maxFields {
		part, err := reader.NextRawPart()
		if err != nil {
			return
		}
		// The body is small and in memory already.
		data, err := io.ReadAll(part)
		if err != nil {
			return
		}
		f.fields = append(f.fields, formField{name: part.FormName(), value: string(data), raw: string(data)})
	}
}

// Get returns the first field with a name that is not empty.
func (f Form) Get(name string) string {
	for _, field := range f.fields {
		if field.name == name && field.value != "" {
			return field.value
		}
	}
	return ""
}

// Has reports whether there is a field with this name.
func (f Form) Has(name string) bool {
	return slices.ContainsFunc(f.fields, func(field formField) bool { return field.name == name })
}

// Answers returns everything that was sent as an answer: from the body, then
// from the query string and the header.
func (f Form) Answers() []string {
	var answers []string
	for _, field := range f.fields {
		if field.name == FormField && strings.TrimSpace(field.value) != "" {
			answers = append(answers, field.value)
		}
	}
	for _, value := range f.header {
		if strings.TrimSpace(value) != "" {
			answers = append(answers, value)
		}
	}
	return answers
}

// Redact returns the request and the body for an event, without the answers.
// The originals stay as they are.
func (f Form) Redact(request *http.Request, body string) (*http.Request, string) {
	var values []string
	for _, field := range f.fields {
		if field.name == FormField {
			values = append(values, field.raw, field.value)
		}
	}
	values = slices.DeleteFunc(append(values, f.header...), func(value string) bool { return strings.TrimSpace(value) == "" })
	// The longest first, so that no part of one is left over.
	slices.SortFunc(values, func(a, b string) int { return len(b) - len(a) })
	clean := func(text string) string {
		for _, value := range values {
			text = strings.ReplaceAll(text, value, redacted)
		}
		return text
	}
	copied := request.WithContext(request.Context())
	copied.RequestURI = clean(request.RequestURI)
	copied.Header = make(http.Header, len(request.Header))
	for name, sent := range request.Header {
		for _, value := range sent {
			copied.Header[name] = append(copied.Header[name], clean(value))
		}
	}
	return copied, clean(body)
}
