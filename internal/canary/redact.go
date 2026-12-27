package canary

import (
	"encoding/json"
	"slices"

	"github.com/harperaa/gideon/v3/internal/tracer"
)

// Redact replaces the canaries in a text with references such as
// "[canary:app-database]". It also works after Close.
func (r *Registry) Redact(text string) string { return r.searchIndex().redact(text) }

// RedactEvent returns the event without the values of canaries. What the event
// shares with others, such as the headers of a request, stays as it is.
func (r *Registry) RedactEvent(event tracer.Event) tracer.Event {
	for _, field := range []*string{
		&event.Command, &event.CommandRaw, &event.CommandOutput, &event.Environ, &event.User, &event.Password,
		&event.Client, &event.Headers, &event.Cookies, &event.UserAgent, &event.HostHTTPRequest, &event.Body,
		&event.HTTPMethod, &event.RequestURI, &event.TLSServerName, &event.SessionID,
	} {
		*field = r.Redact(*field)
	}
	if event.HeadersMap != nil {
		headers := make(map[string][]string, len(event.HeadersMap))
		for name, values := range event.HeadersMap {
			headers[name] = r.redactAll(values)
		}
		event.HeadersMap = headers
	}
	if event.Metadata != nil {
		metadata := make(map[string]string, len(event.Metadata))
		for name, value := range event.Metadata {
			metadata[name] = r.Redact(value)
		}
		event.Metadata = metadata
	}
	event.ArtifactURLs = r.redactAll(event.ArtifactURLs)
	event.Analysis = redactJSON(r, event.Analysis)
	event.Static = redactJSON(r, event.Static)
	event.MCP = redactJSON(r, event.MCP)
	return event
}

func (r *Registry) redactAll(texts []string) []string {
	texts = slices.Clone(texts)
	for i, text := range texts {
		texts[i] = r.Redact(text)
	}
	return texts
}

// redactJSON redacts every text in a value that can be stored as JSON. Without
// a canary in it, the value itself is returned. When that cannot be told, the
// result is nil.
func redactJSON[T any](r *Registry, value *T) *T {
	if value == nil {
		return nil
	}
	data, err := json.Marshal(value)
	if err != nil {
		return nil
	}
	clean := r.Redact(string(data))
	if clean == string(data) {
		return value
	}
	redacted := new(T)
	if json.Unmarshal([]byte(clean), redacted) != nil {
		return nil
	}
	return redacted
}
