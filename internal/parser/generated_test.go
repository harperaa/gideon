package parser

import (
	"testing"

	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseServices(t *testing.T) {
	t.Setenv("GIDEON_SERVICES_CONFIG", "[]")
	engine, err := bait.New(bait.Options{Seed: "test", Templates: map[string]string{"note": "for {{.Persona.Company}}"}})
	require.NoError(t, err)

	services, issues, err := ParseServices(map[string][]byte{
		"b.yaml":      []byte("apiVersion: v1\nprotocol: http\naddress: \":80\"\ncommands:\n  - {regex: ^/note$, bait: note}\n"),
		"a.yaml":      []byte("apiVersion: v1\nprotocol: tcp\naddress: \":81\"\n"),
		"broken.yaml": []byte("commands: ["),
		"regex.yaml":  []byte("protocol: http\ncommands:\n  - regex: \"[\"\n"),
		"bait.yaml":   []byte("protocol: http\ncommands:\n  - {regex: x, bait: nope}\n"),
	}, nil, engine)
	require.NoError(t, err)
	require.Len(t, services, 2)
	assert.Equal(t, "a.yaml", services[0].Filename)
	assert.Regexp(t, `^for [A-Z][a-z]+ [A-Z][a-z]+$`, services[1].Commands[0].BaitFile.Content)

	var failed []string
	for _, issue := range issues {
		failed = append(failed, issue.Filename)
	}
	assert.ElementsMatch(t, []string{"bait.yaml", "broken.yaml", "regex.yaml"}, failed)
}

func TestValidateDocument(t *testing.T) {
	valid := map[string]any{"apiVersion": "v1", "modules": []any{map[string]any{"module": "redis"}}}
	assert.Empty(t, ValidateDocument("infra-spec.schema.json", valid))

	for name, document := range map[string]any{
		"missing field": map[string]any{"apiVersion": "v1"},
		"not JSON":      map[any]any{1: "x"},
		"nil":           nil,
	} {
		t.Run(name, func(t *testing.T) {
			issues := ValidateDocument("infra-spec.schema.json", document)
			require.NotEmpty(t, issues)
			assert.Equal(t, LevelError, issues[0].Level)
		})
	}
	assert.NotEmpty(t, ValidateDocument("missing.schema.json", valid))
}
