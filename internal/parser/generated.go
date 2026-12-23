package parser

import (
	"fmt"
	"maps"
	"slices"

	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/harperaa/gideon/v3/internal/persona"
)

// ParseServices reads service files that exist only in memory, in the same way
// as ReadConfigurationsServicesForValidation reads a directory. files maps file
// names to their content. GIDEON_SERVICES_CONFIG has no effect here.
func ParseServices(files map[string][]byte, p *persona.Persona, engine *bait.Engine) ([]GideonServiceConfiguration, []ValidationIssue, error) {
	reader := configurationsParser{
		gelAllFilesNameByDirNameDependency: func(string) ([]string, error) {
			return slices.Sorted(maps.Keys(files)), nil
		},
		readFileBytesByFilePathDependency: func(name string) ([]byte, error) {
			return files[name], nil
		},
	}
	services, issues, err := reader.parseServiceFiles(false)
	if err != nil {
		return nil, nil, err
	}
	return applyDeception(services, issues, p, engine, false)
}

// ValidateDocument checks a parsed YAML document against one of the schemas in
// specs/, such as "infra-spec.schema.json".
func ValidateDocument(schemaFile string, document any) []ValidationIssue {
	fail := func(err error) []ValidationIssue {
		return []ValidationIssue{{Level: LevelError, Message: fmt.Sprintf("schema: %v", err)}}
	}
	schemaDocument, err := loadSchemaRaw(schemaFile)
	if err != nil {
		return fail(err)
	}
	url := "https://harperaa.github.io/gideon/specs/" + schemaFile
	compiler := newSchemaCompiler()
	if err := compiler.AddResource(url, schemaDocument); err != nil {
		return fail(err)
	}
	schema, err := compiler.Compile(url)
	if err != nil {
		return fail(err)
	}
	raw, err := marshalToRawJSON(document)
	if err != nil {
		return fail(err)
	}
	if err := schema.Validate(raw); err != nil {
		return flattenSchemaErrors(err)
	}
	return nil
}
