package infra

import (
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/harperaa/gideon/v3/internal/bait"
)

// Types of canaries.
const (
	canaryCredential = "credential"
	canaryAPIKey     = "api_key"
	canaryURL        = "url"
)

var canaryIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// Canary is a canary that a generated environment refers to. It has to be
// created separately: without it, the files show a placeholder.
type Canary struct {
	ID string
	// Type is what the reference needs. The bait templates only tell a
	// credential from a token, so for them it can be "api_key or url".
	Type string
}

// id returns the ID that the placement refers to.
func (c CanaryPlacement) id() (string, error) {
	if c.ID != "" && c.Label != "" {
		return "", fmt.Errorf("canary %q: set either id or label", c.ID)
	}
	id := c.ID
	if id == "" {
		id = labelID(c.Label)
	}
	if !canaryIDPattern.MatchString(id) {
		return "", fmt.Errorf("canary %q does not give a valid ID: use letters, digits and hyphens", c.ID+c.Label)
	}
	return id, nil
}

// labelID derives the ID from a label: lowercase letters and digits, with one
// hyphen in place of everything else.
func labelID(label string) string {
	id := strings.Join(strings.FieldsFunc(strings.ToLower(label), func(c rune) bool {
		return (c < 'a' || c > 'z') && (c < '0' || c > '9')
	}), "-")
	return strings.TrimRight(id[:min(len(id), 63)], "-")
}

// canaryFile is a generated bait template that mentions canaries.
type canaryFile struct {
	service, path, template string
	text                    strings.Builder
	ids                     map[string]bool
}

// canaryFiles returns one template for each file that canaries are placed in.
// The templates contain only references of the form {{canary "id"}}.
func canaryFiles(placements []CanaryPlacement) ([]*canaryFile, error) {
	var files []*canaryFile
	types := map[string]string{}
	for _, placement := range placements {
		id, err := placement.id()
		if err != nil {
			return nil, err
		}
		if known, exists := types[id]; exists && known != placement.Type {
			return nil, fmt.Errorf("canary %q has the types %s and %s", id, known, placement.Type)
		}
		types[id] = placement.Type

		i := slices.IndexFunc(files, func(f *canaryFile) bool {
			return f.service == placement.Service && f.path == placement.Path
		})
		if i < 0 {
			file := &canaryFile{
				service: placement.Service, path: placement.Path,
				template: fmt.Sprintf("canaries-%d", len(files)+1),
				ids:      map[string]bool{},
			}
			file.text.WriteString("# {{.Persona.Company}} - internal use only\n")
			i, files = len(files), append(files, file)
		}
		file := files[i]
		if file.ids[id] {
			return nil, fmt.Errorf("canary %q is placed twice in %s of %s", id, placement.Path, placement.Service)
		}
		file.ids[id] = true
		if err := file.add(id, placement.Type); err != nil {
			return nil, err
		}
	}
	return files, nil
}

func (f *canaryFile) add(id, canaryType string) error {
	type line struct{ key, value string }
	var lines []line
	switch canaryType {
	case canaryCredential:
		lines = []line{{"user", `{{canary "` + id + `" "user"}}`}, {"password", `{{canary "` + id + `" "password"}}`}}
	case canaryAPIKey:
		lines = []line{{"key", `{{canary "` + id + `"}}`}}
	case canaryURL:
		// The value is a path. The host is on its own line, so that the file
		// stays plausible while the canary has only a placeholder.
		lines = []line{{"host", "https://www.{{.Persona.Domain}}"}, {"path", `{{canary "` + id + `"}}`}}
	default:
		return fmt.Errorf("canary %q: unknown type %q", id, canaryType)
	}

	f.text.WriteString("\n")
	name := path.Base(f.path)
	isEnv := strings.HasPrefix(name, ".env") || strings.HasSuffix(name, ".env")
	if !isEnv {
		f.text.WriteString(id + "\n")
	}
	for _, l := range lines {
		if isEnv {
			f.text.WriteString(strings.ToUpper(strings.ReplaceAll(id, "-", "_")+"_"+l.key) + "=" + l.value + "\n")
		} else {
			f.text.WriteString("  " + l.key + ": " + l.value + "\n")
		}
	}
	return nil
}

// canaryRecorder notes which canaries the rendered templates ask for. It
// provides no values.
type canaryRecorder map[string]string

func (r canaryRecorder) ResolveCanary(id string, field bait.CanaryField) (string, bool, error) {
	if field != bait.CanaryToken {
		r[id] = canaryCredential
	} else if _, known := r[id]; !known {
		r[id] = canaryAPIKey + " or " + canaryURL
	}
	return "", false, nil
}

// list returns the canaries by ID. The types in the spec are exact.
func (r canaryRecorder) list(placements []CanaryPlacement) []Canary {
	for _, placement := range placements {
		if id, err := placement.id(); err == nil {
			r[id] = placement.Type
		}
	}
	var canaries []Canary
	for _, id := range slices.Sorted(maps.Keys(r)) {
		canaries = append(canaries, Canary{ID: id, Type: r[id]})
	}
	return canaries
}
