package infra

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
)

const (
	maxServices = 200
	maxPort     = 65535

	// Every FTP service gets its own range of passive ports. The first one has
	// the range of the embedded configuration.
	firstPassivePort  = 50000
	passivePortsCount = 20
)

// operatorPorts are the default ports of the metrics and operator endpoints,
// which a decoy must never take.
var operatorPorts = map[int]string{
	2112: "Prometheus metrics",
	2113: "the live event stream",
	2114: "the analyst chat",
	2115: "the detonation API",
	2116: "the sample upload API",
	2117: "the canary API",
}

var entryNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)

// instance is one service that is going to be generated.
type instance struct {
	name    string
	module  Module
	port    int
	passive int // first passive port, or 0
	banner  string
	bait    []BaitFile
}

// entryName returns the name that placements and the port plan refer to.
func (m ModuleSpec) entryName() string { return cmp.Or(m.Name, m.Module) }

// plan expands the entries of the spec into services and assigns their ports.
// bait maps entry names to their files. All port problems are reported at once.
func plan(spec *Spec, bait map[string][]BaitFile) ([]instance, error) {
	var (
		instances []instance
		problems  []error
		names     = map[string]bool{}
		entries   = map[string]bool{}
		owners    = map[int]string{}
		next      = spec.Ports.BasePort
		passive   = firstPassivePort
	)
	for port, purpose := range operatorPorts {
		owners[port] = purpose + " (reserved)"
	}
	for _, port := range spec.Ports.Reserved {
		if _, exists := owners[port]; !exists {
			owners[port] = "ports.reserved"
		}
	}
	claim := func(port int, owner string) {
		switch previous, taken := owners[port]; {
		case port < 1 || port > maxPort:
			problems = append(problems, fmt.Errorf("%s: port %d is not between 1 and %d", owner, port, maxPort))
		case taken:
			problems = append(problems, fmt.Errorf("%s: port %d is already used by %s", owner, port, previous))
		default:
			owners[port] = owner
		}
	}

	for _, entry := range spec.Modules {
		module, err := FindModule(entry.Module)
		if err != nil {
			return nil, err
		}
		name := entry.entryName()
		if !entryNamePattern.MatchString(name) {
			return nil, fmt.Errorf("invalid name %q: use lowercase letters, digits and hyphens", name)
		}
		if entries[name] {
			return nil, fmt.Errorf("two modules are called %q: set a different name", name)
		}
		entries[name] = true
		if entry.Banner != "" && !module.SupportsBanner() {
			return nil, fmt.Errorf("%s: the module %s has no banner that can be replaced", name, module.Name)
		}
		if len(bait[name]) > 0 && !module.SupportsBait() {
			return nil, fmt.Errorf("%s: only modules with the protocol http or ftp can hold bait files and canaries, %s is %s", name, module.Name, module.Protocol)
		}
		planned := spec.Ports.Services[name]
		if planned != 0 && entry.Port != 0 {
			return nil, fmt.Errorf("%s: the port is set in both modules and ports.services", name)
		}

		count := max(entry.Count, 1)
		if len(instances)+count > maxServices {
			return nil, fmt.Errorf("the environment has more than %d services", maxServices)
		}
		for i := range count {
			service := instance{name: name, module: module, banner: entry.Banner, bait: bait[name]}
			if count > 1 {
				service.name += "-" + strconv.Itoa(i+1)
			}
			if names[service.name] {
				return nil, fmt.Errorf("two services are called %q: set a different name", service.name)
			}
			names[service.name] = true

			switch explicit := cmp.Or(entry.Port, planned); {
			case explicit != 0:
				service.port = explicit + i
			case spec.Ports.BasePort != 0:
				service.port = next
				next++
			default:
				service.port = module.Port + i
			}
			claim(service.port, service.name)
			if module.Protocol == "ftp" {
				service.passive = passive
				for port := passive; port < passive+passivePortsCount; port++ {
					claim(port, service.name+" (passive FTP ports)")
				}
				passive += passivePortsCount
			}
			instances = append(instances, service)
		}
	}

	for _, name := range slices.Sorted(maps.Keys(spec.Ports.Services)) {
		if !entries[name] {
			problems = append(problems, fmt.Errorf("ports.services: no module is called %q", name))
		}
	}
	for _, name := range slices.Sorted(maps.Keys(bait)) {
		if !entries[name] {
			problems = append(problems, fmt.Errorf("a bait file or canary is placed in %q, but no module is called that", name))
		}
	}
	return instances, errors.Join(problems...)
}

// checkFiles refuses paths that a client could not request, and two files at
// the same path.
func checkFiles(entry string, files []BaitFile) error {
	seen := map[string]bool{}
	for _, file := range files {
		if !filePathPattern.MatchString(file.Path) || path.Clean(file.Path) != file.Path {
			return fmt.Errorf("%s: %q is not an absolute path without \".\" and \"..\"", entry, file.Path)
		}
		if seen[file.Path] {
			return fmt.Errorf("%s: two files have the path %s", entry, file.Path)
		}
		seen[file.Path] = true
	}
	return nil
}

var filePathPattern = regexp.MustCompile(`^(/[A-Za-z0-9._-]+)+$`)
