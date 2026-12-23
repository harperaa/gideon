// Package scaffold writes named profiles of decoy service configurations into a
// directory. A profile is a predefined spec of package infra. Everything comes
// from the binary: it opens no network connection and starts nothing.
package scaffold

import (
	"fmt"
	"strings"

	"github.com/harperaa/gideon/v3/internal/infra"
	"github.com/harperaa/gideon/v3/internal/persona"
)

// Profile is a named set of service configurations that emulate one kind of
// infrastructure.
type Profile struct {
	Name        string
	Description string
	// modules are names of modules of package infra.
	modules []string
}

// Spec returns the profile as a spec for `gideon infra build`.
func (p Profile) Spec() *infra.Spec {
	spec := &infra.Spec{APIVersion: infra.APIVersion}
	for _, module := range p.modules {
		spec.Modules = append(spec.Modules, infra.ModuleSpec{Module: module})
	}
	return spec
}

// Files returns the names of the files the profile writes.
func (p Profile) Files() []string {
	files := make([]string, 0, len(p.modules))
	for _, name := range p.modules {
		// The profiles below only name modules that exist.
		if module, err := infra.FindModule(name); err == nil {
			files = append(files, module.File())
		}
	}
	return files
}

// Addresses must be unique across all profiles, so that several profiles can be
// written to the same directory.
var profiles = []Profile{
	{
		Name:        "web-stack",
		Description: "HTTP admin panels, exposed files and a directory maze",
		modules: []string{
			"wordpress", "phpmyadmin", "web-admin", "router-admin",
			"actuator", "exposed-files", "tomcat-manager", "web-maze",
		},
	},
	{
		Name:        "database",
		Description: "Redis, MySQL, PostgreSQL, SQL Server and Memcached",
		modules:     []string{"redis", "mysql", "postgres", "mssql", "memcached"},
	},
	{
		Name:        "devops",
		Description: "Docker API, Jenkins, Grafana, Kubernetes API and Ollama",
		modules:     []string{"docker-api", "jenkins", "grafana", "kubernetes-api", "ollama"},
	},
	{
		Name:        "enterprise",
		Description: "FTP, SMB, LDAP, RDP, VNC, SSH and Telnet",
		modules:     []string{"ftp-fileserver", "smb", "ldap", "rdp", "vnc", "ssh-jumphost", "telnet-iot"},
	},
}

// Profiles returns the available profiles.
func Profiles() []Profile {
	return append([]Profile(nil), profiles...)
}

// Find returns the profile with exactly the given name.
func Find(name string) (Profile, error) {
	names := make([]string, len(profiles))
	for i, profile := range profiles {
		if profile.Name == name {
			return profile, nil
		}
		names[i] = profile.Name
	}
	return Profile{}, fmt.Errorf("unknown profile %q, available: %s", name, strings.Join(names, ", "))
}

// Write creates the profile's files in dir, creating dir when needed, and
// returns their names. Without force it changes nothing when any of the files
// exists. With force it replaces regular files and symbolic links themselves,
// never the target of a link. No file is ever written outside dir.
func (p Profile) Write(dir string, force bool) ([]string, error) {
	return p.WriteFor(nil, dir, force)
}

// WriteFor is Write with the host names and software versions of identity in
// the files. A nil identity leaves them as they are.
func (p Profile) WriteFor(identity *persona.Persona, dir string, force bool) ([]string, error) {
	env, err := infra.Render(p.Spec(), identity)
	if err != nil {
		return nil, err
	}
	// The files keep the names of the embedded configurations and are not in
	// subdirectories, unlike those of `gideon infra build`.
	files := make([]infra.File, len(env.Services))
	names := make([]string, len(env.Services))
	for i, svc := range env.Services {
		names[i] = svc.Module.File()
		files[i] = infra.File{Name: names[i], Data: svc.Data}
	}
	if err := infra.Write(dir, files, force); err != nil {
		return nil, err
	}
	return names, nil
}
