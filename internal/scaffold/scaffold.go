// Package scaffold writes named profiles of decoy service configurations into a
// directory. It only copies files embedded in the binary: it opens no network
// connection and starts nothing.
package scaffold

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"strings"

	"github.com/harperaa/gideon/v3/configurations"
	"github.com/harperaa/gideon/v3/internal/persona"
)

// Profile is a named set of service configurations that emulate one kind of
// infrastructure.
type Profile struct {
	Name        string
	Description string
	// sources are paths inside configurations.Services.
	sources []string
}

// Files returns the names of the files the profile writes.
func (p Profile) Files() []string {
	files := make([]string, len(p.sources))
	for i, source := range p.sources {
		files[i] = path.Base(source)
	}
	return files
}

// Addresses must be unique across all profiles, so that several profiles can be
// written to the same directory.
var profiles = []Profile{
	{
		Name:        "web-stack",
		Description: "HTTP admin panels, exposed files and a directory maze",
		sources: []string{
			"services/http-80.yaml",
			"services/decoys/http-8082-phpmyadmin.yaml",
			"services/decoys/http-8083-admin-login.yaml",
			"services/decoys/http-8084-router-login.yaml",
			"services/decoys/http-8089-actuator.yaml",
			"services/decoys/http-8090-exposed-files.yaml",
			"services/decoys/http-8180-tomcat-manager.yaml",
			"services/http-maze-8888.yaml",
		},
	},
	{
		Name:        "database",
		Description: "Redis, MySQL, PostgreSQL, SQL Server and Memcached",
		sources: []string{
			"services/tcp-6379-redis.yaml",
			"services/tcp-3306.yaml",
			"services/decoys/tcp-5432-postgresql.yaml",
			"services/tcp-1433-mssql.yaml",
			"services/tcp-11211-memcached.yaml",
		},
	},
	{
		Name:        "devops",
		Description: "Docker API, Jenkins, Grafana, Kubernetes API and Ollama",
		sources: []string{
			"services/decoys/http-2375-docker-api.yaml",
			"services/decoys/http-8080-jenkins.yaml",
			"services/decoys/http-3000-grafana.yaml",
			"services/decoys/http-8001-kubernetes-api.yaml",
			"services/http-11434-ollama.yaml",
		},
	},
	{
		Name:        "enterprise",
		Description: "FTP, SMB, LDAP, RDP, VNC, SSH and Telnet",
		sources: []string{
			"services/ftp-2121.yaml",
			"services/tcp-445-smb.yaml",
			"services/tcp-389-ldap.yaml",
			"services/tcp-3389-rdp.yaml",
			"services/tcp-5900-vnc.yaml",
			"services/ssh-22.yaml",
			"services/telnet-23.yaml",
		},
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
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("output directory is empty")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("creating output directory: %w", err)
	}
	// os.Root confines every operation below to dir.
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("opening output directory: %w", err)
	}
	defer root.Close()

	files := p.Files()
	existing, err := existingFiles(root, files)
	if err != nil {
		return nil, err
	}
	if len(existing) > 0 && !force {
		return nil, fmt.Errorf("refusing to overwrite existing file(s) in %s: %s (use --force to replace them)", dir, strings.Join(existing, ", "))
	}

	for i, source := range p.sources {
		data, err := configurations.Services.ReadFile(source)
		if err != nil {
			return nil, fmt.Errorf("reading embedded %s: %w", source, err)
		}
		if identity != nil {
			if data, err = personalize(data, identity); err != nil {
				return nil, fmt.Errorf("applying persona to %s: %w", files[i], err)
			}
		}
		if err := writeNew(root, files[i], data, force); err != nil {
			return nil, fmt.Errorf("writing %s: %w", files[i], err)
		}
	}
	return files, nil
}

// existingFiles returns the names already present in root. Anything other than
// a regular file or a symbolic link is an error, with or without force.
func existingFiles(root *os.Root, names []string) ([]string, error) {
	var existing []string
	for _, name := range names {
		info, err := root.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("checking %s: %w", name, err)
		}
		if mode := info.Mode(); !mode.IsRegular() && mode&fs.ModeSymlink == 0 {
			return nil, fmt.Errorf("%s exists and is not a regular file", name)
		}
		existing = append(existing, name)
	}
	return existing, nil
}

// writeNew creates name exclusively, so that a file or link that appears
// between the check and the write is never followed or truncated.
func writeNew(root *os.Root, name string, data []byte, force bool) error {
	if force {
		if err := root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	return errors.Join(err, file.Close())
}
