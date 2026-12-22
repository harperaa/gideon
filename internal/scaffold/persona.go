package scaffold

import (
	"bytes"
	"fmt"
	"net"
	"strings"

	"github.com/harperaa/gideon/v3/internal/persona"
	"gopkg.in/yaml.v3"
)

// service holds the fields of a service configuration that can name generic
// software or the host.
type service struct {
	Protocol        string    `yaml:"protocol"`
	Address         string    `yaml:"address"`
	Banner          string    `yaml:"banner"`
	ServerVersion   string    `yaml:"serverVersion"`
	ServerName      string    `yaml:"serverName"`
	Commands        []command `yaml:"commands"`
	FallbackCommand command   `yaml:"fallbackCommand"`
}

type command struct {
	Headers []string `yaml:"headers"`
}

// personalize replaces the generic host names and software versions of an
// embedded service configuration with the ones of p, wherever they appear in
// the file, and keeps its comments and layout. A product that the decoy is
// about, such as Jenkins or a router, keeps its own name and version.
func personalize(data []byte, p *persona.Persona) ([]byte, error) {
	var svc service
	if err := yaml.Unmarshal(data, &svc); err != nil {
		return nil, fmt.Errorf("parsing the embedded configuration: %w", err)
	}

	var pairs []string
	replace := func(old, value string) {
		if old != "" && value != "" {
			pairs = append(pairs, old, value)
		}
	}
	switch svc.Protocol {
	case "ssh":
		replace(svc.ServerVersion, p.Versions.SSH)
		replace(svc.ServerName, p.Hostname)
	case "telnet":
		replace(svc.ServerVersion, p.Versions.Telnet)
		replace(svc.ServerName, p.Hostname)
	case "ftp":
		replace(svc.ServerVersion, p.Versions.FTP)
	case "http":
		replace(svc.ServerName, p.FQDN)
		for _, server := range genericServers(data, svc, p) {
			replace(server, p.Versions.HTTP)
		}
	case "tcp":
		// Only MySQL: the other database decoys repeat their version inside
		// messages that carry a length.
		if _, port, err := net.SplitHostPort(svc.Address); err == nil && port == "3306" {
			replace(svc.Banner, p.Versions.MySQL)
		}
	}
	return []byte(strings.NewReplacer(pairs...).Replace(string(data))), nil
}

// genericServers returns the names of plain web servers that svc sends in its
// Server headers. Pages that only Apache has keep it unless p uses Apache too.
func genericServers(data []byte, svc service, p *persona.Persona) []string {
	onlyApache := bytes.Contains(data, []byte("server-status")) || bytes.Contains(data, []byte("MazeHoneypot"))
	if onlyApache && !strings.HasPrefix(p.Versions.HTTP, "Apache/") {
		return nil
	}
	var servers []string
	for _, cmd := range append(svc.Commands, svc.FallbackCommand) {
		for _, header := range cmd.Headers {
			name, value, _ := strings.Cut(header, ":")
			value = strings.TrimSpace(value)
			if strings.EqualFold(name, "Server") && (strings.HasPrefix(value, "Apache/") || strings.HasPrefix(value, "nginx/")) {
				servers = append(servers, value)
			}
		}
	}
	return servers
}
