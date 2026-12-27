package infra

import (
	"fmt"
	"path"
	"slices"
	"strings"
)

// Module is a kind of service that an environment can contain. Its template is
// one of the service configurations embedded in the binary.
type Module struct {
	Name        string
	Protocol    string
	Port        int
	Description string
	// source is a path inside configurations.Services.
	source string
}

// File returns the name of the embedded service configuration.
func (m Module) File() string { return path.Base(m.source) }

// SupportsBait reports whether services of the module can hold bait files.
func (m Module) SupportsBait() bool { return m.Protocol == "http" || m.Protocol == "ftp" }

// SupportsBanner reports whether the module has a software version that can be
// replaced. The binary TCP decoys have none: their client speaks first, or the
// version is inside a message that carries a length.
func (m Module) SupportsBanner() bool {
	return m.Protocol != "mcp" && (m.Protocol != "tcp" || m.Name == "mysql")
}

// No module uses a language model, so that an environment works offline.
var modules = []Module{
	{"wordpress", "http", 80, "WordPress site with login and REST API", "services/http-80.yaml"},
	{"web-admin", "http", 8083, "Web administration login", "services/decoys/http-8083-admin-login.yaml"},
	{"phpmyadmin", "http", 8082, "phpMyAdmin login", "services/decoys/http-8082-phpmyadmin.yaml"},
	{"router-admin", "http", 8084, "Wireless router administration", "services/decoys/http-8084-router-login.yaml"},
	{"tomcat-manager", "http", 8180, "Apache Tomcat manager", "services/decoys/http-8180-tomcat-manager.yaml"},
	{"actuator", "http", 8089, "Java service with exposed actuator endpoints", "services/decoys/http-8089-actuator.yaml"},
	{"exposed-files", "http", 8090, "Web server with exposed configuration files", "services/decoys/http-8090-exposed-files.yaml"},
	{"web-maze", "http", 8888, "Endless directory listing", "services/http-maze-8888.yaml"},
	{"jenkins", "http", 8080, "Jenkins login", "services/decoys/http-8080-jenkins.yaml"},
	{"jenkins-dev", "http", 8080, "Jenkins-style developer server with a reasoning gate", "services/decoys/http-8080-jenkins-dev.yaml"},
	{"grafana", "http", 3000, "Grafana login", "services/decoys/http-3000-grafana.yaml"},
	{"docker-api", "http", 2375, "Docker Engine API", "services/decoys/http-2375-docker-api.yaml"},
	{"kubernetes-api", "http", 8001, "Kubernetes API", "services/decoys/http-8001-kubernetes-api.yaml"},
	{"ollama", "http", 11434, "Ollama model server API", "services/http-11434-ollama.yaml"},
	{"mcp", "mcp", 8000, "MCP server with bait tools", "services/mcp-8000.yaml"},
	{"ssh-jumphost", "ssh", 22, "SSH server with a static shell", "services/ssh-22.yaml"},
	{"telnet-iot", "telnet", 23, "Telnet login with a static shell", "services/telnet-23.yaml"},
	{"ftp-fileserver", "ftp", 2121, "FTP server with a fake file tree", "services/ftp-2121.yaml"},
	{"smb", "tcp", 445, "Windows file server", "services/tcp-445-smb.yaml"},
	{"ldap", "tcp", 389, "Active Directory LDAP", "services/tcp-389-ldap.yaml"},
	{"rdp", "tcp", 3389, "Windows Remote Desktop", "services/tcp-3389-rdp.yaml"},
	{"vnc", "tcp", 5900, "VNC server with password capture", "services/tcp-5900-vnc.yaml"},
	{"mysql", "tcp", 3306, "MySQL", "services/tcp-3306.yaml"},
	{"postgres", "tcp", 5432, "PostgreSQL", "services/decoys/tcp-5432-postgresql.yaml"},
	{"redis", "tcp", 6379, "Redis", "services/tcp-6379-redis.yaml"},
	{"mssql", "tcp", 1433, "Microsoft SQL Server", "services/tcp-1433-mssql.yaml"},
	{"memcached", "tcp", 11211, "Memcached", "services/tcp-11211-memcached.yaml"},
	{"mqtt", "tcp", 1883, "MQTT broker", "services/tcp-1883-mqtt.yaml"},
}

// Modules returns the available modules.
func Modules() []Module { return slices.Clone(modules) }

// FindModule returns the module with exactly the given name.
func FindModule(name string) (Module, error) {
	names := make([]string, len(modules))
	for i, module := range modules {
		if module.Name == name {
			return module, nil
		}
		names[i] = module.Name
	}
	return Module{}, fmt.Errorf("unknown module %q, available: %s", name, strings.Join(names, ", "))
}
