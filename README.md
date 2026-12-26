[English](README.md) · [简体中文](docs/readme/README.zh-CN.md) · [Русский](docs/readme/README.ru.md) · [Italiano](docs/readme/README.it.md) · [Español](docs/readme/README.es.md) · [Português](docs/readme/README.pt-BR.md) · [Français](docs/readme/README.fr.md) · [Deutsch](docs/readme/README.de.md) · [日本語](docs/readme/README.ja.md) · [한국어](docs/readme/README.ko.md)

![Gideon — open-source deception framework](docs/public/readme/cover.svg)

# Gideon

**Open-source deception framework.**

Deploy realistic decoys. Observe attacker behavior. Turn interactions into security evidence.

Gideon is built on [Beelzebub](https://github.com/beelzebub-labs/beelzebub), an excellent open-source deception runtime by the Beelzebub Labs team. Huge thanks to them.

[Quick start](#get-started)

[![CI](https://github.com/harperaa/gideon/actions/workflows/main.yml/badge.svg)](https://github.com/harperaa/gideon/actions/workflows/main.yml)
[![License: GPL v3](https://img.shields.io/badge/License-GPL_v3-6930c3.svg)](LICENSE)
[![Go Reference](https://pkg.go.dev/badge/github.com/harperaa/gideon/v3.svg)](https://pkg.go.dev/github.com/harperaa/gideon/v3)
Gideon gives security teams a configurable way to study activity directed at decoy services. Define the environment an attacker encounters, choose how it responds, and capture the interaction for investigation. Run the framework independently or connect it to Gideon Platform.

## Why Gideon

- **Deploy decoys that fit your environment.** Define services, routes, and response rules in YAML. Use static handlers for predictable behavior or LLM-powered responses for adaptive interactions. Extend the runtime with trusted Go plugins when you need custom behavior.
- **Observe what happens after contact.** Capture evidence from decoy interactions, including commands, HTTP request details, and session context, depending on the protocol. Give analysts a record of activity directed at the service to support investigation.
- **Bring evidence into your workflow.** Inspect logs locally, publish structured events to RabbitMQ, or enable Gideon Platform reporting. Enable Prometheus metrics with `core.prometheus.enabled: true` to monitor runtime activity; by default, the metrics listener is disabled and binds no port.
- **Watch events live.** Turn on the opt-in [live event stream](docs/content/docs/operations/live-events.mdx) to push every event to your own dashboard over Server-Sent Events. It requires a bearer token and listens on loopback by default.

## See it in action

Start Gideon, then probe its SSH and HTTP decoys. Static handlers answer without a language model. LLM-powered decoys can sustain an interaction beyond a fixed set of command handlers.

<!-- ![Demo of Gideon starting and answering an SSH and HTTP probe](docs/public/readme/demo.gif) -->

## How it works

[![Interactions reach decoy services, receive responses from the Gideon runtime, and produce security events. YAML configuration feeds the runtime through validation; Go plugins are compiled into the runtime to extend services and responses. Events go to logs with optional RabbitMQ or Platform reporting, while Prometheus exposes metrics separately.](docs/public/readme/how-it-works.svg)](docs/public/readme/how-it-works.svg)

Define services and rules in YAML, validate the configuration, and start the runtime. Trusted Go plugins are compiled into the runtime to extend services and responses. Each service handles incoming interactions and emits evidence through the configured event output. LLM responses require a configured provider; static handlers can run without one.

The framework supports **SSH, HTTP, TCP, TELNET, FTP, and MCP**. MCP decoys expose bait tools that make suspicious invocations observable during controlled agent testing. They can provide evidence of prompt-injection attempts; they do not guarantee detection of every attempt.

Deployment options include a local Go binary, Docker Compose, and Kubernetes with Helm. See the architecture guide for runtime behavior and extension boundaries.

## Explore the decoys

Start with one of the **20 example configurations** in [configurations/services](configurations/services). Open a YAML file to inspect its rules and adapt it to your environment.

| Category | Example decoys |
| --- | --- |
| Remote access | [SSH](configurations/services/ssh-22.yaml) · [SSH (LLM)](configurations/services/ssh-2222.yaml) · [TELNET](configurations/services/telnet-23.yaml) · [RDP](configurations/services/tcp-3389-rdp.yaml) · [VNC](configurations/services/tcp-5900-vnc.yaml) |
| Web | [WordPress (LLM fallback)](configurations/services/http-80.yaml) · [HTTP 401](configurations/services/http-8080.yaml) · [HTTP methods](configurations/services/http-methods-8081.yaml) · [Apache directory maze](configurations/services/http-maze-8888.yaml) |
| Databases & caches | [MySQL](configurations/services/tcp-3306.yaml) · [PostgreSQL (LLM)](configurations/services/tcp-5432-postgresql-llm.yaml) · [SQL Server](configurations/services/tcp-1433-mssql.yaml) · [Redis](configurations/services/tcp-6379-redis.yaml) · [Memcached](configurations/services/tcp-11211-memcached.yaml) |
| Network services | [FTP](configurations/services/ftp-2121.yaml) · [SMB](configurations/services/tcp-445-smb.yaml) · [LDAP](configurations/services/tcp-389-ldap.yaml) |
| IoT | [MQTT](configurations/services/tcp-1883-mqtt.yaml) |
| AI agents | [MCP bait tools](configurations/services/mcp-8000.yaml) |

Examples range from banners and selected responses to interactive exchanges. **LLM** examples require a configured provider; WordPress uses it for its catch-all route. Check your deployment's port mappings when enabling additional examples.

### Decoy content pack and profiles

The [content pack](configurations/services/decoys) adds static decoys for paths that scanners probe: phpMyAdmin, Jenkins, Grafana, Tomcat manager, router and admin logins, Docker and Kubernetes APIs, actuator endpoints, and exposed files such as `.env` and `.git/config`. All secrets in it are synthetic. These decoys start only when you select them:

```bash
gideon scaffold --list
gideon scaffold --profile web-stack --out ./my-decoys
gideon run --conf-services ./my-decoys
```

The profiles are `web-stack`, `database`, `devops`, and `enterprise`. See [Decoy Profiles](docs/content/docs/recipes/decoy-profiles.mdx) for ports, paths, and where captured credentials appear.

## Gideon Dashboard

[Gideon Dashboard](https://github.com/harperaa/gideon-dashboard) is a web UI for Gideon's events, sessions, artifacts, and analyst. Search events, follow a session from start to finish, inspect captured artifacts, and ask the analyst about the activity. It is a separate project that you run yourself, locally or on a private network.

**Never expose the dashboard to attackers or to the internet.** It is an operator tool that can change Gideon's configuration. Read its [security deployment guide](https://github.com/harperaa/gideon-dashboard/blob/main/docs/SECURITY-DEPLOYMENT.md) before you set it up.

The screenshots show synthetic data.

![Gideon Dashboard overview with event totals, an attack timeline by protocol, and top source addresses](https://raw.githubusercontent.com/harperaa/gideon-dashboard/REPLACE_SHA/docs/images/REPLACE_FILE_1.png)

![Session view listing the commands an attacker ran on a decoy, in order](https://raw.githubusercontent.com/harperaa/gideon-dashboard/REPLACE_SHA/docs/images/REPLACE_FILE_2.png)

![Artifacts page with the hash, size, type, and source of each captured file](https://raw.githubusercontent.com/harperaa/gideon-dashboard/REPLACE_SHA/docs/images/REPLACE_FILE_3.png)

![Analyst answering an operator's question about a recorded session](https://raw.githubusercontent.com/harperaa/gideon-dashboard/REPLACE_SHA/docs/images/REPLACE_FILE_4.png)

## Get started

You need **Git, a shell, and Docker Engine with Compose v2**. Use an **isolated lab host** with authorization for all configured listeners: the installer starts a bundle of example services, including privileged ports. On Linux it can enable **host networking**; Docker does not provide network isolation in that mode.

Use synthetic credentials and review the production safety guide before exposing services to the internet.

```bash
git clone https://github.com/harperaa/gideon.git
cd gideon
./install.sh --docker
```

Platform reporting is optional. Leave the Platform token blank when prompted to run independently. The runtime validates its configuration before starting listeners.

Test the default HTTP decoy and inspect its logs:

```bash
curl -i http://localhost:8080/
docker compose logs -f gideon
```

Expect **`401 Unauthorized`** from the bundled HTTP example on port 8080. This is the decoy's configured response, confirming that the listener is reachable. If the installer skipped an occupied port, resolve the conflict before testing. Press `Ctrl+C` to stop following logs.

Stop the lab when finished:

```bash
docker compose down
```

For a single-service setup or another deployment method, follow the installation guide.

## Resources and community

- **[Documentation](docs/):** configuration, protocols, operations, integrations, and recipes.
- **[Security deployment guide](docs/content/docs/operations/security-deployment.mdx):** private admin access, host hardening, sandbox isolation, and a checklist to complete before exposure.
- **Plugin authoring:** build extensions with the public Go SDK. Plugins execute in-process; review their source and pin trusted versions.
- **[Contributing](CONTRIBUTING.md):** contribute code, examples, or documentation under the [Code of Conduct](CODE_OF_CONDUCT.md). Report vulnerabilities privately through [SECURITY.md](SECURITY.md).

For development, use the Go version declared in [go.mod](go.mod), Git, and Make. Build with `make build`; run `make test.unit`, `go vet ./...`, and `make validate-all` before submitting runtime changes. The development workflow covers integration tests and their Docker dependencies.

Thank you to [JetBrains](https://jb.gg/OpenSourceSupport) for supporting development with tools through its open-source support program.

Licensed under the [GNU General Public License v3.0](LICENSE).

Gideon is a modified version of a GPL-3.0 program by Mario Candela. See [NOTICE](NOTICE) for attribution and the modification notice.
