[English](README.md) · [简体中文](docs/readme/README.zh-CN.md) · [Русский](docs/readme/README.ru.md) · [Italiano](docs/readme/README.it.md) · [Español](docs/readme/README.es.md) · [Português](docs/readme/README.pt-BR.md) · [Français](docs/readme/README.fr.md) · [Deutsch](docs/readme/README.de.md) · [日本語](docs/readme/README.ja.md) · [한국어](docs/readme/README.ko.md)

![Gideon — open-source deception framework](docs/public/readme/cover.svg)

# Gideon

**Open-source deception framework.**

Deploy realistic decoys. Observe attacker behavior. Turn interactions into security evidence.

Gideon is built on [Beelzebub](https://github.com/beelzebub-labs/beelzebub), an excellent open-source deception runtime by the Beelzebub Labs team. Huge thanks to them.

[Install](#install)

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

![Demo of Gideon starting and answering an SSH and HTTP probe](docs/public/readme/demo.gif)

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

![Overview page with event totals, an attack timeline by protocol, a world map of attack origins, and live events](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-overview.png)

![Sessions page with a timeline of what one attacker did on seven decoy services](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-sessions.png)

![Artifacts page with the static analysis of a captured file: hashes, risk score, file type, and the addresses found in it](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-artifacts.png)

![Documentation page with a diagram of how data flows from an attacker through a decoy to the dashboard](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-documentation.png)

## Install

Follow **Option A** (Docker) or **Option B** (source build), then **Verify**. Run the commands in order, and continue only when the result matches.

Use an **isolated lab host** on which you are authorized to run every configured listener, and use synthetic credentials only. Before any decoy is reachable from the internet, complete the [security deployment guide](docs/content/docs/operations/security-deployment.mdx).

### Prerequisites

- **Option A:** Git, Docker Engine, and the Docker Compose plugin **2.24 or later**. `docker compose version` prints the version. Go is not needed.
- **Option B:** Git, Make, and Go **1.26.7 or later**, the version in [go.mod](go.mod). `go version` prints the version.
- **Free ports for Option A:** 22, 23, 80, 2222, 3306, 8080, and 8081. For Option B: 2222 and 8080.

### Option A: Docker Compose

1. Clone the repository.

   ```bash
   git clone https://github.com/harperaa/gideon.git
   cd gideon
   ```

   Result: the current directory contains `docker-compose.yml`.

2. Build the image and start the container.

   ```bash
   docker compose up -d --build
   docker compose ps
   ```

   Result: the status of `gideon` starts with `Up`.

Gideon runs in the container as the unprivileged user 65532. Its log file `/state/gideon.log` and the identity of your decoys are in the Docker volume `gideon_state`. If an earlier version stored them in the directory `./state`, read [how to keep it](docs/content/docs/operations/docker.mdx) before you start.

### Option B: Build from source

1. Clone the repository and build the binary.

   ```bash
   git clone https://github.com/harperaa/gideon.git
   cd gideon
   make build
   ```

   Result: the current directory contains the file `gideon`. Without Make, `go build -o gideon .` creates the same file.

2. Start two decoys that need no root privileges.

   ```bash
   mkdir -p my-services
   cp configurations/services/http-8080.yaml configurations/services/ssh-2222.yaml my-services/
   ./gideon run --conf-services ./my-services
   ```

   Result: the last startup line contains `Started 2 of 2 service(s)`. Gideon runs in this terminal until you press `Ctrl+C`. Use a second terminal for **Verify**.

`./gideon run` without `--conf-services` starts all services. On Linux this needs root, because some of them use ports below 1024.

### Verify

1. For Option A, read the log. For Option B, read the terminal.

   ```bash
   docker compose logs gideon
   ```

   Result: the output contains `deception runtime framework` in the version line and, for Option A, `Started 20 of 20 service(s)`. On a terminal, the large GIDEON banner comes before the version line. In Docker logs, only the version line appears. To copy the log file to the current directory, run `docker compose cp gideon:/state/gideon.log .`. The image has no shell, so `docker compose exec` cannot read it.

2. Test the HTTP decoy.

   ```bash
   curl -i http://localhost:8080/
   ```

   Result: the first line is `HTTP/1.1 401 Unauthorized`. This is the configured answer of the decoy.

3. Test the SSH decoy. Accept the host key and enter the password `root`.

   ```bash
   ssh -p 2222 root@localhost
   ```

   Result: a prompt that starts with `root@`. Enter `exit` to leave. This decoy answers commands only with a valid LLM key.

4. Stop Gideon. For Option B, press `Ctrl+C` instead.

   ```bash
   docker compose down
   ```

   Result: the container is removed. The volume with the log and the identity stays. `docker compose down --volumes` deletes it too.

### Configuration

- **`configurations/gideon.yaml`** has the core settings. No key in it must be changed. RabbitMQ, the live event stream, Prometheus, Platform reporting, artifact capture, the analyst, IP enrichment, detonation, and canaries are off by default.
- **`configurations/services/`** has one YAML file per decoy. Gideon starts every service in this directory.
- **`.env`** has environment variables, which override `gideon.yaml`. Docker Compose reads this file. It is optional: create it with `touch .env && chmod 600 .env` when you need it. Option B does not read `.env`: export the variables in the shell that starts Gideon.

Check the configuration, then apply a change in `.env`:

```bash
docker compose run --rm --entrypoint /main gideon validate
docker compose up -d --force-recreate
```

Result: the first command reports `0 errors`. For Option B, use `./gideon validate`.

### Optional: LLM decoys and the analyst

Keep keys and tokens in the environment or in a file with mode 0600, such as `.env`. **Never write them into a YAML file that is committed to Git.**

**LLM decoys** need `OPEN_AI_SECRET_KEY=<your-key>` in `.env`. The keys in the example files are placeholders.

**The analyst** explains recorded sessions to you. It is off by default (`core.analyst.enabled: false`). To turn it on, add these lines to `.env` with your own values:

```dotenv
GIDEON_ANALYST_ENABLED=true
GIDEON_ANALYST_PROVIDER=openai
GIDEON_ANALYST_HOST=https://llm.example.com/v1/chat/completions
GIDEON_ANALYST_MODEL=<model-name>
GIDEON_ANALYST_API_KEY=<your-key>
```

Result after the restart: the log contains `Analyst enabled with provider openai`.

`GIDEON_ANALYST_PROVIDER` overrides `core.analyst.provider`:

- `openai`: any OpenAI-compatible API. The host, the model, and the key are required. Captured input is sent to this provider.
- `local`, the default: an Ollama server. In Docker, set `GIDEON_ANALYST_HOST` to its address, because `127.0.0.1` is the container itself.
- `none`: no language model, only static analysis. No host, model, or key is needed.

The chat API of the analyst is also off. `GIDEON_ANALYST_CHAT_ENABLED=true` turns it on and requires `GIDEON_ANALYST_TOKEN=<random-token>`. Create the token with `openssl rand -hex 32`. See the [analyst guide](docs/content/docs/operations/analyst.mdx).

### Common failures

| Message or symptom | Cause | Fix |
| --- | --- | --- |
| `port is already allocated` or `address already in use` | Another program uses the port. | In `docker-compose.yml`, change the left number of the mapping, such as `"22:22"` to `"10022:22"`. Then run `docker compose up -d`. |
| `permission denied` for the Docker daemon socket | Your user has no access to Docker. | Run `sudo usermod -aG docker "$USER"`, log out, and log in again. This group has the same power as root. |
| `open ./logs: permission denied` or `open /state/gideon.log: permission denied` | The image is older than `docker-compose.yml`, or `GIDEON_STATE_VOLUME` names a host directory that UID 65532 does not own. | Run `docker compose up -d --build`. For a host directory, first run `sudo chown 65532:65532 <directory>`. |
| No large banner in `docker logs` | `core.banner: auto` prints only the version line when there is no terminal. | This is not an error. For the banner, set `core.banner: always` and run `docker compose restart`. |
| `The decoys use fallback names` | The names were created without a language model. | This is a warning, and the decoys work. For better names, turn on the analyst with a model and run `docker compose down`, then `docker compose run --rm --entrypoint /main gideon identity regenerate --llm`, then `docker compose up -d`. |
| `runtime configuration validation failed` | A required value is missing, such as `GIDEON_ANALYST_API_KEY` for `openai`, or `GIDEON_ANALYST_TOKEN` when the chat API is on. | Run `docker compose run --rm --entrypoint /main gideon validate`. Set the variable that the error names. |

## Resources and community

- **[Documentation](docs/):** configuration, protocols, operations, integrations, and recipes.
- **[Security deployment guide](docs/content/docs/operations/security-deployment.mdx):** private admin access, host hardening, sandbox isolation, and a checklist to complete before exposure.
- **Plugin authoring:** build extensions with the public Go SDK. Plugins execute in-process; review their source and pin trusted versions.
- **[Contributing](CONTRIBUTING.md):** contribute code, examples, or documentation under the [Code of Conduct](CODE_OF_CONDUCT.md). Report vulnerabilities privately through [SECURITY.md](SECURITY.md).

For development, use the Go version declared in [go.mod](go.mod), Git, and Make. Build with `make build`; run `make test.unit`, `go vet ./...`, and `make validate-all` before submitting runtime changes. The development workflow covers integration tests and their Docker dependencies.

Thank you to [JetBrains](https://jb.gg/OpenSourceSupport) for supporting development with tools through its open-source support program.

Licensed under the [GNU General Public License v3.0](LICENSE).

Gideon is a modified version of a GPL-3.0 program by Mario Candela. See [NOTICE](NOTICE) for attribution and the modification notice.
