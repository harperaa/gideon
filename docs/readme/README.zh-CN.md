[English](../../README.md) · [简体中文](README.zh-CN.md) · [Русский](README.ru.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt-BR.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

![Gideon — 开源欺骗防御框架](../public/readme/cover.svg)

# Gideon

**开源欺骗防御框架。**

部署逼真的诱饵，观察攻击者行为，将交互转化为安全证据。

Gideon 基于 [Beelzebub](https://github.com/beelzebub-labs/beelzebub) 构建，这是由 Beelzebub Labs 团队打造的一款出色的开源欺骗防御运行时。非常感谢他们。

[安装](#安装)

[![CI](https://github.com/harperaa/gideon/actions/workflows/main.yml/badge.svg)](https://github.com/harperaa/gideon/actions/workflows/main.yml)
[![License: GPL v3](https://img.shields.io/badge/License-GPL_v3-6930c3.svg)](../../LICENSE)
[![Go Reference](https://pkg.go.dev/badge/github.com/harperaa/gideon/v3.svg)](https://pkg.go.dev/github.com/harperaa/gideon/v3)
Gideon 为安全团队提供了一种可配置的方式，用于研究针对诱饵服务的活动。你可以定义攻击者所面对的环境，选择其响应方式，并捕获交互过程以供调查。该框架既可独立运行，也可接入 Gideon Platform。

## 为什么选择 Gideon

- **部署贴合自身环境的诱饵。** 使用 YAML 定义服务、路由和响应规则。需要可预测的行为时使用静态处理器，需要自适应交互时使用由 LLM 驱动的响应。需要自定义行为时，可通过受信任的 Go 插件扩展运行时。
- **观察接触之后发生的一切。** 从诱饵交互中捕获证据，根据协议不同，包括命令、HTTP 请求详情和会话上下文。为分析人员提供针对该服务的活动记录，以支持调查工作。
- **将证据纳入你的工作流。** 在本地查看日志，将结构化事件发布到 RabbitMQ，或启用 Gideon Platform 上报。通过 `core.prometheus.enabled: true` 启用 Prometheus 指标以监控运行时活动；默认情况下，指标监听器处于禁用状态，不绑定任何端口。
- **实时查看事件。** 开启可选的[实时事件流](../content/docs/operations/live-events.mdx)，通过 Server-Sent Events 将每个事件推送到你自己的仪表板。它需要 bearer 令牌，默认在回环地址上监听。

## 实际效果演示

启动 Gideon，然后探测它的 SSH 和 HTTP 诱饵。静态处理器无需语言模型即可响应。由 LLM 驱动的诱饵能让交互持续下去，而不局限于一组固定的命令处理器。

![Gideon 启动并响应 SSH 和 HTTP 探测的演示](../public/readme/demo.gif)

## 工作原理

[![交互到达诱饵服务，由 Gideon 运行时返回响应，并产生安全事件。YAML 配置经过校验后提供给运行时；Go 插件被编译进运行时，用于扩展服务和响应。事件写入日志，并可选择上报到 RabbitMQ 或 Platform，而 Prometheus 则单独暴露指标。](../public/readme/how-it-works.svg)](../public/readme/how-it-works.svg)

使用 YAML 定义服务和规则，校验配置，然后启动运行时。受信任的 Go 插件会被编译进运行时，用于扩展服务和响应。每个服务负责处理传入的交互，并通过已配置的事件输出产出证据。LLM 响应需要配置提供商；静态处理器则无需提供商即可运行。

该框架支持 **SSH、HTTP、TCP、TELNET、FTP 和 MCP**。MCP 诱饵会暴露诱饵工具，使可疑的调用在受控的智能体测试中变得可观测。它们可以为提示词注入尝试提供证据，但并不保证能检测到每一次尝试。

部署方式包括本地 Go 二进制文件、Docker Compose，以及基于 Helm 的 Kubernetes 部署。有关运行时行为和扩展边界，请参阅架构指南。

## 探索诱饵

从 [configurations/services](../../configurations/services) 中的 **20 个示例配置**之一入手。打开某个 YAML 文件查看其规则，并根据你的环境进行调整。

| 类别 | 示例诱饵 |
| --- | --- |
| 远程访问 | [SSH](../../configurations/services/ssh-22.yaml) · [SSH (LLM)](../../configurations/services/ssh-2222.yaml) · [TELNET](../../configurations/services/telnet-23.yaml) · [RDP](../../configurations/services/tcp-3389-rdp.yaml) · [VNC](../../configurations/services/tcp-5900-vnc.yaml) |
| Web | [WordPress（LLM 兜底）](../../configurations/services/http-80.yaml) · [HTTP 401](../../configurations/services/http-8080.yaml) · [HTTP 方法](../../configurations/services/http-methods-8081.yaml) · [Apache 目录迷宫](../../configurations/services/http-maze-8888.yaml) |
| 数据库与缓存 | [MySQL](../../configurations/services/tcp-3306.yaml) · [PostgreSQL (LLM)](../../configurations/services/tcp-5432-postgresql-llm.yaml) · [SQL Server](../../configurations/services/tcp-1433-mssql.yaml) · [Redis](../../configurations/services/tcp-6379-redis.yaml) · [Memcached](../../configurations/services/tcp-11211-memcached.yaml) |
| 网络服务 | [FTP](../../configurations/services/ftp-2121.yaml) · [SMB](../../configurations/services/tcp-445-smb.yaml) · [LDAP](../../configurations/services/tcp-389-ldap.yaml) |
| 物联网 | [MQTT](../../configurations/services/tcp-1883-mqtt.yaml) |
| AI 智能体 | [MCP 诱饵工具](../../configurations/services/mcp-8000.yaml) |

示例涵盖从横幅信息和特定响应到交互式会话的各种场景。带 **LLM** 标记的示例需要配置提供商；WordPress 示例将其用于兜底路由。启用更多示例时，请检查你的部署中的端口映射。

### 诱饵内容包与配置集

[内容包](../../configurations/services/decoys)为扫描器探测的路径添加静态诱饵：phpMyAdmin、Jenkins、Grafana、Tomcat Manager、路由器和管理后台登录页、Docker 和 Kubernetes API、Actuator 端点，以及 `.env` 和 `.git/config` 等暴露的文件。其中的所有密钥均为虚构。只有在你选择后，这些诱饵才会启动：

```bash
gideon scaffold --list
gideon scaffold --profile web-stack --out ./my-decoys
gideon run --conf-services ./my-decoys
```

可用的配置集有 `web-stack`、`database`、`devops` 和 `enterprise`。有关端口、路径以及捕获的凭据出现在何处，请参阅[诱饵配置集](../content/docs/recipes/decoy-profiles.mdx)。

## Gideon Dashboard

[Gideon Dashboard](https://github.com/harperaa/gideon-dashboard) 是一个 Web 界面，用于查看 Gideon 的事件、会话和样本文件，并使用其分析师功能。你可以搜索事件、从头到尾跟踪一个会话、检查捕获的样本文件，并就相关活动向分析师提问。它是一个独立的项目，由你自己在本地或专用网络中运行。

**切勿将仪表板暴露给攻击者或互联网。** 它是供运维人员使用的工具，可以更改 Gideon 的配置。部署之前，请先阅读仪表板的[安全部署指南](https://github.com/harperaa/gideon-dashboard/blob/main/docs/SECURITY-DEPLOYMENT.md)。

截图中显示的均为虚构数据。

![概览页面，显示事件总数、按协议划分的攻击时间线、攻击来源世界地图和实时事件](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-overview.png)

![会话页面，以时间线显示一名攻击者在七个诱饵服务上的活动](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-sessions.png)

![样本文件页面，显示一个捕获文件的静态分析：哈希值、风险评分、文件类型以及文件中发现的地址](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-artifacts.png)

![文档页面，以图表展示数据从攻击者经由诱饵流向仪表板的过程](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-documentation.png)

## 安装

按照**方案 A**（Docker）或**方案 B**（源码构建）操作，然后进行**验证**。请按顺序运行命令，仅在结果一致时才继续。

请使用一台**隔离的实验主机**，确保你有权在其上运行所有已配置的监听器，并且只使用虚构的凭据。在任何诱饵可从互联网访问之前，请先完成[安全部署指南](../content/docs/operations/security-deployment.mdx)中的全部步骤。

### 前提条件

- **方案 A：** Git、Docker Engine，以及 Docker Compose 插件 **2.24 或更高版本**。`docker compose version` 可显示版本。不需要 Go。
- **方案 B：** Git、Make，以及 Go **1.26.7 或更高版本**，即 [go.mod](../../go.mod) 中的版本。`go version` 可显示版本。
- **方案 A 需要空闲的端口：** 22、23、80、2222、3306、8080 和 8081。方案 B 需要 2222 和 8080。

### 方案 A：Docker Compose

1. 克隆仓库。

   ```bash
   git clone https://github.com/harperaa/gideon.git
   cd gideon
   ```

   结果：当前目录包含 `docker-compose.yml`。

2. 创建状态目录和私有的 `.env` 文件。容器只能写入 `/state`，因此日志文件必须位于该目录。

   ```bash
   mkdir -p state
   touch .env
   chmod 600 .env
   echo 'GIDEON_LOGGING_LOGS_PATH=/state/gideon.log' >> .env
   ```

   结果：`.env` 包含一行 `GIDEON_LOGGING_LOGS_PATH=/state/gideon.log`。

3. 仅在 Linux 上，将状态目录的所有者改为容器的用户（UID 65532）。使用 Docker Desktop 时跳过此步骤。

   ```bash
   sudo chown 65532:65532 state
   ```

   结果：`ls -ldn state` 显示 `65532 65532`。

4. 构建镜像并启动容器。

   ```bash
   docker compose up -d --build
   docker compose ps
   ```

   结果：`gideon` 的状态以 `Up` 开头。

### 方案 B：从源码构建

1. 克隆仓库并构建二进制文件。

   ```bash
   git clone https://github.com/harperaa/gideon.git
   cd gideon
   make build
   ```

   结果：当前目录包含文件 `gideon`。如果没有 Make，`go build -o gideon .` 会生成相同的文件。

2. 启动两个不需要 root 权限的诱饵。

   ```bash
   mkdir -p my-services
   cp configurations/services/http-8080.yaml configurations/services/ssh-2222.yaml my-services/
   ./gideon run --conf-services ./my-services
   ```

   结果：启动输出的最后一行包含 `Started 2 of 2 service(s)`。Gideon 会在此终端中运行，直到你按下 `Ctrl+C`。请使用第二个终端进行**验证**。

不带 `--conf-services` 的 `./gideon run` 会启动所有服务。在 Linux 上这需要 root 权限，因为其中一些服务使用 1024 以下的端口。

### 验证

1. 方案 A 请查看日志，方案 B 请查看终端。

   ```bash
   docker compose logs gideon
   ```

   结果：输出的版本行包含 `deception runtime framework`；方案 A 的输出还包含 `Started 20 of 20 service(s)`。在终端中，版本行之前会显示大号 GIDEON 横幅。在 Docker 日志中只显示版本行。

2. 测试 HTTP 诱饵。

   ```bash
   curl -i http://localhost:8080/
   ```

   结果：第一行是 `HTTP/1.1 401 Unauthorized`。这是该诱饵配置的响应。

3. 测试 SSH 诱饵。接受主机密钥并输入密码 `root`。

   ```bash
   ssh -p 2222 root@localhost
   ```

   结果：出现以 `root@` 开头的提示符。输入 `exit` 退出。只有配置了有效的 LLM 密钥，此诱饵才会响应命令。

4. 停止 Gideon。方案 B 请改为按 `Ctrl+C`。

   ```bash
   docker compose down
   ```

   结果：容器被移除。`state/` 中的文件会保留。

### 配置

- **`configurations/gideon.yaml`** 包含核心设置，其中没有必须修改的键。RabbitMQ、实时事件流、Prometheus、Platform 上报、样本捕获、分析师、IP 信息补充、引爆分析和金丝雀默认均为关闭。
- **`configurations/services/`** 中每个诱饵对应一个 YAML 文件。Gideon 会启动此目录中的所有服务。
- **`.env`** 包含环境变量，它们会覆盖 `gideon.yaml`。Docker Compose 会读取此文件。方案 A 必须设置 `GIDEON_LOGGING_LOGS_PATH`，其他均为可选。方案 B 不读取 `.env`：请在启动 Gideon 的 shell 中导出这些变量。

检查配置，然后应用 `.env` 中的更改：

```bash
docker compose run --rm --entrypoint /main gideon validate
docker compose up -d --force-recreate
```

结果：第一条命令报告 `0 errors`。方案 B 请使用 `./gideon validate`。

### 可选：LLM 诱饵和分析师

请将密钥和令牌保存在环境变量中，或保存在权限为 0600 的文件中，例如方案 A 的 `.env`。**切勿将它们写入会提交到 Git 的 YAML 文件。**

**LLM 诱饵**需要在 `.env` 中设置 `OPEN_AI_SECRET_KEY=<your-key>`。示例文件中的密钥只是占位符。

**分析师**为你解读已记录的会话。它默认关闭（`core.analyst.enabled: false`）。若要开启，请将以下各行换成你自己的值并添加到 `.env`：

```dotenv
GIDEON_ANALYST_ENABLED=true
GIDEON_ANALYST_PROVIDER=openai
GIDEON_ANALYST_HOST=https://llm.example.com/v1/chat/completions
GIDEON_ANALYST_MODEL=<model-name>
GIDEON_ANALYST_API_KEY=<your-key>
```

重启后的结果：日志包含 `Analyst enabled with provider openai`。

`GIDEON_ANALYST_PROVIDER` 会覆盖 `core.analyst.provider`：

- `openai`：任何兼容 OpenAI 的 API。主机、模型和密钥均为必填。捕获的输入会发送给该提供商。
- `local`（默认值）：Ollama 服务器。在 Docker 中，请将 `GIDEON_ANALYST_HOST` 设为该服务器的地址，因为 `127.0.0.1` 指的是容器自身。
- `none`：不使用语言模型，仅进行静态分析。不需要主机、模型或密钥。

分析师的聊天 API 同样默认关闭。`GIDEON_ANALYST_CHAT_ENABLED=true` 会将其开启，并且必须设置 `GIDEON_ANALYST_TOKEN=<random-token>`。使用 `openssl rand -hex 32` 生成令牌。请参阅[分析师指南](../content/docs/operations/analyst.mdx)。

### 常见故障

| 消息或现象 | 原因 | 解决方法 |
| --- | --- | --- |
| `port is already allocated` 或 `address already in use` | 端口被其他程序占用。 | 在 `docker-compose.yml` 中修改映射左侧的端口号，例如将 `"22:22"` 改为 `"10022:22"`。然后运行 `docker compose up -d`。 |
| 访问 Docker 守护进程套接字时出现 `permission denied` | 你的用户无权访问 Docker。 | 运行 `sudo usermod -aG docker "$USER"`，注销后重新登录。该组拥有与 root 相同的权限。 |
| `open ./logs: permission denied` 或 `open /state/gideon.log: permission denied` | 容器无法写入其日志文件。 | 重复方案 A 的步骤 2 和 3。然后运行 `docker compose up -d --force-recreate`。 |
| `docker logs` 中没有大号横幅 | `core.banner: auto` 在没有终端时只输出版本行。 | 这不是错误。若要显示横幅，请设置 `core.banner: always` 并运行 `docker compose restart`。 |
| `The decoys use fallback names` | 名称是在没有语言模型的情况下生成的。 | 这是一条警告，诱饵可以正常工作。若要使用更好的名称，请开启分析师并配置模型，然后依次运行 `docker compose down`、`docker compose run --rm --entrypoint /main gideon identity regenerate --llm` 和 `docker compose up -d`。 |
| `runtime configuration validation failed` | 缺少必填值，例如使用 `openai` 时的 `GIDEON_ANALYST_API_KEY`，或聊天 API 开启时的 `GIDEON_ANALYST_TOKEN`。 | 运行 `docker compose run --rm --entrypoint /main gideon validate`。设置错误信息中指出的变量。 |

## 资源与社区

- **[文档](../)：** 配置、协议、运维、集成和实践示例。
- **[安全部署指南](../content/docs/operations/security-deployment.mdx)：** 私有管理访问、主机加固、沙箱隔离，以及对外暴露前需完成的检查清单。
- **插件开发：** 使用公开的 Go SDK 构建扩展。插件在进程内执行；请审查其源码并锁定受信任的版本。
- **[参与贡献](../../CONTRIBUTING.md)：** 在遵守[行为准则](../../CODE_OF_CONDUCT.md)的前提下贡献代码、示例或文档。请通过 [SECURITY.md](../../SECURITY.md) 私下报告漏洞。

进行开发时，请使用 [go.mod](../../go.mod) 中声明的 Go 版本，以及 Git 和 Make。使用 `make build` 构建；在提交运行时相关的变更之前，请运行 `make test.unit`、`go vet ./...` 和 `make validate-all`。开发工作流涵盖了集成测试及其 Docker 依赖。

感谢 [JetBrains](https://jb.gg/OpenSourceSupport) 通过其开源支持计划提供工具，支持本项目的开发。

基于 [GNU General Public License v3.0](../../LICENSE) 许可发布。

Gideon 是 Mario Candela 编写的一款 GPL-3.0 程序的修改版本。有关署名和修改声明，请参阅 [NOTICE](../../NOTICE)。
