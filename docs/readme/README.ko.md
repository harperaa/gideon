[English](../../README.md) · [简体中文](README.zh-CN.md) · [Русский](README.ru.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt-BR.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

![Gideon — 오픈소스 디셉션 프레임워크](../public/readme/cover.svg)

# Gideon

**오픈소스 디셉션 프레임워크.**

현실적인 디코이를 배포하고, 공격자의 행위를 관찰하고, 상호작용을 보안 증거로 전환하세요.

Gideon은 Beelzebub Labs 팀이 만든 훌륭한 오픈소스 디셉션 런타임인 [Beelzebub](https://github.com/beelzebub-labs/beelzebub)을 기반으로 합니다. 팀 여러분께 깊이 감사드립니다.

[설치](#설치)

[![CI](https://github.com/harperaa/gideon/actions/workflows/main.yml/badge.svg)](https://github.com/harperaa/gideon/actions/workflows/main.yml)
[![License: GPL v3](https://img.shields.io/badge/License-GPL_v3-6930c3.svg)](../../LICENSE)
[![Go Reference](https://pkg.go.dev/badge/github.com/harperaa/gideon/v3.svg)](https://pkg.go.dev/github.com/harperaa/gideon/v3)
Gideon은 디코이 서비스를 향한 활동을 연구할 수 있는 설정 가능한 수단을 보안 팀에 제공합니다. 공격자가 마주하게 될 환경을 정의하고, 그 환경이 어떻게 응답할지 선택하고, 조사를 위해 상호작용을 수집하세요. 프레임워크를 독립적으로 실행하거나 Gideon Platform에 연결할 수 있습니다.

## Gideon을 선택하는 이유

- **환경에 맞는 디코이를 배포하세요.** 서비스, 라우트, 응답 규칙을 YAML로 정의합니다. 예측 가능한 동작에는 정적 핸들러를, 적응형 상호작용에는 LLM 기반 응답을 사용하세요. 사용자 정의 동작이 필요하다면 신뢰할 수 있는 Go 플러그인으로 런타임을 확장할 수 있습니다.
- **접촉 이후에 벌어지는 일을 관찰하세요.** 프로토콜에 따라 명령어, HTTP 요청 세부 정보, 세션 컨텍스트 등 디코이 상호작용에서 나온 증거를 수집합니다. 서비스를 향한 활동 기록을 분석가에게 제공하여 조사를 지원합니다.
- **증거를 기존 워크플로에 연결하세요.** 로그를 로컬에서 확인하거나, 구조화된 이벤트를 RabbitMQ로 발행하거나, Gideon Platform 리포팅을 활성화하세요. 런타임 활동을 모니터링하려면 `core.prometheus.enabled: true`로 Prometheus 메트릭을 활성화합니다. 기본적으로 메트릭 리스너는 비활성화되어 있으며 어떤 포트에도 바인딩하지 않습니다.
- **이벤트를 실시간으로 확인하세요.** 선택 사항인 [라이브 이벤트 스트림](../content/docs/operations/live-events.mdx)을 켜면 모든 이벤트를 Server-Sent Events로 자체 대시보드에 전송합니다. bearer 토큰이 필요하며, 기본적으로 루프백에서 수신 대기합니다.

## 실제 동작 살펴보기

Gideon을 시작한 다음 SSH 및 HTTP 디코이에 접속해 보세요. 정적 핸들러는 언어 모델 없이 응답합니다. LLM 기반 디코이는 고정된 명령 핸들러 집합의 한계를 넘어 상호작용을 지속시킬 수 있습니다.

![Gideon이 시작되어 SSH 및 HTTP 프로브에 응답하는 데모](../public/readme/demo.gif)

## 동작 방식

[![상호작용이 디코이 서비스에 도달하면 Gideon 런타임이 응답을 반환하고 보안 이벤트가 생성됩니다. YAML 설정은 검증을 거쳐 런타임에 전달되며, Go 플러그인은 런타임에 함께 컴파일되어 서비스와 응답을 확장합니다. 이벤트는 로그로 기록되고 선택적으로 RabbitMQ 또는 Platform 리포팅으로 전달되며, Prometheus는 메트릭을 별도로 노출합니다.](../public/readme/how-it-works.svg)](../public/readme/how-it-works.svg)

서비스와 규칙을 YAML로 정의하고, 설정을 검증한 다음 런타임을 시작합니다. 신뢰할 수 있는 Go 플러그인은 런타임에 함께 컴파일되어 서비스와 응답을 확장합니다. 각 서비스는 들어오는 상호작용을 처리하고, 설정된 이벤트 출력을 통해 증거를 내보냅니다. LLM 응답에는 프로바이더 설정이 필요하며, 정적 핸들러는 프로바이더 없이도 동작합니다.

이 프레임워크는 **SSH, HTTP, TCP, TELNET, FTP, MCP**를 지원합니다. MCP 디코이는 미끼 도구를 노출하여, 통제된 에이전트 테스트 중 의심스러운 호출을 관찰할 수 있게 합니다. 이를 통해 프롬프트 인젝션 시도의 증거를 확보할 수 있지만, 모든 시도의 탐지를 보장하지는 않습니다.

배포 옵션으로는 로컬 Go 바이너리, Docker Compose, 그리고 Helm을 이용한 Kubernetes가 있습니다. 런타임 동작과 확장 경계에 대해서는 아키텍처 가이드를 참고하세요.

## 디코이 살펴보기

[configurations/services](../../configurations/services)에 있는 **20개의 예제 설정** 중 하나로 시작하세요. YAML 파일을 열어 규칙을 살펴보고 여러분의 환경에 맞게 조정하면 됩니다.

| 분류 | 예제 디코이 |
| --- | --- |
| 원격 접속 | [SSH](../../configurations/services/ssh-22.yaml) · [SSH (LLM)](../../configurations/services/ssh-2222.yaml) · [TELNET](../../configurations/services/telnet-23.yaml) · [RDP](../../configurations/services/tcp-3389-rdp.yaml) · [VNC](../../configurations/services/tcp-5900-vnc.yaml) |
| 웹 | [WordPress (LLM 폴백)](../../configurations/services/http-80.yaml) · [HTTP 401](../../configurations/services/http-8080.yaml) · [HTTP 메서드](../../configurations/services/http-methods-8081.yaml) · [Apache 디렉터리 미로](../../configurations/services/http-maze-8888.yaml) |
| 데이터베이스 및 캐시 | [MySQL](../../configurations/services/tcp-3306.yaml) · [PostgreSQL (LLM)](../../configurations/services/tcp-5432-postgresql-llm.yaml) · [SQL Server](../../configurations/services/tcp-1433-mssql.yaml) · [Redis](../../configurations/services/tcp-6379-redis.yaml) · [Memcached](../../configurations/services/tcp-11211-memcached.yaml) |
| 네트워크 서비스 | [FTP](../../configurations/services/ftp-2121.yaml) · [SMB](../../configurations/services/tcp-445-smb.yaml) · [LDAP](../../configurations/services/tcp-389-ldap.yaml) |
| IoT | [MQTT](../../configurations/services/tcp-1883-mqtt.yaml) |
| AI 에이전트 | [MCP 미끼 도구](../../configurations/services/mcp-8000.yaml) |

예제는 배너와 선별된 응답만 제공하는 것부터 대화형 교환까지 다양합니다. **LLM** 예제에는 프로바이더 설정이 필요하며, WordPress는 기본 라우트에 LLM을 사용합니다. 추가 예제를 활성화할 때는 배포 환경의 포트 매핑을 확인하세요.

### 디코이 콘텐츠 팩과 프로필

[콘텐츠 팩](../../configurations/services/decoys)은 스캐너가 탐색하는 경로를 위한 정적 디코이를 추가합니다. 대상은 phpMyAdmin, Jenkins, Grafana, Tomcat Manager, 라우터 및 관리자 로그인, Docker 및 Kubernetes API, Actuator 엔드포인트, 그리고 `.env`와 `.git/config` 같은 노출된 파일입니다. 포함된 시크릿은 모두 가상의 값입니다. 이 디코이는 직접 선택한 경우에만 시작됩니다.

```bash
gideon scaffold --list
gideon scaffold --profile web-stack --out ./my-decoys
gideon run --conf-services ./my-decoys
```

프로필은 `web-stack`, `database`, `devops`, `enterprise`입니다. 포트와 경로, 수집된 자격 증명이 나타나는 위치는 [디코이 프로필](../content/docs/recipes/decoy-profiles.mdx)을 참고하세요.

## Gideon Dashboard

[Gideon Dashboard](https://github.com/harperaa/gideon-dashboard)는 Gideon의 이벤트, 세션, 아티팩트, 분석가를 위한 웹 UI입니다. 이벤트를 검색하고, 세션을 처음부터 끝까지 따라가고, 수집된 아티팩트를 살펴보고, 활동에 대해 분석가에게 질문할 수 있습니다. 별도의 프로젝트이며, 로컬 또는 사설 네트워크에서 직접 실행합니다.

**대시보드를 공격자나 인터넷에 절대 노출하지 마세요.** 대시보드는 Gideon의 설정을 변경할 수 있는 운영자용 도구입니다. 설치하기 전에 대시보드의 [보안 배포 가이드](https://github.com/harperaa/gideon-dashboard/blob/main/docs/SECURITY-DEPLOYMENT.md)를 읽어 보세요.

스크린샷의 데이터는 모두 가상의 데이터입니다.

![이벤트 합계, 프로토콜별 공격 타임라인, 공격 출발지 세계 지도, 실시간 이벤트를 보여 주는 개요 페이지](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-overview.png)

![한 공격자가 일곱 개의 디코이 서비스에서 한 활동을 타임라인으로 보여 주는 세션 페이지](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-sessions.png)

![수집된 파일의 정적 분석 결과인 해시, 위험 점수, 파일 유형, 파일에서 발견된 주소를 보여 주는 아티팩트 페이지](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-artifacts.png)

![공격자에서 디코이를 거쳐 대시보드로 이어지는 데이터 흐름을 다이어그램으로 보여 주는 문서 페이지](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-documentation.png)

## 설치

**옵션 A**(Docker) 또는 **옵션 B**(소스 빌드)를 따른 다음 **확인**을 진행하세요. 명령을 순서대로 실행하고, 결과가 일치할 때만 다음으로 넘어가세요.

설정된 모든 리스너를 실행하도록 승인을 받은 **격리된 랩 호스트**를 사용하고, 가상의 자격 증명만 사용하세요. 디코이가 인터넷에서 접근 가능해지기 전에 [보안 배포 가이드](../content/docs/operations/security-deployment.mdx)를 모두 완료하세요.

### 사전 요구 사항

- **옵션 A:** Git, Docker Engine, Docker Compose 플러그인 **2.24 이상**. `docker compose version`으로 버전을 확인합니다. Go는 필요하지 않습니다.
- **옵션 B:** Git, Make, Go **1.26.7 이상**([go.mod](../../go.mod)에 있는 버전). `go version`으로 버전을 확인합니다.
- **옵션 A에서 비어 있어야 하는 포트:** 22, 23, 80, 2222, 3306, 8080, 8081. 옵션 B는 2222와 8080입니다.

### 옵션 A: Docker Compose

1. 저장소를 클론합니다.

   ```bash
   git clone https://github.com/harperaa/gideon.git
   cd gideon
   ```

   결과: 현재 디렉터리에 `docker-compose.yml`이 있습니다.

2. state 디렉터리와 비공개 `.env` 파일을 만듭니다. 컨테이너는 `/state`에만 쓸 수 있으므로 로그 파일이 그곳에 있어야 합니다.

   ```bash
   mkdir -p state
   touch .env
   chmod 600 .env
   echo 'GIDEON_LOGGING_LOGS_PATH=/state/gideon.log' >> .env
   ```

   결과: `.env`에 `GIDEON_LOGGING_LOGS_PATH=/state/gideon.log` 줄이 있습니다.

3. Linux에서만 state 디렉터리의 소유자를 컨테이너 사용자(UID 65532)로 변경합니다. Docker Desktop에서는 이 단계를 건너뜁니다.

   ```bash
   sudo chown 65532:65532 state
   ```

   결과: `ls -ldn state`에 `65532 65532`가 표시됩니다.

4. 이미지를 빌드하고 컨테이너를 시작합니다.

   ```bash
   docker compose up -d --build
   docker compose ps
   ```

   결과: `gideon`의 상태가 `Up`으로 시작합니다.

### 옵션 B: 소스에서 빌드

1. 저장소를 클론하고 바이너리를 빌드합니다.

   ```bash
   git clone https://github.com/harperaa/gideon.git
   cd gideon
   make build
   ```

   결과: 현재 디렉터리에 `gideon` 파일이 있습니다. Make가 없으면 `go build -o gideon .`으로 같은 파일을 만듭니다.

2. root 권한이 필요 없는 디코이 두 개를 시작합니다.

   ```bash
   mkdir -p my-services
   cp configurations/services/http-8080.yaml configurations/services/ssh-2222.yaml my-services/
   ./gideon run --conf-services ./my-services
   ```

   결과: 시작 출력의 마지막 줄에 `Started 2 of 2 service(s)`가 있습니다. Gideon은 `Ctrl+C`를 누를 때까지 이 터미널에서 실행됩니다. **확인**에는 두 번째 터미널을 사용하세요.

`--conf-services` 없이 `./gideon run`을 실행하면 모든 서비스가 시작됩니다. 일부 서비스가 1024 미만의 포트를 사용하므로 Linux에서는 root 권한이 필요합니다.

### 확인

1. 옵션 A에서는 로그를, 옵션 B에서는 터미널을 확인합니다.

   ```bash
   docker compose logs gideon
   ```

   결과: 출력의 버전 줄에 `deception runtime framework`가 있고, 옵션 A에서는 `Started 20 of 20 service(s)`도 있습니다. 터미널에서는 버전 줄 앞에 큰 GIDEON 배너가 표시됩니다. Docker 로그에는 버전 줄만 표시됩니다.

2. HTTP 디코이를 테스트합니다.

   ```bash
   curl -i http://localhost:8080/
   ```

   결과: 첫 줄이 `HTTP/1.1 401 Unauthorized`입니다. 이는 디코이에 설정된 응답입니다.

3. SSH 디코이를 테스트합니다. 호스트 키를 수락하고 비밀번호 `root`를 입력합니다.

   ```bash
   ssh -p 2222 root@localhost
   ```

   결과: `root@`로 시작하는 프롬프트가 표시됩니다. 종료하려면 `exit`를 입력합니다. 이 디코이는 유효한 LLM 키가 있어야만 명령에 응답합니다.

4. Gideon을 중지합니다. 옵션 B에서는 대신 `Ctrl+C`를 누릅니다.

   ```bash
   docker compose down
   ```

   결과: 컨테이너가 제거됩니다. `state/`의 파일은 유지됩니다.

### 설정

- **`configurations/gideon.yaml`**: 핵심 설정이 있습니다. 반드시 변경해야 하는 키는 없습니다. RabbitMQ, 라이브 이벤트 스트림, Prometheus, Platform 리포팅, 아티팩트 수집, 분석가, IP 정보 보강, 디토네이션, 카나리는 기본적으로 꺼져 있습니다.
- **`configurations/services/`**: 디코이마다 YAML 파일이 하나씩 있습니다. Gideon은 이 디렉터리의 모든 서비스를 시작합니다.
- **`.env`**: `gideon.yaml`보다 우선하는 환경 변수가 있습니다. Docker Compose가 이 파일을 읽습니다. 옵션 A에는 `GIDEON_LOGGING_LOGS_PATH`가 필수이며, 나머지는 모두 선택 사항입니다. 옵션 B는 `.env`를 읽지 않으므로 Gideon을 시작하는 셸에서 변수를 export하세요.

설정을 검사한 다음 `.env`의 변경 사항을 적용합니다.

```bash
docker compose run --rm --entrypoint /main gideon validate
docker compose up -d --force-recreate
```

결과: 첫 번째 명령이 `0 errors`를 보고합니다. 옵션 B에서는 `./gideon validate`를 사용합니다.

### 선택 사항: LLM 디코이와 분석가

키와 토큰은 환경 변수나 옵션 A의 `.env`처럼 모드가 0600인 파일에 보관하세요. **Git에 커밋되는 YAML 파일에는 절대 기록하지 마세요.**

**LLM 디코이**에는 `.env`에 `OPEN_AI_SECRET_KEY=<your-key>`가 필요합니다. 예제 파일의 키는 자리 표시자입니다.

**분석가**는 기록된 세션을 운영자에게 설명합니다. 기본적으로 꺼져 있습니다(`core.analyst.enabled: false`). 켜려면 다음 줄을 실제 값으로 바꿔 `.env`에 추가하세요.

```dotenv
GIDEON_ANALYST_ENABLED=true
GIDEON_ANALYST_PROVIDER=openai
GIDEON_ANALYST_HOST=https://llm.example.com/v1/chat/completions
GIDEON_ANALYST_MODEL=<model-name>
GIDEON_ANALYST_API_KEY=<your-key>
```

재시작 후 결과: 로그에 `Analyst enabled with provider openai`가 있습니다.

`GIDEON_ANALYST_PROVIDER`는 `core.analyst.provider`보다 우선합니다.

- `openai`: 모든 OpenAI 호환 API. 호스트, 모델, 키가 필수입니다. 수집된 입력이 이 프로바이더로 전송됩니다.
- `local`(기본값): Ollama 서버. Docker에서는 `127.0.0.1`이 컨테이너 자신이므로 `GIDEON_ANALYST_HOST`를 서버 주소로 설정하세요.
- `none`: 언어 모델 없이 정적 분석만 수행합니다. 호스트, 모델, 키가 필요하지 않습니다.

분석가의 채팅 API도 꺼져 있습니다. `GIDEON_ANALYST_CHAT_ENABLED=true`로 켜며, 이때 `GIDEON_ANALYST_TOKEN=<random-token>`이 필수입니다. 토큰은 `openssl rand -hex 32`로 만듭니다. [분석가 가이드](../content/docs/operations/analyst.mdx)를 참고하세요.

### 자주 발생하는 문제

| 메시지 또는 증상 | 원인 | 해결 방법 |
| --- | --- | --- |
| `port is already allocated` 또는 `address already in use` | 다른 프로그램이 포트를 사용 중입니다. | `docker-compose.yml`에서 매핑의 왼쪽 숫자를 변경합니다. 예: `"22:22"`를 `"10022:22"`로 변경. 그런 다음 `docker compose up -d`를 실행합니다. |
| Docker 데몬 소켓에 대한 `permission denied` | 현재 사용자에게 Docker 접근 권한이 없습니다. | `sudo usermod -aG docker "$USER"`를 실행하고 로그아웃한 뒤 다시 로그인합니다. 이 그룹은 root와 동일한 권한을 가집니다. |
| `open ./logs: permission denied` 또는 `open /state/gideon.log: permission denied` | 컨테이너가 로그 파일에 쓸 수 없습니다. | 옵션 A의 2단계와 3단계를 다시 수행합니다. 그런 다음 `docker compose up -d --force-recreate`를 실행합니다. |
| `docker logs`에 큰 배너가 없음 | `core.banner: auto`는 터미널이 없으면 버전 줄만 출력합니다. | 오류가 아닙니다. 배너를 표시하려면 `core.banner: always`를 설정하고 `docker compose restart`를 실행합니다. |
| `The decoys use fallback names` | 이름이 언어 모델 없이 생성되었습니다. | 경고이며 디코이는 정상 작동합니다. 더 나은 이름을 사용하려면 모델을 지정해 분석가를 켜고 `docker compose down`, `docker compose run --rm --entrypoint /main gideon identity regenerate --llm`, `docker compose up -d`를 차례로 실행합니다. |
| `runtime configuration validation failed` | 필수 값이 없습니다. 예: `openai`의 `GIDEON_ANALYST_API_KEY`, 채팅 API가 켜져 있을 때의 `GIDEON_ANALYST_TOKEN`. | `docker compose run --rm --entrypoint /main gideon validate`를 실행합니다. 오류에 표시된 변수를 설정합니다. |

## 리소스 및 커뮤니티

- **[문서](../):** 설정, 프로토콜, 운영, 통합, 레시피.
- **[보안 배포 가이드](../content/docs/operations/security-deployment.mdx):** 비공개 관리자 접근, 호스트 강화, 샌드박스 격리, 그리고 외부에 노출하기 전에 완료해야 할 체크리스트.
- **플러그인 작성:** 공개 Go SDK로 확장 기능을 개발하세요. 플러그인은 프로세스 내부에서 실행되므로, 소스를 검토하고 신뢰할 수 있는 버전으로 고정하세요.
- **[기여하기](../../CONTRIBUTING.md):** [행동 강령](../../CODE_OF_CONDUCT.md)에 따라 코드, 예제, 문서에 기여하세요. 취약점은 [SECURITY.md](../../SECURITY.md)를 통해 비공개로 제보해 주세요.

개발에는 [go.mod](../../go.mod)에 선언된 Go 버전과 Git, Make를 사용합니다. `make build`로 빌드하고, 런타임 변경 사항을 제출하기 전에 `make test.unit`, `go vet ./...`, `make validate-all`을 실행하세요. 개발 워크플로에서 통합 테스트와 그에 필요한 Docker 의존성을 다룹니다.

오픈소스 지원 프로그램을 통해 개발 도구를 지원해 주신 [JetBrains](https://jb.gg/OpenSourceSupport)에 감사드립니다.

[GNU General Public License v3.0](../../LICENSE)에 따라 라이선스가 부여됩니다.

Gideon은 Mario Candela가 만든 GPL-3.0 프로그램의 수정 버전입니다. 저작자 표시와 수정 고지는 [NOTICE](../../NOTICE)를 참고하세요.
