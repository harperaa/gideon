[English](../../README.md) · [简体中文](README.zh-CN.md) · [Русский](README.ru.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt-BR.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

![Gideon — 오픈소스 디셉션 프레임워크](../public/readme/cover.svg)

# Gideon

**오픈소스 디셉션 프레임워크.**

현실적인 디코이를 배포하고, 공격자의 행위를 관찰하고, 상호작용을 보안 증거로 전환하세요.

Gideon은 Beelzebub Labs 팀이 만든 훌륭한 오픈소스 디셉션 런타임인 [Beelzebub](https://github.com/beelzebub-labs/beelzebub)을 기반으로 합니다. 팀 여러분께 깊이 감사드립니다.

[빠른 시작](#시작하기)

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

<!-- ![Gideon이 시작되어 SSH 및 HTTP 프로브에 응답하는 데모](../public/readme/demo.gif) -->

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

![이벤트 합계, 프로토콜별 공격 타임라인, 상위 소스 주소를 보여 주는 Gideon Dashboard 개요 화면](https://raw.githubusercontent.com/harperaa/gideon-dashboard/REPLACE_SHA/docs/images/REPLACE_FILE_1.png)

![공격자가 디코이에서 실행한 명령을 순서대로 보여 주는 세션 화면](https://raw.githubusercontent.com/harperaa/gideon-dashboard/REPLACE_SHA/docs/images/REPLACE_FILE_2.png)

![수집된 각 파일의 해시, 크기, 유형, 출처를 보여 주는 아티팩트 페이지](https://raw.githubusercontent.com/harperaa/gideon-dashboard/REPLACE_SHA/docs/images/REPLACE_FILE_3.png)

![기록된 세션에 대한 운영자의 질문에 답하는 분석가](https://raw.githubusercontent.com/harperaa/gideon-dashboard/REPLACE_SHA/docs/images/REPLACE_FILE_4.png)

## 시작하기

**Git, 셸, 그리고 Compose v2가 포함된 Docker Engine**이 필요합니다. 설정된 모든 리스너에 대해 승인을 받은 **격리된 랩 호스트**를 사용하세요. 설치 프로그램은 특권 포트를 포함한 예제 서비스 묶음을 시작합니다. Linux에서는 **호스트 네트워킹**을 활성화할 수 있으며, 이 모드에서는 Docker가 네트워크 격리를 제공하지 않습니다.

서비스를 인터넷에 노출하기 전에 가상의 자격 증명을 사용하고 프로덕션 안전 가이드를 검토하세요.

```bash
git clone https://github.com/harperaa/gideon.git
cd gideon
./install.sh --docker
```

Platform 리포팅은 선택 사항입니다. 독립적으로 실행하려면 프롬프트가 표시될 때 Platform 토큰을 비워 두세요. 런타임은 리스너를 시작하기 전에 설정을 검증합니다.

기본 HTTP 디코이를 테스트하고 로그를 확인합니다.

```bash
curl -i http://localhost:8080/
docker compose logs -f gideon
```

포트 8080의 번들 HTTP 예제는 **`401 Unauthorized`**를 반환해야 합니다. 이는 디코이에 설정된 응답으로, 리스너에 도달할 수 있음을 확인해 줍니다. 설치 프로그램이 사용 중인 포트를 건너뛰었다면 테스트하기 전에 충돌을 해결하세요. 로그 추적을 멈추려면 `Ctrl+C`를 누릅니다.

작업을 마치면 랩을 중지합니다.

```bash
docker compose down
```

단일 서비스 구성이나 다른 배포 방법은 설치 가이드를 따르세요.

## 리소스 및 커뮤니티

- **[문서](../):** 설정, 프로토콜, 운영, 통합, 레시피.
- **[보안 배포 가이드](../content/docs/operations/security-deployment.mdx):** 비공개 관리자 접근, 호스트 강화, 샌드박스 격리, 그리고 외부에 노출하기 전에 완료해야 할 체크리스트.
- **플러그인 작성:** 공개 Go SDK로 확장 기능을 개발하세요. 플러그인은 프로세스 내부에서 실행되므로, 소스를 검토하고 신뢰할 수 있는 버전으로 고정하세요.
- **[기여하기](../../CONTRIBUTING.md):** [행동 강령](../../CODE_OF_CONDUCT.md)에 따라 코드, 예제, 문서에 기여하세요. 취약점은 [SECURITY.md](../../SECURITY.md)를 통해 비공개로 제보해 주세요.

개발에는 [go.mod](../../go.mod)에 선언된 Go 버전과 Git, Make를 사용합니다. `make build`로 빌드하고, 런타임 변경 사항을 제출하기 전에 `make test.unit`, `go vet ./...`, `make validate-all`을 실행하세요. 개발 워크플로에서 통합 테스트와 그에 필요한 Docker 의존성을 다룹니다.

오픈소스 지원 프로그램을 통해 개발 도구를 지원해 주신 [JetBrains](https://jb.gg/OpenSourceSupport)에 감사드립니다.

[GNU General Public License v3.0](../../LICENSE)에 따라 라이선스가 부여됩니다.

Gideon은 Mario Candela가 만든 GPL-3.0 프로그램의 수정 버전입니다. 저작자 표시와 수정 고지는 [NOTICE](../../NOTICE)를 참고하세요.
