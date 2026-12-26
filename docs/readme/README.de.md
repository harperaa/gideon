[English](../../README.md) · [简体中文](README.zh-CN.md) · [Русский](README.ru.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt-BR.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

![Gideon — Open-Source-Deception-Framework](../public/readme/cover.svg)

# Gideon

**Open-Source-Deception-Framework.**

Realistische Decoys bereitstellen. Angreiferverhalten beobachten. Interaktionen in Sicherheitsnachweise verwandeln.

Gideon baut auf [Beelzebub](https://github.com/beelzebub-labs/beelzebub) auf, einer hervorragenden Open-Source-Deception-Runtime des Teams von Beelzebub Labs. Ein riesiges Dankeschön an das Team.

[Installation](#installation)

[![CI](https://github.com/harperaa/gideon/actions/workflows/main.yml/badge.svg)](https://github.com/harperaa/gideon/actions/workflows/main.yml)
[![License: GPL v3](https://img.shields.io/badge/License-GPL_v3-6930c3.svg)](../../LICENSE)
[![Go Reference](https://pkg.go.dev/badge/github.com/harperaa/gideon/v3.svg)](https://pkg.go.dev/github.com/harperaa/gideon/v3)
Gideon bietet Sicherheitsteams eine konfigurierbare Möglichkeit, Aktivitäten zu untersuchen, die sich gegen Decoy-Dienste richten. Sie legen fest, welche Umgebung ein Angreifer vorfindet, wie sie reagiert, und zeichnen die Interaktion für die Untersuchung auf. Das Framework lässt sich eigenständig betreiben oder an Gideon Platform anbinden.

## Warum Gideon

- **Decoys bereitstellen, die zu Ihrer Umgebung passen.** Definieren Sie Dienste, Routen und Antwortregeln in YAML. Nutzen Sie statische Handler für vorhersagbares Verhalten oder LLM-gestützte Antworten für adaptive Interaktionen. Erweitern Sie die Runtime mit vertrauenswürdigen Go-Plugins, wenn Sie eigenes Verhalten benötigen.
- **Beobachten, was nach dem Erstkontakt geschieht.** Erfassen Sie Nachweise aus Decoy-Interaktionen, je nach Protokoll einschließlich Befehlen, Details der HTTP-Anfragen und Sitzungskontext. Analysten erhalten so eine Aufzeichnung der gegen den Dienst gerichteten Aktivität als Grundlage für ihre Untersuchung.
- **Nachweise in Ihren Workflow einbinden.** Werten Sie Logs lokal aus, veröffentlichen Sie strukturierte Events an RabbitMQ oder aktivieren Sie das Reporting an Gideon Platform. Aktivieren Sie Prometheus-Metriken mit `core.prometheus.enabled: true`, um die Aktivität der Runtime zu überwachen; standardmäßig ist der Metrik-Listener deaktiviert und bindet keinen Port.
- **Events live verfolgen.** Aktivieren Sie den optionalen [Live-Event-Stream](../content/docs/operations/live-events.mdx), um jedes Event per Server-Sent Events an Ihr eigenes Dashboard zu übertragen. Er erfordert ein Bearer-Token und lauscht standardmäßig auf der Loopback-Schnittstelle.

## In Aktion erleben

Starten Sie Gideon und sprechen Sie dann die SSH- und HTTP-Decoys an. Statische Handler antworten ohne Sprachmodell. LLM-gestützte Decoys können eine Interaktion über einen festen Satz von Befehls-Handlern hinaus aufrechterhalten.

![Demo: Gideon startet und beantwortet eine SSH- und eine HTTP-Anfrage](../public/readme/demo.gif)

## So funktioniert es

[![Interaktionen erreichen Decoy-Dienste, erhalten Antworten von der Gideon-Runtime und erzeugen Sicherheits-Events. Die YAML-Konfiguration gelangt über die Validierung in die Runtime; Go-Plugins werden in die Runtime einkompiliert und erweitern Dienste und Antworten. Events gehen in Logs, optional mit Reporting an RabbitMQ oder Platform, während Prometheus Metriken getrennt bereitstellt.](../public/readme/how-it-works.svg)](../public/readme/how-it-works.svg)

Definieren Sie Dienste und Regeln in YAML, validieren Sie die Konfiguration und starten Sie die Runtime. Vertrauenswürdige Go-Plugins werden in die Runtime einkompiliert und erweitern Dienste und Antworten. Jeder Dienst verarbeitet eingehende Interaktionen und gibt Nachweise über die konfigurierte Event-Ausgabe aus. LLM-Antworten setzen einen konfigurierten Provider voraus; statische Handler kommen ohne aus.

Das Framework unterstützt **SSH, HTTP, TCP, TELNET, FTP und MCP**. MCP-Decoys stellen Köder-Tools bereit, die verdächtige Aufrufe bei kontrollierten Agententests beobachtbar machen. Sie können Hinweise auf Prompt-Injection-Versuche liefern; eine Erkennung jedes Versuchs garantieren sie nicht.

Zu den Bereitstellungsoptionen gehören ein lokales Go-Binary, Docker Compose und Kubernetes mit Helm. Das Laufzeitverhalten und die Grenzen der Erweiterbarkeit beschreibt der Architekturleitfaden.

## Die Decoys erkunden

Beginnen Sie mit einer der **20 Beispielkonfigurationen** in [configurations/services](../../configurations/services). Öffnen Sie eine YAML-Datei, um ihre Regeln einzusehen und an Ihre Umgebung anzupassen.

| Kategorie | Beispiel-Decoys |
| --- | --- |
| Fernzugriff | [SSH](../../configurations/services/ssh-22.yaml) · [SSH (LLM)](../../configurations/services/ssh-2222.yaml) · [TELNET](../../configurations/services/telnet-23.yaml) · [RDP](../../configurations/services/tcp-3389-rdp.yaml) · [VNC](../../configurations/services/tcp-5900-vnc.yaml) |
| Web | [WordPress (LLM-Fallback)](../../configurations/services/http-80.yaml) · [HTTP 401](../../configurations/services/http-8080.yaml) · [HTTP-Methoden](../../configurations/services/http-methods-8081.yaml) · [Apache-Verzeichnislabyrinth](../../configurations/services/http-maze-8888.yaml) |
| Datenbanken & Caches | [MySQL](../../configurations/services/tcp-3306.yaml) · [PostgreSQL (LLM)](../../configurations/services/tcp-5432-postgresql-llm.yaml) · [SQL Server](../../configurations/services/tcp-1433-mssql.yaml) · [Redis](../../configurations/services/tcp-6379-redis.yaml) · [Memcached](../../configurations/services/tcp-11211-memcached.yaml) |
| Netzwerkdienste | [FTP](../../configurations/services/ftp-2121.yaml) · [SMB](../../configurations/services/tcp-445-smb.yaml) · [LDAP](../../configurations/services/tcp-389-ldap.yaml) |
| IoT | [MQTT](../../configurations/services/tcp-1883-mqtt.yaml) |
| KI-Agenten | [MCP-Köder-Tools](../../configurations/services/mcp-8000.yaml) |

Die Beispiele reichen von Bannern und ausgewählten Antworten bis hin zu interaktiven Dialogen. **LLM**-Beispiele setzen einen konfigurierten Provider voraus; WordPress nutzt ihn für seine Auffangroute. Prüfen Sie die Port-Mappings Ihrer Bereitstellung, wenn Sie weitere Beispiele aktivieren.

### Decoy-Inhaltspaket und Profile

Das [Inhaltspaket](../../configurations/services/decoys) ergänzt statische Decoys für Pfade, die Scanner abfragen: phpMyAdmin, Jenkins, Grafana, Tomcat Manager, Router- und Admin-Logins, Docker- und Kubernetes-APIs, Actuator-Endpunkte sowie offengelegte Dateien wie `.env` und `.git/config`. Alle enthaltenen Secrets sind synthetisch. Diese Decoys starten nur, wenn Sie sie auswählen:

```bash
gideon scaffold --list
gideon scaffold --profile web-stack --out ./my-decoys
gideon run --conf-services ./my-decoys
```

Die Profile sind `web-stack`, `database`, `devops` und `enterprise`. Unter [Decoy-Profile](../content/docs/recipes/decoy-profiles.mdx) finden Sie die Ports und Pfade und erfahren, wo erfasste Zugangsdaten erscheinen.

## Gideon Dashboard

[Gideon Dashboard](https://github.com/harperaa/gideon-dashboard) ist eine Weboberfläche für die Events, Sitzungen, Artefakte und den Analysten von Gideon. Durchsuchen Sie Events, verfolgen Sie eine Sitzung von Anfang bis Ende, untersuchen Sie erfasste Artefakte und stellen Sie dem Analysten Fragen zur Aktivität. Es ist ein separates Projekt, das Sie selbst betreiben, lokal oder in einem privaten Netzwerk.

**Machen Sie das Dashboard niemals für Angreifer oder aus dem Internet erreichbar.** Es ist ein Werkzeug für Betreiber, das die Konfiguration von Gideon ändern kann. Lesen Sie den zugehörigen [Leitfaden zur sicheren Bereitstellung](https://github.com/harperaa/gideon-dashboard/blob/main/docs/SECURITY-DEPLOYMENT.md), bevor Sie es einrichten.

Die Screenshots zeigen synthetische Daten.

![Übersichtsseite mit Event-Summen, einem Angriffsverlauf nach Protokoll, einer Weltkarte der Angriffsherkunft und Live-Events](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-overview.png)

![Sitzungsseite mit einer Zeitleiste der Aktivitäten eines Angreifers auf sieben Decoy-Diensten](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-sessions.png)

![Artefaktseite mit der statischen Analyse einer erfassten Datei: Hashes, Risikobewertung, Dateityp und die darin gefundenen Adressen](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-artifacts.png)

![Dokumentationsseite mit einem Diagramm des Datenflusses von einem Angreifer über einen Decoy bis zum Dashboard](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-documentation.png)

## Installation

Folgen Sie **Option A** (Docker) oder **Option B** (Build aus dem Quellcode) und danach **Überprüfen**. Führen Sie die Befehle der Reihe nach aus und fahren Sie erst fort, wenn das Ergebnis übereinstimmt.

Verwenden Sie einen **isolierten Lab-Host**, auf dem Sie alle konfigurierten Listener betreiben dürfen, und ausschließlich synthetische Zugangsdaten. Bevor ein Decoy aus dem Internet erreichbar ist, arbeiten Sie den [Leitfaden zur sicheren Bereitstellung](../content/docs/operations/security-deployment.mdx) vollständig durch.

### Voraussetzungen

- **Option A:** Git, Docker Engine und das Docker-Compose-Plugin **2.24 oder neuer**. `docker compose version` zeigt die Version an. Go wird nicht benötigt.
- **Option B:** Git, Make und Go **1.26.7 oder neuer**, die Version aus [go.mod](../../go.mod). `go version` zeigt die Version an.
- **Freie Ports für Option A:** 22, 23, 80, 2222, 3306, 8080 und 8081. Für Option B: 2222 und 8080.

### Option A: Docker Compose

1. Klonen Sie das Repository.

   ```bash
   git clone https://github.com/harperaa/gideon.git
   cd gideon
   ```

   Ergebnis: Das aktuelle Verzeichnis enthält `docker-compose.yml`.

2. Bauen Sie das Image und starten Sie den Container.

   ```bash
   docker compose up -d --build
   docker compose ps
   ```

   Ergebnis: Der Status von `gideon` beginnt mit `Up`.

Gideon läuft im Container als unprivilegierter Benutzer 65532. Die Logdatei `/state/gideon.log` und die Identität Ihrer Decoys liegen im Docker-Volume `gideon_state`. Wenn eine frühere Version sie im Verzeichnis `./state` gespeichert hat, lesen Sie vor dem Start, [wie Sie es behalten](../content/docs/operations/docker.mdx).

### Option B: Build aus dem Quellcode

1. Klonen Sie das Repository und bauen Sie das Binary.

   ```bash
   git clone https://github.com/harperaa/gideon.git
   cd gideon
   make build
   ```

   Ergebnis: Das aktuelle Verzeichnis enthält die Datei `gideon`. Ohne Make erzeugt `go build -o gideon .` dieselbe Datei.

2. Starten Sie zwei Decoys, die keine Root-Rechte benötigen.

   ```bash
   mkdir -p my-services
   cp configurations/services/http-8080.yaml configurations/services/ssh-2222.yaml my-services/
   ./gideon run --conf-services ./my-services
   ```

   Ergebnis: Die letzte Zeile beim Start enthält `Started 2 of 2 service(s)`. Gideon läuft in diesem Terminal, bis Sie `Ctrl+C` drücken. Verwenden Sie für **Überprüfen** ein zweites Terminal.

`./gideon run` ohne `--conf-services` startet alle Dienste. Unter Linux erfordert das Root-Rechte, weil einige davon Ports unter 1024 verwenden.

### Überprüfen

1. Lesen Sie bei Option A das Log, bei Option B das Terminal.

   ```bash
   docker compose logs gideon
   ```

   Ergebnis: Die Ausgabe enthält `deception runtime framework` in der Versionszeile und bei Option A `Started 20 of 20 service(s)`. In einem Terminal steht das große GIDEON-Banner vor der Versionszeile. In Docker-Logs erscheint nur die Versionszeile. Um die Logdatei in das aktuelle Verzeichnis zu kopieren, führen Sie `docker compose cp gideon:/state/gideon.log .` aus. Das Image hat keine Shell, daher kann `docker compose exec` sie nicht lesen.

2. Testen Sie den HTTP-Decoy.

   ```bash
   curl -i http://localhost:8080/
   ```

   Ergebnis: Die erste Zeile lautet `HTTP/1.1 401 Unauthorized`. Das ist die konfigurierte Antwort des Decoys.

3. Testen Sie den SSH-Decoy. Akzeptieren Sie den Host-Key und geben Sie das Passwort `root` ein.

   ```bash
   ssh -p 2222 root@localhost
   ```

   Ergebnis: ein Prompt, der mit `root@` beginnt. Geben Sie `exit` ein, um die Sitzung zu beenden. Dieser Decoy beantwortet Befehle nur mit einem gültigen LLM-Schlüssel.

4. Stoppen Sie Gideon. Drücken Sie bei Option B stattdessen `Ctrl+C`.

   ```bash
   docker compose down
   ```

   Ergebnis: Der Container ist entfernt. Das Volume mit dem Log und der Identität bleibt erhalten. `docker compose down --volumes` löscht es ebenfalls.

### Konfiguration

- **`configurations/gideon.yaml`** enthält die Kerneinstellungen. Kein Schlüssel darin muss geändert werden. RabbitMQ, der Live-Event-Stream, Prometheus, das Platform-Reporting, die Artefakterfassung, der Analyst, die IP-Anreicherung, die Detonation und Canaries sind standardmäßig ausgeschaltet.
- **`configurations/services/`** enthält eine YAML-Datei pro Decoy. Gideon startet jeden Dienst in diesem Verzeichnis.
- **`.env`** enthält Umgebungsvariablen, die `gideon.yaml` überschreiben. Docker Compose liest diese Datei. Sie ist optional: Legen Sie sie bei Bedarf mit `touch .env && chmod 600 .env` an. Option B liest `.env` nicht: Exportieren Sie die Variablen in der Shell, die Gideon startet.

Prüfen Sie die Konfiguration und wenden Sie danach eine Änderung in `.env` an:

```bash
docker compose run --rm --entrypoint /main gideon validate
docker compose up -d --force-recreate
```

Ergebnis: Der erste Befehl meldet `0 errors`. Verwenden Sie bei Option B `./gideon validate`.

### Optional: LLM-Decoys und der Analyst

Bewahren Sie Schlüssel und Tokens in der Umgebung oder in einer Datei mit dem Modus 0600 auf, etwa in `.env`. **Schreiben Sie sie niemals in eine YAML-Datei, die in Git committet wird.**

**LLM-Decoys** benötigen `OPEN_AI_SECRET_KEY=<your-key>` in `.env`. Die Schlüssel in den Beispieldateien sind Platzhalter.

**Der Analyst** erklärt Ihnen aufgezeichnete Sitzungen. Er ist standardmäßig ausgeschaltet (`core.analyst.enabled: false`). Um ihn einzuschalten, fügen Sie diese Zeilen mit Ihren eigenen Werten zu `.env` hinzu:

```dotenv
GIDEON_ANALYST_ENABLED=true
GIDEON_ANALYST_PROVIDER=openai
GIDEON_ANALYST_HOST=https://llm.example.com/v1/chat/completions
GIDEON_ANALYST_MODEL=<model-name>
GIDEON_ANALYST_API_KEY=<your-key>
```

Ergebnis nach dem Neustart: Das Log enthält `Analyst enabled with provider openai`.

`GIDEON_ANALYST_PROVIDER` überschreibt `core.analyst.provider`:

- `openai`: jede OpenAI-kompatible API. Host, Modell und Schlüssel sind erforderlich. Erfasste Eingaben werden an diesen Provider gesendet.
- `local`, der Standard: ein Ollama-Server. Setzen Sie in Docker `GIDEON_ANALYST_HOST` auf dessen Adresse, weil `127.0.0.1` der Container selbst ist.
- `none`: kein Sprachmodell, nur statische Analyse. Host, Modell und Schlüssel werden nicht benötigt.

Die Chat-API des Analysten ist ebenfalls ausgeschaltet. `GIDEON_ANALYST_CHAT_ENABLED=true` schaltet sie ein und erfordert `GIDEON_ANALYST_TOKEN=<random-token>`. Erzeugen Sie das Token mit `openssl rand -hex 32`. Siehe den [Leitfaden zum Analysten](../content/docs/operations/analyst.mdx).

### Häufige Fehler

| Meldung oder Symptom | Ursache | Lösung |
| --- | --- | --- |
| `port is already allocated` oder `address already in use` | Ein anderes Programm verwendet den Port. | Ändern Sie in `docker-compose.yml` die linke Zahl der Zuordnung, etwa `"22:22"` in `"10022:22"`. Führen Sie dann `docker compose up -d` aus. |
| `permission denied` für den Socket des Docker-Daemons | Ihr Benutzer hat keinen Zugriff auf Docker. | Führen Sie `sudo usermod -aG docker "$USER"` aus, melden Sie sich ab und wieder an. Diese Gruppe hat dieselben Rechte wie root. |
| `open ./logs: permission denied` oder `open /state/gideon.log: permission denied` | Das Image ist älter als `docker-compose.yml`, oder `GIDEON_STATE_VOLUME` nennt ein Host-Verzeichnis, das nicht der UID 65532 gehört. | Führen Sie `docker compose up -d --build` aus. Bei einem Host-Verzeichnis führen Sie vorher `sudo chown 65532:65532 <directory>` aus. |
| Kein großes Banner in `docker logs` | `core.banner: auto` gibt ohne Terminal nur die Versionszeile aus. | Das ist kein Fehler. Setzen Sie für das Banner `core.banner: always` und führen Sie `docker compose restart` aus. |
| `The decoys use fallback names` | Die Namen wurden ohne Sprachmodell erzeugt. | Das ist eine Warnung, und die Decoys funktionieren. Für bessere Namen schalten Sie den Analysten mit einem Modell ein und führen Sie `docker compose down` aus, dann `docker compose run --rm --entrypoint /main gideon identity regenerate --llm`, dann `docker compose up -d`. |
| `runtime configuration validation failed` | Ein erforderlicher Wert fehlt, etwa `GIDEON_ANALYST_API_KEY` für `openai` oder `GIDEON_ANALYST_TOKEN` bei eingeschalteter Chat-API. | Führen Sie `docker compose run --rm --entrypoint /main gideon validate` aus. Setzen Sie die Variable, die der Fehler nennt. |

## Ressourcen und Community

- **[Dokumentation](../):** Konfiguration, Protokolle, Betrieb, Integrationen und Rezepte.
- **[Leitfaden zur sicheren Bereitstellung](../content/docs/operations/security-deployment.mdx):** privater Admin-Zugang, Host-Härtung, Sandbox-Isolierung und eine Checkliste, die Sie vor der Exponierung abarbeiten.
- **Plugin-Entwicklung:** Erstellen Sie Erweiterungen mit dem öffentlichen Go-SDK. Plugins laufen im selben Prozess; prüfen Sie ihren Quellcode und pinnen Sie vertrauenswürdige Versionen.
- **[Mitwirken](../../CONTRIBUTING.md):** Tragen Sie Code, Beispiele oder Dokumentation gemäß dem [Verhaltenskodex](../../CODE_OF_CONDUCT.md) bei. Melden Sie Schwachstellen vertraulich über [SECURITY.md](../../SECURITY.md).

Für die Entwicklung benötigen Sie die in [go.mod](../../go.mod) deklarierte Go-Version sowie Git und Make. Bauen Sie mit `make build`; führen Sie `make test.unit`, `go vet ./...` und `make validate-all` aus, bevor Sie Änderungen an der Runtime einreichen. Der Entwicklungs-Workflow behandelt Integrationstests und ihre Docker-Abhängigkeiten.

Vielen Dank an [JetBrains](https://jb.gg/OpenSourceSupport) für die Unterstützung der Entwicklung mit Tools im Rahmen des Open-Source-Förderprogramms.

Lizenziert unter der [GNU General Public License v3.0](../../LICENSE).

Gideon ist eine modifizierte Version eines GPL-3.0-Programms von Mario Candela. Die Urheberangaben und den Hinweis auf die Änderungen finden Sie in [NOTICE](../../NOTICE).
