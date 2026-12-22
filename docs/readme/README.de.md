[English](../../README.md) · [简体中文](README.zh-CN.md) · [Русский](README.ru.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt-BR.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

![Gideon — Open-Source-Deception-Framework](../public/readme/cover.svg)

# Gideon

**Open-Source-Deception-Framework.**

Realistische Decoys bereitstellen. Angreiferverhalten beobachten. Interaktionen in Sicherheitsnachweise verwandeln.

[Schnellstart](#erste-schritte)

[![CI](https://github.com/harperaa/gideon/actions/workflows/main.yml/badge.svg)](https://github.com/harperaa/gideon/actions/workflows/main.yml)
[![License: GPL v3](https://img.shields.io/badge/License-GPL_v3-6930c3.svg)](../../LICENSE)
[![Go Reference](https://pkg.go.dev/badge/github.com/harperaa/gideon/v3.svg)](https://pkg.go.dev/github.com/harperaa/gideon/v3)
[![Mentioned in Awesome Go](https://awesome.re/mentioned-badge.svg)](https://github.com/avelino/awesome-go)

Gideon bietet Sicherheitsteams eine konfigurierbare Möglichkeit, Aktivitäten zu untersuchen, die sich gegen Decoy-Dienste richten. Sie legen fest, welche Umgebung ein Angreifer vorfindet, wie sie reagiert, und zeichnen die Interaktion für die Untersuchung auf. Das Framework lässt sich eigenständig betreiben oder an Gideon Platform anbinden.

## Warum Gideon

- **Decoys bereitstellen, die zu Ihrer Umgebung passen.** Definieren Sie Dienste, Routen und Antwortregeln in YAML. Nutzen Sie statische Handler für vorhersagbares Verhalten oder LLM-gestützte Antworten für adaptive Interaktionen. Erweitern Sie die Runtime mit vertrauenswürdigen Go-Plugins, wenn Sie eigenes Verhalten benötigen.
- **Beobachten, was nach dem Erstkontakt geschieht.** Erfassen Sie Nachweise aus Decoy-Interaktionen, je nach Protokoll einschließlich Befehlen, Details der HTTP-Anfragen und Sitzungskontext. Analysten erhalten so eine Aufzeichnung der gegen den Dienst gerichteten Aktivität als Grundlage für ihre Untersuchung.
- **Nachweise in Ihren Workflow einbinden.** Werten Sie Logs lokal aus, veröffentlichen Sie strukturierte Events an RabbitMQ oder aktivieren Sie das Reporting an Gideon Platform. Aktivieren Sie Prometheus-Metriken mit `core.prometheus.enabled: true`, um die Aktivität der Runtime zu überwachen; standardmäßig ist der Metrik-Listener deaktiviert und bindet keinen Port.

## In Aktion erleben

Sehen Sie, wie ein LLM-gestützter Decoy auf Eingaben eines Angreifers reagiert. Die Demo zeigt, wie generierte Antworten eine Interaktion über einen festen Satz von Befehls-Handlern hinaus aufrechterhalten können.

![Demo eines LLM-gestützten Gideon-Decoys, der auf Eingaben eines Angreifers reagiert](https://github.com/user-attachments/assets/4dbb9a67-6c12-49c5-82ac-9b3e340406ca)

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

Die Beispiele reichen von Bannern und ausgewählten Antworten bis hin zu interaktiven Dialogen. **LLM**-Beispiele setzen einen konfigurierten Provider voraus; WordPress nutzt ihn für seine Catch-all-Route. Prüfen Sie die Port-Mappings Ihrer Bereitstellung, wenn Sie weitere Beispiele aktivieren.

Das [Content-Pack](../../configurations/services/decoys) ergänzt statische Decoys für häufig gescannte Pfade, etwa Admin-Logins und offengelegte Dateien; alle enthaltenen Secrets sind synthetisch. `gideon scaffold --list` zeigt die [Decoy-Profile](../content/docs/recipes/decoy-profiles.mdx) (`web-stack`, `database`, `devops`, `enterprise`), und `gideon scaffold --profile web-stack --out ./my-decoys` schreibt eines in ein Verzeichnis. Der optionale [Live-Event-Stream](../content/docs/operations/live-events.mdx) überträgt jedes Event per Server-Sent Events an Ihr eigenes Dashboard.

## Erste Schritte

Sie benötigen **Git, eine Shell und Docker Engine mit Compose v2**. Verwenden Sie einen **isolierten Lab-Host**, auf dem alle konfigurierten Listener autorisiert sind: Der Installer startet ein Bündel von Beispieldiensten, darunter auch solche auf privilegierten Ports. Unter Linux kann er **Host-Networking** aktivieren; in diesem Modus bietet Docker keine Netzwerkisolation.

Verwenden Sie synthetische Zugangsdaten und lesen Sie den Leitfaden zur Produktionssicherheit, bevor Sie Dienste im Internet exponieren.

```bash
git clone https://github.com/harperaa/gideon.git
cd gideon
./install.sh --docker
```

Das Platform-Reporting ist optional. Lassen Sie das Platform-Token bei der Abfrage leer, um eigenständig zu arbeiten. Die Runtime validiert ihre Konfiguration, bevor sie Listener startet.

Testen Sie den standardmäßigen HTTP-Decoy und sehen Sie sich seine Logs an:

```bash
curl -i http://localhost:8080/
docker compose logs -f gideon
```

Das mitgelieferte HTTP-Beispiel auf Port 8080 antwortet mit **`401 Unauthorized`**. Das ist die konfigurierte Antwort des Decoys und bestätigt, dass der Listener erreichbar ist. Falls der Installer einen belegten Port übersprungen hat, beheben Sie den Konflikt vor dem Test. Mit `Ctrl+C` beenden Sie die Log-Ausgabe.

Stoppen Sie das Lab, wenn Sie fertig sind:

```bash
docker compose down
```

Für ein Setup mit nur einem Dienst oder eine andere Bereitstellungsmethode folgen Sie der Installationsanleitung.

## Ressourcen und Community

- **[Dokumentation](../):** Konfiguration, Protokolle, Betrieb, Integrationen und Rezepte.
- **Plugin-Entwicklung:** Erstellen Sie Erweiterungen mit dem öffentlichen Go-SDK. Plugins laufen im selben Prozess; prüfen Sie ihren Quellcode und pinnen Sie vertrauenswürdige Versionen.
- **[Mitwirken](../../CONTRIBUTING.md):** Tragen Sie Code, Beispiele oder Dokumentation gemäß dem [Verhaltenskodex](../../CODE_OF_CONDUCT.md) bei. Melden Sie Schwachstellen vertraulich über [SECURITY.md](../../SECURITY.md).

Für die Entwicklung benötigen Sie die in [go.mod](../../go.mod) deklarierte Go-Version sowie Git und Make. Bauen Sie mit `make build`; führen Sie `make test.unit`, `go vet ./...` und `make validate-all` aus, bevor Sie Änderungen an der Runtime einreichen. Der Entwicklungs-Workflow behandelt Integrationstests und ihre Docker-Abhängigkeiten.

Vielen Dank an [JetBrains](https://jb.gg/OpenSourceSupport) für die Unterstützung der Entwicklung mit Tools im Rahmen des Open-Source-Förderprogramms.

Lizenziert unter der [GNU General Public License v3.0](../../LICENSE).
