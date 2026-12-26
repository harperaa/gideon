[English](../../README.md) · [简体中文](README.zh-CN.md) · [Русский](README.ru.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt-BR.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

![Gideon — framework di deception open source](../public/readme/cover.svg)

# Gideon

**Framework di deception open source.**

Distribuisci decoy realistici. Osserva il comportamento degli attaccanti. Trasforma le interazioni in evidenze di sicurezza.

Gideon è basato su [Beelzebub](https://github.com/beelzebub-labs/beelzebub), un eccellente runtime di deception open source realizzato dal team di Beelzebub Labs. Un enorme grazie a tutto il team.

[Avvio rapido](#per-iniziare)

[![CI](https://github.com/harperaa/gideon/actions/workflows/main.yml/badge.svg)](https://github.com/harperaa/gideon/actions/workflows/main.yml)
[![License: GPL v3](https://img.shields.io/badge/License-GPL_v3-6930c3.svg)](../../LICENSE)
[![Go Reference](https://pkg.go.dev/badge/github.com/harperaa/gideon/v3.svg)](https://pkg.go.dev/github.com/harperaa/gideon/v3)
Gideon offre ai team di sicurezza un modo configurabile per studiare l'attività diretta verso servizi decoy. Definisci l'ambiente che l'attaccante si trova davanti, scegli come deve rispondere e registra l'interazione per l'analisi. Puoi eseguire il framework in autonomia oppure collegarlo a Gideon Platform.

## Perché Gideon

- **Distribuisci decoy adatti al tuo ambiente.** Definisci servizi, route e regole di risposta in YAML. Usa handler statici per un comportamento prevedibile oppure risposte generate da un LLM per interazioni adattive. Estendi il runtime con plugin Go attendibili quando ti serve un comportamento personalizzato.
- **Osserva cosa succede dopo il contatto.** Raccogli evidenze dalle interazioni con i decoy, tra cui comandi, dettagli delle richieste HTTP e contesto della sessione, a seconda del protocollo. Fornisci agli analisti una traccia dell'attività diretta verso il servizio a supporto delle indagini.
- **Porta le evidenze nel tuo flusso di lavoro.** Esamina i log in locale, pubblica eventi strutturati su RabbitMQ oppure abilita il reporting verso Gideon Platform. Abilita le metriche Prometheus con `core.prometheus.enabled: true` per monitorare l'attività del runtime; per impostazione predefinita il listener delle metriche è disabilitato e non occupa alcuna porta.
- **Segui gli eventi in tempo reale.** Attiva lo [stream di eventi in tempo reale](../content/docs/operations/live-events.mdx), opzionale, per inviare ogni evento alla tua dashboard tramite Server-Sent Events. Richiede un token bearer e, per impostazione predefinita, è in ascolto sull'interfaccia di loopback.

## Guardalo in azione

Avvia Gideon, poi sonda i suoi decoy SSH e HTTP. Gli handler statici rispondono senza un modello linguistico. I decoy basati su LLM possono sostenere un'interazione oltre un insieme fisso di handler di comandi.

<!-- ![Demo di Gideon che si avvia e risponde a una sonda SSH e HTTP](../public/readme/demo.gif) -->

## Come funziona

[![Le interazioni raggiungono i servizi decoy, ricevono risposte dal runtime di Gideon e producono eventi di sicurezza. La configurazione YAML alimenta il runtime dopo la validazione; i plugin Go vengono compilati nel runtime per estendere servizi e risposte. Gli eventi finiscono nei log, con reporting opzionale verso RabbitMQ o Platform, mentre Prometheus espone le metriche separatamente.](../public/readme/how-it-works.svg)](../public/readme/how-it-works.svg)

Definisci servizi e regole in YAML, valida la configurazione e avvia il runtime. I plugin Go attendibili vengono compilati nel runtime per estendere servizi e risposte. Ogni servizio gestisce le interazioni in ingresso ed emette evidenze attraverso l'output degli eventi configurato. Le risposte LLM richiedono un provider configurato; gli handler statici possono funzionare senza.

Il framework supporta **SSH, HTTP, TCP, TELNET, FTP e MCP**. I decoy MCP espongono strumenti esca che rendono osservabili le invocazioni sospette durante test controllati sugli agenti. Possono fornire evidenze di tentativi di prompt injection; non garantiscono il rilevamento di ogni tentativo.

Le opzioni di deployment comprendono un binario Go locale, Docker Compose e Kubernetes con Helm. Consulta la guida all'architettura per il comportamento del runtime e i limiti delle estensioni.

## Esplora i decoy

Parti da una delle **20 configurazioni di esempio** in [configurations/services](../../configurations/services). Apri un file YAML per esaminarne le regole e adattarlo al tuo ambiente.

| Categoria | Decoy di esempio |
| --- | --- |
| Accesso remoto | [SSH](../../configurations/services/ssh-22.yaml) · [SSH (LLM)](../../configurations/services/ssh-2222.yaml) · [TELNET](../../configurations/services/telnet-23.yaml) · [RDP](../../configurations/services/tcp-3389-rdp.yaml) · [VNC](../../configurations/services/tcp-5900-vnc.yaml) |
| Web | [WordPress (fallback LLM)](../../configurations/services/http-80.yaml) · [HTTP 401](../../configurations/services/http-8080.yaml) · [Metodi HTTP](../../configurations/services/http-methods-8081.yaml) · [Labirinto di directory Apache](../../configurations/services/http-maze-8888.yaml) |
| Database e cache | [MySQL](../../configurations/services/tcp-3306.yaml) · [PostgreSQL (LLM)](../../configurations/services/tcp-5432-postgresql-llm.yaml) · [SQL Server](../../configurations/services/tcp-1433-mssql.yaml) · [Redis](../../configurations/services/tcp-6379-redis.yaml) · [Memcached](../../configurations/services/tcp-11211-memcached.yaml) |
| Servizi di rete | [FTP](../../configurations/services/ftp-2121.yaml) · [SMB](../../configurations/services/tcp-445-smb.yaml) · [LDAP](../../configurations/services/tcp-389-ldap.yaml) |
| IoT | [MQTT](../../configurations/services/tcp-1883-mqtt.yaml) |
| Agenti AI | [Strumenti esca MCP](../../configurations/services/mcp-8000.yaml) |

Gli esempi spaziano da banner e risposte selezionate fino a scambi interattivi. Gli esempi **LLM** richiedono un provider configurato; WordPress lo usa per la sua route predefinita. Verifica la mappatura delle porte del tuo deployment quando abiliti altri esempi.

### Pacchetto di contenuti e profili di decoy

Il [pacchetto di contenuti](../../configurations/services/decoys) aggiunge decoy statici per i percorsi sondati dagli scanner: phpMyAdmin, Jenkins, Grafana, Tomcat Manager, login di router e di amministrazione, API di Docker e Kubernetes, endpoint di Actuator e file esposti come `.env` e `.git/config`. Tutti i segreti che contiene sono sintetici. Questi decoy si avviano solo quando li selezioni:

```bash
gideon scaffold --list
gideon scaffold --profile web-stack --out ./my-decoys
gideon run --conf-services ./my-decoys
```

I profili sono `web-stack`, `database`, `devops` ed `enterprise`. Consulta [Profili di decoy](../content/docs/recipes/decoy-profiles.mdx) per le porte, i percorsi e i punti in cui compaiono le credenziali acquisite.

## Gideon Dashboard

[Gideon Dashboard](https://github.com/harperaa/gideon-dashboard) è un'interfaccia web per gli eventi, le sessioni, gli artefatti e l'analista di Gideon. Cerca gli eventi, segui una sessione dall'inizio alla fine, esamina gli artefatti acquisiti e fai domande all'analista sull'attività. È un progetto separato che esegui in autonomia, in locale o su una rete privata.

**Non esporre mai la dashboard agli attaccanti o a Internet.** È uno strumento per operatori che può modificare la configurazione di Gideon. Leggi la relativa [guida al deployment sicuro](https://github.com/harperaa/gideon-dashboard/blob/main/docs/SECURITY-DEPLOYMENT.md) prima di configurarla.

Gli screenshot mostrano dati sintetici.

![Panoramica di Gideon Dashboard con i totali degli eventi, una cronologia degli attacchi per protocollo e i principali indirizzi di origine](https://raw.githubusercontent.com/harperaa/gideon-dashboard/REPLACE_SHA/docs/images/REPLACE_FILE_1.png)

![Vista di una sessione con i comandi eseguiti da un attaccante su un decoy, in ordine](https://raw.githubusercontent.com/harperaa/gideon-dashboard/REPLACE_SHA/docs/images/REPLACE_FILE_2.png)

![Pagina degli artefatti con hash, dimensione, tipo e origine di ogni file acquisito](https://raw.githubusercontent.com/harperaa/gideon-dashboard/REPLACE_SHA/docs/images/REPLACE_FILE_3.png)

![L'analista risponde alla domanda di un operatore su una sessione registrata](https://raw.githubusercontent.com/harperaa/gideon-dashboard/REPLACE_SHA/docs/images/REPLACE_FILE_4.png)

## Per iniziare

Ti servono **Git, una shell e Docker Engine con Compose v2**. Usa un **host di laboratorio isolato** e autorizzato per tutti i listener configurati: l'installer avvia un insieme di servizi di esempio, incluse porte privilegiate. Su Linux può abilitare la **rete dell'host**; in questa modalità Docker non fornisce isolamento di rete.

Usa credenziali sintetiche e leggi la guida alla sicurezza in produzione prima di esporre servizi su Internet.

```bash
git clone https://github.com/harperaa/gideon.git
cd gideon
./install.sh --docker
```

Il reporting verso Platform è facoltativo. Lascia vuoto il token di Platform quando ti viene richiesto per eseguire il framework in autonomia. Il runtime valida la propria configurazione prima di avviare i listener.

Prova il decoy HTTP predefinito ed esaminane i log:

```bash
curl -i http://localhost:8080/
docker compose logs -f gideon
```

Dovresti ricevere **`401 Unauthorized`** dall'esempio HTTP incluso sulla porta 8080. È la risposta configurata del decoy e conferma che il listener è raggiungibile. Se l'installer ha saltato una porta occupata, risolvi il conflitto prima di fare il test. Premi `Ctrl+C` per smettere di seguire i log.

Al termine, ferma il laboratorio:

```bash
docker compose down
```

Per una configurazione con un solo servizio o un altro metodo di deployment, segui la guida all'installazione.

## Risorse e community

- **[Documentazione](../):** configurazione, protocolli, operatività, integrazioni e ricette.
- **[Guida al deployment sicuro](../content/docs/operations/security-deployment.mdx):** accesso di amministrazione privato, hardening dell'host, isolamento della sandbox e una checklist da completare prima dell'esposizione.
- **Sviluppo di plugin:** crea estensioni con l'SDK Go pubblico. I plugin vengono eseguiti nello stesso processo; esaminane il codice sorgente e blocca le versioni attendibili.
- **[Contribuire](../../CONTRIBUTING.md):** contribuisci con codice, esempi o documentazione nel rispetto del [Codice di condotta](../../CODE_OF_CONDUCT.md). Segnala le vulnerabilità in privato tramite [SECURITY.md](../../SECURITY.md).

Per lo sviluppo, usa la versione di Go dichiarata in [go.mod](../../go.mod), Git e Make. Compila con `make build`; esegui `make test.unit`, `go vet ./...` e `make validate-all` prima di proporre modifiche al runtime. Il flusso di sviluppo tratta i test di integrazione e le relative dipendenze Docker.

Grazie a [JetBrains](https://jb.gg/OpenSourceSupport) per il sostegno allo sviluppo con i propri strumenti attraverso il programma di supporto all'open source.

Rilasciato sotto licenza [GNU General Public License v3.0](../../LICENSE).

Gideon è una versione modificata di un programma GPL-3.0 di Mario Candela. Consulta [NOTICE](../../NOTICE) per l'attribuzione e l'avviso di modifica.
