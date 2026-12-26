[English](../../README.md) · [简体中文](README.zh-CN.md) · [Русский](README.ru.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt-BR.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

![Gideon — framework di deception open source](../public/readme/cover.svg)

# Gideon

**Framework di deception open source.**

Distribuisci decoy realistici. Osserva il comportamento degli attaccanti. Trasforma le interazioni in evidenze di sicurezza.

Gideon è basato su [Beelzebub](https://github.com/beelzebub-labs/beelzebub), un eccellente runtime di deception open source realizzato dal team di Beelzebub Labs. Un enorme grazie a tutto il team.

[Installazione](#installazione)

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

![Demo di Gideon che si avvia e risponde a una sonda SSH e HTTP](../public/readme/demo.gif)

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

![Pagina panoramica con i totali degli eventi, una cronologia degli attacchi per protocollo, una mappa mondiale dell'origine degli attacchi e gli eventi in tempo reale](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-overview.png)

![Pagina delle sessioni con una cronologia delle azioni di un attaccante su sette servizi decoy](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-sessions.png)

![Pagina degli artefatti con l'analisi statica di un file acquisito: hash, punteggio di rischio, tipo di file e gli indirizzi trovati al suo interno](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-artifacts.png)

![Pagina della documentazione con un diagramma del flusso dei dati da un attaccante, attraverso un decoy, fino alla dashboard](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-documentation.png)

## Installazione

Segui l'**Opzione A** (Docker) o l'**Opzione B** (build dai sorgenti), poi **Verifica**. Esegui i comandi in ordine e prosegui solo quando il risultato corrisponde.

Usa un **host di laboratorio isolato** su cui sei autorizzato a eseguire tutti i listener configurati, e solo credenziali sintetiche. Prima che un decoy sia raggiungibile da Internet, completa la [guida al deployment sicuro](../content/docs/operations/security-deployment.mdx).

### Prerequisiti

- **Opzione A:** Git, Docker Engine e il plugin Docker Compose **2.24 o successivo**. `docker compose version` mostra la versione. Go non è necessario.
- **Opzione B:** Git, Make e Go **1.26.7 o successivo**, la versione indicata in [go.mod](../../go.mod). `go version` mostra la versione.
- **Porte libere per l'opzione A:** 22, 23, 80, 2222, 3306, 8080 e 8081. Per l'opzione B: 2222 e 8080.

### Opzione A: Docker Compose

1. Clona il repository.

   ```bash
   git clone https://github.com/harperaa/gideon.git
   cd gideon
   ```

   Risultato: la directory corrente contiene `docker-compose.yml`.

2. Crea l'immagine e avvia il container.

   ```bash
   docker compose up -d --build
   docker compose ps
   ```

   Risultato: lo stato di `gideon` inizia con `Up`.

Gideon viene eseguito nel container come utente non privilegiato 65532. Il suo file di log `/state/gideon.log` e l'identità dei tuoi decoy si trovano nel volume Docker `gideon_state`. Se una versione precedente li ha salvati nella directory `./state`, leggi [come conservarla](../content/docs/operations/docker.mdx) prima dell'avvio.

### Opzione B: build dai sorgenti

1. Clona il repository e compila il binario.

   ```bash
   git clone https://github.com/harperaa/gideon.git
   cd gideon
   make build
   ```

   Risultato: la directory corrente contiene il file `gideon`. Senza Make, `go build -o gideon .` crea lo stesso file.

2. Avvia due decoy che non richiedono privilegi di root.

   ```bash
   mkdir -p my-services
   cp configurations/services/http-8080.yaml configurations/services/ssh-2222.yaml my-services/
   ./gideon run --conf-services ./my-services
   ```

   Risultato: l'ultima riga dell'avvio contiene `Started 2 of 2 service(s)`. Gideon resta in esecuzione in questo terminale finché non premi `Ctrl+C`. Usa un secondo terminale per **Verifica**.

`./gideon run` senza `--conf-services` avvia tutti i servizi. Su Linux richiede root, perché alcuni usano porte inferiori a 1024.

### Verifica

1. Per l'opzione A, leggi il log. Per l'opzione B, leggi il terminale.

   ```bash
   docker compose logs gideon
   ```

   Risultato: l'output contiene `deception runtime framework` nella riga della versione e, per l'opzione A, `Started 20 of 20 service(s)`. In un terminale, il grande banner GIDEON precede la riga della versione. Nei log di Docker compare solo la riga della versione. Per copiare il file di log nella directory corrente, esegui `docker compose cp gideon:/state/gideon.log .`. L'immagine non ha una shell, quindi `docker compose exec` non può leggerlo.

2. Prova il decoy HTTP.

   ```bash
   curl -i http://localhost:8080/
   ```

   Risultato: la prima riga è `HTTP/1.1 401 Unauthorized`. È la risposta configurata del decoy.

3. Prova il decoy SSH. Accetta la chiave dell'host e inserisci la password `root`.

   ```bash
   ssh -p 2222 root@localhost
   ```

   Risultato: un prompt che inizia con `root@`. Digita `exit` per uscire. Questo decoy risponde ai comandi solo con una chiave LLM valida.

4. Ferma Gideon. Per l'opzione B, premi invece `Ctrl+C`.

   ```bash
   docker compose down
   ```

   Risultato: il container viene rimosso. Il volume con il log e l'identità resta. `docker compose down --volumes` elimina anche quello.

### Configurazione

- **`configurations/gideon.yaml`** contiene le impostazioni principali. Nessuna delle sue chiavi deve essere modificata. RabbitMQ, lo stream di eventi in tempo reale, Prometheus, il reporting verso Platform, l'acquisizione di artefatti, l'analista, l'arricchimento degli IP, la detonazione e i canary sono disattivati per impostazione predefinita.
- **`configurations/services/`** contiene un file YAML per ogni decoy. Gideon avvia tutti i servizi in questa directory.
- **`.env`** contiene variabili d'ambiente, che sovrascrivono `gideon.yaml`. Docker Compose legge questo file. È facoltativo: crealo con `touch .env && chmod 600 .env` quando ti serve. L'opzione B non legge `.env`: esporta le variabili nella shell che avvia Gideon.

Controlla la configurazione, poi applica una modifica a `.env`:

```bash
docker compose run --rm --entrypoint /main gideon validate
docker compose up -d --force-recreate
```

Risultato: il primo comando riporta `0 errors`. Per l'opzione B, usa `./gideon validate`.

### Facoltativo: decoy LLM e analista

Conserva chiavi e token nell'ambiente o in un file con modalità 0600, come `.env`. **Non scriverli mai in un file YAML di cui viene eseguito il commit in Git.**

**I decoy LLM** richiedono `OPEN_AI_SECRET_KEY=<your-key>` in `.env`. Le chiavi nei file di esempio sono segnaposto.

**L'analista** ti spiega le sessioni registrate. È disattivato per impostazione predefinita (`core.analyst.enabled: false`). Per attivarlo, aggiungi queste righe a `.env` con i tuoi valori:

```dotenv
GIDEON_ANALYST_ENABLED=true
GIDEON_ANALYST_PROVIDER=openai
GIDEON_ANALYST_HOST=https://llm.example.com/v1/chat/completions
GIDEON_ANALYST_MODEL=<model-name>
GIDEON_ANALYST_API_KEY=<your-key>
```

Risultato dopo il riavvio: il log contiene `Analyst enabled with provider openai`.

`GIDEON_ANALYST_PROVIDER` sovrascrive `core.analyst.provider`:

- `openai`: qualsiasi API compatibile con OpenAI. Host, modello e chiave sono obbligatori. L'input acquisito viene inviato a questo provider.
- `local`, il valore predefinito: un server Ollama. In Docker, imposta `GIDEON_ANALYST_HOST` sul suo indirizzo, perché `127.0.0.1` è il container stesso.
- `none`: nessun modello linguistico, solo analisi statica. Non servono host, modello o chiave.

Anche l'API di chat dell'analista è disattivata. `GIDEON_ANALYST_CHAT_ENABLED=true` la attiva e richiede `GIDEON_ANALYST_TOKEN=<random-token>`. Crea il token con `openssl rand -hex 32`. Consulta la [guida all'analista](../content/docs/operations/analyst.mdx).

### Problemi comuni

| Messaggio o sintomo | Causa | Soluzione |
| --- | --- | --- |
| `port is already allocated` o `address already in use` | Un altro programma usa la porta. | In `docker-compose.yml`, cambia il numero a sinistra della mappatura, per esempio `"22:22"` in `"10022:22"`. Poi esegui `docker compose up -d`. |
| `permission denied` per il socket del daemon Docker | Il tuo utente non ha accesso a Docker. | Esegui `sudo usermod -aG docker "$USER"`, esci dalla sessione e accedi di nuovo. Questo gruppo ha gli stessi poteri di root. |
| `open ./logs: permission denied` o `open /state/gideon.log: permission denied` | L'immagine è più vecchia di `docker-compose.yml`, oppure `GIDEON_STATE_VOLUME` indica una directory dell'host che non appartiene all'UID 65532. | Esegui `docker compose up -d --build`. Per una directory dell'host, esegui prima `sudo chown 65532:65532 <directory>`. |
| Nessun banner grande in `docker logs` | `core.banner: auto` mostra solo la riga della versione quando non c'è un terminale. | Non è un errore. Per il banner, imposta `core.banner: always` ed esegui `docker compose restart`. |
| `The decoys use fallback names` | I nomi sono stati creati senza un modello linguistico. | È un avviso, e i decoy funzionano. Per nomi migliori, attiva l'analista con un modello ed esegui `docker compose down`, poi `docker compose run --rm --entrypoint /main gideon identity regenerate --llm`, poi `docker compose up -d`. |
| `runtime configuration validation failed` | Manca un valore obbligatorio, come `GIDEON_ANALYST_API_KEY` per `openai`, o `GIDEON_ANALYST_TOKEN` quando l'API di chat è attiva. | Esegui `docker compose run --rm --entrypoint /main gideon validate`. Imposta la variabile indicata dall'errore. |

## Risorse e community

- **[Documentazione](../):** configurazione, protocolli, operatività, integrazioni e ricette.
- **[Guida al deployment sicuro](../content/docs/operations/security-deployment.mdx):** accesso di amministrazione privato, hardening dell'host, isolamento della sandbox e una checklist da completare prima dell'esposizione.
- **Sviluppo di plugin:** crea estensioni con l'SDK Go pubblico. I plugin vengono eseguiti nello stesso processo; esaminane il codice sorgente e blocca le versioni attendibili.
- **[Contribuire](../../CONTRIBUTING.md):** contribuisci con codice, esempi o documentazione nel rispetto del [Codice di condotta](../../CODE_OF_CONDUCT.md). Segnala le vulnerabilità in privato tramite [SECURITY.md](../../SECURITY.md).

Per lo sviluppo, usa la versione di Go dichiarata in [go.mod](../../go.mod), Git e Make. Compila con `make build`; esegui `make test.unit`, `go vet ./...` e `make validate-all` prima di proporre modifiche al runtime. Il flusso di sviluppo tratta i test di integrazione e le relative dipendenze Docker.

Grazie a [JetBrains](https://jb.gg/OpenSourceSupport) per il sostegno allo sviluppo con i propri strumenti attraverso il programma di supporto all'open source.

Rilasciato sotto licenza [GNU General Public License v3.0](../../LICENSE).

Gideon è una versione modificata di un programma GPL-3.0 di Mario Candela. Consulta [NOTICE](../../NOTICE) per l'attribuzione e l'avviso di modifica.
