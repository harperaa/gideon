[English](../../README.md) · [简体中文](README.zh-CN.md) · [Русский](README.ru.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt-BR.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

![Gideon — framework de déception open source](../public/readme/cover.svg)

# Gideon

**Framework de déception open source.**

Déployez des leurres réalistes. Observez le comportement des attaquants. Transformez les interactions en preuves de sécurité.

Gideon est construit sur [Beelzebub](https://github.com/beelzebub-labs/beelzebub), un excellent runtime de déception open source créé par l'équipe de Beelzebub Labs. Un immense merci à toute l'équipe.

[Installation](#installation)

[![CI](https://github.com/harperaa/gideon/actions/workflows/main.yml/badge.svg)](https://github.com/harperaa/gideon/actions/workflows/main.yml)
[![License: GPL v3](https://img.shields.io/badge/License-GPL_v3-6930c3.svg)](../../LICENSE)
[![Go Reference](https://pkg.go.dev/badge/github.com/harperaa/gideon/v3.svg)](https://pkg.go.dev/github.com/harperaa/gideon/v3)
Gideon offre aux équipes de sécurité un moyen configurable d'étudier l'activité dirigée contre des services leurres. Définissez l'environnement auquel l'attaquant est confronté, choisissez la manière dont il répond et capturez l'interaction à des fins d'investigation. Exécutez le framework de façon autonome ou connectez-le à Gideon Platform.

## Pourquoi Gideon

- **Déployez des leurres adaptés à votre environnement.** Définissez les services, les routes et les règles de réponse en YAML. Utilisez des handlers statiques pour un comportement prévisible ou des réponses générées par LLM pour des interactions adaptatives. Étendez le runtime avec des plugins Go de confiance lorsque vous avez besoin d'un comportement sur mesure.
- **Observez ce qui se passe après le premier contact.** Capturez les preuves issues des interactions avec les leurres, notamment les commandes, le détail des requêtes HTTP et le contexte de session, selon le protocole. Fournissez aux analystes une trace de l'activité dirigée contre le service pour étayer l'investigation.
- **Intégrez les preuves à votre workflow.** Inspectez les logs en local, publiez des événements structurés vers RabbitMQ ou activez la remontée vers Gideon Platform. Activez les métriques Prometheus avec `core.prometheus.enabled: true` pour surveiller l'activité du runtime ; par défaut, le listener de métriques est désactivé et n'ouvre aucun port.
- **Suivez les événements en direct.** Activez le [flux d'événements en direct](../content/docs/operations/live-events.mdx), facultatif, pour envoyer chaque événement à votre propre tableau de bord via Server-Sent Events. Il exige un jeton bearer et écoute par défaut sur l'interface de loopback.

## Voyez-le en action

Démarrez Gideon, puis sondez ses leurres SSH et HTTP. Les handlers statiques répondent sans modèle de langage. Les leurres propulsés par LLM peuvent prolonger une interaction au-delà d'un ensemble figé de handlers de commandes.

![Démo de Gideon qui démarre et répond à un sondage SSH et HTTP](../public/readme/demo.gif)

## Fonctionnement

[![Les interactions atteignent les services leurres, reçoivent des réponses du runtime Gideon et produisent des événements de sécurité. La configuration YAML alimente le runtime après validation ; les plugins Go sont compilés dans le runtime pour étendre les services et les réponses. Les événements sont envoyés vers les logs, avec remontée optionnelle vers RabbitMQ ou Platform, tandis que Prometheus expose les métriques séparément.](../public/readme/how-it-works.svg)](../public/readme/how-it-works.svg)

Définissez les services et les règles en YAML, validez la configuration, puis démarrez le runtime. Les plugins Go de confiance sont compilés dans le runtime pour étendre les services et les réponses. Chaque service traite les interactions entrantes et émet des preuves via la sortie d'événements configurée. Les réponses LLM nécessitent un fournisseur configuré ; les handlers statiques peuvent fonctionner sans.

Le framework prend en charge **SSH, HTTP, TCP, TELNET, FTP et MCP**. Les leurres MCP exposent des outils appâts qui rendent observables les invocations suspectes lors de tests d'agents en environnement contrôlé. Ils peuvent fournir des preuves de tentatives d'injection de prompt ; ils ne garantissent pas la détection de chaque tentative.

Les options de déploiement comprennent un binaire Go local, Docker Compose et Kubernetes avec Helm. Consultez le guide d'architecture pour le comportement du runtime et les limites d'extension.

## Explorez les leurres

Commencez par l'une des **20 configurations d'exemple** de [configurations/services](../../configurations/services). Ouvrez un fichier YAML pour examiner ses règles et l'adapter à votre environnement.

| Catégorie | Exemples de leurres |
| --- | --- |
| Accès distant | [SSH](../../configurations/services/ssh-22.yaml) · [SSH (LLM)](../../configurations/services/ssh-2222.yaml) · [TELNET](../../configurations/services/telnet-23.yaml) · [RDP](../../configurations/services/tcp-3389-rdp.yaml) · [VNC](../../configurations/services/tcp-5900-vnc.yaml) |
| Web | [WordPress (repli LLM)](../../configurations/services/http-80.yaml) · [HTTP 401](../../configurations/services/http-8080.yaml) · [Méthodes HTTP](../../configurations/services/http-methods-8081.yaml) · [Labyrinthe de répertoires Apache](../../configurations/services/http-maze-8888.yaml) |
| Bases de données et caches | [MySQL](../../configurations/services/tcp-3306.yaml) · [PostgreSQL (LLM)](../../configurations/services/tcp-5432-postgresql-llm.yaml) · [SQL Server](../../configurations/services/tcp-1433-mssql.yaml) · [Redis](../../configurations/services/tcp-6379-redis.yaml) · [Memcached](../../configurations/services/tcp-11211-memcached.yaml) |
| Services réseau | [FTP](../../configurations/services/ftp-2121.yaml) · [SMB](../../configurations/services/tcp-445-smb.yaml) · [LDAP](../../configurations/services/tcp-389-ldap.yaml) |
| IoT | [MQTT](../../configurations/services/tcp-1883-mqtt.yaml) |
| Agents IA | [Outils appâts MCP](../../configurations/services/mcp-8000.yaml) |

Les exemples vont de simples bannières et réponses ciblées à des échanges interactifs. Les exemples **LLM** nécessitent un fournisseur configuré ; WordPress l'utilise pour sa route par défaut. Vérifiez les mappages de ports de votre déploiement avant d'activer des exemples supplémentaires.

### Pack de contenu et profils de leurres

Le [pack de contenu](../../configurations/services/decoys) ajoute des leurres statiques pour les chemins que sondent les scanners : phpMyAdmin, Jenkins, Grafana, Tomcat Manager, pages de connexion de routeurs et d'administration, API Docker et Kubernetes, endpoints Actuator et fichiers exposés tels que `.env` et `.git/config`. Tous les secrets qu'il contient sont synthétiques. Ces leurres ne démarrent que si vous les sélectionnez :

```bash
gideon scaffold --list
gideon scaffold --profile web-stack --out ./my-decoys
gideon run --conf-services ./my-decoys
```

Les profils sont `web-stack`, `database`, `devops` et `enterprise`. Consultez [Profils de leurres](../content/docs/recipes/decoy-profiles.mdx) pour connaître les ports, les chemins et l'endroit où apparaissent les identifiants capturés.

## Gideon Dashboard

[Gideon Dashboard](https://github.com/harperaa/gideon-dashboard) est une interface web pour les événements, les sessions, les artefacts et l'analyste de Gideon. Recherchez des événements, suivez une session du début à la fin, inspectez les artefacts capturés et interrogez l'analyste sur l'activité. C'est un projet distinct que vous exécutez vous-même, en local ou sur un réseau privé.

**N'exposez jamais le tableau de bord aux attaquants ni à Internet.** C'est un outil destiné aux opérateurs, qui peut modifier la configuration de Gideon. Lisez son [guide de déploiement sécurisé](https://github.com/harperaa/gideon-dashboard/blob/main/docs/SECURITY-DEPLOYMENT.md) avant de l'installer.

Les captures d'écran montrent des données synthétiques.

![Page de vue d'ensemble avec le nombre total d'événements, une chronologie des attaques par protocole, une carte mondiale de l'origine des attaques et les événements en direct](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-overview.png)

![Page des sessions avec une chronologie des actions d'un attaquant sur sept services leurres](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-sessions.png)

![Page des artefacts avec l'analyse statique d'un fichier capturé : hashes, score de risque, type de fichier et adresses trouvées dans le fichier](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-artifacts.png)

![Page de documentation avec un schéma du flux de données depuis un attaquant, à travers un leurre, jusqu'au tableau de bord](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-documentation.png)

## Installation

Suivez l'**option A** (Docker) ou l'**option B** (compilation depuis les sources), puis **Vérification**. Exécutez les commandes dans l'ordre et ne continuez que lorsque le résultat correspond.

Utilisez un **hôte de laboratoire isolé** sur lequel vous êtes autorisé à exécuter tous les listeners configurés, et uniquement des identifiants synthétiques. Avant qu'un leurre soit joignable depuis Internet, suivez le [guide de déploiement sécurisé](../content/docs/operations/security-deployment.mdx) jusqu'au bout.

### Prérequis

- **Option A :** Git, Docker Engine et le plugin Docker Compose **2.24 ou ultérieur**. `docker compose version` affiche la version. Go n'est pas nécessaire.
- **Option B :** Git, Make et Go **1.26.7 ou ultérieur**, la version indiquée dans [go.mod](../../go.mod). `go version` affiche la version.
- **Ports libres pour l'option A :** 22, 23, 80, 2222, 3306, 8080 et 8081. Pour l'option B : 2222 et 8080.

### Option A : Docker Compose

1. Clonez le dépôt.

   ```bash
   git clone https://github.com/harperaa/gideon.git
   cd gideon
   ```

   Résultat : le répertoire courant contient `docker-compose.yml`.

2. Construisez l'image et démarrez le conteneur.

   ```bash
   docker compose up -d --build
   docker compose ps
   ```

   Résultat : l'état de `gideon` commence par `Up`.

Gideon s'exécute dans le conteneur sous l'utilisateur non privilégié 65532. Son fichier de log `/state/gideon.log` et l'identité de vos leurres se trouvent dans le volume Docker `gideon_state`. Si une version antérieure les a enregistrés dans le répertoire `./state`, lisez [comment le conserver](../content/docs/operations/docker.mdx) avant de démarrer.

### Option B : compiler depuis les sources

1. Clonez le dépôt et compilez le binaire.

   ```bash
   git clone https://github.com/harperaa/gideon.git
   cd gideon
   make build
   ```

   Résultat : le répertoire courant contient le fichier `gideon`. Sans Make, `go build -o gideon .` crée le même fichier.

2. Démarrez deux leurres qui ne nécessitent pas les privilèges root.

   ```bash
   mkdir -p my-services
   cp configurations/services/http-8080.yaml configurations/services/ssh-2222.yaml my-services/
   ./gideon run --conf-services ./my-services
   ```

   Résultat : la dernière ligne du démarrage contient `Started 2 of 2 service(s)`. Gideon s'exécute dans ce terminal jusqu'à ce que vous appuyiez sur `Ctrl+C`. Utilisez un second terminal pour **Vérification**.

`./gideon run` sans `--conf-services` démarre tous les services. Sous Linux, cela nécessite root, car certains utilisent des ports inférieurs à 1024.

### Vérification

1. Pour l'option A, lisez le log. Pour l'option B, lisez le terminal.

   ```bash
   docker compose logs gideon
   ```

   Résultat : la sortie contient `deception runtime framework` dans la ligne de version et, pour l'option A, `Started 20 of 20 service(s)`. Dans un terminal, la grande bannière GIDEON précède la ligne de version. Dans les logs Docker, seule la ligne de version apparaît. Pour copier le fichier de log dans le répertoire courant, exécutez `docker compose cp gideon:/state/gideon.log .`. L'image n'a pas de shell, donc `docker compose exec` ne peut pas le lire.

2. Testez le leurre HTTP.

   ```bash
   curl -i http://localhost:8080/
   ```

   Résultat : la première ligne est `HTTP/1.1 401 Unauthorized`. C'est la réponse configurée du leurre.

3. Testez le leurre SSH. Acceptez la clé d'hôte et saisissez le mot de passe `root`.

   ```bash
   ssh -p 2222 root@localhost
   ```

   Résultat : une invite qui commence par `root@`. Saisissez `exit` pour quitter. Ce leurre ne répond aux commandes qu'avec une clé LLM valide.

4. Arrêtez Gideon. Pour l'option B, appuyez plutôt sur `Ctrl+C`.

   ```bash
   docker compose down
   ```

   Résultat : le conteneur est supprimé. Le volume qui contient le log et l'identité est conservé. `docker compose down --volumes` le supprime aussi.

### Configuration

- **`configurations/gideon.yaml`** contient les paramètres principaux. Aucune de ses clés ne doit obligatoirement être modifiée. RabbitMQ, le flux d'événements en direct, Prometheus, la remontée vers Platform, la capture d'artefacts, l'analyste, l'enrichissement des IP, la détonation et les canaris sont désactivés par défaut.
- **`configurations/services/`** contient un fichier YAML par leurre. Gideon démarre tous les services de ce répertoire.
- **`.env`** contient des variables d'environnement, qui remplacent les valeurs de `gideon.yaml`. Docker Compose lit ce fichier. Il est facultatif : créez-le avec `touch .env && chmod 600 .env` si vous en avez besoin. L'option B ne lit pas `.env` : exportez les variables dans le shell qui démarre Gideon.

Vérifiez la configuration, puis appliquez une modification de `.env` :

```bash
docker compose run --rm --entrypoint /main gideon validate
docker compose up -d --force-recreate
```

Résultat : la première commande indique `0 errors`. Pour l'option B, utilisez `./gideon validate`.

### Facultatif : leurres LLM et analyste

Conservez les clés et les jetons dans l'environnement ou dans un fichier en mode 0600, comme `.env`. **Ne les écrivez jamais dans un fichier YAML versionné dans Git.**

**Les leurres LLM** nécessitent `OPEN_AI_SECRET_KEY=<your-key>` dans `.env`. Les clés des fichiers d'exemple sont des valeurs fictives.

**L'analyste** vous explique les sessions enregistrées. Il est désactivé par défaut (`core.analyst.enabled: false`). Pour l'activer, ajoutez ces lignes à `.env` avec vos propres valeurs :

```dotenv
GIDEON_ANALYST_ENABLED=true
GIDEON_ANALYST_PROVIDER=openai
GIDEON_ANALYST_HOST=https://llm.example.com/v1/chat/completions
GIDEON_ANALYST_MODEL=<model-name>
GIDEON_ANALYST_API_KEY=<your-key>
```

Résultat après le redémarrage : le log contient `Analyst enabled with provider openai`.

`GIDEON_ANALYST_PROVIDER` remplace `core.analyst.provider` :

- `openai` : toute API compatible avec OpenAI. L'hôte, le modèle et la clé sont obligatoires. Les entrées capturées sont envoyées à ce fournisseur.
- `local`, la valeur par défaut : un serveur Ollama. Dans Docker, définissez `GIDEON_ANALYST_HOST` avec son adresse, car `127.0.0.1` est le conteneur lui-même.
- `none` : aucun modèle de langage, uniquement l'analyse statique. Ni hôte, ni modèle, ni clé ne sont nécessaires.

L'API de chat de l'analyste est elle aussi désactivée. `GIDEON_ANALYST_CHAT_ENABLED=true` l'active et exige `GIDEON_ANALYST_TOKEN=<random-token>`. Créez le jeton avec `openssl rand -hex 32`. Consultez le [guide de l'analyste](../content/docs/operations/analyst.mdx).

### Problèmes courants

| Message ou symptôme | Cause | Solution |
| --- | --- | --- |
| `port is already allocated` ou `address already in use` | Un autre programme utilise le port. | Dans `docker-compose.yml`, modifiez le nombre de gauche du mappage, par exemple `"22:22"` en `"10022:22"`. Exécutez ensuite `docker compose up -d`. |
| `permission denied` pour le socket du daemon Docker | Votre utilisateur n'a pas accès à Docker. | Exécutez `sudo usermod -aG docker "$USER"`, déconnectez-vous, puis reconnectez-vous. Ce groupe a les mêmes pouvoirs que root. |
| `open ./logs: permission denied` ou `open /state/gideon.log: permission denied` | L'image est plus ancienne que `docker-compose.yml`, ou `GIDEON_STATE_VOLUME` désigne un répertoire de l'hôte qui n'appartient pas à l'UID 65532. | Exécutez `docker compose up -d --build`. Pour un répertoire de l'hôte, exécutez d'abord `sudo chown 65532:65532 <directory>`. |
| Pas de grande bannière dans `docker logs` | `core.banner: auto` n'affiche que la ligne de version en l'absence de terminal. | Ce n'est pas une erreur. Pour afficher la bannière, définissez `core.banner: always` et exécutez `docker compose restart`. |
| `The decoys use fallback names` | Les noms ont été créés sans modèle de langage. | C'est un avertissement, et les leurres fonctionnent. Pour obtenir de meilleurs noms, activez l'analyste avec un modèle et exécutez `docker compose down`, puis `docker compose run --rm --entrypoint /main gideon identity regenerate --llm`, puis `docker compose up -d`. |
| `runtime configuration validation failed` | Une valeur obligatoire manque, comme `GIDEON_ANALYST_API_KEY` pour `openai`, ou `GIDEON_ANALYST_TOKEN` lorsque l'API de chat est activée. | Exécutez `docker compose run --rm --entrypoint /main gideon validate`. Définissez la variable indiquée par l'erreur. |

## Ressources et communauté

- **[Documentation](../) :** configuration, protocoles, exploitation, intégrations et recettes.
- **[Guide de déploiement sécurisé](../content/docs/operations/security-deployment.mdx) :** accès d'administration privé, durcissement de l'hôte, isolation de la sandbox et liste de contrôle à compléter avant toute exposition.
- **Développement de plugins :** créez des extensions avec le SDK Go public. Les plugins s'exécutent dans le même processus ; relisez leur code source et épinglez des versions de confiance.
- **[Contribuer](../../CONTRIBUTING.md) :** contribuez au code, aux exemples ou à la documentation dans le respect du [Code de conduite](../../CODE_OF_CONDUCT.md). Signalez les vulnérabilités en privé via [SECURITY.md](../../SECURITY.md).

Pour le développement, utilisez la version de Go déclarée dans [go.mod](../../go.mod), Git et Make. Compilez avec `make build` ; exécutez `make test.unit`, `go vet ./...` et `make validate-all` avant de soumettre des modifications du runtime. Le workflow de développement couvre les tests d'intégration et leurs dépendances Docker.

Merci à [JetBrains](https://jb.gg/OpenSourceSupport) de soutenir le développement en fournissant des outils dans le cadre de son programme de soutien à l'open source.

Distribué sous licence [GNU General Public License v3.0](../../LICENSE).

Gideon est une version modifiée d'un programme sous GPL-3.0 de Mario Candela. Consultez [NOTICE](../../NOTICE) pour l'attribution et l'avis de modification.
