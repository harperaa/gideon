[English](../../README.md) · [简体中文](README.zh-CN.md) · [Русский](README.ru.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt-BR.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

![Gideon — framework de déception open source](../public/readme/cover.svg)

# Gideon

**Framework de déception open source.**

Déployez des leurres réalistes. Observez le comportement des attaquants. Transformez les interactions en preuves de sécurité.

Gideon est construit sur [Beelzebub](https://github.com/beelzebub-labs/beelzebub), un excellent runtime de déception open source créé par l'équipe de Beelzebub Labs. Un immense merci à toute l'équipe.

[Démarrage rapide](#prise-en-main)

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

<!-- ![Démo de Gideon qui démarre et répond à un sondage SSH et HTTP](../public/readme/demo.gif) -->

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

![Vue d'ensemble de Gideon Dashboard avec le nombre total d'événements, une chronologie des attaques par protocole et les principales adresses sources](https://raw.githubusercontent.com/harperaa/gideon-dashboard/REPLACE_SHA/docs/images/REPLACE_FILE_1.png)

![Vue d'une session listant dans l'ordre les commandes exécutées par un attaquant sur un leurre](https://raw.githubusercontent.com/harperaa/gideon-dashboard/REPLACE_SHA/docs/images/REPLACE_FILE_2.png)

![Page des artefacts avec le hash, la taille, le type et la source de chaque fichier capturé](https://raw.githubusercontent.com/harperaa/gideon-dashboard/REPLACE_SHA/docs/images/REPLACE_FILE_3.png)

![L'analyste répond à la question d'un opérateur sur une session enregistrée](https://raw.githubusercontent.com/harperaa/gideon-dashboard/REPLACE_SHA/docs/images/REPLACE_FILE_4.png)

## Prise en main

Il vous faut **Git, un shell et Docker Engine avec Compose v2**. Utilisez un **hôte de laboratoire isolé** sur lequel tous les listeners configurés sont autorisés : l'installateur démarre un lot de services d'exemple, y compris sur des ports privilégiés. Sous Linux, il peut activer le **mode réseau de l'hôte** ; dans ce mode, Docker n'assure aucune isolation réseau.

Utilisez des identifiants synthétiques et lisez le guide de sécurité en production avant d'exposer des services sur Internet.

```bash
git clone https://github.com/harperaa/gideon.git
cd gideon
./install.sh --docker
```

La remontée vers Platform est facultative. Laissez le token Platform vide lorsqu'il vous est demandé pour fonctionner de façon autonome. Le runtime valide sa configuration avant de démarrer les listeners.

Testez le leurre HTTP par défaut et consultez ses logs :

```bash
curl -i http://localhost:8080/
docker compose logs -f gideon
```

Vous devez obtenir **`401 Unauthorized`** de la part de l'exemple HTTP fourni sur le port 8080. Il s'agit de la réponse configurée du leurre, qui confirme que le listener est joignable. Si l'installateur a ignoré un port déjà occupé, résolvez le conflit avant de tester. Appuyez sur `Ctrl+C` pour arrêter le suivi des logs.

Arrêtez le laboratoire une fois terminé :

```bash
docker compose down
```

Pour une installation à service unique ou une autre méthode de déploiement, suivez le guide d'installation.

## Ressources et communauté

- **[Documentation](../) :** configuration, protocoles, exploitation, intégrations et recettes.
- **[Guide de déploiement sécurisé](../content/docs/operations/security-deployment.mdx) :** accès d'administration privé, durcissement de l'hôte, isolation de la sandbox et liste de contrôle à compléter avant toute exposition.
- **Développement de plugins :** créez des extensions avec le SDK Go public. Les plugins s'exécutent dans le même processus ; relisez leur code source et épinglez des versions de confiance.
- **[Contribuer](../../CONTRIBUTING.md) :** contribuez au code, aux exemples ou à la documentation dans le respect du [Code de conduite](../../CODE_OF_CONDUCT.md). Signalez les vulnérabilités en privé via [SECURITY.md](../../SECURITY.md).

Pour le développement, utilisez la version de Go déclarée dans [go.mod](../../go.mod), Git et Make. Compilez avec `make build` ; exécutez `make test.unit`, `go vet ./...` et `make validate-all` avant de soumettre des modifications du runtime. Le workflow de développement couvre les tests d'intégration et leurs dépendances Docker.

Merci à [JetBrains](https://jb.gg/OpenSourceSupport) de soutenir le développement en fournissant des outils dans le cadre de son programme de soutien à l'open source.

Distribué sous licence [GNU General Public License v3.0](../../LICENSE).

Gideon est une version modifiée d'un programme sous GPL-3.0 de Mario Candela. Consultez [NOTICE](../../NOTICE) pour l'attribution et l'avis de modification.
