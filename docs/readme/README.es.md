[English](../../README.md) · [简体中文](README.zh-CN.md) · [Русский](README.ru.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt-BR.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

![Gideon — framework de engaño de código abierto](../public/readme/cover.svg)

# Gideon

**Framework de engaño de código abierto.**

Despliega señuelos realistas. Observa el comportamiento de los atacantes. Convierte las interacciones en evidencia de seguridad.

Gideon está construido sobre [Beelzebub](https://github.com/beelzebub-labs/beelzebub), un excelente runtime de engaño de código abierto creado por el equipo de Beelzebub Labs. Muchísimas gracias a todo el equipo.

[Instalación](#instalación)

[![CI](https://github.com/harperaa/gideon/actions/workflows/main.yml/badge.svg)](https://github.com/harperaa/gideon/actions/workflows/main.yml)
[![License: GPL v3](https://img.shields.io/badge/License-GPL_v3-6930c3.svg)](../../LICENSE)
[![Go Reference](https://pkg.go.dev/badge/github.com/harperaa/gideon/v3.svg)](https://pkg.go.dev/github.com/harperaa/gideon/v3)
Gideon ofrece a los equipos de seguridad una forma configurable de estudiar la actividad dirigida a servicios señuelo. Define el entorno que encuentra el atacante, elige cómo responde y captura la interacción para su investigación. Ejecuta el framework de forma independiente o conéctalo a Gideon Platform.

## Por qué Gideon

- **Despliega señuelos que encajen en tu entorno.** Define servicios, rutas y reglas de respuesta en YAML. Usa handlers estáticos para un comportamiento predecible o respuestas generadas por LLM para interacciones adaptativas. Amplía el runtime con plugins de Go de confianza cuando necesites un comportamiento personalizado.
- **Observa lo que ocurre después del contacto.** Captura evidencia de las interacciones con los señuelos, incluidos comandos, detalles de las solicitudes HTTP y contexto de sesión, según el protocolo. Proporciona a los analistas un registro de la actividad dirigida al servicio para respaldar la investigación.
- **Lleva la evidencia a tu flujo de trabajo.** Inspecciona los registros en local, publica eventos estructurados en RabbitMQ o habilita el envío de informes a Gideon Platform. Habilita las métricas de Prometheus con `core.prometheus.enabled: true` para monitorizar la actividad del runtime; de forma predeterminada, el listener de métricas está deshabilitado y no abre ningún puerto.
- **Sigue los eventos en vivo.** Activa el [flujo de eventos en vivo](../content/docs/operations/live-events.mdx), que es opcional, para enviar cada evento a tu propio panel mediante Server-Sent Events. Requiere un token bearer y, de forma predeterminada, escucha en la interfaz de loopback.

## Míralo en acción

Inicia Gideon y prueba después sus señuelos SSH y HTTP. Los handlers estáticos responden sin un modelo de lenguaje. Los señuelos basados en LLM pueden sostener una interacción más allá de un conjunto fijo de handlers de comandos.

![Demostración de Gideon iniciándose y respondiendo a un sondeo SSH y HTTP](../public/readme/demo.gif)

## Cómo funciona

[![Las interacciones llegan a los servicios señuelo, reciben respuestas del runtime de Gideon y producen eventos de seguridad. La configuración YAML alimenta el runtime tras pasar por la validación; los plugins de Go se compilan dentro del runtime para ampliar los servicios y las respuestas. Los eventos se envían a los registros, con envío opcional a RabbitMQ o a Platform, mientras que Prometheus expone las métricas por separado.](../public/readme/how-it-works.svg)](../public/readme/how-it-works.svg)

Define los servicios y las reglas en YAML, valida la configuración e inicia el runtime. Los plugins de Go de confianza se compilan dentro del runtime para ampliar los servicios y las respuestas. Cada servicio gestiona las interacciones entrantes y emite evidencia a través de la salida de eventos configurada. Las respuestas de LLM requieren un proveedor configurado; los handlers estáticos pueden ejecutarse sin él.

El framework es compatible con **SSH, HTTP, TCP, TELNET, FTP y MCP**. Los señuelos MCP exponen herramientas cebo que hacen observables las invocaciones sospechosas durante pruebas controladas de agentes. Pueden aportar evidencia de intentos de inyección de prompts; no garantizan la detección de todos los intentos.

Las opciones de despliegue incluyen un binario local de Go, Docker Compose y Kubernetes con Helm. Consulta la guía de arquitectura para conocer el comportamiento del runtime y los límites de extensión.

## Explora los señuelos

Empieza con una de las **20 configuraciones de ejemplo** de [configurations/services](../../configurations/services). Abre un archivo YAML para inspeccionar sus reglas y adaptarlo a tu entorno.

| Categoría | Señuelos de ejemplo |
| --- | --- |
| Acceso remoto | [SSH](../../configurations/services/ssh-22.yaml) · [SSH (LLM)](../../configurations/services/ssh-2222.yaml) · [TELNET](../../configurations/services/telnet-23.yaml) · [RDP](../../configurations/services/tcp-3389-rdp.yaml) · [VNC](../../configurations/services/tcp-5900-vnc.yaml) |
| Web | [WordPress (LLM como respaldo)](../../configurations/services/http-80.yaml) · [HTTP 401](../../configurations/services/http-8080.yaml) · [Métodos HTTP](../../configurations/services/http-methods-8081.yaml) · [Laberinto de directorios de Apache](../../configurations/services/http-maze-8888.yaml) |
| Bases de datos y cachés | [MySQL](../../configurations/services/tcp-3306.yaml) · [PostgreSQL (LLM)](../../configurations/services/tcp-5432-postgresql-llm.yaml) · [SQL Server](../../configurations/services/tcp-1433-mssql.yaml) · [Redis](../../configurations/services/tcp-6379-redis.yaml) · [Memcached](../../configurations/services/tcp-11211-memcached.yaml) |
| Servicios de red | [FTP](../../configurations/services/ftp-2121.yaml) · [SMB](../../configurations/services/tcp-445-smb.yaml) · [LDAP](../../configurations/services/tcp-389-ldap.yaml) |
| IoT | [MQTT](../../configurations/services/tcp-1883-mqtt.yaml) |
| Agentes de IA | [Herramientas cebo MCP](../../configurations/services/mcp-8000.yaml) |

Los ejemplos abarcan desde banners y respuestas seleccionadas hasta intercambios interactivos. Los ejemplos marcados con **LLM** requieren un proveedor configurado; WordPress lo usa para su ruta comodín. Revisa las asignaciones de puertos de tu despliegue al habilitar ejemplos adicionales.

### Paquete de contenido y perfiles de señuelos

El [paquete de contenido](../../configurations/services/decoys) añade señuelos estáticos para rutas que sondean los escáneres: phpMyAdmin, Jenkins, Grafana, Tomcat Manager, inicios de sesión de routers y de administración, las API de Docker y Kubernetes, endpoints de Actuator y archivos expuestos como `.env` y `.git/config`. Todos los secretos que contiene son sintéticos. Estos señuelos solo se inician cuando los seleccionas:

```bash
gideon scaffold --list
gideon scaffold --profile web-stack --out ./my-decoys
gideon run --conf-services ./my-decoys
```

Los perfiles son `web-stack`, `database`, `devops` y `enterprise`. Consulta [Perfiles de señuelos](../content/docs/recipes/decoy-profiles.mdx) para conocer los puertos, las rutas y dónde aparecen las credenciales capturadas.

## Gideon Dashboard

[Gideon Dashboard](https://github.com/harperaa/gideon-dashboard) es una interfaz web para los eventos, las sesiones, los artefactos y el analista de Gideon. Busca eventos, sigue una sesión de principio a fin, inspecciona los artefactos capturados y pregunta al analista sobre la actividad. Es un proyecto independiente que ejecutas tú mismo, en local o en una red privada.

**Nunca expongas el panel a los atacantes ni a internet.** Es una herramienta para operadores que puede cambiar la configuración de Gideon. Lee su [guía de despliegue seguro](https://github.com/harperaa/gideon-dashboard/blob/main/docs/SECURITY-DEPLOYMENT.md) antes de configurarlo.

Las capturas de pantalla muestran datos sintéticos.

![Página de vista general con los totales de eventos, una cronología de ataques por protocolo, un mapa mundial del origen de los ataques y los eventos en vivo](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-overview.png)

![Página de sesiones con una cronología de lo que hizo un atacante en siete servicios señuelo](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-sessions.png)

![Página de artefactos con el análisis estático de un archivo capturado: hashes, puntuación de riesgo, tipo de archivo y las direcciones encontradas en él](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-artifacts.png)

![Página de documentación con un diagrama del flujo de datos desde un atacante, a través de un señuelo, hasta el panel](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-documentation.png)

## Instalación

Sigue la **Opción A** (Docker) o la **Opción B** (compilación desde el código fuente) y después **Verificación**. Ejecuta los comandos en orden y continúa solo cuando el resultado coincida.

Usa un **host de laboratorio aislado** en el que tengas autorización para ejecutar todos los listeners configurados, y solo credenciales sintéticas. Antes de que un señuelo sea accesible desde internet, completa la [guía de despliegue seguro](../content/docs/operations/security-deployment.mdx).

### Requisitos previos

- **Opción A:** Git, Docker Engine y el plugin Docker Compose **2.24 o posterior**. `docker compose version` muestra la versión. No se necesita Go.
- **Opción B:** Git, Make y Go **1.26.7 o posterior**, la versión de [go.mod](../../go.mod). `go version` muestra la versión.
- **Puertos libres para la opción A:** 22, 23, 80, 2222, 3306, 8080 y 8081. Para la opción B: 2222 y 8080.

### Opción A: Docker Compose

1. Clona el repositorio.

   ```bash
   git clone https://github.com/harperaa/gideon.git
   cd gideon
   ```

   Resultado: el directorio actual contiene `docker-compose.yml`.

2. Construye la imagen e inicia el contenedor.

   ```bash
   docker compose up -d --build
   docker compose ps
   ```

   Resultado: el estado de `gideon` empieza por `Up`.

Gideon se ejecuta en el contenedor como el usuario sin privilegios 65532. Su archivo de registro `/state/gideon.log` y la identidad de tus señuelos están en el volumen de Docker `gideon_state`. Si una versión anterior los guardó en el directorio `./state`, lee [cómo conservarlo](../content/docs/operations/docker.mdx) antes de iniciar.

### Opción B: compilar desde el código fuente

1. Clona el repositorio y compila el binario.

   ```bash
   git clone https://github.com/harperaa/gideon.git
   cd gideon
   make build
   ```

   Resultado: el directorio actual contiene el archivo `gideon`. Sin Make, `go build -o gideon .` crea el mismo archivo.

2. Inicia dos señuelos que no necesitan privilegios de root.

   ```bash
   mkdir -p my-services
   cp configurations/services/http-8080.yaml configurations/services/ssh-2222.yaml my-services/
   ./gideon run --conf-services ./my-services
   ```

   Resultado: la última línea del arranque contiene `Started 2 of 2 service(s)`. Gideon se ejecuta en este terminal hasta que pulsas `Ctrl+C`. Usa un segundo terminal para **Verificación**.

`./gideon run` sin `--conf-services` inicia todos los servicios. En Linux requiere root, porque algunos usan puertos inferiores al 1024.

### Verificación

1. En la opción A, lee el registro. En la opción B, lee el terminal.

   ```bash
   docker compose logs gideon
   ```

   Resultado: la salida contiene `deception runtime framework` en la línea de la versión y, en la opción A, `Started 20 of 20 service(s)`. En un terminal, el banner grande GIDEON aparece antes de la línea de la versión. En los registros de Docker solo aparece la línea de la versión. Para copiar el archivo de registro al directorio actual, ejecuta `docker compose cp gideon:/state/gideon.log .`. La imagen no tiene shell, así que `docker compose exec` no puede leerlo.

2. Prueba el señuelo HTTP.

   ```bash
   curl -i http://localhost:8080/
   ```

   Resultado: la primera línea es `HTTP/1.1 401 Unauthorized`. Es la respuesta configurada del señuelo.

3. Prueba el señuelo SSH. Acepta la clave del host e introduce la contraseña `root`.

   ```bash
   ssh -p 2222 root@localhost
   ```

   Resultado: un prompt que empieza por `root@`. Escribe `exit` para salir. Este señuelo solo responde a los comandos con una clave de LLM válida.

4. Detén Gideon. En la opción B, pulsa `Ctrl+C` en su lugar.

   ```bash
   docker compose down
   ```

   Resultado: el contenedor se elimina. El volumen con el registro y la identidad se conserva. `docker compose down --volumes` también lo elimina.

### Configuración

- **`configurations/gideon.yaml`** contiene los ajustes principales. No es obligatorio cambiar ninguna de sus claves. RabbitMQ, el flujo de eventos en vivo, Prometheus, el envío de informes a Platform, la captura de artefactos, el analista, el enriquecimiento de IP, la detonación y los canarios están desactivados de forma predeterminada.
- **`configurations/services/`** contiene un archivo YAML por señuelo. Gideon inicia todos los servicios de este directorio.
- **`.env`** contiene variables de entorno, que sobrescriben `gideon.yaml`. Docker Compose lee este archivo. Es opcional: créalo con `touch .env && chmod 600 .env` cuando lo necesites. La opción B no lee `.env`: exporta las variables en el shell que inicia Gideon.

Comprueba la configuración y después aplica un cambio en `.env`:

```bash
docker compose run --rm --entrypoint /main gideon validate
docker compose up -d --force-recreate
```

Resultado: el primer comando indica `0 errors`. En la opción B, usa `./gideon validate`.

### Opcional: señuelos LLM y el analista

Guarda las claves y los tokens en el entorno o en un archivo con modo 0600, como `.env`. **Nunca los escribas en un archivo YAML que se incluya en un commit de Git.**

**Los señuelos LLM** necesitan `OPEN_AI_SECRET_KEY=<your-key>` en `.env`. Las claves de los archivos de ejemplo son marcadores de posición.

**El analista** te explica las sesiones registradas. Está desactivado de forma predeterminada (`core.analyst.enabled: false`). Para activarlo, añade estas líneas a `.env` con tus propios valores:

```dotenv
GIDEON_ANALYST_ENABLED=true
GIDEON_ANALYST_PROVIDER=openai
GIDEON_ANALYST_HOST=https://llm.example.com/v1/chat/completions
GIDEON_ANALYST_MODEL=<model-name>
GIDEON_ANALYST_API_KEY=<your-key>
```

Resultado tras el reinicio: el registro contiene `Analyst enabled with provider openai`.

`GIDEON_ANALYST_PROVIDER` sobrescribe `core.analyst.provider`:

- `openai`: cualquier API compatible con OpenAI. El host, el modelo y la clave son obligatorios. La entrada capturada se envía a este proveedor.
- `local`, el valor predeterminado: un servidor Ollama. En Docker, asigna su dirección a `GIDEON_ANALYST_HOST`, porque `127.0.0.1` es el propio contenedor.
- `none`: sin modelo de lenguaje, solo análisis estático. No se necesita host, modelo ni clave.

La API de chat del analista también está desactivada. `GIDEON_ANALYST_CHAT_ENABLED=true` la activa y requiere `GIDEON_ANALYST_TOKEN=<random-token>`. Crea el token con `openssl rand -hex 32`. Consulta la [guía del analista](../content/docs/operations/analyst.mdx).

### Fallos habituales

| Mensaje o síntoma | Causa | Solución |
| --- | --- | --- |
| `port is already allocated` o `address already in use` | Otro programa usa el puerto. | En `docker-compose.yml`, cambia el número de la izquierda de la asignación, por ejemplo `"22:22"` por `"10022:22"`. Después ejecuta `docker compose up -d`. |
| `permission denied` para el socket del daemon de Docker | Tu usuario no tiene acceso a Docker. | Ejecuta `sudo usermod -aG docker "$USER"`, cierra la sesión y vuelve a iniciarla. Este grupo tiene el mismo poder que root. |
| `open ./logs: permission denied` o `open /state/gideon.log: permission denied` | La imagen es más antigua que `docker-compose.yml`, o `GIDEON_STATE_VOLUME` indica un directorio del host que no pertenece al UID 65532. | Ejecuta `docker compose up -d --build`. Si es un directorio del host, ejecuta antes `sudo chown 65532:65532 <directory>`. |
| No hay banner grande en `docker logs` | `core.banner: auto` solo muestra la línea de la versión cuando no hay terminal. | No es un error. Para ver el banner, establece `core.banner: always` y ejecuta `docker compose restart`. |
| `The decoys use fallback names` | Los nombres se crearon sin un modelo de lenguaje. | Es una advertencia, y los señuelos funcionan. Para obtener mejores nombres, activa el analista con un modelo y ejecuta `docker compose down`, después `docker compose run --rm --entrypoint /main gideon identity regenerate --llm` y después `docker compose up -d`. |
| `runtime configuration validation failed` | Falta un valor obligatorio, como `GIDEON_ANALYST_API_KEY` para `openai`, o `GIDEON_ANALYST_TOKEN` cuando la API de chat está activada. | Ejecuta `docker compose run --rm --entrypoint /main gideon validate`. Define la variable que indica el error. |

## Recursos y comunidad

- **[Documentación](../):** configuración, protocolos, operaciones, integraciones y recetas.
- **[Guía de despliegue seguro](../content/docs/operations/security-deployment.mdx):** acceso de administración privado, refuerzo de la seguridad del host, aislamiento del sandbox y una lista de verificación que debes completar antes de la exposición.
- **Desarrollo de plugins:** crea extensiones con el SDK público de Go. Los plugins se ejecutan dentro del mismo proceso; revisa su código fuente y fija versiones de confianza.
- **[Contribuir](../../CONTRIBUTING.md):** aporta código, ejemplos o documentación conforme al [Código de conducta](../../CODE_OF_CONDUCT.md). Informa de las vulnerabilidades de forma privada a través de [SECURITY.md](../../SECURITY.md).

Para el desarrollo, usa la versión de Go declarada en [go.mod](../../go.mod), Git y Make. Compila con `make build`; ejecuta `make test.unit`, `go vet ./...` y `make validate-all` antes de enviar cambios en el runtime. El flujo de trabajo de desarrollo cubre las pruebas de integración y sus dependencias de Docker.

Gracias a [JetBrains](https://jb.gg/OpenSourceSupport) por apoyar el desarrollo con herramientas a través de su programa de apoyo al código abierto.

Distribuido bajo la [GNU General Public License v3.0](../../LICENSE).

Gideon es una versión modificada de un programa con licencia GPL-3.0 de Mario Candela. Consulta [NOTICE](../../NOTICE) para ver la atribución y el aviso de modificación.
