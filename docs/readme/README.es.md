[English](../../README.md) · [简体中文](README.zh-CN.md) · [Русский](README.ru.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt-BR.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

![Gideon — framework de engaño de código abierto](../public/readme/cover.svg)

# Gideon

**Framework de engaño de código abierto.**

Despliega señuelos realistas. Observa el comportamiento de los atacantes. Convierte las interacciones en evidencia de seguridad.

Gideon está construido sobre [Beelzebub](https://github.com/beelzebub-labs/beelzebub), un excelente runtime de engaño de código abierto creado por el equipo de Beelzebub Labs. Muchísimas gracias a todo el equipo.

[Inicio rápido](#primeros-pasos)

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

<!-- ![Demostración de Gideon iniciándose y respondiendo a un sondeo SSH y HTTP](../public/readme/demo.gif) -->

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

![Vista general de Gideon Dashboard con los totales de eventos, una cronología de ataques por protocolo y las principales direcciones de origen](https://raw.githubusercontent.com/harperaa/gideon-dashboard/REPLACE_SHA/docs/images/REPLACE_FILE_1.png)

![Vista de sesión con los comandos que un atacante ejecutó en un señuelo, en orden](https://raw.githubusercontent.com/harperaa/gideon-dashboard/REPLACE_SHA/docs/images/REPLACE_FILE_2.png)

![Página de artefactos con el hash, el tamaño, el tipo y el origen de cada archivo capturado](https://raw.githubusercontent.com/harperaa/gideon-dashboard/REPLACE_SHA/docs/images/REPLACE_FILE_3.png)

![El analista responde a la pregunta de un operador sobre una sesión registrada](https://raw.githubusercontent.com/harperaa/gideon-dashboard/REPLACE_SHA/docs/images/REPLACE_FILE_4.png)

## Primeros pasos

Necesitas **Git, un shell y Docker Engine con Compose v2**. Usa un **host de laboratorio aislado** con autorización para todos los listeners configurados: el instalador inicia un conjunto de servicios de ejemplo que incluye puertos privilegiados. En Linux puede habilitar la **red del host**; en ese modo, Docker no proporciona aislamiento de red.

Usa credenciales sintéticas y revisa la guía de seguridad en producción antes de exponer servicios a internet.

```bash
git clone https://github.com/harperaa/gideon.git
cd gideon
./install.sh --docker
```

El envío de informes a Platform es opcional. Deja en blanco el token de Platform cuando se te solicite para ejecutar el framework de forma independiente. El runtime valida su configuración antes de iniciar los listeners.

Prueba el señuelo HTTP predeterminado e inspecciona sus registros:

```bash
curl -i http://localhost:8080/
docker compose logs -f gideon
```

El ejemplo HTTP incluido debería responder **`401 Unauthorized`** en el puerto 8080. Es la respuesta configurada del señuelo y confirma que el listener es accesible. Si el instalador omitió un puerto ocupado, resuelve el conflicto antes de hacer la prueba. Pulsa `Ctrl+C` para dejar de seguir los registros.

Detén el laboratorio cuando termines:

```bash
docker compose down
```

Para una configuración con un único servicio u otro método de despliegue, sigue la guía de instalación.

## Recursos y comunidad

- **[Documentación](../):** configuración, protocolos, operaciones, integraciones y recetas.
- **[Guía de despliegue seguro](../content/docs/operations/security-deployment.mdx):** acceso de administración privado, refuerzo de la seguridad del host, aislamiento del sandbox y una lista de verificación que debes completar antes de la exposición.
- **Desarrollo de plugins:** crea extensiones con el SDK público de Go. Los plugins se ejecutan dentro del mismo proceso; revisa su código fuente y fija versiones de confianza.
- **[Contribuir](../../CONTRIBUTING.md):** aporta código, ejemplos o documentación conforme al [Código de conducta](../../CODE_OF_CONDUCT.md). Informa de las vulnerabilidades de forma privada a través de [SECURITY.md](../../SECURITY.md).

Para el desarrollo, usa la versión de Go declarada en [go.mod](../../go.mod), Git y Make. Compila con `make build`; ejecuta `make test.unit`, `go vet ./...` y `make validate-all` antes de enviar cambios en el runtime. El flujo de trabajo de desarrollo cubre las pruebas de integración y sus dependencias de Docker.

Gracias a [JetBrains](https://jb.gg/OpenSourceSupport) por apoyar el desarrollo con herramientas a través de su programa de apoyo al código abierto.

Distribuido bajo la [GNU General Public License v3.0](../../LICENSE).

Gideon es una versión modificada de un programa con licencia GPL-3.0 de Mario Candela. Consulta [NOTICE](../../NOTICE) para ver la atribución y el aviso de modificación.
