[English](../../README.md) · [简体中文](README.zh-CN.md) · [Русский](README.ru.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt-BR.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

![Gideon — фреймворк киберобмана с открытым исходным кодом](../public/readme/cover.svg)

# Gideon

**Фреймворк киберобмана с открытым исходным кодом.**

Разворачивайте реалистичные ловушки. Наблюдайте за поведением атакующих. Превращайте взаимодействия в доказательную базу для службы безопасности.

Gideon построен на основе [Beelzebub](https://github.com/beelzebub-labs/beelzebub) — превосходной среды выполнения для киберобмана с открытым исходным кодом от команды Beelzebub Labs. Огромное спасибо всей команде.

[Установка](#установка)

[![CI](https://github.com/harperaa/gideon/actions/workflows/main.yml/badge.svg)](https://github.com/harperaa/gideon/actions/workflows/main.yml)
[![License: GPL v3](https://img.shields.io/badge/License-GPL_v3-6930c3.svg)](../../LICENSE)
[![Go Reference](https://pkg.go.dev/badge/github.com/harperaa/gideon/v3.svg)](https://pkg.go.dev/github.com/harperaa/gideon/v3)
Gideon даёт командам безопасности настраиваемый инструмент для изучения активности, направленной на сервисы-ловушки. Опишите окружение, с которым столкнётся атакующий, выберите, как оно будет отвечать, и фиксируйте взаимодействие для последующего расследования. Фреймворк можно использовать автономно или подключить к Gideon Platform.

## Почему Gideon

- **Разворачивайте ловушки под своё окружение.** Описывайте сервисы, маршруты и правила ответов в YAML. Используйте статические обработчики для предсказуемого поведения или ответы на базе LLM для адаптивного взаимодействия. Расширяйте среду выполнения доверенными Go-плагинами, когда нужно нестандартное поведение.
- **Наблюдайте за тем, что происходит после контакта.** Собирайте свидетельства взаимодействий с ловушками: команды, детали HTTP-запросов и контекст сессии — в зависимости от протокола. Аналитики получают запись активности, направленной на сервис, которая помогает в расследовании.
- **Встраивайте свидетельства в свои процессы.** Просматривайте логи локально, публикуйте структурированные события в RabbitMQ или включите отправку отчётов в Gideon Platform. Чтобы отслеживать работу среды выполнения, включите метрики Prometheus параметром `core.prometheus.enabled: true`; по умолчанию слушатель метрик отключён и не занимает порт.
- **Следите за событиями в реальном времени.** Включите необязательный [поток событий в реальном времени](../content/docs/operations/live-events.mdx), чтобы передавать каждое событие на свою панель мониторинга через Server-Sent Events. Он требует bearer-токен и по умолчанию принимает подключения только на loopback-интерфейсе.

## Как это выглядит

Запустите Gideon, затем обратитесь к его ловушкам SSH и HTTP. Статические обработчики отвечают без языковой модели. Ловушки на базе LLM позволяют поддерживать взаимодействие за пределами фиксированного набора обработчиков команд.

![Демо: Gideon запускается и отвечает на запросы по SSH и HTTP](../public/readme/demo.gif)

## Как это работает

[![Взаимодействия поступают в сервисы-ловушки, получают ответы от среды выполнения Gideon и порождают события безопасности. YAML-конфигурация попадает в среду выполнения после валидации; Go-плагины компилируются в неё и расширяют сервисы и ответы. События записываются в логи и при необходимости отправляются в RabbitMQ или Platform, а Prometheus отдельно предоставляет метрики.](../public/readme/how-it-works.svg)](../public/readme/how-it-works.svg)

Опишите сервисы и правила в YAML, проверьте конфигурацию и запустите среду выполнения. Доверенные Go-плагины компилируются в неё и расширяют сервисы и ответы. Каждый сервис обрабатывает входящие взаимодействия и передаёт свидетельства в настроенный канал вывода событий. Для ответов LLM требуется настроенный провайдер; статические обработчики работают и без него.

Фреймворк поддерживает **SSH, HTTP, TCP, TELNET, FTP и MCP**. MCP-ловушки предоставляют инструменты-приманки, благодаря которым подозрительные вызовы становятся наблюдаемыми при контролируемом тестировании агентов. Они могут дать свидетельства попыток внедрения промптов, но не гарантируют обнаружения каждой такой попытки.

Варианты развёртывания: локальный бинарный файл Go, Docker Compose и Kubernetes с Helm. Поведение среды выполнения и границы расширяемости описаны в руководстве по архитектуре.

## Обзор ловушек

Начните с одного из **20 примеров конфигураций** в [configurations/services](../../configurations/services). Откройте YAML-файл, изучите его правила и адаптируйте под своё окружение.

| Категория | Примеры ловушек |
| --- | --- |
| Удалённый доступ | [SSH](../../configurations/services/ssh-22.yaml) · [SSH (LLM)](../../configurations/services/ssh-2222.yaml) · [TELNET](../../configurations/services/telnet-23.yaml) · [RDP](../../configurations/services/tcp-3389-rdp.yaml) · [VNC](../../configurations/services/tcp-5900-vnc.yaml) |
| Веб | [WordPress (LLM как резерв)](../../configurations/services/http-80.yaml) · [HTTP 401](../../configurations/services/http-8080.yaml) · [HTTP-методы](../../configurations/services/http-methods-8081.yaml) · [Лабиринт каталогов Apache](../../configurations/services/http-maze-8888.yaml) |
| Базы данных и кэши | [MySQL](../../configurations/services/tcp-3306.yaml) · [PostgreSQL (LLM)](../../configurations/services/tcp-5432-postgresql-llm.yaml) · [SQL Server](../../configurations/services/tcp-1433-mssql.yaml) · [Redis](../../configurations/services/tcp-6379-redis.yaml) · [Memcached](../../configurations/services/tcp-11211-memcached.yaml) |
| Сетевые сервисы | [FTP](../../configurations/services/ftp-2121.yaml) · [SMB](../../configurations/services/tcp-445-smb.yaml) · [LDAP](../../configurations/services/tcp-389-ldap.yaml) |
| IoT | [MQTT](../../configurations/services/tcp-1883-mqtt.yaml) |
| ИИ-агенты | [Инструменты-приманки MCP](../../configurations/services/mcp-8000.yaml) |

Примеры охватывают диапазон от баннеров и отдельных ответов до интерактивных диалогов. Примерам с пометкой **LLM** нужен настроенный провайдер; WordPress использует его для маршрута по умолчанию. Включая дополнительные примеры, проверьте проброс портов в своём развёртывании.

### Набор контента и профили ловушек

[Набор контента](../../configurations/services/decoys) добавляет статические ловушки для путей, которые проверяют сканеры: phpMyAdmin, Jenkins, Grafana, Tomcat Manager, страницы входа маршрутизаторов и администраторов, API Docker и Kubernetes, конечные точки Actuator и открытые файлы, такие как `.env` и `.git/config`. Все секреты в нём синтетические. Эти ловушки запускаются, только если вы их выберете:

```bash
gideon scaffold --list
gideon scaffold --profile web-stack --out ./my-decoys
gideon run --conf-services ./my-decoys
```

Доступны профили `web-stack`, `database`, `devops` и `enterprise`. Порты, пути и места, где появляются перехваченные учётные данные, описаны на странице [Профили ловушек](../content/docs/recipes/decoy-profiles.mdx).

## Gideon Dashboard

[Gideon Dashboard](https://github.com/harperaa/gideon-dashboard) — это веб-интерфейс для событий, сеансов, артефактов и аналитика Gideon. Ищите события, прослеживайте сеанс от начала до конца, изучайте собранные артефакты и задавайте аналитику вопросы об активности. Это отдельный проект, который вы запускаете сами: локально или в частной сети.

**Никогда не открывайте доступ к панели злоумышленникам или из интернета.** Это инструмент оператора, который может изменять конфигурацию Gideon. Перед установкой прочитайте [руководство по безопасному развёртыванию](https://github.com/harperaa/gideon-dashboard/blob/main/docs/SECURITY-DEPLOYMENT.md) панели.

На снимках экрана показаны синтетические данные.

![Обзорная страница с общим числом событий, временной шкалой атак по протоколам, картой мира с источниками атак и событиями в реальном времени](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-overview.png)

![Страница сеансов с временной шкалой действий одного злоумышленника в семи сервисах-ловушках](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-sessions.png)

![Страница артефактов со статическим анализом собранного файла: хеши, оценка риска, тип файла и найденные в нём адреса](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-artifacts.png)

![Страница документации со схемой потока данных от злоумышленника через ловушку к панели](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-documentation.png)

## Установка

Выполните **вариант A** (Docker) или **вариант B** (сборка из исходного кода), затем раздел **Проверка**. Выполняйте команды по порядку и продолжайте, только когда результат совпадает.

Используйте **изолированный лабораторный хост**, на котором вам разрешён запуск всех настроенных слушателей, и только синтетические учётные данные. Прежде чем ловушка станет доступна из интернета, полностью выполните [руководство по безопасному развёртыванию](../content/docs/operations/security-deployment.mdx).

### Требования

- **Вариант A:** Git, Docker Engine и плагин Docker Compose **2.24 или новее**. `docker compose version` показывает версию. Go не нужен.
- **Вариант B:** Git, Make и Go **1.26.7 или новее**, версия из [go.mod](../../go.mod). `go version` показывает версию.
- **Свободные порты для варианта A:** 22, 23, 80, 2222, 3306, 8080 и 8081. Для варианта B: 2222 и 8080.

### Вариант A: Docker Compose

1. Клонируйте репозиторий.

   ```bash
   git clone https://github.com/harperaa/gideon.git
   cd gideon
   ```

   Результат: в текущем каталоге есть `docker-compose.yml`.

2. Соберите образ и запустите контейнер.

   ```bash
   docker compose up -d --build
   docker compose ps
   ```

   Результат: статус `gideon` начинается с `Up`.

Gideon работает в контейнере от имени непривилегированного пользователя 65532. Файл журнала `/state/gideon.log` и идентичность ваших ловушек хранятся в томе Docker `gideon_state`. Если предыдущая версия сохранила их в каталоге `./state`, перед запуском прочитайте, [как его сохранить](../content/docs/operations/docker.mdx).

### Вариант B: сборка из исходного кода

1. Клонируйте репозиторий и соберите исполняемый файл.

   ```bash
   git clone https://github.com/harperaa/gideon.git
   cd gideon
   make build
   ```

   Результат: в текущем каталоге есть файл `gideon`. Без Make тот же файл создаёт `go build -o gideon .`.

2. Запустите две ловушки, которым не нужны права root.

   ```bash
   mkdir -p my-services
   cp configurations/services/http-8080.yaml configurations/services/ssh-2222.yaml my-services/
   ./gideon run --conf-services ./my-services
   ```

   Результат: последняя строка запуска содержит `Started 2 of 2 service(s)`. Gideon работает в этом терминале, пока вы не нажмёте `Ctrl+C`. Для раздела **Проверка** используйте второй терминал.

`./gideon run` без `--conf-services` запускает все сервисы. В Linux для этого нужны права root, потому что некоторые из них используют порты ниже 1024.

### Проверка

1. Для варианта A прочитайте журнал. Для варианта B прочитайте вывод в терминале.

   ```bash
   docker compose logs gideon
   ```

   Результат: вывод содержит `deception runtime framework` в строке версии и, для варианта A, `Started 20 of 20 service(s)`. В терминале перед строкой версии выводится большой баннер GIDEON. В логах Docker есть только строка версии. Чтобы скопировать файл журнала в текущий каталог, выполните `docker compose cp gideon:/state/gideon.log .`. В образе нет оболочки, поэтому прочитать файл через `docker compose exec` нельзя.

2. Проверьте HTTP-ловушку.

   ```bash
   curl -i http://localhost:8080/
   ```

   Результат: первая строка — `HTTP/1.1 401 Unauthorized`. Это настроенный ответ ловушки.

3. Проверьте SSH-ловушку. Примите ключ хоста и введите пароль `root`.

   ```bash
   ssh -p 2222 root@localhost
   ```

   Результат: приглашение, которое начинается с `root@`. Введите `exit`, чтобы выйти. Эта ловушка отвечает на команды только с действительным ключом LLM.

4. Остановите Gideon. Для варианта B вместо этого нажмите `Ctrl+C`.

   ```bash
   docker compose down
   ```

   Результат: контейнер удалён. Том с журналом и идентичностью сохраняется. `docker compose down --volumes` удаляет и его.

### Конфигурация

- **`configurations/gideon.yaml`** содержит основные настройки. Ни один ключ в нём менять не обязательно. RabbitMQ, поток событий в реальном времени, Prometheus, отправка отчётов в Platform, сбор артефактов, аналитик, обогащение данных об IP, детонация и канарейки по умолчанию выключены.
- **`configurations/services/`** содержит по одному YAML-файлу на ловушку. Gideon запускает все сервисы из этого каталога.
- **`.env`** содержит переменные окружения, которые переопределяют `gideon.yaml`. Этот файл читает Docker Compose. Он необязателен: при необходимости создайте его командой `touch .env && chmod 600 .env`. Вариант B не читает `.env`: экспортируйте переменные в оболочке, из которой запускаете Gideon.

Проверьте конфигурацию, затем примените изменение в `.env`:

```bash
docker compose run --rm --entrypoint /main gideon validate
docker compose up -d --force-recreate
```

Результат: первая команда сообщает `0 errors`. Для варианта B используйте `./gideon validate`.

### Необязательно: LLM-ловушки и аналитик

Храните ключи и токены в окружении или в файле с правами 0600, таком как `.env`. **Никогда не записывайте их в YAML-файл, который попадает в Git.**

**LLM-ловушкам** нужна строка `OPEN_AI_SECRET_KEY=<your-key>` в `.env`. Ключи в файлах примеров — это заглушки.

**Аналитик** объясняет вам записанные сеансы. По умолчанию он выключен (`core.analyst.enabled: false`). Чтобы включить его, добавьте в `.env` эти строки со своими значениями:

```dotenv
GIDEON_ANALYST_ENABLED=true
GIDEON_ANALYST_PROVIDER=openai
GIDEON_ANALYST_HOST=https://llm.example.com/v1/chat/completions
GIDEON_ANALYST_MODEL=<model-name>
GIDEON_ANALYST_API_KEY=<your-key>
```

Результат после перезапуска: журнал содержит `Analyst enabled with provider openai`.

`GIDEON_ANALYST_PROVIDER` переопределяет `core.analyst.provider`:

- `openai`: любой API, совместимый с OpenAI. Хост, модель и ключ обязательны. Перехваченный ввод отправляется этому провайдеру.
- `local`, значение по умолчанию: сервер Ollama. В Docker укажите его адрес в `GIDEON_ANALYST_HOST`, потому что `127.0.0.1` — это сам контейнер.
- `none`: без языковой модели, только статический анализ. Хост, модель и ключ не нужны.

Чат-API аналитика тоже выключен. `GIDEON_ANALYST_CHAT_ENABLED=true` включает его и требует `GIDEON_ANALYST_TOKEN=<random-token>`. Создайте токен командой `openssl rand -hex 32`. См. [руководство по аналитику](../content/docs/operations/analyst.mdx).

### Частые ошибки

| Сообщение или симптом | Причина | Решение |
| --- | --- | --- |
| `port is already allocated` или `address already in use` | Порт занят другой программой. | В `docker-compose.yml` измените левое число в пробросе порта, например `"22:22"` на `"10022:22"`. Затем выполните `docker compose up -d`. |
| `permission denied` для сокета демона Docker | У вашего пользователя нет доступа к Docker. | Выполните `sudo usermod -aG docker "$USER"`, выйдите из системы и войдите снова. Эта группа имеет те же возможности, что и root. |
| `open ./logs: permission denied` или `open /state/gideon.log: permission denied` | Образ старше, чем `docker-compose.yml`, или `GIDEON_STATE_VOLUME` указывает на каталог хоста, который не принадлежит UID 65532. | Выполните `docker compose up -d --build`. Для каталога хоста сначала выполните `sudo chown 65532:65532 <directory>`. |
| Нет большого баннера в `docker logs` | `core.banner: auto` без терминала выводит только строку версии. | Это не ошибка. Чтобы увидеть баннер, задайте `core.banner: always` и выполните `docker compose restart`. |
| `The decoys use fallback names` | Имена созданы без языковой модели. | Это предупреждение, ловушки работают. Чтобы получить лучшие имена, включите аналитика с моделью и выполните `docker compose down`, затем `docker compose run --rm --entrypoint /main gideon identity regenerate --llm`, затем `docker compose up -d`. |
| `runtime configuration validation failed` | Не хватает обязательного значения, например `GIDEON_ANALYST_API_KEY` для `openai` или `GIDEON_ANALYST_TOKEN` при включённом чат-API. | Выполните `docker compose run --rm --entrypoint /main gideon validate`. Задайте переменную, которую называет ошибка. |

## Ресурсы и сообщество

- **[Документация](../):** конфигурация, протоколы, эксплуатация, интеграции и рецепты.
- **[Руководство по безопасному развёртыванию](../content/docs/operations/security-deployment.mdx):** закрытый доступ для администраторов, усиление защиты хоста, изоляция песочницы и контрольный список, который нужно выполнить до открытия доступа извне.
- **Разработка плагинов:** создавайте расширения с помощью публичного Go SDK. Плагины выполняются внутри процесса; проверяйте их исходный код и фиксируйте доверенные версии.
- **[Участие в разработке](../../CONTRIBUTING.md):** вносите вклад в код, примеры или документацию, соблюдая [Кодекс поведения](../../CODE_OF_CONDUCT.md). Об уязвимостях сообщайте конфиденциально через [SECURITY.md](../../SECURITY.md).

Для разработки используйте версию Go, указанную в [go.mod](../../go.mod), а также Git и Make. Сборка выполняется командой `make build`; перед отправкой изменений в среде выполнения запустите `make test.unit`, `go vet ./...` и `make validate-all`. Интеграционные тесты и их зависимости от Docker описаны в разделе о процессе разработки.

Спасибо [JetBrains](https://jb.gg/OpenSourceSupport) за поддержку разработки инструментами в рамках программы поддержки проектов с открытым исходным кодом.

Распространяется по лицензии [GNU General Public License v3.0](../../LICENSE).

Gideon — изменённая версия программы под лицензией GPL-3.0, автор которой — Mario Candela. Сведения об авторстве и уведомление об изменениях приведены в файле [NOTICE](../../NOTICE).
