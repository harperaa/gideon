[English](../../README.md) · [简体中文](README.zh-CN.md) · [Русский](README.ru.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt-BR.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

![Gideon — framework de deception open source](../public/readme/cover.svg)

# Gideon

**Framework de deception open source.**

Implante decoys realistas. Observe o comportamento do atacante. Transforme interações em evidências de segurança.

O Gideon é construído sobre o [Beelzebub](https://github.com/beelzebub-labs/beelzebub), um excelente runtime de deception open source criado pela equipe da Beelzebub Labs. Um enorme agradecimento a toda a equipe.

[Instalação](#instalação)

[![CI](https://github.com/harperaa/gideon/actions/workflows/main.yml/badge.svg)](https://github.com/harperaa/gideon/actions/workflows/main.yml)
[![License: GPL v3](https://img.shields.io/badge/License-GPL_v3-6930c3.svg)](../../LICENSE)
[![Go Reference](https://pkg.go.dev/badge/github.com/harperaa/gideon/v3.svg)](https://pkg.go.dev/github.com/harperaa/gideon/v3)
O Gideon oferece às equipes de segurança uma forma configurável de estudar a atividade direcionada a serviços decoy. Defina o ambiente que o atacante encontra, escolha como ele responde e capture a interação para investigação. Execute o framework de forma independente ou conecte-o ao Gideon Platform.

## Por que o Gideon

- **Implante decoys que se encaixam no seu ambiente.** Defina serviços, rotas e regras de resposta em YAML. Use handlers estáticos para um comportamento previsível ou respostas geradas por LLM para interações adaptativas. Estenda o runtime com plugins Go confiáveis quando precisar de comportamento personalizado.
- **Observe o que acontece depois do contato.** Capture evidências das interações com os decoys, incluindo comandos, detalhes das requisições HTTP e contexto da sessão, conforme o protocolo. Entregue aos analistas um registro da atividade direcionada ao serviço para apoiar a investigação.
- **Leve as evidências para o seu fluxo de trabalho.** Inspecione os logs localmente, publique eventos estruturados no RabbitMQ ou habilite o envio de relatórios ao Gideon Platform. Habilite as métricas do Prometheus com `core.prometheus.enabled: true` para monitorar a atividade do runtime; por padrão, o listener de métricas fica desabilitado e não abre nenhuma porta.
- **Acompanhe os eventos ao vivo.** Ative o [fluxo de eventos ao vivo](../content/docs/operations/live-events.mdx), opcional, para enviar cada evento ao seu próprio painel via Server-Sent Events. Ele exige um token bearer e, por padrão, escuta na interface de loopback.

## Veja em ação

Inicie o Gideon e depois sonde seus decoys SSH e HTTP. Handlers estáticos respondem sem um modelo de linguagem. Decoys com LLM conseguem sustentar uma interação além de um conjunto fixo de handlers de comando.

![Demonstração do Gideon iniciando e respondendo a uma sondagem SSH e HTTP](../public/readme/demo.gif)

## Como funciona

[![As interações chegam aos serviços decoy, recebem respostas do runtime do Gideon e geram eventos de segurança. A configuração YAML alimenta o runtime após a validação; os plugins Go são compilados no runtime para estender serviços e respostas. Os eventos vão para os logs, com envio opcional ao RabbitMQ ou ao Platform, enquanto o Prometheus expõe as métricas separadamente.](../public/readme/how-it-works.svg)](../public/readme/how-it-works.svg)

Defina serviços e regras em YAML, valide a configuração e inicie o runtime. Plugins Go confiáveis são compilados no runtime para estender serviços e respostas. Cada serviço trata as interações recebidas e emite evidências pela saída de eventos configurada. As respostas por LLM exigem um provedor configurado; os handlers estáticos funcionam sem ele.

O framework oferece suporte a **SSH, HTTP, TCP, TELNET, FTP e MCP**. Os decoys MCP expõem ferramentas-isca que tornam observáveis as invocações suspeitas durante testes controlados de agentes. Eles podem fornecer evidências de tentativas de injeção de prompt; não garantem a detecção de todas as tentativas.

As opções de implantação incluem um binário Go local, Docker Compose e Kubernetes com Helm. Consulte o guia de arquitetura para conhecer o comportamento do runtime e os limites de extensão.

## Explore os decoys

Comece por uma das **20 configurações de exemplo** em [configurations/services](../../configurations/services). Abra um arquivo YAML para inspecionar as regras e adaptá-lo ao seu ambiente.

| Categoria | Decoys de exemplo |
| --- | --- |
| Acesso remoto | [SSH](../../configurations/services/ssh-22.yaml) · [SSH (LLM)](../../configurations/services/ssh-2222.yaml) · [TELNET](../../configurations/services/telnet-23.yaml) · [RDP](../../configurations/services/tcp-3389-rdp.yaml) · [VNC](../../configurations/services/tcp-5900-vnc.yaml) |
| Web | [WordPress (fallback com LLM)](../../configurations/services/http-80.yaml) · [HTTP 401](../../configurations/services/http-8080.yaml) · [Métodos HTTP](../../configurations/services/http-methods-8081.yaml) · [Labirinto de diretórios Apache](../../configurations/services/http-maze-8888.yaml) |
| Bancos de dados e caches | [MySQL](../../configurations/services/tcp-3306.yaml) · [PostgreSQL (LLM)](../../configurations/services/tcp-5432-postgresql-llm.yaml) · [SQL Server](../../configurations/services/tcp-1433-mssql.yaml) · [Redis](../../configurations/services/tcp-6379-redis.yaml) · [Memcached](../../configurations/services/tcp-11211-memcached.yaml) |
| Serviços de rede | [FTP](../../configurations/services/ftp-2121.yaml) · [SMB](../../configurations/services/tcp-445-smb.yaml) · [LDAP](../../configurations/services/tcp-389-ldap.yaml) |
| IoT | [MQTT](../../configurations/services/tcp-1883-mqtt.yaml) |
| Agentes de IA | [Ferramentas-isca MCP](../../configurations/services/mcp-8000.yaml) |

Os exemplos vão de banners e respostas selecionadas a trocas interativas. Os exemplos com **LLM** exigem um provedor configurado; o WordPress o utiliza na rota padrão. Confira os mapeamentos de portas da sua implantação ao habilitar exemplos adicionais.

### Pacote de conteúdo e perfis de decoys

O [pacote de conteúdo](../../configurations/services/decoys) adiciona decoys estáticos para caminhos que os scanners sondam: phpMyAdmin, Jenkins, Grafana, Tomcat Manager, logins de roteadores e administrativos, APIs do Docker e do Kubernetes, endpoints do Actuator e arquivos expostos como `.env` e `.git/config`. Todos os segredos contidos nele são sintéticos. Esses decoys só são iniciados quando você os seleciona:

```bash
gideon scaffold --list
gideon scaffold --profile web-stack --out ./my-decoys
gideon run --conf-services ./my-decoys
```

Os perfis são `web-stack`, `database`, `devops` e `enterprise`. Consulte [Perfis de decoys](../content/docs/recipes/decoy-profiles.mdx) para ver as portas, os caminhos e onde aparecem as credenciais capturadas.

## Gideon Dashboard

O [Gideon Dashboard](https://github.com/harperaa/gideon-dashboard) é uma interface web para os eventos, as sessões, os artefatos e o analista do Gideon. Pesquise eventos, acompanhe uma sessão do início ao fim, inspecione os artefatos capturados e faça perguntas ao analista sobre a atividade. É um projeto separado que você mesmo executa, localmente ou em uma rede privada.

**Nunca exponha o painel a atacantes nem à internet.** Ele é uma ferramenta para operadores que pode alterar a configuração do Gideon. Leia o [guia de implantação segura](https://github.com/harperaa/gideon-dashboard/blob/main/docs/SECURITY-DEPLOYMENT.md) do painel antes de configurá-lo.

As capturas de tela mostram dados sintéticos.

![Página de visão geral com os totais de eventos, uma linha do tempo de ataques por protocolo, um mapa-múndi da origem dos ataques e os eventos ao vivo](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-overview.png)

![Página de sessões com uma linha do tempo do que um atacante fez em sete serviços decoy](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-sessions.png)

![Página de artefatos com a análise estática de um arquivo capturado: hashes, pontuação de risco, tipo de arquivo e os endereços encontrados nele](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-artifacts.png)

![Página de documentação com um diagrama do fluxo de dados de um atacante, passando por um decoy, até o painel](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-documentation.png)

## Instalação

Siga a **Opção A** (Docker) ou a **Opção B** (compilação a partir do código-fonte) e depois **Verificação**. Execute os comandos em ordem e continue somente quando o resultado corresponder.

Use um **host de laboratório isolado** no qual você tenha autorização para executar todos os listeners configurados, e somente credenciais sintéticas. Antes que um decoy fique acessível pela internet, conclua o [guia de implantação segura](../content/docs/operations/security-deployment.mdx).

### Pré-requisitos

- **Opção A:** Git, Docker Engine e o plugin Docker Compose **2.24 ou posterior**. `docker compose version` mostra a versão. Go não é necessário.
- **Opção B:** Git, Make e Go **1.26.7 ou posterior**, a versão indicada em [go.mod](../../go.mod). `go version` mostra a versão.
- **Portas livres para a opção A:** 22, 23, 80, 2222, 3306, 8080 e 8081. Para a opção B: 2222 e 8080.

### Opção A: Docker Compose

1. Clone o repositório.

   ```bash
   git clone https://github.com/harperaa/gideon.git
   cd gideon
   ```

   Resultado: o diretório atual contém `docker-compose.yml`.

2. Construa a imagem e inicie o contêiner.

   ```bash
   docker compose up -d --build
   docker compose ps
   ```

   Resultado: o status de `gideon` começa com `Up`.

O Gideon é executado no contêiner como o usuário sem privilégios 65532. O arquivo de log `/state/gideon.log` e a identidade dos seus decoys ficam no volume Docker `gideon_state`. Se uma versão anterior os salvou no diretório `./state`, leia [como mantê-lo](../content/docs/operations/docker.mdx) antes de iniciar.

### Opção B: compilar a partir do código-fonte

1. Clone o repositório e compile o binário.

   ```bash
   git clone https://github.com/harperaa/gideon.git
   cd gideon
   make build
   ```

   Resultado: o diretório atual contém o arquivo `gideon`. Sem Make, `go build -o gideon .` cria o mesmo arquivo.

2. Inicie dois decoys que não precisam de privilégios de root.

   ```bash
   mkdir -p my-services
   cp configurations/services/http-8080.yaml configurations/services/ssh-2222.yaml my-services/
   ./gideon run --conf-services ./my-services
   ```

   Resultado: a última linha da inicialização contém `Started 2 of 2 service(s)`. O Gideon é executado neste terminal até você pressionar `Ctrl+C`. Use um segundo terminal para **Verificação**.

`./gideon run` sem `--conf-services` inicia todos os serviços. No Linux, isso exige root, porque alguns deles usam portas abaixo de 1024.

### Verificação

1. Na opção A, leia o log. Na opção B, leia o terminal.

   ```bash
   docker compose logs gideon
   ```

   Resultado: a saída contém `deception runtime framework` na linha da versão e, na opção A, `Started 20 of 20 service(s)`. Em um terminal, o banner grande GIDEON aparece antes da linha da versão. Nos logs do Docker, aparece somente a linha da versão. Para copiar o arquivo de log para o diretório atual, execute `docker compose cp gideon:/state/gideon.log .`. A imagem não tem shell, portanto `docker compose exec` não consegue lê-lo.

2. Teste o decoy HTTP.

   ```bash
   curl -i http://localhost:8080/
   ```

   Resultado: a primeira linha é `HTTP/1.1 401 Unauthorized`. Essa é a resposta configurada do decoy.

3. Teste o decoy SSH. Aceite a chave do host e digite a senha `root`.

   ```bash
   ssh -p 2222 root@localhost
   ```

   Resultado: um prompt que começa com `root@`. Digite `exit` para sair. Este decoy só responde a comandos com uma chave de LLM válida.

4. Pare o Gideon. Na opção B, pressione `Ctrl+C` em vez disso.

   ```bash
   docker compose down
   ```

   Resultado: o contêiner é removido. O volume com o log e a identidade permanece. `docker compose down --volumes` também o exclui.

### Configuração

- **`configurations/gideon.yaml`** contém as configurações principais. Nenhuma chave desse arquivo precisa ser alterada. RabbitMQ, o fluxo de eventos ao vivo, Prometheus, o envio de relatórios ao Platform, a captura de artefatos, o analista, o enriquecimento de IPs, a detonação e os canários vêm desativados por padrão.
- **`configurations/services/`** contém um arquivo YAML por decoy. O Gideon inicia todos os serviços desse diretório.
- **`.env`** contém variáveis de ambiente, que substituem os valores de `gideon.yaml`. O Docker Compose lê esse arquivo. Ele é opcional: crie-o com `touch .env && chmod 600 .env` quando precisar. A opção B não lê `.env`: exporte as variáveis no shell que inicia o Gideon.

Verifique a configuração e depois aplique uma alteração em `.env`:

```bash
docker compose run --rm --entrypoint /main gideon validate
docker compose up -d --force-recreate
```

Resultado: o primeiro comando informa `0 errors`. Na opção B, use `./gideon validate`.

### Opcional: decoys com LLM e o analista

Guarde chaves e tokens no ambiente ou em um arquivo com modo 0600, como `.env`. **Nunca os escreva em um arquivo YAML que entre em um commit do Git.**

**Os decoys com LLM** precisam de `OPEN_AI_SECRET_KEY=<your-key>` em `.env`. As chaves nos arquivos de exemplo são apenas marcadores.

**O analista** explica as sessões registradas para você. Ele vem desativado por padrão (`core.analyst.enabled: false`). Para ativá-lo, adicione estas linhas a `.env` com seus próprios valores:

```dotenv
GIDEON_ANALYST_ENABLED=true
GIDEON_ANALYST_PROVIDER=openai
GIDEON_ANALYST_HOST=https://llm.example.com/v1/chat/completions
GIDEON_ANALYST_MODEL=<model-name>
GIDEON_ANALYST_API_KEY=<your-key>
```

Resultado após a reinicialização: o log contém `Analyst enabled with provider openai`.

`GIDEON_ANALYST_PROVIDER` substitui `core.analyst.provider`:

- `openai`: qualquer API compatível com a OpenAI. O host, o modelo e a chave são obrigatórios. A entrada capturada é enviada a esse provedor.
- `local`, o padrão: um servidor Ollama. No Docker, defina `GIDEON_ANALYST_HOST` com o endereço dele, porque `127.0.0.1` é o próprio contêiner.
- `none`: nenhum modelo de linguagem, somente análise estática. Não é necessário host, modelo nem chave.

A API de chat do analista também vem desativada. `GIDEON_ANALYST_CHAT_ENABLED=true` a ativa e exige `GIDEON_ANALYST_TOKEN=<random-token>`. Crie o token com `openssl rand -hex 32`. Consulte o [guia do analista](../content/docs/operations/analyst.mdx).

### Falhas comuns

| Mensagem ou sintoma | Causa | Solução |
| --- | --- | --- |
| `port is already allocated` ou `address already in use` | Outro programa usa a porta. | Em `docker-compose.yml`, altere o número à esquerda do mapeamento, por exemplo `"22:22"` para `"10022:22"`. Depois execute `docker compose up -d`. |
| `permission denied` para o socket do daemon do Docker | Seu usuário não tem acesso ao Docker. | Execute `sudo usermod -aG docker "$USER"`, encerre a sessão e entre novamente. Esse grupo tem o mesmo poder que root. |
| `open ./logs: permission denied` ou `open /state/gideon.log: permission denied` | A imagem é mais antiga que `docker-compose.yml`, ou `GIDEON_STATE_VOLUME` indica um diretório do host que não pertence ao UID 65532. | Execute `docker compose up -d --build`. Para um diretório do host, execute antes `sudo chown 65532:65532 <directory>`. |
| Nenhum banner grande em `docker logs` | `core.banner: auto` mostra somente a linha da versão quando não há terminal. | Isso não é um erro. Para exibir o banner, defina `core.banner: always` e execute `docker compose restart`. |
| `The decoys use fallback names` | Os nomes foram criados sem um modelo de linguagem. | Isso é um aviso, e os decoys funcionam. Para obter nomes melhores, ative o analista com um modelo e execute `docker compose down`, depois `docker compose run --rm --entrypoint /main gideon identity regenerate --llm` e depois `docker compose up -d`. |
| `runtime configuration validation failed` | Falta um valor obrigatório, como `GIDEON_ANALYST_API_KEY` para `openai`, ou `GIDEON_ANALYST_TOKEN` quando a API de chat está ativada. | Execute `docker compose run --rm --entrypoint /main gideon validate`. Defina a variável indicada no erro. |

## Recursos e comunidade

- **[Documentação](../):** configuração, protocolos, operações, integrações e receitas.
- **[Guia de implantação segura](../content/docs/operations/security-deployment.mdx):** acesso administrativo privado, proteção reforçada do host, isolamento da sandbox e uma lista de verificação para concluir antes da exposição.
- **Criação de plugins:** crie extensões com o SDK público em Go. Os plugins são executados no mesmo processo; revise o código-fonte e fixe versões confiáveis.
- **[Contribuição](../../CONTRIBUTING.md):** contribua com código, exemplos ou documentação seguindo o [Código de Conduta](../../CODE_OF_CONDUCT.md). Relate vulnerabilidades de forma privada pelo [SECURITY.md](../../SECURITY.md).

Para o desenvolvimento, use a versão do Go declarada em [go.mod](../../go.mod), Git e Make. Compile com `make build`; execute `make test.unit`, `go vet ./...` e `make validate-all` antes de enviar alterações no runtime. O fluxo de desenvolvimento cobre os testes de integração e suas dependências do Docker.

Agradecemos à [JetBrains](https://jb.gg/OpenSourceSupport) por apoiar o desenvolvimento com ferramentas por meio do seu programa de apoio a projetos open source.

Licenciado sob a [GNU General Public License v3.0](../../LICENSE).

O Gideon é uma versão modificada de um programa GPL-3.0 de Mario Candela. Consulte [NOTICE](../../NOTICE) para ver a atribuição e o aviso de modificação.
