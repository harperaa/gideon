[English](../../README.md) · [简体中文](README.zh-CN.md) · [Русский](README.ru.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt-BR.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

![Gideon — オープンソースのデセプションフレームワーク](../public/readme/cover.svg)

# Gideon

**オープンソースのデセプションフレームワーク。**

リアルなデコイを展開し、攻撃者の挙動を観測し、そのやり取りをセキュリティ上の証跡に変えます。

Gideon は、Beelzebub Labs チームによる優れたオープンソースのデセプションランタイム [Beelzebub](https://github.com/beelzebub-labs/beelzebub) を基盤としています。チームの皆さんに心から感謝します。

[インストール](#インストール)

[![CI](https://github.com/harperaa/gideon/actions/workflows/main.yml/badge.svg)](https://github.com/harperaa/gideon/actions/workflows/main.yml)
[![License: GPL v3](https://img.shields.io/badge/License-GPL_v3-6930c3.svg)](../../LICENSE)
[![Go Reference](https://pkg.go.dev/badge/github.com/harperaa/gideon/v3.svg)](https://pkg.go.dev/github.com/harperaa/gideon/v3)
Gideon は、デコイサービスに向けられたアクティビティを調査するための、柔軟に構成できる手段をセキュリティチームに提供します。攻撃者が遭遇する環境を定義し、その応答方法を選び、やり取りを記録して調査に役立てることができます。フレームワーク単体で運用することも、Gideon Platform に接続することも可能です。

## Gideon を選ぶ理由

- **環境に合ったデコイを展開。** サービス、ルート、応答ルールを YAML で定義します。予測可能な挙動には静的ハンドラーを、適応的なやり取りには LLM による応答を利用できます。独自の挙動が必要な場合は、信頼できる Go プラグインでランタイムを拡張できます。
- **接触後に何が起きたかを観測。** プロトコルに応じて、コマンド、HTTP リクエストの詳細、セッションのコンテキストなど、デコイとのやり取りから証跡を取得します。サービスに向けられたアクティビティの記録をアナリストに提供し、調査を支援します。
- **証跡をワークフローに取り込む。** ログをローカルで確認する、構造化イベントを RabbitMQ に発行する、あるいは Gideon Platform へのレポートを有効にすることができます。`core.prometheus.enabled: true` で Prometheus メトリクスを有効にすると、ランタイムのアクティビティを監視できます。デフォルトではメトリクスのリスナーは無効で、ポートをバインドしません。
- **イベントをライブで確認。** オプションの[ライブイベントストリーム](../content/docs/operations/live-events.mdx)を有効にすると、すべてのイベントを Server-Sent Events で独自のダッシュボードに送信できます。ベアラートークンが必要で、デフォルトではループバックで待ち受けます。

## 動作を見る

Gideon を起動し、SSH と HTTP のデコイにアクセスしてみてください。静的ハンドラーは言語モデルなしで応答します。LLM を利用したデコイは、固定のコマンドハンドラーだけでは続かないやり取りを継続できます。

![Gideon が起動し、SSH と HTTP のプローブに応答するデモ](../public/readme/demo.gif)

## 仕組み

[![インタラクションはデコイサービスに到達し、Gideon ランタイムから応答を受け取り、セキュリティイベントを生成します。YAML 設定は検証を経てランタイムに読み込まれ、Go プラグインはランタイムにコンパイルされてサービスと応答を拡張します。イベントはログに出力され、オプションで RabbitMQ または Platform へレポートされます。Prometheus はメトリクスを別途公開します。](../public/readme/how-it-works.svg)](../public/readme/how-it-works.svg)

サービスとルールを YAML で定義し、設定を検証してからランタイムを起動します。信頼できる Go プラグインはランタイムにコンパイルされ、サービスと応答を拡張します。各サービスは受信したインタラクションを処理し、設定されたイベント出力を通じて証跡を送出します。LLM による応答にはプロバイダーの設定が必要ですが、静的ハンドラーはプロバイダーなしで動作します。

このフレームワークは **SSH、HTTP、TCP、TELNET、FTP、MCP** をサポートしています。MCP デコイはおとりのツールを公開し、管理された環境でのエージェントテスト中に不審な呼び出しを観測可能にします。プロンプトインジェクションの試行を示す証跡を得られる場合がありますが、すべての試行の検知を保証するものではありません。

デプロイ方法には、ローカルの Go バイナリ、Docker Compose、Helm を使った Kubernetes があります。ランタイムの挙動と拡張の境界については、アーキテクチャガイドを参照してください。

## デコイを見てみる

まずは [configurations/services](../../configurations/services) にある **20 種類のサンプル設定**のいずれかから始めましょう。YAML ファイルを開いてルールを確認し、自分の環境に合わせて調整してください。

| カテゴリ | デコイの例 |
| --- | --- |
| リモートアクセス | [SSH](../../configurations/services/ssh-22.yaml) · [SSH (LLM)](../../configurations/services/ssh-2222.yaml) · [TELNET](../../configurations/services/telnet-23.yaml) · [RDP](../../configurations/services/tcp-3389-rdp.yaml) · [VNC](../../configurations/services/tcp-5900-vnc.yaml) |
| Web | [WordPress (LLM フォールバック)](../../configurations/services/http-80.yaml) · [HTTP 401](../../configurations/services/http-8080.yaml) · [HTTP メソッド](../../configurations/services/http-methods-8081.yaml) · [Apache ディレクトリ迷路](../../configurations/services/http-maze-8888.yaml) |
| データベースとキャッシュ | [MySQL](../../configurations/services/tcp-3306.yaml) · [PostgreSQL (LLM)](../../configurations/services/tcp-5432-postgresql-llm.yaml) · [SQL Server](../../configurations/services/tcp-1433-mssql.yaml) · [Redis](../../configurations/services/tcp-6379-redis.yaml) · [Memcached](../../configurations/services/tcp-11211-memcached.yaml) |
| ネットワークサービス | [FTP](../../configurations/services/ftp-2121.yaml) · [SMB](../../configurations/services/tcp-445-smb.yaml) · [LDAP](../../configurations/services/tcp-389-ldap.yaml) |
| IoT | [MQTT](../../configurations/services/tcp-1883-mqtt.yaml) |
| AI エージェント | [MCP おとりツール](../../configurations/services/mcp-8000.yaml) |

サンプルは、バナーや特定の応答を返すだけのものから、対話的なやり取りを行うものまでさまざまです。**LLM** のサンプルにはプロバイダーの設定が必要で、WordPress ではキャッチオールルートに LLM を使用します。サンプルを追加で有効にする場合は、デプロイ環境のポートマッピングを確認してください。

### デコイのコンテンツパックとプロファイル

[コンテンツパック](../../configurations/services/decoys)は、スキャナーが探索するパス向けの静的なデコイを追加します。対象は、phpMyAdmin、Jenkins、Grafana、Tomcat Manager、ルーターと管理画面のログイン、Docker と Kubernetes の API、Actuator のエンドポイント、そして `.env` や `.git/config` などの露出したファイルです。含まれるシークレットはすべて架空のものです。これらのデコイは、選択した場合にのみ起動します。

```bash
gideon scaffold --list
gideon scaffold --profile web-stack --out ./my-decoys
gideon run --conf-services ./my-decoys
```

プロファイルは `web-stack`、`database`、`devops`、`enterprise` です。ポート、パス、取得した認証情報が記録される場所については、[デコイプロファイル](../content/docs/recipes/decoy-profiles.mdx)を参照してください。

## Gideon Dashboard

[Gideon Dashboard](https://github.com/harperaa/gideon-dashboard) は、Gideon のイベント、セッション、アーティファクト、アナリストを扱うための Web UI です。イベントを検索し、セッションを最初から最後まで追跡し、取得したアーティファクトを調べ、アクティビティについてアナリストに質問できます。これは独立したプロジェクトで、ローカルまたはプライベートネットワーク上で自ら運用します。

**ダッシュボードを攻撃者やインターネットに決して公開しないでください。** これは Gideon の設定を変更できる運用者向けのツールです。セットアップする前に、ダッシュボードの[セキュアデプロイガイド](https://github.com/harperaa/gideon-dashboard/blob/main/docs/SECURITY-DEPLOYMENT.md)をお読みください。

スクリーンショットに表示されているのは架空のデータです。

![イベントの合計、プロトコル別の攻撃タイムライン、攻撃元の世界地図、ライブイベントを表示する概要ページ](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-overview.png)

![7 つのデコイサービスに対する 1 人の攻撃者の行動をタイムラインで表示するセッションページ](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-sessions.png)

![取得したファイルの静的解析として、ハッシュ、リスクスコア、ファイルの種類、ファイル内で見つかったアドレスを表示するアーティファクトページ](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-artifacts.png)

![攻撃者からデコイを経てダッシュボードに至るデータの流れを図で示すドキュメントページ](https://raw.githubusercontent.com/harperaa/gideon-dashboard/423ef26e2622cc1a537892a02686ce2d74c59854/docs/images/dashboard-documentation.png)

## インストール

**オプション A** (Docker) または**オプション B** (ソースからのビルド) を実行し、続けて**動作確認**を行います。コマンドは順番に実行し、結果が一致した場合にのみ次へ進んでください。

設定されたすべてのリスナーの実行について許可を得た、**隔離されたラボ用ホスト**を使用し、認証情報は必ずダミーのものにしてください。デコイがインターネットから到達可能になる前に、[セキュアデプロイガイド](../content/docs/operations/security-deployment.mdx)の手順をすべて完了してください。

### 前提条件

- **オプション A:** Git、Docker Engine、Docker Compose プラグイン **2.24 以降**。バージョンは `docker compose version` で確認できます。Go は不要です。
- **オプション B:** Git、Make、Go **1.26.7 以降** ([go.mod](../../go.mod) に記載のバージョン)。バージョンは `go version` で確認できます。
- **オプション A で空いている必要があるポート:** 22、23、80、2222、3306、8080、8081。オプション B では 2222 と 8080。

### オプション A: Docker Compose

1. リポジトリをクローンします。

   ```bash
   git clone https://github.com/harperaa/gideon.git
   cd gideon
   ```

   結果: カレントディレクトリに `docker-compose.yml` があります。

2. イメージをビルドし、コンテナを起動します。

   ```bash
   docker compose up -d --build
   docker compose ps
   ```

   結果: `gideon` のステータスが `Up` で始まります。

Gideon はコンテナ内で非特権ユーザー 65532 として動作します。ログファイル `/state/gideon.log` とデコイの ID は、Docker ボリューム `gideon_state` に保存されます。以前のバージョンがこれらを `./state` ディレクトリに保存していた場合は、起動する前に[引き続き使用する方法](../content/docs/operations/docker.mdx)を読んでください。

### オプション B: ソースからビルド

1. リポジトリをクローンし、バイナリをビルドします。

   ```bash
   git clone https://github.com/harperaa/gideon.git
   cd gideon
   make build
   ```

   結果: カレントディレクトリに `gideon` ファイルがあります。Make がない場合は、`go build -o gideon .` で同じファイルを作成できます。

2. root 権限を必要としない 2 つのデコイを起動します。

   ```bash
   mkdir -p my-services
   cp configurations/services/http-8080.yaml configurations/services/ssh-2222.yaml my-services/
   ./gideon run --conf-services ./my-services
   ```

   結果: 起動時の最後の行に `Started 2 of 2 service(s)` が含まれます。Gideon は `Ctrl+C` を押すまでこの端末で動作します。**動作確認**には別の端末を使用してください。

`--conf-services` を付けずに `./gideon run` を実行すると、すべてのサービスが起動します。一部のサービスが 1024 未満のポートを使用するため、Linux では root 権限が必要です。

### 動作確認

1. オプション A ではログを、オプション B では端末の出力を確認します。

   ```bash
   docker compose logs gideon
   ```

   結果: 出力のバージョン行に `deception runtime framework` が含まれ、オプション A では `Started 20 of 20 service(s)` も含まれます。端末では、バージョン行の前に大きな GIDEON バナーが表示されます。Docker のログにはバージョン行だけが表示されます。ログファイルをカレントディレクトリにコピーするには、`docker compose cp gideon:/state/gideon.log .` を実行します。イメージにはシェルがないため、`docker compose exec` では読み取れません。

2. HTTP デコイをテストします。

   ```bash
   curl -i http://localhost:8080/
   ```

   結果: 最初の行が `HTTP/1.1 401 Unauthorized` です。これはデコイに設定された応答です。

3. SSH デコイをテストします。ホスト鍵を受け入れ、パスワード `root` を入力します。

   ```bash
   ssh -p 2222 root@localhost
   ```

   結果: `root@` で始まるプロンプトが表示されます。終了するには `exit` と入力します。このデコイがコマンドに応答するには、有効な LLM キーが必要です。

4. Gideon を停止します。オプション B では、代わりに `Ctrl+C` を押します。

   ```bash
   docker compose down
   ```

   結果: コンテナが削除されます。ログと ID を保存したボリュームは残ります。`docker compose down --volumes` を実行すると、ボリュームも削除されます。

### 設定

- **`configurations/gideon.yaml`** にはコア設定があります。変更が必須のキーはありません。RabbitMQ、ライブイベントストリーム、Prometheus、Platform へのレポート、アーティファクトの取得、アナリスト、IP エンリッチメント、デトネーション、カナリアは、デフォルトで無効です。
- **`configurations/services/`** には、デコイごとに 1 つの YAML ファイルがあります。Gideon はこのディレクトリ内のすべてのサービスを起動します。
- **`.env`** には環境変数があり、`gideon.yaml` の値を上書きします。このファイルは Docker Compose が読み込みます。このファイルは任意です。必要になったら `touch .env && chmod 600 .env` で作成します。オプション B は `.env` を読み込みません。Gideon を起動するシェルで変数をエクスポートしてください。

設定を検証してから、`.env` の変更を適用します。

```bash
docker compose run --rm --entrypoint /main gideon validate
docker compose up -d --force-recreate
```

結果: 最初のコマンドが `0 errors` と報告します。オプション B では `./gideon validate` を使用します。

### 任意: LLM デコイとアナリスト

キーとトークンは、環境変数か、`.env` のようなモード 0600 のファイルに保管してください。**Git にコミットする YAML ファイルには決して書き込まないでください。**

**LLM デコイ**には、`.env` に `OPEN_AI_SECRET_KEY=<your-key>` が必要です。サンプルファイル内のキーはプレースホルダーです。

**アナリスト**は、記録されたセッションを運用者に説明します。デフォルトでは無効です (`core.analyst.enabled: false`)。有効にするには、次の行を自分の値に置き換えて `.env` に追加します。

```dotenv
GIDEON_ANALYST_ENABLED=true
GIDEON_ANALYST_PROVIDER=openai
GIDEON_ANALYST_HOST=https://llm.example.com/v1/chat/completions
GIDEON_ANALYST_MODEL=<model-name>
GIDEON_ANALYST_API_KEY=<your-key>
```

再起動後の結果: ログに `Analyst enabled with provider openai` が含まれます。

`GIDEON_ANALYST_PROVIDER` は `core.analyst.provider` を上書きします。

- `openai`: OpenAI 互換の任意の API。ホスト、モデル、キーが必須です。取得した入力はこのプロバイダーに送信されます。
- `local` (デフォルト): Ollama サーバー。Docker では `127.0.0.1` がコンテナ自身を指すため、`GIDEON_ANALYST_HOST` にサーバーのアドレスを設定してください。
- `none`: 言語モデルを使用せず、静的解析のみを行います。ホスト、モデル、キーは不要です。

アナリストのチャット API もデフォルトで無効です。`GIDEON_ANALYST_CHAT_ENABLED=true` で有効になり、`GIDEON_ANALYST_TOKEN=<random-token>` が必須になります。トークンは `openssl rand -hex 32` で作成します。[アナリストガイド](../content/docs/operations/analyst.mdx)を参照してください。

### よくある失敗

| メッセージまたは症状 | 原因 | 対処 |
| --- | --- | --- |
| `port is already allocated` または `address already in use` | 別のプログラムがそのポートを使用しています。 | `docker-compose.yml` でマッピングの左側の番号を変更します。例: `"22:22"` を `"10022:22"` に変更。その後 `docker compose up -d` を実行します。 |
| Docker デーモンのソケットに対する `permission denied` | 現在のユーザーに Docker へのアクセス権がありません。 | `sudo usermod -aG docker "$USER"` を実行し、ログアウトしてから再度ログインします。このグループは root と同等の権限を持ちます。 |
| `open ./logs: permission denied` または `open /state/gideon.log: permission denied` | イメージが `docker-compose.yml` より古いか、`GIDEON_STATE_VOLUME` に指定したホストのディレクトリの所有者が UID 65532 ではありません。 | `docker compose up -d --build` を実行します。ホストのディレクトリの場合は、先に `sudo chown 65532:65532 <directory>` を実行します。 |
| `docker logs` に大きなバナーがない | `core.banner: auto` は、端末がない場合にバージョン行だけを出力します。 | これはエラーではありません。バナーを表示するには、`core.banner: always` を設定して `docker compose restart` を実行します。 |
| `The decoys use fallback names` | 名前が言語モデルなしで作成されました。 | これは警告であり、デコイは動作します。より良い名前にするには、モデルを指定してアナリストを有効にし、`docker compose down`、`docker compose run --rm --entrypoint /main gideon identity regenerate --llm`、`docker compose up -d` の順に実行します。 |
| `runtime configuration validation failed` | 必須の値がありません。例: `openai` の場合の `GIDEON_ANALYST_API_KEY`、チャット API が有効な場合の `GIDEON_ANALYST_TOKEN`。 | `docker compose run --rm --entrypoint /main gideon validate` を実行します。エラーに示された変数を設定します。 |

## リソースとコミュニティ

- **[ドキュメント](../):** 設定、プロトコル、運用、インテグレーション、レシピ。
- **[セキュアなデプロイガイド](../content/docs/operations/security-deployment.mdx):** 管理用アクセスの非公開化、ホストの堅牢化、サンドボックスの分離、公開前に完了すべきチェックリスト。
- **プラグイン開発:** 公開されている Go SDK で拡張機能を作成できます。プラグインはインプロセスで実行されるため、ソースを確認し、信頼できるバージョンに固定してください。
- **[コントリビューション](../../CONTRIBUTING.md):** [行動規範](../../CODE_OF_CONDUCT.md)に従って、コード、サンプル、ドキュメントで貢献できます。脆弱性は [SECURITY.md](../../SECURITY.md) を通じて非公開で報告してください。

開発には、[go.mod](../../go.mod) で宣言されているバージョンの Go、Git、Make を使用します。`make build` でビルドし、ランタイムへの変更を提出する前に `make test.unit`、`go vet ./...`、`make validate-all` を実行してください。結合テストとその Docker 依存関係については、開発ワークフローで説明しています。

オープンソース支援プログラムを通じてツールを提供し、開発を支えてくださっている [JetBrains](https://jb.gg/OpenSourceSupport) に感謝します。

[GNU General Public License v3.0](../../LICENSE) の下でライセンスされています。

Gideon は、Mario Candela による GPL-3.0 プログラムの改変版です。帰属表示と改変に関する告知は [NOTICE](../../NOTICE) を参照してください。
