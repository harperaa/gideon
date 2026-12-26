[English](../../README.md) · [简体中文](README.zh-CN.md) · [Русский](README.ru.md) · [Italiano](README.it.md) · [Español](README.es.md) · [Português](README.pt-BR.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

![Gideon — オープンソースのデセプションフレームワーク](../public/readme/cover.svg)

# Gideon

**オープンソースのデセプションフレームワーク。**

リアルなデコイを展開し、攻撃者の挙動を観測し、そのやり取りをセキュリティ上の証跡に変えます。

Gideon は、Beelzebub Labs チームによる優れたオープンソースのデセプションランタイム [Beelzebub](https://github.com/beelzebub-labs/beelzebub) を基盤としています。チームの皆さんに心から感謝します。

[クイックスタート](#はじめに)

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

<!-- ![Gideon が起動し、SSH と HTTP のプローブに応答するデモ](../public/readme/demo.gif) -->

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

![イベントの合計、プロトコル別の攻撃タイムライン、上位の送信元アドレスを表示する Gideon Dashboard の概要画面](https://raw.githubusercontent.com/harperaa/gideon-dashboard/REPLACE_SHA/docs/images/REPLACE_FILE_1.png)

![攻撃者がデコイで実行したコマンドを順番に表示するセッション画面](https://raw.githubusercontent.com/harperaa/gideon-dashboard/REPLACE_SHA/docs/images/REPLACE_FILE_2.png)

![取得した各ファイルのハッシュ、サイズ、種類、取得元を表示するアーティファクト画面](https://raw.githubusercontent.com/harperaa/gideon-dashboard/REPLACE_SHA/docs/images/REPLACE_FILE_3.png)

![記録されたセッションに関する運用者の質問に回答するアナリスト](https://raw.githubusercontent.com/harperaa/gideon-dashboard/REPLACE_SHA/docs/images/REPLACE_FILE_4.png)

## はじめに

必要なものは **Git、シェル、Compose v2 を備えた Docker Engine** です。設定されたすべてのリスナーについて許可を得た、**隔離されたラボ用ホスト**を使用してください。インストーラーは、特権ポートを含むサンプルサービス一式を起動します。Linux では**ホストネットワーク**を有効にする場合があり、このモードでは Docker によるネットワーク分離は行われません。

サービスをインターネットに公開する前に、ダミーの認証情報を使用し、本番環境の安全性ガイドを確認してください。

```bash
git clone https://github.com/harperaa/gideon.git
cd gideon
./install.sh --docker
```

Platform へのレポートは任意です。単体で実行する場合は、プロンプトが表示されたら Platform トークンを空欄のままにしてください。ランタイムはリスナーを起動する前に設定を検証します。

デフォルトの HTTP デコイをテストし、ログを確認します。

```bash
curl -i http://localhost:8080/
docker compose logs -f gideon
```

同梱の HTTP サンプルは、ポート 8080 で **`401 Unauthorized`** を返します。これはデコイに設定された応答であり、リスナーに到達できていることを示します。インストーラーが使用中のポートをスキップした場合は、テストの前に競合を解消してください。ログの追跡を止めるには `Ctrl+C` を押します。

作業が終わったらラボを停止します。

```bash
docker compose down
```

単一サービスの構成や別のデプロイ方法については、インストールガイドを参照してください。

## リソースとコミュニティ

- **[ドキュメント](../):** 設定、プロトコル、運用、インテグレーション、レシピ。
- **[セキュアなデプロイガイド](../content/docs/operations/security-deployment.mdx):** 管理用アクセスの非公開化、ホストの堅牢化、サンドボックスの分離、公開前に完了すべきチェックリスト。
- **プラグイン開発:** 公開されている Go SDK で拡張機能を作成できます。プラグインはインプロセスで実行されるため、ソースを確認し、信頼できるバージョンに固定してください。
- **[コントリビューション](../../CONTRIBUTING.md):** [行動規範](../../CODE_OF_CONDUCT.md)に従って、コード、サンプル、ドキュメントで貢献できます。脆弱性は [SECURITY.md](../../SECURITY.md) を通じて非公開で報告してください。

開発には、[go.mod](../../go.mod) で宣言されているバージョンの Go、Git、Make を使用します。`make build` でビルドし、ランタイムへの変更を提出する前に `make test.unit`、`go vet ./...`、`make validate-all` を実行してください。結合テストとその Docker 依存関係については、開発ワークフローで説明しています。

オープンソース支援プログラムを通じてツールを提供し、開発を支えてくださっている [JetBrains](https://jb.gg/OpenSourceSupport) に感謝します。

[GNU General Public License v3.0](../../LICENSE) の下でライセンスされています。

Gideon は、Mario Candela による GPL-3.0 プログラムの改変版です。帰属表示と改変に関する告知は [NOTICE](../../NOTICE) を参照してください。
