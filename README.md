# zei — CrowdStrike インストールソフト脆弱性チェッカー

CrowdStrike Falcon から社内端末のインストール済みソフトウェア一覧を取得し、
NVD (NIST) と JVN iPedia (MyJVN API) の脆弱性情報と突き合わせて、新規に見つかった
脆弱性を毎日 Slack / Teams / Google Chat に通知する GitHub Actions アプリです。

## 全体の流れ

1. **Falcon Discover API** (`/discover/combined/applications/v1`) から、CrowdStrike
   が管理する全端末のインストール済みアプリケーション一覧を取得する。
2. ソフト名・バージョンごとにグルーピングし、**NVD CVE API 2.0** と
   **MyJVN API** (`getVulnOverviewList`) に問い合わせて該当する CVE を検索する。
   - まず NVD の CPE 辞書 API で製品名・バージョンが完全一致する CPE を探し、
     見つかった場合はその CPE で CVE を検索する(信頼度: 高)。
   - 完全一致する CPE が無い場合はキーワード検索にフォールバックする
     (信頼度: 低、通知には "要確認" と表示)。
3. 前回実行時の結果 (`data/known_findings.json`) と比較し、**新規に検知した
   脆弱性のみ**を通知する。全件は毎回 `data/known_findings.json` に保存され、
   GitHub Actions が自動コミットする。
4. `config.yaml` の `matching.min_cvss_to_notify` 未満の CVSS スコアの脆弱性は
   通知対象から除外する(デフォルト 7.0 = High 以上)。

## セットアップ

### 1. CrowdStrike API クライアントを作成する

CrowdStrike Falcon コンソール → **API Clients and Keys** で、以下のスコープを
持つ API クライアントを作成してください。

- **Application Inventory (Discover): READ**
  (Falcon Discover / IT Hygiene が契約に含まれている必要があります。契約に
  含まれているか不明な場合は CrowdStrike の管理者・営業担当に確認してください)

作成した `Client ID` / `Client Secret` を後述の GitHub Secrets に設定します。

契約リージョンに応じて `config.yaml` の `crowdstrike.base_url`
(または Secret `CS_BASE_URL`) を設定してください。

| リージョン | base_url |
|---|---|
| US-1 | `https://api.crowdstrike.com` |
| US-2 | `https://api.us-2.crowdstrike.com` |
| EU-1 | `https://api.eu-1.crowdstrike.com` |
| US-GOV-1 | `https://api.laggar.gcw.crowdstrike.com` |

> **注意**: `src/crowdstrike.py` のレスポンス解析(フィールド名)は公開ドキュメント
> ベースで実装していますが、この環境からは CrowdStrike の実テナントに対して
> 疎通確認ができていません。導入時に一度手動で API を叩き、レスポンスの
> `resources[]` 内のフィールド名(`name`, `version`, `hostname`, `host_ids` 等)が
> 実際のレスポンスと一致するか確認・調整してください。

### 2. NVD API キーを取得する(任意、推奨)

https://nvd.nist.gov/developers/request-an-api-key から取得できます。
キーが無くても動作しますが、リクエスト間隔が長くなります(キーあり:
50 req/30秒 → 約0.6秒間隔、キーなし: 5 req/30秒 → 約6秒間隔)。
端末数・ソフト種類数が多い組織では API キーの取得を強く推奨します。

### 3. 通知先の Webhook を用意する

`config.yaml` の `notify.channel` で `slack` / `teams` / `google_chat` の
いずれかを選び、対応する Incoming Webhook URL を Secret に設定してください。

- Slack: https://api.slack.com/messaging/webhooks
- Microsoft Teams: チャネルの「コネクタ」から Incoming Webhook を追加
  (Power Automate の「ワークフロー」経由の Webhook を使う場合は
  `src/notify.py` の `send_teams` のペイロードを Adaptive Card 形式に
  変更する必要があります)
- Google Chat: スペースの設定から Webhook を追加
  (Google Workspace 契約がある場合、Gmail 送信や Google Chat 連携も可能です。
  Gmail 送信を使いたい場合は別途 OAuth/サービスアカウント設定が必要になるため、
  必要であれば追加実装します)

### 4. GitHub リポジトリに Secrets を設定する

Settings → Secrets and variables → Actions で以下を設定してください。

| Secret 名 | 必須 | 内容 |
|---|---|---|
| `CS_CLIENT_ID` | ✅ | CrowdStrike API Client ID |
| `CS_CLIENT_SECRET` | ✅ | CrowdStrike API Client Secret |
| `CS_BASE_URL` | 任意 | 上表のリージョン別 base_url (未設定時は US-1) |
| `NVD_API_KEY` | 任意 | NVD API キー(推奨) |
| `SLACK_WEBHOOK_URL` | channel=slack の場合必須 | Slack Incoming Webhook URL |
| `TEAMS_WEBHOOK_URL` | channel=teams の場合必須 | Teams Incoming Webhook URL |
| `GCHAT_WEBHOOK_URL` | channel=google_chat の場合必須 | Google Chat Webhook URL |

`NOTIFY_CHANNEL` は Repository variable (Settings → Variables) として設定する
ことで `config.yaml` を書き換えずに切り替えられます。

### 5. config.yaml を作成する

```
cp config.yaml.example config.yaml
```

必要に応じて `fql_filter`(対象端末を絞る Falcon Query Language)や
`min_cvss_to_notify` を調整してください。

## 実行スケジュール

`.github/workflows/daily-vuln-scan.yml` により、毎日 06:00 JST (21:00 UTC) に
自動実行されます。`workflow_dispatch` にも対応しているので、Actions タブから
手動実行して動作確認することもできます。

## ローカルでの動作確認

```
pip install -r requirements-dev.txt
CS_CLIENT_ID=xxx CS_CLIENT_SECRET=yyy python -m src.main --dry-run
```

`--dry-run` を付けると、通知や状態ファイルの更新は行わずコンソール出力のみ
行います。

## テスト

```
pip install -r requirements-dev.txt
pytest
```

すべて CrowdStrike / NVD / JVN への実通信をモックしたユニットテストです
(このネットワーク環境からは各サービスへの疎通確認ができなかったため、
実テナント・実 API に対する動作確認は導入時に行ってください)。

## 既知の制約

- **CPE マッチングの精度**: ソフト名・バージョンから NVD の CPE 辞書を検索して
  一致を取っていますが、ベンダー名の表記ゆれなどにより完全一致しないソフトも
  あります。その場合キーワード検索にフォールバックし、通知には "要確認" と
  表示されます。誤検知・見逃しが完全には無くならない前提でご利用ください。
- **CrowdStrike レスポンススキーマ**: 上記の注意書きの通り、実テナントでの
  フィールド名確認が必要です。
- Falcon Spotlight (脆弱性管理モジュール) を契約している場合、CrowdStrike 自身が
  既にインストール済みソフトと脆弱性の突合結果を持っています。より高精度な
  結果が必要であれば、本ツールを Spotlight API 連携に切り替えることも可能です。
