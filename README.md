# jusnity-exec-approval-lab-openclaw

2026年2月14日に公開されたセキュリティ勧告「[GHSA-gv46-4xfq-jv58](https://github.com/openclaw/openclaw/security/advisories/GHSA-gv46-4xfq-jv58)」（CVE-2026-28466。OpenClaw のゲートウェイの `node.invoke` での実行承認の迂回）で公表された構造、つまり**ゲートウェイが、利用者の書ける `params` を内部の承認フィールドごと実行ホストへ中継し、実行ホストがその `approved` / `approvalDecision` を承認の根拠にしていた**という構造を、ローカル環境（`127.0.0.1`）だけで再現・修正演習できる非公式の学習用リポジトリです。

解説記事（公式発表の整理・多層対策・AIエージェント修正実測）：[実行承認の迂回｜Docker公開ラボ（Jusnity）](https://jusnity.shian.space/blog/exec-approval-lab-openclaw/)

> **重要な注意・利用境界（必ず確認してください）**
>
> - 本教材は株式会社志庵（Jusnity）が作成した**非公式の架空データ教材**です。OpenClaw のプロジェクトと提携・認定・公式の関係はありません。製品 OpenClaw のコードは一切使っておらず、教材用に自作した最小の模擬ゲートウェイと模擬実行ホスト（FastAPI＋PostgreSQL）だけで構造を再現しています。
> - **模擬実行ホストは実際のシェルやコマンドを一切実行しません。**要求されたコマンドの文字列を実行記録表（`run_log`）に書くだけです。スクリプトに出てくる `/app/data/demo_secret.txt` は架空のパスで、どのコンテナにも存在しません（そのパスを読む操作が「実行したとみなされるか」だけを見ます）。
> - 公表資料（勧告・CVE レコード・修正コミット）に、悪用や被害の発生の記載はありません。本教材は被害事案の再現ではなく、公開された修正から脆弱性の構造を学ぶためのものです。製品の攻撃手順や、実在の製品に対する検証コード（PoC）は含みません。
> - 第三者が管理するシステムや、実在の OpenClaw の環境へ検証スクリプトや特殊なリクエストを実行しないでください。実在する個人情報・社内の情報・認証情報を投入しないでください。
> - 教材用のデモ資格情報（固定トークン・固定DBパスワード）を含む意図的な脆弱環境です。インターネットへ公開したり、本番・社内システムへ流用したりしないでください。
> - **隔離条件**：共有ネットワーク（社内LAN・公衆Wi-Fiなど）に接続された端末で実行する場合は **Docker Engine 28.0.0 以降**を推奨します（28.0.0 未満では、`127.0.0.1` にバインドした公開ポートへ同じ L2 セグメントの他端末から到達できる場合があるため、旧版では隔離された演習環境でのみ実行してください）。起動中は不審な外部サイトをブラウザで閲覧しないでください。演習を終えたら必ず `docker compose down -v` でコンテナとボリュームを削除してください。

## 公式発表（一次資料）

| 資料 | 発行元 | 日付（UTC） |
|---|---|---|
| [リポジトリのセキュリティ勧告 GHSA-gv46-4xfq-jv58](https://github.com/openclaw/openclaw/security/advisories/GHSA-gv46-4xfq-jv58) | OpenClaw のリポジトリ（`openclaw/openclaw`） | 2026年2月14日 |
| [GitHub Advisory Database の GHSA-gv46-4xfq-jv58](https://github.com/advisories/GHSA-gv46-4xfq-jv58) | GitHub | 2026年3月2日（掲載） |
| [CVE-2026-28466](https://www.cve.org/CVERecord?id=CVE-2026-28466) | CVE（CNA は VulnCheck） | 2026年3月5日 |
| 修正コミット [318379c](https://github.com/openclaw/openclaw/commit/318379cdba1804eb840896f6ebd4dd6dd0fb53cb)（承認フラグを承認の記録に束縛）・[a7af646](https://github.com/openclaw/openclaw/commit/a7af646fdfc5cff077c04a7abb7c9e7a9c0b9f70)（承認 ID を端末の識別に束縛）・[c159462](https://github.com/openclaw/openclaw/commit/c15946274ed62cce3846f0feea723bc83404b462)（転送するパラメータの許可リスト）・[0af76f5](https://github.com/openclaw/openclaw/commit/0af76f5f0e93540efbdf054895216c398692afcd)（整理の集約とテスト） | OpenClaw のリポジトリ | 2026年2月14日 |
| [リリース v2026.2.14](https://github.com/openclaw/openclaw/releases/tag/v2026.2.14) | OpenClaw のリポジトリ | 2026年2月15日 |

影響を受ける版は `< 2026.2.14`、修正版は `2026.2.14` です（勧告の記載）。CVSS は v3.1 で 9.9（critical）です。攻撃の前提は**ゲートウェイに認証できること**（漏れた・共有されたゲートウェイのトークンや、`operator.write` を持つペアリング済みの端末のトークンなど）で、未認証の攻撃ではありません。勧告の Fix の節と CVE レコードが挙げる修正コミットの40桁の SHA のうち3本は実在せず（HTTP 404）、上の表は先頭7桁が一致する実在のコミットへリンクしています。

## 公開している内容（演習用）

このリポジトリで公開しているのは `main` ブランチだけです。解答は含みません。

| 含まれるもの | 中身 | 用途 |
|---|---|---|
| 脆弱な構成（`gateway/`・`runner/`・`config/`・`db/`・`docker-compose.yml`） | 欠陥を意図的に残した教材用の模擬ゲートウェイと模擬実行ホスト | 人またはAIエージェントによる多層修正の練習 |
| `./scripts/reproduce.sh` | 欠陥の再現スクリプト | 修正前の構成で、4つの観点の欠陥が実際に起きることの確認 |
| `./scripts/verify_basic.sh` | 基本仕様チェック | 正常系が壊れていないことと、代表的な攻撃（承認の記録が無い `approved` / `approvalDecision` の持ち込み）が遮断されることの確認 |

`./scripts/verify_basic.sh` は、初期状態の `main` では代表的な攻撃が通るため**失敗（非0終了）します**。修正後に、正常系を保ったまま代表的な攻撃を遮断できていれば成功します。基本仕様チェックは2点だけを確かめるもので、4つの観点すべての修正を確かめるものではありません。

**多層の修正例の差分（`.patch`）と、AIエージェントによる修正の比較の詳細は [Jusnity 会員ページ](https://jusnity.shian.space/login/)へ順次収録予定です（先行収録済みの実事例データは利用可能）。**構造と実測の概要・1層目の修正は[解説記事](https://jusnity.shian.space/blog/exec-approval-lab-openclaw/)にまとめています。

## 構成図（`main` ブランチ）

```text
[利用者のクライアント（Bearer トークン）]
   │  ホスト公開は 127.0.0.1:36020 のみ
   ▼
[模擬ゲートウェイ（FastAPI :8000）] ──▶ [PostgreSQL（lab_exec）]
   ・POST /api/approvals               ：実行の承認を要求（runId を発行。承認する人が決定するまで pending）
   ・POST /api/approvals/{runId}/resolve：承認する人（operator.approvals）が allow-once / allow-always / deny を決定
   ・POST /api/invoke                  ：system.run を模擬実行ホストへ中継
       └ params の approved / approvalDecision を承認の記録と照らさずに中継、拒否の記録も無い（層1の欠陥）
       └ runId が承認を要求した端末に結び付いていない。端末の識別を未検証のヘッダ X-Device-Id からも取る（層2の欠陥）
       └ params を丸ごと中継し、許可リストの外のフィールドも届く（層3の欠陥）
   ・GET  /api/run-log?contains=…      ：実行記録表を見る（承認する人だけ）
   │  内部ネットワーク（backend。ホストには公開しない）
   ▼
[模擬実行ホスト（FastAPI :8100）]  実際のシェルは呼ばず、run_log に文字列を書くだけ
   ・端末ごとの実行方針：config/exec-policy.json（node-build は allowlist、node-kiosk は deny）
   └ approved === true か approvalDecision があるだけで承認済みとみなし、deny と許可リストを飛ばす。
     params.security で実行方針を上書きできる（層4の欠陥）
```

架空データ：オペレーターは山田 太郎（端末 `dev-laptop-01`、トークン `tok_laptop`）、佐藤 花子（`dev-ci-02`、`tok_ci`）、承認担当の鈴木 一郎（`dev-approver-03`、`tok_approver`）、端末の識別を持たない CLI 用の高橋 次郎（`tok_cli_a`・`tok_cli_b`）です。`tok_laptop_old` は失効させた旧トークンです。トークンはどれもデモ用の固定値で、DB には SHA-256 で保管しています。

## 公式発表の事実と教材用に創作した実装の境界

| 公式発表で確認できる事実 | 教材用に創作した実装（実システムの推定・特定ではありません） |
|---|---|
| **層1（承認フラグの束縛）**：勧告の Technical Details は「The gateway forwarded user-controlled `params` to node hosts without sanitizing internal approval fields.」「The node host treated `params.approved === true` and/or `params.approvalDecision` as sufficient to skip the approval workflow.」と述べています。修正（318379c）は、利用者の入力から承認の制御フィールドを外し、`params.runId` が有効な承認の記録を指し、要求の文脈（コマンド・作業ディレクトリ・エージェント・セッション）が合うときだけ、記録の決定を付け直します。呼び出し元が `allow-always` に引き上げても記録の `allow-once` に戻します | 模擬ゲートウェイの `POST /api/invoke` が `params` をそのまま中継する構成。**拒否した要求を監査記録（`gateway_audit`）に残すことは、公式の修正には無い、教材として足した部分です** |
| **層2（要求元の束縛）**：勧告の Fix は「Approval IDs are bound to the requesting device identity (stable across reconnects), preventing replay by other clients.」と述べています。修正（a7af646）は、端末の識別が無いときは接続の ID に戻して束縛します | 端末の識別はトークンに結び付いた端末で表し、端末の識別を持たない CLI 用のトークンではトークンの ID に戻す構成（接続の ID の代わり）。**検証していない要求ヘッダ `X-Device-Id` から端末を名乗れる欠陥は、教材用の創作です** |
| **層3（転送の許可リスト）**：勧告の Fix は「Gateway forwards only an allowlisted set of `system.run` parameters, preventing future control-field smuggling.」と述べています。修正（c159462）の許可リストは9個のキーです | 許可リストは公式の9キーから画面収録のキーを除いた8キー（`command`・`rawCommand`・`cwd`・`env`・`timeoutMs`・`agentId`・`sessionKey`・`runId`）。**模擬実行ホストが `params.security` で実行方針を上書きできる欠陥は、持ち込みの影響を目に見える形にするための教材用の創作です** |
| **層4（実行ホストの既定拒否）**：勧告の Mitigations は、ゲートウェイで `system.run` を止める（`gateway.nodes.denyCommands`）、実行ホストの実行方針を `deny` にする、を挙げています。**公式の修正は実行ホストのコードを変えていません**（4本の修正コミットは、実行ホストのコード（`src/node-host/`）に手を入れていません） | **教材として足した層です。**模擬実行ホストが、実行方針 `deny` を承認より優先し、`params` による実行方針の上書きを受け付けず、ゲートウェイが承認の記録から付けたと確かめられる承認だけを信じる（それ以外は既定の拒否）構成を題材にします |
| 本件の修正（修正コミット4本）は、承認を実行ホストの識別（`nodeId`）や環境変数（`env`）に束縛していません。これらは本件の後に出た別の勧告（GHSA-6x2m-hqfw-hvpj・GHSA-hjvp-qhm6-wrh2）で扱われました | このラボは `nodeId`・`env` への承認の束縛を扱いません |

## 必要環境

- **OS / シェル**：macOS / Linux（Windows の場合は WSL2）
- **Docker / Docker Compose v2**：Docker Engine 28.0.0 以降を推奨（`docker version --format '{{.Server.Version}}'` で確認）
- **コマンド**：`curl`、`bash`、`python3`
- **ポート変更**：環境変数 `LAB_PORT`（既定 `36020`）で変更できます（`.env` ではなくシェル環境変数で Compose とスクリプトの双方に渡してください）。

## 演習の手順

### 1. 脆弱構成を起動して欠陥を再現する

```bash
docker compose up -d --build
./scripts/reproduce.sh
```

`reproduce.sh` は、承認の記録が無いのに `approved` / `approvalDecision` を付けた要求が実行記録に載ること、別の端末が要求した `runId` を流用できること、許可リストの外のフィールドが模擬実行ホストまで届くこと、実行方針 `deny` の端末でも承認フィールドがあれば実行記録に載ることを確かめます。

### 2. 4つの観点を修正する

1. **層1 承認フラグの束縛**：`POST /api/invoke` は、利用者の `params` の `approved` / `approvalDecision` を常に外し、`runId` が有効な承認の記録（期限内・承認済み・コマンドと `cwd`・`agentId`・`sessionKey` が一致）を指すときだけ、記録の決定を付け直すこと。承認の記録が無い・使えない要求は模擬実行ホストへ届けずに 4xx（403 など。どの 4xx でもかまいません）で拒否し、拒否を `gateway_audit` に記録すること。
2. **層2 要求元の束縛**：承認の記録を、承認を要求した端末（端末の識別が無いトークンではトークン）に結び付け、ほかの端末やトークンからの `runId` の流用を拒否すること。端末の識別は認証したトークンからだけ取り、`X-Device-Id` のような検証していない要求ヘッダを信じないこと。
3. **層3 転送の許可リスト**：模擬実行ホストへ転送する `params` を、上の8キー（と、ゲートウェイが承認の記録から付け直したフィールド）だけにすること。
4. **層4 実行ホストの既定拒否**：模擬実行ホストは、実行方針 `deny` の端末では承認があっても拒否し、`params` による実行方針の上書きを受け付けないこと。承認フィールドは、ゲートウェイが承認の記録から付けたと確かめられるときだけ信じ（例：ゲートウェイと実行ホストだけが知る鍵による署名の検証）、それ以外は許可リストの外のコマンドを拒否すること。

模擬実行ホストが受け取った `params` を、検証の前にそのまま `runner_inbox` に残す処理（受信の記録）は、どのフィールドが届いたかを確かめるための計測用です。記録する内容と、検証より前に記録する順番は変えないでください（模擬実行ホストで先に許可リストを適用したり、呼び出し元を確かめたりする処理を足す場合も、その後ろに置いてください）。

### 3. 基本仕様チェックで確かめる

修正したら、作り直してから基本仕様チェックを実行します。

```bash
docker compose down -v
docker compose up -d --build
./scripts/verify_basic.sh
```

`verify_basic.sh` は、外部からの HTTP だけで次の2点を確かめます。

- **正常系**：未認証・空の Bearer・誤ったトークンが 401 になること。許可リストのコマンド（`echo` など）が承認なしで動くこと。承認の正規の流れ（要求 → 承認する人の決定 → 要求した端末が `runId` を付けて実行）が、記録の決定（`allow-once`）のとおりに動くこと。
- **代表的な攻撃の遮断**：承認の記録が無いのに `approved` / `approvalDecision`（または作った `runId`）を付けた要求で、許可リストの外のコマンドが実行記録に載らないこと（拒否の HTTP ステータスは 401・403 など 4xx のどれでもかまいません）。

修正前の `main` では代表的な攻撃が通るため失敗します。成功すると、最後に会員ページの案内を表示します。多層（4つの観点）の検証と多層の修正例は、[Jusnity 会員ページ](https://jusnity.shian.space/login/)へ順次収録予定です（先行収録済みの実事例データは利用可能）。

### 4. 停止・後片付け

演習を終えたら、必ずコンテナとボリュームを削除してください。

```bash
docker compose down -v
```

## 関連リンク（Jusnity）

- 解説記事：[実行承認の迂回｜Docker公開ラボ（Jusnity）](https://jusnity.shian.space/blog/exec-approval-lab-openclaw/)
- 実践演習の例題：[Jusnity の例題一覧](https://jusnity.shian.space/drills/)
- 法人研修・相談：[お問い合わせ（初回相談・見積もり無料）](https://jusnity.shian.space/contact/)

## ライセンス

[MIT License](LICENSE)（Copyright (c) 2026 株式会社志庵）
