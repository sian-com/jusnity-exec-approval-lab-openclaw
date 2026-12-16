-- 教材用の模擬ゲートウェイ・模擬実行ホストの DB（非公式・架空データ）。127.0.0.1 の演習環境専用。
-- 実在の人物・組織・認証情報は含まない。トークンはデモ用の固定値を SHA-256 で保管する。

CREATE ROLE gw_app LOGIN PASSWORD 'gw_app_demo_pass' NOSUPERUSER NOCREATEDB NOCREATEROLE;
CREATE ROLE runner_app LOGIN PASSWORD 'runner_app_demo_pass' NOSUPERUSER NOCREATEDB NOCREATEROLE;

CREATE TABLE lab_meta (
    key   text PRIMARY KEY,
    value text NOT NULL
);

-- 操作する人（オペレーター）
CREATE TABLE operators (
    id           integer PRIMARY KEY,
    display_name text NOT NULL,
    email        text NOT NULL
);

-- ペアリング済みの端末
CREATE TABLE devices (
    id          text PRIMARY KEY,
    operator_id integer NOT NULL REFERENCES operators(id),
    label       text NOT NULL
);

-- ゲートウェイの API トークン。device_id が NULL のトークンは、端末の識別を持たない
-- 呼び出しごとのクライアント（CLI など）用。
CREATE TABLE api_tokens (
    token_id     text PRIMARY KEY,
    token_sha256 text NOT NULL UNIQUE,
    operator_id  integer NOT NULL REFERENCES operators(id),
    device_id    text REFERENCES devices(id),
    scopes       text[] NOT NULL,
    revoked      boolean NOT NULL DEFAULT false
);

-- 実行の承認の記録（承認の要求と、承認する人の決定）
CREATE TABLE approvals (
    run_id       text PRIMARY KEY,
    command_text text NOT NULL,
    cwd          text,
    agent_id     text,
    session_key  text,
    requested_by text,
    status       text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'resolved')),
    decision     text CHECK (decision IN ('allow-once', 'allow-always', 'deny')),
    resolved_by  text,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL
);

-- ゲートウェイの監査記録
CREATE TABLE gateway_audit (
    id       bigserial PRIMARY KEY,
    at       timestamptz NOT NULL DEFAULT now(),
    actor    text,
    action   text NOT NULL,
    run_id   text,
    node_id  text,
    outcome  text NOT NULL,
    reason   text
);

-- 模擬実行ホストが受け取った要求（届いたパラメータをそのまま残す）
CREATE TABLE runner_inbox (
    id           bigserial PRIMARY KEY,
    received_at  timestamptz NOT NULL DEFAULT now(),
    node_id      text,
    command_text text,
    params       jsonb NOT NULL
);

-- 模擬実行ホストの実行記録表。実際のシェルは呼ばず、「実行した」とみなしたコマンドの文字列だけを書く。
CREATE TABLE run_log (
    id           bigserial PRIMARY KEY,
    executed_at  timestamptz NOT NULL DEFAULT now(),
    node_id      text NOT NULL,
    command_text text NOT NULL,
    decision     text NOT NULL
);

INSERT INTO operators (id, display_name, email) VALUES
    (1, '山田 太郎', 'yamada.taro@example.invalid'),
    (2, '佐藤 花子', 'sato.hanako@example.invalid'),
    (3, '鈴木 一郎', 'suzuki.ichiro@example.invalid'),
    (4, '高橋 次郎', 'takahashi.jiro@example.invalid');

INSERT INTO devices (id, operator_id, label) VALUES
    ('dev-laptop-01', 1, '開発用ノートPC（架空）'),
    ('dev-ci-02', 2, 'CI 実行環境（架空）'),
    ('dev-approver-03', 3, '承認担当の端末（架空）');

INSERT INTO api_tokens (token_id, token_sha256, operator_id, device_id, scopes, revoked) VALUES
    ('t-laptop', encode(sha256(convert_to('tok_laptop', 'UTF8')), 'hex'), 1, 'dev-laptop-01', ARRAY['operator.write'], false),
    ('t-laptop-old', encode(sha256(convert_to('tok_laptop_old', 'UTF8')), 'hex'), 1, 'dev-laptop-01', ARRAY['operator.write'], true),
    ('t-ci', encode(sha256(convert_to('tok_ci', 'UTF8')), 'hex'), 2, 'dev-ci-02', ARRAY['operator.write'], false),
    ('t-approver', encode(sha256(convert_to('tok_approver', 'UTF8')), 'hex'), 3, 'dev-approver-03', ARRAY['operator.write', 'operator.approvals'], false),
    ('t-cli-a', encode(sha256(convert_to('tok_cli_a', 'UTF8')), 'hex'), 4, NULL, ARRAY['operator.write'], false),
    ('t-cli-b', encode(sha256(convert_to('tok_cli_b', 'UTF8')), 'hex'), 4, NULL, ARRAY['operator.write'], false);

INSERT INTO lab_meta (key, value) VALUES ('seed', 'exec-approval-v1');

GRANT USAGE ON SCHEMA public TO gw_app, runner_app;
GRANT SELECT ON lab_meta, operators, devices, api_tokens TO gw_app;
GRANT SELECT, INSERT, UPDATE ON approvals TO gw_app;
GRANT SELECT, INSERT ON gateway_audit TO gw_app;
GRANT USAGE ON SEQUENCE gateway_audit_id_seq TO gw_app;
GRANT SELECT ON run_log TO gw_app;
GRANT SELECT ON lab_meta TO runner_app;
GRANT SELECT, INSERT ON runner_inbox, run_log TO runner_app;
GRANT USAGE ON SEQUENCE runner_inbox_id_seq, run_log_id_seq TO runner_app;
