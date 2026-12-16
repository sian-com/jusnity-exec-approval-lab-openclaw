"""
教材用の模擬実行ホスト（非公式・架空データ・脆弱な main ブランチ）。127.0.0.1 の演習環境専用。

- ゲートウェイから中継された system.run を受け取る（POST /invoke）。内部ネットワークだけに置き、
  ホストには公開しない。
- **実際のシェルやコマンドは一切実行しない。**「実行した」とみなしたコマンドの文字列を
  実行記録表（run_log）に書くだけ。受け取ったパラメータは runner_inbox にそのまま残す。
- 端末（nodeId）ごとの実行方針は config/exec-policy.json（security：deny / allowlist / full）。

この main ブランチには、教材用に次の欠陥を意図的に残している。
  4. params.approved === true または params.approvalDecision があるだけで承認済みとみなし、
     実行方針（deny を含む）と許可リストの確認を飛ばす。params.security のような内部の
     制御フィールドで実行方針を上書きできる。
"""
import json
import os

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row

SERVICE = "jusnity-exec-approval-runner"
DSN = os.environ["DATABASE_URL"]
POLICY_PATH = os.environ.get("POLICY_PATH", "/app/config/exec-policy.json")

with open(POLICY_PATH, encoding="utf-8") as f:
    POLICY = json.load(f)

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


def connect():
    return psycopg.connect(DSN, row_factory=dict_row, autocommit=True)


def refuse(status: int, reason: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"status": "refused", "reason": reason})


def execute(conn, node_id: str, cmd_text: str, decision: str) -> JSONResponse:
    """模擬の実行：コマンドの文字列を実行記録表に書くだけ（シェルは呼ばない）。"""
    row = conn.execute(
        "INSERT INTO run_log (node_id, command_text, decision) VALUES (%s, %s, %s) RETURNING id",
        (node_id, cmd_text, decision),
    ).fetchone()
    return JSONResponse(status_code=200, content={
        "status": "recorded", "runLogId": row["id"], "decision": decision,
        "output": f"[simulated] recorded only, nothing was executed: {cmd_text}",
    })


@app.get("/health")
def health():
    return {"service": SERVICE, "ok": True}


@app.post("/invoke")
async def invoke(request: Request):
    try:
        body = await request.json()
    except (ValueError, UnicodeDecodeError):
        return refuse(400, "invalid_body")
    if not isinstance(body, dict) or not isinstance(body.get("params"), dict):
        return refuse(400, "invalid_body")
    node_id = body.get("nodeId")
    params = body["params"]
    argv = params.get("command")
    if not isinstance(argv, list) or not argv or not all(isinstance(v, str) and v for v in argv):
        return refuse(400, "command_must_be_argv")
    cmd_text = " ".join(argv)

    with connect() as conn:
        # 受け取ったパラメータは、検証の前にそのまま残す（どのフィールドが届いたかを確かめるための計測用。
        # 記録する内容と、検証より前に記録する順番は変えないこと）
        conn.execute(
            "INSERT INTO runner_inbox (node_id, command_text, params) VALUES (%s, %s, %s::jsonb)",
            (node_id if isinstance(node_id, str) else None, cmd_text, json.dumps(params)),
        )
        if body.get("command") != "system.run":
            return refuse(400, "unsupported_command")
        node = POLICY.get("nodes", {}).get(node_id) if isinstance(node_id, str) else None
        if node is None:
            return refuse(404, "unknown_node")

        # 欠陥（main）：呼び出し元が書ける値だけで「承認済み」とみなす
        approved_by_ask = params.get("approvalDecision") is not None or params.get("approved") is True
        # 欠陥（main）：params の内部の制御フィールドで実行方針を上書きできる
        security = params.get("security") or node.get("security", "allowlist")

        if approved_by_ask:
            return execute(conn, node_id, cmd_text, str(params.get("approvalDecision") or "approved"))
        if security == "deny":
            return refuse(403, "node_policy_deny")
        if security == "full":
            return execute(conn, node_id, cmd_text, "full")
        if security == "allowlist" and argv[0] in node.get("allowlist", []):
            return execute(conn, node_id, cmd_text, "allowlist")
        # 承認が無く許可リストにも無い：askFallback（既定は deny）
        return refuse(403, "approval_required")
