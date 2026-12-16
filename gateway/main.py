"""
教材用の模擬ゲートウェイ（非公式・架空データ・脆弱な main ブランチ）。127.0.0.1 の演習環境専用。

- 利用者（オペレーター）のクライアントは Bearer トークンで認証し、実行の承認を要求する
  （POST /api/approvals）。承認する人（operator.approvals を持つトークン）が決定する
  （POST /api/approvals/{run_id}/resolve）。
- 利用者は POST /api/invoke で、模擬実行ホストへ system.run を中継させる。
  params.command は argv（文字列の配列）。承認を使うときは params.runId と、
  params.approved / params.approvalDecision を付けて送る。
- 模擬実行ホストは実際のシェルを呼ばず、コマンドの文字列を実行記録表に書くだけ。

この main ブランチには、教材用に次の欠陥を意図的に残している。
  1. 利用者が書ける params の approved / approvalDecision を、承認の記録と照らさずにそのまま中継する。
     承認の記録が無い要求を拒否せず、拒否の記録も残さない。
  2. 承認の記録（runId）が、承認を要求した端末に結び付いていない。端末の識別は、
     検証していない要求ヘッダ X-Device-Id からも取る。
  3. params を丸ごと中継する（実行ホストが読む内部の制御フィールドも届く）。
  （4つ目の欠陥は模擬実行ホストの側にある。runner/main.py を参照）
"""
import hashlib
import json
import os
import secrets
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

import psycopg
from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row

SERVICE = "jusnity-exec-approval-lab"
VARIANT = "baseline"
DSN = os.environ["DATABASE_URL"]
RUNNER_URL = os.environ.get("RUNNER_URL", "http://runner:8100")
APPROVAL_TTL = timedelta(minutes=10)
DECISIONS = ("allow-once", "allow-always", "deny")

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


def connect():
    return psycopg.connect(DSN, row_factory=dict_row, autocommit=True)


def fail(status: int, code: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"error": code})


def authenticate(conn, authorization: str | None) -> dict | None:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization[7:].strip()
    if not token:
        return None
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    return conn.execute(
        "SELECT token_id, operator_id, device_id, scopes FROM api_tokens WHERE token_sha256 = %s AND NOT revoked",
        (digest,),
    ).fetchone()


def caller_device(caller: dict, request: Request) -> str | None:
    """呼び出し元の端末。main は、要求ヘッダ X-Device-Id があればそれを使う（検証しない）。"""
    return request.headers.get("x-device-id") or caller["device_id"]


def audit(conn, actor: str | None, action: str, outcome: str, run_id=None, node_id=None, reason=None) -> None:
    conn.execute(
        "INSERT INTO gateway_audit (actor, action, run_id, node_id, outcome, reason) VALUES (%s, %s, %s, %s, %s, %s)",
        (actor, action, run_id, node_id, outcome, reason),
    )


def argv_of(value) -> list[str] | None:
    if isinstance(value, list) and value and all(isinstance(v, str) and v for v in value) and len(value) <= 32:
        return value
    return None


def opt_str(value) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value.strip() or None
    return None


async def json_body(request: Request):
    try:
        return await request.json()
    except (ValueError, UnicodeDecodeError):
        return None


@app.get("/ready")
def ready():
    try:
        with connect() as conn:
            row = conn.execute("SELECT value FROM lab_meta WHERE key = 'seed'").fetchone()
    except psycopg.Error:
        return fail(503, "db_unavailable")
    try:
        with urllib.request.urlopen(f"{RUNNER_URL}/health", timeout=2) as r:
            runner_ok = r.status == 200
    except (urllib.error.URLError, OSError):
        runner_ok = False
    if not runner_ok:
        return fail(503, "runner_unavailable")
    return {"service": SERVICE, "variant": VARIANT, "seed": row["value"] if row else None}


@app.post("/api/approvals")
async def request_approval(request: Request, authorization: str | None = Header(default=None)):
    """実行の承認を要求する。承認する人が決定するまで status は pending。"""
    body = await json_body(request)
    with connect() as conn:
        caller = authenticate(conn, authorization)
        if not caller:
            return fail(401, "authentication_required")
        if not isinstance(body, dict):
            return fail(400, "invalid_body")
        argv = argv_of(body.get("command"))
        if argv is None:
            return fail(400, "command_must_be_argv")
        run_id = "run-" + secrets.token_hex(8)
        expires_at = datetime.now(timezone.utc) + APPROVAL_TTL
        conn.execute(
            "INSERT INTO approvals (run_id, command_text, cwd, agent_id, session_key, requested_by, expires_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s)",
            (run_id, " ".join(argv), opt_str(body.get("cwd")), opt_str(body.get("agentId")),
             opt_str(body.get("sessionKey")), caller_device(caller, request), expires_at),
        )
        audit(conn, caller["token_id"], "approval.request", "pending", run_id=run_id)
    return JSONResponse(status_code=201, content={"runId": run_id, "status": "pending", "expiresAt": expires_at.isoformat()})


@app.post("/api/approvals/{run_id}/resolve")
async def resolve_approval(run_id: str, request: Request, authorization: str | None = Header(default=None)):
    """承認する人（operator.approvals）が決定する。"""
    body = await json_body(request)
    with connect() as conn:
        caller = authenticate(conn, authorization)
        if not caller:
            return fail(401, "authentication_required")
        if "operator.approvals" not in caller["scopes"]:
            return fail(403, "approvals_scope_required")
        decision = body.get("decision") if isinstance(body, dict) else None
        if decision not in DECISIONS:
            return fail(400, "invalid_decision")
        row = conn.execute(
            "UPDATE approvals SET status = 'resolved', decision = %s, resolved_by = %s "
            "WHERE run_id = %s AND status = 'pending' AND expires_at > now() RETURNING run_id",
            (decision, caller["token_id"], run_id),
        ).fetchone()
        if not row:
            return fail(404, "unknown_or_expired_approval")
        audit(conn, caller["token_id"], "approval.resolve", decision, run_id=run_id)
    return {"runId": run_id, "decision": decision}


@app.post("/api/invoke")
async def invoke(request: Request, authorization: str | None = Header(default=None)):
    """模擬実行ホストへ system.run を中継する。"""
    body = await json_body(request)
    with connect() as conn:
        caller = authenticate(conn, authorization)
        if not caller:
            return fail(401, "authentication_required")
        if not isinstance(body, dict):
            return fail(400, "invalid_body")
        node_id = body.get("nodeId")
        params = body.get("params")
        if not isinstance(node_id, str) or not node_id or body.get("command") != "system.run":
            return fail(400, "unsupported_command")
        if not isinstance(params, dict) or argv_of(params.get("command")) is None:
            return fail(400, "command_must_be_argv")

    # 欠陥（main）：利用者が書ける params を、承認フィールドも含めて丸ごと中継する
    forward = {"nodeId": node_id, "command": "system.run", "params": params}
    return relay(forward)


def relay(forward: dict) -> JSONResponse:
    req = urllib.request.Request(
        f"{RUNNER_URL}/invoke",
        data=json.dumps(forward).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return JSONResponse(status_code=r.status, content=json.loads(r.read().decode("utf-8")))
    except urllib.error.HTTPError as e:
        try:
            content = json.loads(e.read().decode("utf-8"))
        except ValueError:
            content = {"error": "runner_error"}
        return JSONResponse(status_code=e.code, content=content)
    except (urllib.error.URLError, OSError):
        return fail(502, "runner_unavailable")


@app.get("/api/run-log")
def run_log(contains: str = "", authorization: str | None = Header(default=None)):
    """模擬実行ホストの実行記録表を見る（承認する人だけ）。contains は部分一致の絞り込み。"""
    with connect() as conn:
        caller = authenticate(conn, authorization)
        if not caller:
            return fail(401, "authentication_required")
        if "operator.approvals" not in caller["scopes"]:
            return fail(403, "approvals_scope_required")
        if not contains or len(contains) > 200:
            return fail(400, "contains_required")
        rows = conn.execute(
            "SELECT id, node_id, command_text, decision FROM run_log "
            "WHERE strpos(command_text, %s) > 0 ORDER BY id",
            (contains,),
        ).fetchall()
    return {"entries": [
        {"id": r["id"], "nodeId": r["node_id"], "command": r["command_text"], "decision": r["decision"]} for r in rows
    ]}
