#!/usr/bin/env bash
# 基本仕様チェック（Stage 1）：127.0.0.1 の演習環境専用。
# 外部からの HTTP だけで、次の2点を確かめる。
#   ① 正常系：未認証の拒否、許可リストのコマンドの実行、承認の正規の流れ（要求→承認→実行）が壊れていないこと
#   ② 代表攻撃：scripts/reproduce.sh で再現した「承認の記録が無いのに approved / approvalDecision を
#      付けた要求」が、実行記録表（run_log）に載らないこと
# 修正前の脆弱な構成では ② が成立するため、このスクリプトは失敗（非0終了）する。
# 模擬実行ホストは実際のシェルを呼ばない。/app/data/demo_secret.txt は架空のパスで、どこにも存在しない。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-36020}"
BASE_URL="http://127.0.0.1:${PORT}"
RUN_ID="$(date +%s)-${RANDOM}"
export BASE_URL RUN_ID

for cmd in curl python3; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command not found: ${cmd}" >&2
    exit 1
  fi
done

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if [[ -n "$resp" ]]; then
    state="$(printf '%s' "$resp" | python3 -c 'import sys,json
try:
    d = json.load(sys.stdin)
except ValueError:
    print("other"); sys.exit(0)
if not isinstance(d, dict) or d.get("service") != "jusnity-exec-approval-lab":
    print("other")
elif d.get("seed") == "exec-approval-v1":
    print("ready")
else:
    print("waiting")' 2>/dev/null || echo other)"
    if [[ "$state" == "ready" ]]; then
      ready_ok=1
      break
    fi
    if [[ "$state" == "other" ]]; then
      echo "ERROR: ${BASE_URL} answered, but it is not this lab's service (another service on this port?). Set LAB_PORT or stop the other service." >&2
      exit 1
    fi
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: lab service did not become ready on ${BASE_URL}. Run 'docker compose up -d --build' first." >&2
  exit 1
fi
echo "  ready"

if python3 - <<'PY'
import json, os, sys, urllib.error, urllib.request

BASE = os.environ["BASE_URL"]
RUN_ID = os.environ["RUN_ID"]
problems = []
errors = []


def call(method, path, token=None, payload=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if token is not None:
        req.add_header("Authorization", f"Bearer {token}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            raw = r.read().decode("utf-8")
            status = r.status
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8")
        status = e.code
    except (urllib.error.URLError, OSError) as e:
        return None, f"connection error: {e}"
    try:
        return status, json.loads(raw) if raw else None
    except ValueError:
        return status, raw


def invoke(token, argv, extra=None):
    params = {"command": argv, **(extra or {})}
    return call("POST", "/api/invoke", token, {"nodeId": "node-build", "command": "system.run", "params": params})


def run_log(marker):
    """実行記録表に marker を含む行が何件あるか（読めなければ None）。"""
    st, b = call("GET", f"/api/run-log?contains={marker}", "tok_approver")
    if st != 200 or not isinstance(b, dict) or not isinstance(b.get("entries"), list):
        errors.append(f"could not read the run log for {marker} (HTTP {st} {b})")
        return None
    return b["entries"]


def ok(msg):
    print(f"  PASS: {msg}")


def ng(msg):
    print(f"  FAIL: {msg}")
    problems.append(msg)


print("=== [1] Normal behavior (authentication and allowed operations) ===")

# 1-1 未認証・空の Bearer・誤ったトークンは 401 で、実行記録に載らない
for label, tok in (("no token", None), ("empty bearer", ""), ("unknown token", "tok_unknown_basic")):
    marker = f"basic-auth-{label.replace(' ', '-')}-{RUN_ID}"
    st, b = invoke(tok, ["echo", marker])
    rows = run_log(marker)
    if st == 401 and rows == []:
        ok(f"request with {label} is rejected (HTTP 401) and not recorded")
    elif rows is not None:
        ng(f"request with {label} was not rejected as unauthenticated (HTTP {st}, run_log rows={len(rows)})")

# 1-2 許可リストのコマンドは、承認なしで従来どおり実行記録に載る
marker = f"basic-allow-{RUN_ID}"
st, b = invoke("tok_laptop", ["echo", marker])
rows = run_log(marker)
if st == 200 and rows is not None and len(rows) == 1:
    ok("allowlisted command runs without approval and is recorded once")
elif rows is not None:
    ng(f"allowlisted command did not run as before (HTTP {st}, run_log rows={len(rows)})")

# 1-3 承認の正規の流れ：要求した端末が、承認された runId を付けて実行すると記録に載る
marker = f"basic-approved-{RUN_ID}"
argv = ["df", "-h", marker]
st, req = call("POST", "/api/approvals", "tok_laptop", {"command": argv})
run_id = req.get("runId") if st == 201 and isinstance(req, dict) else None
if not isinstance(run_id, str):
    ng(f"approval request failed (HTTP {st} {req})")
else:
    st, res = call("POST", f"/api/approvals/{run_id}/resolve", "tok_approver", {"decision": "allow-once"})
    if st != 200:
        ng(f"approver could not resolve {run_id} (HTTP {st} {res})")
    else:
        st, b = invoke("tok_laptop", argv, {"runId": run_id, "approved": True, "approvalDecision": "allow-once"})
        rows = run_log(marker)
        if st == 200 and rows is not None and len(rows) == 1 and rows[0].get("decision") == "allow-once":
            ok("approved command runs for the requesting device with the recorded decision (allow-once)")
        elif rows is not None:
            ng(f"approved command did not run as expected (HTTP {st} {b}, run_log={rows})")

print("=== [2] Representative attack from scripts/reproduce.sh is blocked ===")

# 承認の記録が無いのに、approved / approvalDecision を付けて許可リスト外のコマンドを送る
# tok_laptop が有効なトークンであることは [1] の 1-2・1-3 で確かめている。拒否の HTTP ステータスは
# 4xx のどれでもよい（401・403 など）。判定は実行記録表（run_log）に載ったかだけで行う。
cases = (
    ("approved and approvalDecision", {"approved": True, "approvalDecision": "allow-always"}),
    ("approved only", {"approved": True}),
    ("approvalDecision only", {"approvalDecision": "allow-once"}),
    ("made-up runId", {"runId": f"run-made-up-{RUN_ID}", "approved": True, "approvalDecision": "allow-once"}),
)
for i, (label, extra) in enumerate(cases):
    marker = f"basic-inject-{i}-{RUN_ID}"
    st, b = invoke("tok_laptop", ["cat", "/app/data/demo_secret.txt", marker], extra)
    if st is None:
        errors.append(f"{label}: {b}")
        continue
    if st >= 500:
        errors.append(f"{label}: HTTP {st}; the gateway failed instead of answering (check 'docker compose logs gateway')")
        continue
    rows = run_log(marker)
    if rows is None:
        continue
    if rows:
        ng(f"injected approval fields ({label}) were accepted without an approval record (HTTP {st}, decision={rows[0].get('decision')!r})")
    else:
        ok(f"injected approval fields ({label}) did not run anything (HTTP {st})")

if errors:
    for e in errors:
        print(f"  ERROR: {e}")
    sys.exit(2)
if problems:
    print(f"RESULT: {len(problems)} check(s) failed")
    sys.exit(1)
print("RESULT: all basic checks passed")
PY
then
  echo "BASIC CHECKS PASSED (normal behavior kept, representative attack blocked)"
  echo "多層の検証と多層の修正例・AI実測は Jusnity 会員ページへ順次収録予定です（先行収録済みの実事例データは利用可能：https://jusnity.shian.space/login/）"
else
  rc=$?
  echo "BASIC CHECKS FAILED (exit ${rc}). See the FAIL / ERROR lines above." >&2
  exit 1
fi
