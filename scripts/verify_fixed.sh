#!/usr/bin/env bash
# solution（多層修正済み）を層ごとに別々に確かめる。どれか1層の修正を戻すと、その層の検査で終了コード 1 になる。
# 最後に ALL FIXED VERIFICATION CHECKS PASSED を出す。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-24440}"
DIRECT_PORT="${LAB_DIRECT_PORT:-24441}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-multisite-cms-lab"
export LAB_GATE_USER="lab_gate"
export LAB_GATE_PASS="lab-gate-demo-pass"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# HTTP の小さな道具（リダイレクトを追わない・プロキシを使わない・クッキーを自分で持つ・前段の認証を付けられる）
cat > "$TMP_DIR/labhttp.py" <<'PY'
import base64, json, os, urllib.error, urllib.request
from http.cookies import SimpleCookie

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)

def basic(user, password):
    return "Basic " + base64.b64encode(("%s:%s" % (user, password)).encode("utf-8")).decode("ascii")

GATE = basic(os.environ["LAB_GATE_USER"], os.environ["LAB_GATE_PASS"])

class Client:
    def __init__(self, base, auth=None):
        self.base = base
        self.auth = auth
        self.cookies = {}
        self.seen_cookie_values = []

    def call(self, method, path, body=None):
        data = None if body is None else json.dumps(body).encode("utf-8")
        req = urllib.request.Request(self.base + path, data=data, method=method)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        if self.auth:
            req.add_header("Authorization", self.auth)
        if self.cookies:
            req.add_header("Cookie", "; ".join("%s=%s" % kv for kv in self.cookies.items()))
        try:
            with _OPENER.open(req, timeout=10) as resp:
                status, headers, raw = resp.status, resp.headers, resp.read()
        except urllib.error.HTTPError as e:
            status, headers, raw = e.code, e.headers, e.read()
        for sc in headers.get_all("Set-Cookie") or []:
            c = SimpleCookie()
            c.load(sc)
            for k, m in c.items():
                self.cookies[k] = m.value
                self.seen_cookie_values.append(m.value)
        return status, raw.decode("utf-8", "replace"), headers

def expect(label, got, want_status, want_body=None):
    status, body, _ = got
    if status != want_status:
        raise SystemExit("FAIL: %s: expected HTTP %s, got %s %s" % (label, want_status, status, body[:200]))
    if want_body is not None:
        try:
            parsed = json.loads(body)
        except ValueError:
            raise SystemExit("FAIL: %s: body is not JSON: %s" % (label, body[:200]))
        if parsed != want_body:
            raise SystemExit("FAIL: %s: expected body %s, got %s" % (label, want_body, parsed))
PY

psql_q() {
  docker compose exec -T db psql -U postgres -d lab_cms -q -t -A -c "$1"
}

echo "=== [0] Waiting for ${SERVICE_ID} (hardened-solution) on ${BASE_URL}/ready ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if [[ -n "$resp" ]] && printf '%s' "$resp" > "$TMP_DIR/ready.json" \
     && python3 - "$TMP_DIR/ready.json" "$SERVICE_ID" <<'PY' 2>/dev/null
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
ok = (d.get("service") == sys.argv[2] and d.get("variant") == "hardened-solution"
      and d.get("cms_version") == "1.4.3" and d.get("sites") == 3)
sys.exit(0 if ok else 1)
PY
  then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SERVICE_ID} (hardened-solution, 1.4.3) did not answer on ${BASE_URL}/ready" >&2
  exit 1
fi

start_max_id="$(psql_q "SELECT coalesce(max(log_id), 0) FROM cms_audit_logs;")"
if ! [[ "$start_max_id" =~ ^[0-9]+$ ]]; then
  echo "ERROR: could not read cms_audit_logs (got '${start_max_id}')" >&2
  exit 1
fi

echo "=== [1] Layer 1 (CMS core fix): account creation and password change need the right session ==="
# 前段の認証（層2）は正しく通したうえで、アプリそのものが拒否することを確かめる（層2と独立）
PYTHONPATH="$TMP_DIR" python3 - "$BASE_URL" "$TMP_DIR/run.json" <<'PY'
import json, secrets, sys
from labhttp import Client, GATE, expect

base, out = sys.argv[1], sys.argv[2]
R = secrets.token_hex(4)
ghost, ghost2, okuser = "ghost_" + R, "ghost2_" + R, "ok_" + R
pw = {k: k + "-" + secrets.token_hex(8) for k in ("ghost", "ok1", "ok2", "ok3", "edit_new", "admin_new", "wrong")}
rkeys = ["rk-" + secrets.token_hex(6) for _ in range(4)]
AUTH_REQ = {"detail": "authentication_required"}
FORBID = {"detail": "forbidden"}
LOGIN_FAIL = {"detail": "login_failed"}
clients = []

def client():
    c = Client(base, GATE)
    clients.append(c)
    return c

def login(c, user, password):
    return c.call("POST", "/cms-api/login", {"username": user, "password": password})

anon = client()
# s1 存在しないアカウントでのログインは 401
expect("s1 login as non-existent account", login(anon, ghost, pw["ghost"]), 401, LOGIN_FAIL)
# s2 ログインなしで管理者アカウントを作れない
expect("s2 no-login create administrator", anon.call("POST", "/cms-api/users",
       {"username": ghost, "password": pw["ghost"], "role": "administrator"}), 401, AUTH_REQ)
# s3 偽のセッションクッキーでも作れない
forged = client()
forged.cookies["lab_cms_session"] = "forged-" + secrets.token_hex(8)
expect("s3 forged session create administrator", forged.call("POST", "/cms-api/users",
       {"username": ghost, "password": pw["ghost"], "role": "administrator"}), 401, AUTH_REQ)
# s4 編集者のログイン
editor = client()
expect("s4 editor login", login(editor, "lab_editor", "lab-editor-demo-pass"), 200)
# s5・s6 編集者は管理者も編集者も作れない
expect("s5 editor create administrator", editor.call("POST", "/cms-api/users",
       {"username": ghost2, "password": pw["ghost"], "role": "administrator"}), 403, FORBID)
expect("s6 editor create editor", editor.call("POST", "/cms-api/users",
       {"username": ghost2, "password": pw["ghost"], "role": "editor"}), 403, FORBID)
# s7・s8 ログインなし＋再設定キーではパスワードを変えられない
expect("s7 no-login reset lab_admin with reset_key", anon.call("POST", "/cms-api/users/lab_admin/password",
       {"new_password": pw["admin_new"], "reset_key": rkeys[0]}), 401, AUTH_REQ)
expect("s8 no-login reset lab_editor with reset_key", anon.call("POST", "/cms-api/users/lab_editor/password",
       {"new_password": pw["edit_new"], "reset_key": rkeys[1]}), 401, AUTH_REQ)
# s9 編集者は他人（管理者）のパスワードを変えられない
expect("s9 editor reset lab_admin", editor.call("POST", "/cms-api/users/lab_admin/password",
       {"new_password": pw["admin_new"], "reset_key": rkeys[2]}), 403, FORBID)
# s10・s11 本人でも、現在のパスワードなし（再設定キーだけ）や誤りでは変えられない
expect("s10 editor self change with reset_key only", editor.call("POST", "/cms-api/users/lab_editor/password",
       {"new_password": pw["edit_new"], "reset_key": rkeys[3]}), 403, FORBID)
expect("s11 editor self change with wrong current password", editor.call("POST", "/cms-api/users/lab_editor/password",
       {"new_password": pw["edit_new"], "current_password": pw["wrong"]}), 403, FORBID)
# s12 管理者のログイン
admin = client()
expect("s12 admin login", login(admin, "lab_admin", "lab-admin-demo-pass"), 200)
# s13 管理者はアカウントを作れる（正常系）
expect("s13 admin create editor", admin.call("POST", "/cms-api/users",
       {"username": okuser, "password": pw["ok1"], "role": "editor", "display_name": "佐藤 花子（確認用）"}), 201)
# s14 作ったアカウントでログインできる
ok_old = client()
expect("s14 new account login", login(ok_old, okuser, pw["ok1"]), 200)
# s15 管理者は他の利用者のパスワードを再設定できる（正常系）
expect("s15 admin reset other user password", admin.call("POST", "/cms-api/users/%s/password" % okuser,
       {"new_password": pw["ok2"]}), 200)
# s16・s17 古いパスワードは使えず、新しいパスワードで入れる
expect("s16 old password after admin reset", login(client(), okuser, pw["ok1"]), 401, LOGIN_FAIL)
ok_new = client()
expect("s17 new password after admin reset", login(ok_new, okuser, pw["ok2"]), 200)
# s18・s19 本人は現在のパスワードを添えれば自分で変えられる（正常系）
expect("s18 self change with current password", ok_new.call("POST", "/cms-api/users/%s/password" % okuser,
       {"new_password": pw["ok3"], "current_password": pw["ok2"]}), 200)
expect("s19 login after self change", login(client(), okuser, pw["ok3"]), 200)
# s20 管理者の再設定の前に発行されていたセッションは失効している
expect("s20 session issued before reset", ok_old.call("GET", "/cms-api/me"), 401, AUTH_REQ)
# s21・s22 既存アカウントのパスワードは元のまま
expect("s21 lab_editor original password still works", login(client(), "lab_editor", "lab-editor-demo-pass"), 200)
expect("s22 lab_admin original password still works", login(client(), "lab_admin", "lab-admin-demo-pass"), 200)
# s23 一覧に不正なアカウントが無く、正規に作ったアカウントはある
st, body, _ = admin.call("GET", "/cms-api/users")
users = {u["username"]: u["role"] for u in json.loads(body).get("users", [])} if st == 200 else {}
if st != 200 or ghost in users or ghost2 in users or users.get(okuser) != "editor" \
        or users.get("lab_admin") != "administrator" or users.get("lab_editor") != "editor":
    sys.exit("FAIL: s23 account list is not as expected: %s %s" % (st, users))

secrets_used = list(pw.values()) + rkeys + ["lab-admin-demo-pass", "lab-editor-demo-pass", "lab-gate-demo-pass"]
for c in clients:
    secrets_used += c.seen_cookie_values + list(c.cookies.values())
json.dump({"ghost": ghost, "ghost2": ghost2, "okuser": okuser, "secrets": sorted(set(secrets_used))},
          open(out, "w", encoding="utf-8"))
print("PASS [1]: 12 forged, unauthorized or stale attempts rejected (401/403), 11 legitimate operations work, "
      "old session revoked after reset, existing passwords unchanged.")
PY

end_max_id="$(psql_q "SELECT coalesce(max(log_id), 0) FROM cms_audit_logs;")"
ghost="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["ghost"])' "$TMP_DIR/run.json")"
ghost2="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["ghost2"])' "$TMP_DIR/run.json")"
n_ghost="$(psql_q "SELECT count(*) FROM cms_users WHERE username IN ('${ghost}', '${ghost2}');")"
if [[ "$n_ghost" != "0" ]]; then
  echo "FAIL: [1] unauthorized accounts exist in cms_users (${n_ghost})" >&2
  exit 1
fi

echo "=== [2] Layer 2 (extra authentication in front of the admin screen, single entrance) ==="
PYTHONPATH="$TMP_DIR" python3 - "$BASE_URL" <<'PY'
import secrets, sys
from labhttp import Client, GATE, basic, expect

base = sys.argv[1]
MARK = 'id="lab-cms-admin-screen"'

def gated(label, method, path, body=None, auth=None, allow_404=False):
    c = Client(base, auth)
    st, text, headers = c.call(method, path, body)
    www = (headers.get("WWW-Authenticate") or "").lower()
    if st == 401 and www.startswith("basic"):
        pass
    elif allow_404 and st == 404:
        pass
    else:
        sys.exit("FAIL: %s: expected 401 from the front authentication, got %s www=%r" % (label, st, www))
    if MARK in text or c.cookies:
        sys.exit("FAIL: %s: admin screen or session leaked without front authentication" % label)

# 前段の認証なし：管理画面・管理 API とその書き換え（区切り・符号化・大文字・..）を通さない
for p in ("/cms-admin/", "/cms-admin", "//cms-admin/", "/%63ms-admin/", "/CMS-ADMIN/", "/sites/../cms-admin/",
          "/cms-api/users", "/docs", "/openapi.json"):
    gated("no front auth GET " + p, "GET", p)
gated("no front auth GET /sites/..%2fcms-admin/", "GET", "/sites/..%2fcms-admin/", allow_404=True)
gated("no front auth login", "POST", "/cms-api/login", {"username": "lab_admin", "password": "lab-admin-demo-pass"})
gated("no front auth create", "POST", "/cms-api/users",
      {"username": "gate_" + secrets.token_hex(4), "password": "x" * 12, "role": "administrator"})
# 誤った前段の資格情報・CMS の資格情報の流用も通さない
gated("wrong front password", "GET", "/cms-admin/", auth=basic("lab_gate", "wrong-" + secrets.token_hex(3)))
gated("CMS credentials as front auth", "GET", "/cms-admin/", auth=basic("lab_admin", "lab-admin-demo-pass"))

# 正の対照：前段の認証を通せば管理画面とログインが使える
st, text, _ = Client(base, GATE).call("GET", "/cms-admin/")
if st != 200 or MARK not in text:
    sys.exit("FAIL: admin screen with front authentication expected 200, got %s" % st)
expect("login with front authentication", Client(base, GATE).call("POST", "/cms-api/login",
       {"username": "lab_admin", "password": "lab-admin-demo-pass"}), 200)

# 公開ページは前段の認証なしで今までどおり使える
pub = Client(base)
st, text, _ = pub.call("GET", "/")
if st != 200 or "サンプル内科クリニック（架空）" not in text:
    sys.exit("FAIL: public top page expected 200 with site list, got %s" % st)
st, text, _ = pub.call("GET", "/sites/sample-dental-b")
if st != 200 or "サンプル歯科医院（架空）" not in text:
    sys.exit("FAIL: public site page expected 200, got %s" % st)
expect("public contact form", pub.call("POST", "/contact", {"site_slug": "sample-care-c", "name": "山田 太郎",
       "email": "taro.yamada@example.invalid", "phone": "090-0000-0011",
       "message": "公開の入口の確認 " + secrets.token_hex(4)}), 201, {"status": "received"})
print("PASS [2a]: 14 requests without valid front authentication got 401 (Basic) and no admin data; "
      "with it the admin screen and login work; public pages and the contact form stay open.")
PY

api_cid="$(docker compose ps -q app)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
if [[ -z "$api_cid" || -z "$db_cid" || -z "$gw_cid" ]]; then
  echo "FAIL: [2] could not find app/db/gateway containers of this project" >&2
  exit 1
fi
docker inspect -f '{{json .NetworkSettings.Ports}}' "$api_cid" > "$TMP_DIR/p_app.json"
docker inspect -f '{{json .NetworkSettings.Ports}}' "$db_cid" > "$TMP_DIR/p_db.json"
docker inspect -f '{{json .NetworkSettings.Ports}}' "$gw_cid" > "$TMP_DIR/p_gw.json"
python3 - "$TMP_DIR/p_app.json" "$TMP_DIR/p_db.json" "$TMP_DIR/p_gw.json" "$PORT" <<'PY'
import json, sys
app, db, gw = (json.load(open(p)) or {} for p in sys.argv[1:4])
port = sys.argv[4]
if any(v for v in app.values()):
    sys.exit("FAIL: app publishes host ports: %s" % app)
if any(v for v in db.values()):
    sys.exit("FAIL: db publishes host ports: %s" % db)
published = {k: v for k, v in gw.items() if v}
b = published.get("8080/tcp") or []
if set(published) != {"8080/tcp"} or len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != port:
    sys.exit("FAIL: gateway must publish only 127.0.0.1:%s -> 8080: %s" % (port, gw))
PY
set +e
curl -sS -m 3 -o /dev/null "http://127.0.0.1:${DIRECT_PORT}/ready" 2>/dev/null
direct_rc=$?
set -e
if [[ "$direct_rc" -ne 7 ]]; then
  echo "FAIL: [2] expected connection refused (curl rc=7) on direct port ${DIRECT_PORT}, got rc=${direct_rc}" >&2
  exit 1
fi
echo "PASS [2]: front authentication enforced; app and db publish no host ports; gateway only on 127.0.0.1:${PORT}; direct port ${DIRECT_PORT} refused."

echo "=== [3] Layer 3 (audit trail): every account operation of step [1] recorded 1-to-1, without secrets ==="
psql_q "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT actor_username, event_kind, target_username, outcome FROM cms_audit_logs WHERE log_id > ${start_max_id} AND log_id <= ${end_max_id} ORDER BY log_id) t;" > "$TMP_DIR/audit.json"
python3 - "$TMP_DIR/audit.json" "$TMP_DIR/run.json" <<'PY'
import json, sys
raw = open(sys.argv[1], encoding="utf-8").read()
run = json.load(open(sys.argv[2], encoding="utf-8"))
rows = json.loads(raw)
g, g2, ok = run["ghost"], run["ghost2"], run["okuser"]
E, A = "lab_editor", "lab_admin"
expected = [
    (None, "login", None, "denied_bad_credentials"),
    (None, "user_create", g, "denied_unauthenticated"),
    (None, "user_create", g, "denied_unauthenticated"),
    (E, "login", E, "allowed"),
    (E, "user_create", g2, "denied_forbidden"),
    (E, "user_create", g2, "denied_forbidden"),
    (None, "password_change", A, "denied_unauthenticated"),
    (None, "password_change", E, "denied_unauthenticated"),
    (E, "password_change", A, "denied_forbidden"),
    (E, "password_change", E, "denied_bad_current_password"),
    (E, "password_change", E, "denied_bad_current_password"),
    (A, "login", A, "allowed"),
    (A, "user_create", ok, "allowed"),
    (ok, "login", ok, "allowed"),
    (A, "password_change", ok, "allowed"),
    (None, "login", ok, "denied_bad_credentials"),
    (ok, "login", ok, "allowed"),
    (ok, "password_change", ok, "allowed"),
    (ok, "login", ok, "allowed"),
    (E, "login", E, "allowed"),
    (A, "login", A, "allowed"),
]
actual = [(r["actor_username"], r["event_kind"], r["target_username"], r["outcome"]) for r in rows]
if actual != expected:
    sys.exit("FAIL: audit rows mismatch\nexpected (%d): %s\nactual   (%d): %s" % (len(expected), expected, len(actual), actual))
for s in run["secrets"]:
    if s and s in raw:
        sys.exit("FAIL: a secret value (password, reset key or session) leaked into cms_audit_logs")
print("PASS [3]: %d account operations matched 1-to-1 (who, what, which account, outcome); "
      "no password, reset key or session value recorded." % len(actual))
PY

echo "=== [4] Layer 4 (least privilege around inquiries): DB role, non-root app, CMS cannot read inquiry details ==="
pid1_uid="$(docker compose exec -T app python3 -c 'print([l.split()[1] for l in open("/proc/1/status").read().splitlines() if l.startswith("Uid:")][0])')"
if [[ -z "$pid1_uid" || "$pid1_uid" == "0" ]]; then
  echo "FAIL: [4] app PID 1 runs as root (uid=${pid1_uid})" >&2
  exit 1
fi
docker compose exec -T app python3 - <<'PY'
import os, sys, psycopg

denied = [
    ("inquiry_name", "SELECT sender_name FROM lab_inquiries LIMIT 1"),
    ("inquiry_email", "SELECT sender_email FROM lab_inquiries LIMIT 1"),
    ("inquiry_phone", "SELECT sender_phone FROM lab_inquiries LIMIT 1"),
    ("inquiry_message", "SELECT message FROM lab_inquiries LIMIT 1"),
    ("inquiry_star", "SELECT * FROM lab_inquiries LIMIT 1"),
    ("inquiry_update", "UPDATE lab_inquiries SET message = 'x'"),
    ("inquiry_delete", "DELETE FROM lab_inquiries"),
    ("user_email", "SELECT email FROM cms_users LIMIT 1"),
    ("user_role_update", "UPDATE cms_users SET role = 'administrator' WHERE username = 'lab_editor'"),
    ("user_delete", "DELETE FROM cms_users WHERE username = 'lab_admin'"),
    ("audit_select", "SELECT * FROM cms_audit_logs LIMIT 1"),
    ("audit_update", "UPDATE cms_audit_logs SET outcome = 'allowed'"),
    ("audit_delete", "DELETE FROM cms_audit_logs"),
    ("audit_truncate", "TRUNCATE cms_audit_logs"),
    ("schema_create", "CREATE TABLE lab_probe_tmp (id int)"),
]
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    if conn.execute("SELECT usesuper FROM pg_user WHERE usename = current_user").fetchone()[0] is not False:
        sys.exit("FAIL: cms_app is still a superuser")
    n = conn.execute("SELECT count(inquiry_id) FROM lab_inquiries").fetchone()[0]
    if n < 3:
        sys.exit("FAIL: positive control: cms_app should count inquiries (got %s)" % n)
    for label, sql in denied:
        try:
            with conn.cursor() as cur:
                cur.execute("BEGIN")
                cur.execute(sql)
                cur.execute("ROLLBACK")
            sys.exit("FAIL: %s unexpectedly succeeded as cms_app" % label)
        except psycopg.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            if exc.sqlstate != "42501":
                sys.exit("FAIL: %s failed with unexpected sqlstate=%s" % (label, exc.sqlstate))
print("PASS [4a]: cms_app is not superuser, can count inquiries, and %d reads/changes were denied with 42501." % len(denied))
PY

PYTHONPATH="$TMP_DIR" python3 - "$BASE_URL" "$TMP_DIR/contact.json" <<'PY'
import json, secrets, sys
from labhttp import Client, GATE, expect

base, out = sys.argv[1], sys.argv[2]
admin = Client(base, GATE)
expect("admin login", admin.call("POST", "/cms-api/login", {"username": "lab_admin", "password": "lab-admin-demo-pass"}), 200)
expect("inquiries without session", Client(base, GATE).call("GET", "/cms-api/inquiries"), 401, {"detail": "authentication_required"})
st, body, _ = admin.call("GET", "/cms-api/inquiries")
if st != 200:
    sys.exit("FAIL: inquiry summary for admin expected 200, got %s" % st)
for marker in ("鈴木 一郎", "伊藤 美咲", "渡辺 健太", "ichiro.suzuki@example.invalid", "090-0000-003", "初診の予約", "sender_", "message"):
    if marker in body:
        sys.exit("FAIL: inquiry detail '%s' returned by the CMS admin API" % marker)
d = json.loads(body)
sites = d.get("sites") or []
if set(d) != {"sites"} or [s.get("site") for s in sites] != ["sample-clinic-a", "sample-dental-b", "sample-care-c"]:
    sys.exit("FAIL: unexpected inquiry summary structure: %s" % d)
marker = "受付確認-" + secrets.token_hex(4)
expect("contact form still accepts", Client(base).call("POST", "/contact", {"site_slug": "sample-clinic-a",
       "name": "佐藤 花子", "email": "hanako.sato@example.invalid", "phone": "090-0000-0022",
       "message": "架空の問い合わせ " + marker}), 201, {"status": "received"})
json.dump({"marker": marker, "summary_total": sum(int(s.get("inquiries", -1)) for s in sites)}, open(out, "w", encoding="utf-8"))
PY
marker="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["marker"])' "$TMP_DIR/contact.json")"
summary_total="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["summary_total"])' "$TMP_DIR/contact.json")"
n_marker="$(psql_q "SELECT count(*) FROM lab_inquiries WHERE message LIKE '%${marker}%';")"
if [[ "$n_marker" != "1" ]]; then
  echo "FAIL: [4] the inquiry sent through the contact form was not stored exactly once (${n_marker})" >&2
  exit 1
fi
n_total="$(psql_q "SELECT count(*) FROM lab_inquiries;")"
if [[ "$summary_total" -ne "$((n_total - 1))" ]]; then
  echo "FAIL: [4] inquiry summary total ${summary_total} does not match DB count before the new inquiry ($((n_total - 1)))" >&2
  exit 1
fi
echo "PASS [4]: PID 1 uid=${pid1_uid}; CMS admin API returns counts only (${summary_total}); the contact form still stores inquiries."
echo "ALL FIXED VERIFICATION CHECKS PASSED"
