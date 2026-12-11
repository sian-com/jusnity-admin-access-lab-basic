#!/usr/bin/env bash
# solution ブランチ（多層修正済み）で、4つの層の修正を1層ずつ確かめる。
# どの層の修正を1つ戻しても、その層の検査が終了コード 1 で落ちるように書いてある。
# 正常系（正規の運用担当・所有者・正しいコード）が動くことも確かめる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-21580}"
BASE_URL="http://127.0.0.1:${PORT}"
export BASE_URL PORT

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready, up to 40s) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-lab-site-console" and d.get("variant")=="hardened-solution" and d.get("tenants")==3 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-lab-site-console (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

python3 - <<'PY'
import hashlib
import hmac
import json
import os
import secrets
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request

BASE = os.environ["BASE_URL"]
PORT = os.environ["PORT"]
RUN = secrets.token_hex(6)  # 検査の目印は実行のたびに変える
OP_TOKEN = "opk_demo_root"
USERS = {
    "yamada": ("taro.yamada@example.invalid", "demo-pass-yamada", "demo-mfa-seed-yamada"),
    "sato": ("hanako.sato@example.invalid", "demo-pass-sato", "demo-mfa-seed-sato"),
    "suzuki": ("ichiro.suzuki@example.invalid", "demo-pass-suzuki", "demo-mfa-seed-suzuki"),
    "watanabe": ("kenta.watanabe@example.invalid", "demo-pass-watanabe", "demo-mfa-seed-watanabe"),
}


def fail(msg):
    print("FAIL: " + msg, file=sys.stderr)
    sys.exit(1)


def http(method, path, body=None, token=None):
    headers = {}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(BASE + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except Exception as e:  # 接続拒否・タイムアウトを「拒否できた」と数えない
        fail(f"{method} {path}: transport error {e!r}")


def jload(text, label):
    try:
        return json.loads(text)
    except Exception:
        fail(f"{label}: response is not JSON: {text[:200]!r}")


def expect(label, st, body, want_status, want_json=None):
    if st != want_status:
        fail(f"{label}: expected HTTP {want_status}, got {st} {body[:200]!r}")
    if want_json is not None and jload(body, label) != want_json:
        fail(f"{label}: expected body {want_json}, got {body[:200]!r}")


def compose(*args):
    try:
        p = subprocess.run(["docker", "compose", *args], capture_output=True, text=True, timeout=90)
    except Exception as e:
        fail(f"docker compose {' '.join(args[:3])}: {e!r}")
    if p.returncode != 0:
        fail(f"docker compose {' '.join(args[:3])} failed rc={p.returncode}: {p.stderr.strip()[-300:]}")
    return p.stdout


def psql(sql):
    return compose("exec", "-T", "db", "psql", "-U", "postgres", "-d", "lab_portal",
                   "-v", "ON_ERROR_STOP=1", "-t", "-A", "-c", sql).strip()


INNER = r'''
import json, sys, urllib.request, urllib.error
out = []
for method, path, body, token in json.loads(sys.argv[1]):
    headers = {}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request("http://127.0.0.1:8000" + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            out.append([r.status, r.read().decode("utf-8", "replace")])
    except urllib.error.HTTPError as e:
        out.append([e.code, e.read().decode("utf-8", "replace")])
print(json.dumps(out, ensure_ascii=False))
'''


def inside(requests):
    """内部ネットワーク（api コンテナの中）から直接アプリへ要求を送る。"""
    raw = compose("exec", "-T", "api", "python3", "-c", INNER, json.dumps(requests))
    res = jload(raw.strip().splitlines()[-1] if raw.strip() else "", "inside probe")
    if len(res) != len(requests):
        fail(f"inside probe returned {len(res)} results for {len(requests)} requests")
    return res


def totp(seed, counter):
    digest = hmac.new(seed.encode("utf-8"), struct.pack(">Q", counter), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    val = struct.unpack(">I", digest[off:off + 4])[0] & 0x7FFFFFFF
    return "%06d" % (val % 1000000)


def code_now(seed):
    return totp(seed, int(time.time()) // 30)


def wrong_code(seed):
    step = int(time.time()) // 30
    valid = {totp(seed, step + d) for d in (-2, -1, 0, 1, 2)}
    for n in range(1000000):
        c = "%06d" % ((int(RUN, 16) + n) % 1000000)
        if c not in valid:
            return c
    fail("could not choose a wrong MFA code")


def password_step(key):
    email, pw, _ = USERS[key]
    st, body = http("POST", "/api/login", {"email": email, "password": pw})
    expect(f"password step {key}", st, body, 200)
    d = jload(body, "password step")
    if set(d.keys()) != {"status", "challenge_id"} or d["status"] != "mfa_required":
        fail(f"password step {key}: expected only mfa_required + challenge_id, got {d}")
    return d["challenge_id"]


def full_login(key):
    email, _, seed = USERS[key]
    challenge = password_step(key)
    st, body = http("POST", "/api/login/mfa", {"challenge_id": challenge, "code": code_now(seed)})
    expect(f"mfa step {key}", st, body, 200)
    token = jload(body, "mfa step").get("session_token")
    if not isinstance(token, str) or not token:
        fail(f"mfa step {key}: no session_token")
    st, body = http("GET", "/api/me", token=token)
    expect(f"/api/me {key}", st, body, 200)
    if jload(body, "me").get("email") != email:
        fail(f"/api/me {key}: wrong user {body[:200]}")
    return token


# 前回の実行で残ったロック・使用済みステップに頼らない（この実行の中で作り直す）
psql("UPDATE lab_users SET failed_attempts = 0, locked_until = NULL, last_totp_step = NULL")

print("=== [1] Layer 1: internal batch admin console is unreachable from the public gateway and requires an operator ===")
gw_email = f"probe-{RUN}-gw@example.invalid"
gw_op_email = f"probe-{RUN}-gwop@example.invalid"
st, body = http("POST", "/internal/batch-admin/operators", {"email": gw_email, "display_name": "probe"})
expect("gateway anonymous sign-up", st, body, 404)
st, body = http("POST", "/internal/batch-admin/operators", {"email": gw_op_email, "display_name": "probe"}, token=OP_TOKEN)
expect("gateway sign-up with operator token", st, body, 404)
for path in ("/internal/batch-admin/jobs", "/internal/batch-admin/accounts",
             "//internal/batch-admin/accounts", "/%69nternal/batch-admin/accounts",
             "/api/../internal/batch-admin/accounts", "/internal/batch-admin/accounts/"):
    st, body = http("GET", path, token=OP_TOKEN)  # 正規のトークンを持っていても公開側からは届かない
    expect(f"gateway GET {path} with operator token", st, body, 404)
    if "example.invalid" in body:
        fail(f"gateway GET {path}: account data leaked")
for path in ("/openapi.json", "/docs", "/redoc"):
    st, body = http("GET", path)
    expect(f"gateway GET {path}", st, body, 404)
if psql(f"SELECT count(*) FROM lab_operators WHERE email LIKE 'probe-{RUN}-%'") != "0":
    fail("operator row was created through the gateway")

in_anon = f"probe-{RUN}-anon@example.invalid"
in_bogus = f"probe-{RUN}-bogus@example.invalid"
in_legit = f"probe-{RUN}-legit@example.invalid"
r = inside([
    ["POST", "/internal/batch-admin/operators", {"email": in_anon, "display_name": "probe"}, None],
    ["POST", "/internal/batch-admin/operators", {"email": in_bogus, "display_name": "probe"}, f"opk_bogus_{RUN}"],
    ["GET", "/internal/batch-admin/accounts", None, None],
    ["GET", "/internal/batch-admin/jobs", None, OP_TOKEN],
    ["POST", "/internal/batch-admin/operators", {"email": in_legit, "display_name": "probe"}, OP_TOKEN],
])
deny = {"detail": "operator_authentication_required"}
expect("inside anonymous sign-up", r[0][0], r[0][1], 401, deny)
expect("inside sign-up with bogus token", r[1][0], r[1][1], 401, deny)
expect("inside anonymous account list", r[2][0], r[2][1], 401, deny)
expect("inside jobs with operator token (positive)", r[3][0], r[3][1], 200)
if jload(r[3][1], "jobs").get("count") != 3:
    fail(f"inside jobs: expected 3 jobs, got {r[3][1][:200]}")
expect("inside sign-up by existing operator (positive)", r[4][0], r[4][1], 201)
created = psql(f"SELECT email || '|' || created_via FROM lab_operators WHERE email LIKE 'probe-{RUN}-%' ORDER BY email")
if created != f"{in_legit}|operator:1":
    fail(f"operator rows for this run expected only {in_legit} by operator:1, got {created!r}")
print("PASS [1]: /internal/* returned 404 on the gateway for 6 path forms (even with a valid operator token), "
      "docs were hidden, and inside the network only an existing operator could create operators.")

print("=== [4] Layer 4: MFA is required for every user and failed attempts lock the account ===")
seed_y = USERS["yamada"][2]
challenge = password_step("yamada")
st, body = http("GET", "/api/me", token=challenge)
expect("challenge_id used as session", st, body, 401, {"detail": "authentication_required"})
st, body = http("POST", "/api/login/mfa", {"challenge_id": challenge, "code": wrong_code(seed_y)})
expect("wrong MFA code", st, body, 401, {"detail": "invalid_mfa"})
st, body = http("POST", "/api/login/mfa", {"challenge_id": challenge, "code": "12345a"})
expect("malformed MFA code", st, body, 401, {"detail": "invalid_mfa"})
used_code = code_now(seed_y)
st, body = http("POST", "/api/login/mfa", {"challenge_id": challenge, "code": used_code})
expect("correct MFA code (positive)", st, body, 200)
yamada = jload(body, "mfa").get("session_token")
if not isinstance(yamada, str) or not yamada:
    fail("mfa step yamada: no session_token")
st, body = http("GET", "/api/me", token=yamada)
expect("/api/me after MFA (positive)", st, body, 200)
if jload(body, "me").get("email") != USERS["yamada"][0]:
    fail(f"/api/me yamada: wrong user {body[:200]}")
st, body = http("POST", "/api/login/mfa", {"challenge_id": challenge, "code": used_code})
expect("replayed challenge", st, body, 401, {"detail": "invalid_mfa"})
replay_ch = password_step("yamada")
st, body = http("POST", "/api/login/mfa", {"challenge_id": replay_ch, "code": used_code})
expect("replayed TOTP code on new challenge", st, body, 401, {"detail": "invalid_mfa"})
st, body = http("POST", "/api/login", {"email": f"nobody-{RUN}@example.invalid", "password": "x"})
expect("unknown email", st, body, 401, {"detail": "invalid_credentials"})

seed_w = USERS["watanabe"][2]
pending = password_step("watanabe")  # ロック前に取ったチャレンジ（ロック後は使えないこと）
for i in range(5):
    st, body = http("POST", "/api/login", {"email": USERS["watanabe"][0], "password": f"wrong-{RUN}-{i}"})
    expect(f"wrong password {i + 1}/5", st, body, 401, {"detail": "invalid_credentials"})
st, body = http("POST", "/api/login", {"email": USERS["watanabe"][0], "password": USERS["watanabe"][1]})
expect("correct password while locked", st, body, 429, {"detail": "too_many_attempts"})
st, body = http("POST", "/api/login/mfa", {"challenge_id": pending, "code": code_now(seed_w)})
expect("pending challenge while locked", st, body, 429, {"detail": "too_many_attempts"})
sato = full_login("sato")  # ロックはアカウント単位で、ほかの利用者は止めない

# ロック期限切れ後の1回失敗で即再ロックされないことを確かめる
psql("UPDATE lab_users SET locked_until = now() - interval '1 minute' WHERE email = 'kenta.watanabe@example.invalid'")
st, body = http("POST", "/api/login", {"email": USERS["watanabe"][0], "password": f"wrong-after-unlock-{RUN}"})
expect("first wrong password after lock expiry", st, body, 401, {"detail": "invalid_credentials"})
password_step("watanabe")

# MFA コードの5回連続失敗でもアカウントがロックされることを確かめる
seed_su = USERS["suzuki"][2]
ch_su = password_step("suzuki")
for i in range(5):
    st, body = http("POST", "/api/login/mfa", {"challenge_id": ch_su, "code": wrong_code(seed_su)})
    expect(f"wrong MFA code {i + 1}/5", st, body, 401, {"detail": "invalid_mfa"})
st, body = http("POST", "/api/login", {"email": USERS["suzuki"][0], "password": USERS["suzuki"][1]})
expect("correct password while MFA-locked", st, body, 429, {"detail": "too_many_attempts"})
st, body = http("POST", "/api/login/mfa", {"challenge_id": ch_su, "code": code_now(seed_su)})
expect("correct MFA code while MFA-locked", st, body, 429, {"detail": "too_many_attempts"})

print("PASS [4]: password alone gave only a challenge, wrong/malformed/replayed codes were rejected, "
      "5 password or MFA failures locked only that account (429 even with valid credentials), "
      "expired locks reset attempt counts, and other users still logged in.")

print("=== [2] Layer 2: inquiries are limited to the logged-in user's tenant ===")
st, body = http("GET", "/api/inquiries", token=yamada)
expect("own inquiry list (positive)", st, body, 200)
ids = [x.get("inquiry_id") for x in jload(body, "list").get("items", [])]
if ids != [101, 102]:
    fail(f"own inquiry list expected [101, 102], got {ids}")
st, body = http("GET", "/api/inquiries?tenant_id=1", token=yamada)
expect("own tenant_id explicitly (positive)", st, body, 200)
for q in ("?tenant_id=2", "?tenant_id=3", "?tenant_id=999", "?tenant_id=2&tenant_id=1"):
    st, body = http("GET", "/api/inquiries" + q, token=yamada)
    if q == "?tenant_id=2&tenant_id=1":
        # 繰り返しの引数でも、別のテナントの行は返らない
        if st == 200 and any(x.get("tenant_id") != 1 for x in jload(body, "list").get("items", [])):
            fail(f"repeated tenant_id leaked another tenant: {body[:200]}")
        if st not in (200, 403):
            fail(f"repeated tenant_id: unexpected status {st}")
        continue
    expect(f"cross-tenant list {q}", st, body, 403, {"detail": "forbidden"})
for iid in (201, 202, 301, 9999):
    st, body = http("GET", f"/api/inquiries/{iid}", token=yamada)
    expect(f"cross-tenant detail {iid}", st, body, 404, {"detail": "not_found"})
st, body = http("GET", "/api/inquiries/101", token=yamada)
expect("own inquiry detail (positive)", st, body, 200)
if jload(body, "detail").get("contact_name") != "中村 彩":
    fail("own inquiry detail returned wrong row")
st, body = http("GET", "/api/inquiries", token=sato)
ids = [x.get("inquiry_id") for x in jload(body, "list").get("items", [])] if st == 200 else None
if ids != [201, 202]:
    fail(f"site-b own list expected [201, 202], got {st} {ids}")
st, body = http("GET", "/api/inquiries")
expect("anonymous inquiry list", st, body, 401, {"detail": "authentication_required"})
print("PASS [2]: other tenants' inquiries were refused (403 by tenant_id, 404 by id), own data still returned.")

print("=== [3] Layer 3: visitors get published pages only ===")
nf = {"detail": "not_found"}
hidden = ("DRAFT-A-CAMPAIGN", "PRIVATE-B-MEMBERS", "DRAFT-C-PRICE")
st, body = http("GET", "/api/public/pages/1001")
expect("published page by id (positive)", st, body, 200)
if "PUB-A-ABOUT" not in body:
    fail("published page body missing")
for pid in (1002, 2002, 3001, 9999):
    st, body = http("GET", f"/api/public/pages/{pid}")
    expect(f"anonymous page {pid}", st, body, 404, nf)
for site, want in (("site-a", [1001]), ("site-b", [2001]), ("site-c", [])):
    st, body = http("GET", f"/api/public/sites/{site}/pages")
    expect(f"site list {site}", st, body, 200)
    got = [x.get("page_id") for x in jload(body, "site list").get("items", [])]
    if got != want or any(h in body for h in hidden):
        fail(f"site list {site}: expected {want}, got {got}")
st, body = http("GET", "/s/site-a/about")
expect("published HTML (positive)", st, body, 200)
if "PUB-A-ABOUT" not in body:
    fail("published HTML body missing")
for path in ("/s/site-a/campaign-2027", "/s/site-a/campaign-2027?preview=1",
             "/s/site-b/members-only?preview=true", "/s/site-c/price-plan?preview=1&preview=true"):
    st, body = http("GET", path)
    expect(f"anonymous HTML {path}", st, body, 404, nf)
st, body = http("GET", "/api/pages/1002", token=yamada)
expect("owner draft preview (positive)", st, body, 200)
if "DRAFT-A-CAMPAIGN" not in body:
    fail("owner draft preview body missing")
st, body = http("GET", "/api/pages/1002", token=sato)
expect("other tenant draft", st, body, 404, nf)
print("PASS [3]: drafts/private pages returned the same 404 as missing pages by id, list, and ?preview=, "
      "while published pages and the owner's preview still worked.")

print("=== [5] Configuration: only the gateway is published on 127.0.0.1, api runs as non-root ===")
def ports(service):
    cid = compose("ps", "-q", service).strip()
    if not cid:
        fail(f"container for {service} not found")
    p = subprocess.run(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid],
                       capture_output=True, text=True, timeout=30)
    if p.returncode != 0:
        fail(f"docker inspect {service} failed")
    return json.loads(p.stdout) or {}

for svc in ("api", "db"):
    if any(v for v in ports(svc).values()):
        fail(f"{svc} has published host ports: {ports(svc)}")
gw = ports("gateway").get("8080/tcp") or []
if len(gw) != 1 or gw[0].get("HostIp") != "127.0.0.1" or gw[0].get("HostPort") != PORT:
    fail(f"gateway binding is not exactly 127.0.0.1:{PORT}: {gw}")
uid = compose("exec", "-T", "api", "python3", "-c",
              "print([l.split()[1] for l in open('/proc/1/status') if l.startswith('Uid:')][0])").strip()
if not uid.isdigit() or uid == "0":
    fail(f"api PID 1 runs as uid={uid!r}")
print(f"PASS [5]: gateway bound to 127.0.0.1:{PORT} only, api/db unpublished, api uid={uid}.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
