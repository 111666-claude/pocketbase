#!/usr/bin/env python3
"""End-to-end verification for the revocable scoped service tokens feature.

Builds the PocketBase binary from this checkout, starts it against a fresh
temporary data directory and verifies the exact acceptance scenario from the
task:

  * two content collections ("articles", "comments") plus the dedicated
    auth collection ("automations") with original record rules;
  * service tokens with explicit collections / read-write actions / expiry;
  * read and write requests where the token scope is intersected with the
    original record rules (the token acts as the owning user);
  * scope isolation across the two collections and rejection of request
    parameter/header based scope widening;
  * expiry; rotation with a brief old-token overlap; immediate revocation and
    replay rejection; hard delete invalidation;
  * persisted token/record state in data.db and request audit entries with
    token identity in auxiliary.db (_logs).

Only the Python standard library is used. Exit code is non-zero if any check
fails. Set KEEP=1 to keep the temporary work directory after the run.
"""

from __future__ import annotations

import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PORT = int(os.environ.get("VERIFY_PORT", "18091"))
BASE = f"http://127.0.0.1:{PORT}"

PASS = 0
FAIL = 0
FAILURES: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        FAILURES.append(f"{name} :: {detail}")
        print(f"  [FAIL] {name} -- {detail}")


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def http_request(method: str, path: str, token: str | None = None, body=None):
    url = BASE + path
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read().decode()
            return resp.status, _maybe_json(raw)
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        return e.code, _maybe_json(raw)
    except Exception as e:  # network/connection errors
        return 0, {"_transport_error": str(e)}


def _maybe_json(raw: str):
    if not raw:
        return {}
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return {"_raw": raw}


def wait_health(timeout_s: float = 90.0) -> bool:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(BASE + "/api/health", timeout=5) as r:
                if r.status == 200:
                    return True
        except Exception:
            time.sleep(0.5)
    return False


def main() -> int:
    port = free_port() if PORT == 18091 else PORT
    global BASE
    BASE = f"http://127.0.0.1:{port}"

    work = Path(tempfile.mkdtemp(prefix="pb-st-verify-"))
    data_dir = work / "pb_data"
    data_dir.mkdir()
    bin_path = work / "pb"
    server_log = work / "server.log"

    print(f"==> work dir: {work}")
    print("==> building binary (./examples/base) ...")
    build = subprocess.run(
        ["go", "build", "-o", str(bin_path), "./examples/base"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=600,
    )
    if build.returncode != 0:
        print(build.stderr)
        print("BUILD FAILED")
        return 2

    print("==> creating superuser via CLI (runs migrations) ...")
    su_cli = subprocess.run(
        [str(bin_path), "superuser", "create", "admin@example.com", "Admin12345!",
         "--dir", str(data_dir)],
        capture_output=True, text=True, timeout=120,
    )
    if su_cli.returncode != 0:
        print(su_cli.stdout, su_cli.stderr)
        print("SUPERUSER CREATE FAILED")
        return 2

    print("==> starting server ...")
    log_fh = open(server_log, "wb")
    server = subprocess.Popen(
        [str(bin_path), "serve", "--dir", str(data_dir), "--http", f"127.0.0.1:{port}"],
        stdout=log_fh, stderr=subprocess.STDOUT, cwd=work,
    )

    try:
        if not wait_health():
            print("SERVER DID NOT BECOME HEALTHY; tail of server log:")
            print(server_log.read_text(errors="replace")[-4000:])
            return 2
        print("==> server is healthy")

        # ---- superuser login -------------------------------------------------
        code, su = http_request("POST", "/api/collections/_superusers/auth-with-password",
                                body={"identity": "admin@example.com", "password": "Admin12345!"})
        check("superuser login", code == 200 and bool(su.get("token")), f"status={code} body={su}")
        su_token = su.get("token", "")
        su_headers_token = su_token

        def su_call(method, path, body=None):
            return http_request(method, path, su_headers_token, body)

        # ---- two content collections + auth collection with record rules -----
        code, auth_col = su_call("POST", "/api/collections", {
            "name": "automations", "type": "auth",
            "listRule": "@request.auth.id != ''",
            "viewRule": "@request.auth.id != ''",
            "createRule": "",
            "updateRule": "id = @request.auth.id",
            "deleteRule": "id = @request.auth.id",
        })
        check("create auth collection automations", code == 200 and auth_col.get("id"),
              f"status={code} body={auth_col}")

        code, articles_col = su_call("POST", "/api/collections", {
            "name": "articles", "type": "base",
            "fields": [
                {"name": "title", "type": "text", "required": True, "max": 200},
                {"name": "owner", "type": "text", "required": True, "max": 255},
            ],
            "listRule": "owner = @request.auth.id",
            "viewRule": "owner = @request.auth.id",
            "createRule": "@request.auth.id != ''",
            "updateRule": "owner = @request.auth.id",
            "deleteRule": "owner = @request.auth.id",
        })
        check("create articles collection with ownership rules", code == 200 and articles_col.get("id"),
              f"status={code} body={articles_col}")

        code, comments_col = su_call("POST", "/api/collections", {
            "name": "comments", "type": "base",
            "fields": [
                {"name": "body", "type": "text", "required": True, "max": 500},
                {"name": "owner", "type": "text", "required": True, "max": 255},
            ],
            "listRule": "@request.auth.id != ''",
            "viewRule": "@request.auth.id != ''",
            "createRule": "@request.auth.id != ''",
            "updateRule": "owner = @request.auth.id",
            "deleteRule": "owner = @request.auth.id",
        })
        check("create comments collection with auth rules", code == 200 and comments_col.get("id"),
              f"status={code} body={comments_col}")

        # ---- owner users -----------------------------------------------------
        code, bot = su_call("POST", "/api/collections/automations/records", {
            "email": "bot@example.com", "password": "bot-password-123",
            "passwordConfirm": "bot-password-123", "name": "Bot",
        })
        check("create bot auth record", code == 200 and bot.get("id"), f"status={code} body={bot}")
        bot_id = bot.get("id", "")

        code, other = su_call("POST", "/api/collections/automations/records", {
            "email": "other@example.com", "password": "other-password-123",
            "passwordConfirm": "other-password-123",
        })
        check("create other auth record", code == 200 and other.get("id"), f"status={code} body={other}")
        other_id = other.get("id", "")
        if not bot_id or not other_id:
            print("setup failed: auth records missing; aborting")
            return 3

        # ---- seed records ----------------------------------------------------
        code, a_bot = su_call("POST", "/api/collections/articles/records",
                             {"title": "bot article", "owner": bot_id})
        check("seed bot article", code == 200 and a_bot.get("id"), f"status={code} body={a_bot}")
        article_bot = a_bot.get("id", "")
        code, a_other = su_call("POST", "/api/collections/articles/records",
                                {"title": "other article", "owner": other_id})
        article_other = a_other.get("id", "")
        check("seed other article", code == 200 and article_other, f"status={code} body={a_other}")
        code, c_bot = su_call("POST", "/api/collections/comments/records",
                              {"body": "bot comment", "owner": bot_id})
        comment_bot = c_bot.get("id", "")
        check("seed bot comment", code == 200 and comment_bot, f"status={code} body={c_bot}")
        code, _ = su_call("POST", "/api/collections/comments/records",
                          {"body": "other comment", "owner": other_id})
        check("seed other comment", code == 200, f"status={code}")

        # ---- token management -------------------------------------------------
        def create_token(name, collections, actions, duration=3600, expires_at=None):
            body = {
                "name": name, "authCollection": "automations", "authRecord": bot_id,
                "collections": collections, "actions": actions,
            }
            if expires_at:
                body["expiresAt"] = expires_at
            else:
                body["durationSeconds"] = duration
            code, tok = su_call("POST", "/api/service-tokens", body)
            ok = code == 200 and str(tok.get("token", "")).startswith("pbst_")
            check(f"create token {name}", ok, f"status={code} body={tok}")
            if not ok:
                print(f"FATAL: could not create token {name}; aborting scenario")
                sys.exit(3)
            return tok

        art_tok = create_token("articles-rw", ["articles"], ["read", "write"])
        art_raw, art_id = art_tok.get("token", ""), art_tok.get("id", "")
        art_headers = art_raw

        com_tok = create_token("comments-readonly", ["comments"], ["read"])
        com_raw, com_id = com_tok.get("token", ""), com_tok.get("id", "")

        exp_tok = create_token("articles-expiring", ["articles"], ["read"], duration=1)
        exp_raw, exp_id = exp_tok.get("token", ""), exp_tok.get("id", "")

        rot_tok = create_token("articles-rotating", ["articles"], ["read", "write"], duration=300)
        rot_old_raw, rot_old_id = rot_tok.get("token", ""), rot_tok.get("id", "")

        rev_tok = create_token("comments-to-revoke", ["comments"], ["read"])
        rev_raw, rev_id = rev_tok.get("token", ""), rev_tok.get("id", "")

        del_tok = create_token("comments-to-delete", ["comments"], ["read"])
        del_raw, del_id = del_tok.get("token", ""), del_tok.get("id", "")

        # ---- management auth -------------------------------------------------
        code, _ = http_request("POST", "/api/service-tokens", body={"name": "x"})
        check("token management anonymous -> 401", code == 401, f"status={code}")

        code, bot_login = http_request("POST", "/api/collections/automations/auth-with-password",
                                       body={"identity": "bot@example.com", "password": "bot-password-123"})
        bot_jwt = bot_login.get("token", "")
        check("bot password login (regular JWT)", code == 200 and bot_jwt.startswith("eyJ"),
              f"status={code} body={bot_login}")
        code, _ = http_request("POST", "/api/service-tokens", token=bot_jwt,
                               body={"name": "x", "authCollection": "automations", "authRecord": bot_id,
                                     "collections": ["articles"], "actions": ["read"],
                                     "durationSeconds": 10})
        check("regular user JWT cannot manage tokens -> 403", code == 403, f"status={code}")

        code, _ = http_request("GET", "/api/collections/articles/records",
                               token="pbst_does_not_exist_00000000000000000000000000")
        check("unknown pbst credential -> 401", code == 401, f"status={code}")

        # ---- read: scope + original rules intersection -----------------------
        code, listing = http_request("GET", "/api/collections/articles/records", token=art_raw)
        check("art token list articles -> 200 and only bot-owned row (rule intersection)",
              code == 200 and listing.get("totalItems") == 1
              and [i.get("id") for i in listing.get("items", [])] == [article_bot],
              f"status={code} body={listing}")

        code, body = http_request("GET", f"/api/collections/articles/records/{article_other}", token=art_raw)
        check("art token view other-owner article -> 404 via original ViewRule", code == 404,
              f"status={code} body={body}")

        code, own = http_request("GET", f"/api/collections/articles/records/{article_bot}", token=art_raw)
        check("art token view own article -> 200", code == 200 and own.get("id") == article_bot,
              f"status={code} body={own}")

        # ---- writes ----------------------------------------------------------
        code, created = http_request("POST", "/api/collections/articles/records", token=art_raw,
                                     body={"title": "created via service token", "owner": bot_id})
        check("art token create article -> 200", code == 200 and created.get("id"),
              f"status={code} body={created}")
        created_id = created.get("id", "")

        code, updated = http_request("PATCH", f"/api/collections/articles/records/{article_bot}",
                                     token=art_raw, body={"title": "bot article updated"})
        check("art token update article -> 200", code == 200 and updated.get("title") == "bot article updated",
              f"status={code} body={updated}")

        code, _ = http_request("DELETE", f"/api/collections/articles/records/{created_id}", token=art_raw)
        check("art token delete created article -> 204", code == 204, f"status={code}")

        # ---- two-collection isolation + escalation ---------------------------
        code, body = http_request("GET", "/api/collections/comments/records", token=art_raw)
        check("art token list comments -> 403 scope", code == 403 and "scope" in json.dumps(body),
              f"status={code} body={body}")

        code, body = http_request("POST", "/api/collections/comments/records", token=art_raw,
                                 body={"body": "nope", "owner": bot_id})
        check("art token create comment -> 403 scope", code == 403, f"status={code} body={body}")

        escalation_paths = [
            "/api/collections/comments/records?collection=articles",
            "/api/collections/comments/records?scope=read,write&actions=write",
        ]
        for i, path in enumerate(escalation_paths):
            code, body = http_request("GET", path, token=art_raw)
            check(f"param escalation attempt {i} -> 403", code == 403, f"path={path} status={code} body={body}")

        # header-based escalation
        req = urllib.request.Request(
            BASE + "/api/collections/comments/records",
            headers={"Authorization": "Bearer " + art_raw,
                     "X-Service-Token-Collections": "comments", "X-Scope-Actions": "read,write"},
            method="GET")
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                code = r.status
        except urllib.error.HTTPError as e:
            code = e.code
        check("header scope escalation -> 403", code == 403, f"status={code}")

        code, listing = http_request("GET", "/api/collections/comments/records", token=com_raw)
        check("comments read-only token list -> 200 (2 seeded rows)",
              code == 200 and listing.get("totalItems") == 2, f"status={code} body={listing}")

        for method, path, payload in [
            ("POST", "/api/collections/comments/records", {"body": "x", "owner": bot_id}),
            ("PATCH", f"/api/collections/comments/records/{comment_bot}", {"body": "patched"}),
            ("DELETE", f"/api/collections/comments/records/{comment_bot}", None),
        ]:
            code, body = http_request(method, path, token=com_raw, body=payload)
            check(f"read-only token {method} comments -> 403 action scope",
                  code == 403 and "action" in json.dumps(body), f"status={code} body={body}")

        code, _ = http_request("GET", "/api/collections/articles/records", token=com_raw)
        check("comments token on articles -> 403 collection scope", code == 403, f"status={code}")

        code, _ = http_request("GET", "/api/collections", token=art_raw)
        check("service token on collections admin API -> 403 route guard", code == 403, f"status={code}")
        code, _ = http_request("GET", "/api/service-tokens", token=art_raw)
        check("service token on token management -> 403 route guard", code == 403, f"status={code}")

        # ---- ordinary login JWT unchanged ------------------------------------
        code, listing = http_request("GET", "/api/collections/articles/records", token=bot_jwt)
        check("regular login JWT still applies original rules (1 own article)",
              code == 200 and listing.get("totalItems") == 1, f"status={code} body={listing}")

        # ---- expiry ----------------------------------------------------------
        code, _ = http_request("GET", "/api/collections/articles/records", token=exp_raw)
        check("expiring token works inside validity window", code == 200, f"status={code}")
        time.sleep(1.2)
        code, body = http_request("GET", "/api/collections/articles/records", token=exp_raw)
        check("expired token replay -> 401", code == 401, f"status={code} body={body}")

        # ---- rotation overlap ------------------------------------------------
        code, rotated = su_call("POST", f"/api/service-tokens/{rot_old_id}/rotate",
                                {"durationSeconds": 300, "overlapSeconds": 2})
        check("rotate token -> 200 with new secret",
              code == 200 and rotated.get("token", "").startswith("pbst_") and rotated.get("token") != rot_old_raw,
              f"status={code} body={rotated}")
        rot_new_raw, rot_new_id = rotated.get("token", ""), rotated.get("id", "")

        code, _ = http_request("GET", "/api/collections/articles/records", token=rot_old_raw)
        check("old token works during rotation overlap", code == 200, f"status={code}")
        code, _ = http_request("GET", "/api/collections/articles/records", token=rot_new_raw)
        check("new token works immediately after rotation", code == 200, f"status={code}")

        time.sleep(2.3)
        code, body = http_request("GET", "/api/collections/articles/records", token=rot_old_raw)
        check("old token rejected after overlap window -> 401", code == 401, f"status={code} body={body}")
        code, _ = http_request("GET", "/api/collections/articles/records", token=rot_new_raw)
        check("new token still works after overlap ends", code == 200, f"status={code}")

        # ---- revocation immediate + replay -----------------------------------
        code, _ = http_request("GET", "/api/collections/comments/records", token=rev_raw)
        check("revocation target works before revoke", code == 200, f"status={code}")
        code, revoked = su_call("POST", f"/api/service-tokens/{rev_id}/revoke")
        check("revoke endpoint -> 200 revoked=true",
              code == 200 and revoked.get("revoked") is True and bool(revoked.get("revokedAt")),
              f"status={code} body={revoked}")
        code, body = http_request("GET", "/api/collections/comments/records", token=rev_raw)
        check("replay after revocation -> 401 immediately", code == 401, f"status={code} body={body}")

        code, _ = http_request("GET", "/api/collections/comments/records", token=del_raw)
        check("delete target works before delete", code == 200, f"status={code}")
        code, _ = su_call("DELETE", f"/api/service-tokens/{del_id}")
        check("delete token -> 204", code == 204, f"status={code}")
        code, body = http_request("GET", "/api/collections/comments/records", token=del_raw)
        check("replay after hard delete -> 401", code == 401, f"status={code} body={body}")

        # ---- persisted state in data.db --------------------------------------
        print("==> checking persisted state in data.db ...")
        db = sqlite3.connect(str(data_dir / "data.db"), timeout=10)
        db.row_factory = sqlite3.Row
        try:
            n_tokens = db.execute("SELECT COUNT(*) FROM _service_tokens").fetchone()[0]
            check("service token rows persisted", n_tokens >= 6, f"count={n_tokens}")

            rev_row = db.execute("SELECT revoked, revokedAt, tokenHash FROM _service_tokens WHERE id=?",
                                 (rev_id,)).fetchone()
            check("revoked row state (revoked=1, revokedAt set, hash stored)",
                  rev_row is not None and rev_row["revoked"] == 1 and bool(rev_row["revokedAt"])
                  and len(rev_row["tokenHash"]) == 64,
                  f"row={dict(rev_row) if rev_row else None}")

            rot_row = db.execute("SELECT rotatedAt, rotatedTo, overlapUntil FROM _service_tokens WHERE id=?",
                                 (rot_old_id,)).fetchone()
            check("rotation linkage persisted (rotatedAt/rotatedTo/overlapUntil)",
                  rot_row is not None and bool(rot_row["rotatedAt"])
                  and rot_row["rotatedTo"] == rot_new_id and bool(rot_row["overlapUntil"]),
                  f"row={dict(rot_row) if rot_row else None}")

            hash_row = db.execute("SELECT tokenHash FROM _service_tokens WHERE id=?", (art_id,)).fetchone()
            import hashlib
            expected_hash = hashlib.sha256(art_raw.encode()).hexdigest()
            check("stored hash equals sha256(raw token)", hash_row is not None and hash_row["tokenHash"] == expected_hash)

            n_articles = db.execute("SELECT COUNT(*) FROM articles").fetchone()[0]
            check("article state: seeded 2 rows remain (created token row deleted)", n_articles == 2,
                  f"articles={n_articles}")
            updated = db.execute("SELECT title FROM articles WHERE id=?", (article_bot,)).fetchone()
            check("article update persisted", updated is not None and updated["title"] == "bot article updated",
                  f"row={dict(updated) if updated else None}")
        finally:
            db.close()

        # ---- audit logs in auxiliary.db --------------------------------------
        print("==> checking audit entries in auxiliary.db _logs ...")
        audit_logs = collect_audit_logs(data_dir / "auxiliary.db",
                                       {art_id, rev_id, rot_old_id}, timeout_s=15)

        def find_audit(token_id, status, method, url_fragment, reason_contains=None):
            for data in audit_logs:
                meta = data.get("meta") or {}
                if meta.get("serviceTokenId") != token_id:
                    continue
                if data.get("status") != status or data.get("method") != method:
                    continue
                if url_fragment not in str(data.get("url", "")):
                    continue
                if reason_contains and reason_contains not in str(meta.get("rejectReason", "")):
                    continue
                return data, meta
            return None, None

        expectations = [
            (art_id, "articles-rw", 200, "GET", "/api/collections/articles/records", None),
            (rev_id, "comments-to-revoke", 401, "GET", "/api/collections/comments/records", "revoked"),
            (rot_old_id, "articles-rotating", 401, "GET", "/api/collections/articles/records", "rotated"),
        ]
        for token_id, name, status, method, url_fragment, reason in expectations:
            entry, meta = find_audit(token_id, status, method, url_fragment, reason)
            ok = entry is not None
            detail = "no matching log"
            if ok:
                ok = (meta.get("serviceTokenName") == name
                      and meta.get("authCollection") == "automations"
                      and meta.get("authRecordId") == bot_id)
                detail = json.dumps(entry, ensure_ascii=False)[:600]
            check(f"audit log for token {name} ({status} {method} {url_fragment})", ok, detail)

    finally:
        print("==> stopping server ...")
        server.terminate()
        try:
            server.wait(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()
        log_fh.close()
        if os.environ.get("KEEP") == "1":
            print(f"==> KEEP=1, work dir retained: {work}")
        else:
            import shutil
            shutil.rmtree(work, ignore_errors=True)

    print("\n" + "=" * 70)
    print(f"RESULT: {PASS} passed, {FAIL} failed")
    if FAILURES:
        print("Failures:")
        for f in FAILURES:
            print("  -", f)
    return 1 if FAIL else 0


def collect_audit_logs(aux_db: Path, wanted_ids: set[str], timeout_s: float):
    """Poll _logs until every wanted token id appears or the timeout elapses.

    Returns the parsed request log entries (newest first).
    """
    deadline = time.time() + timeout_s
    logs: list[dict] = []
    seen: set[str] = set()
    while time.time() < deadline:
        try:
            conn = sqlite3.connect(str(aux_db), timeout=5)
            try:
                rows = conn.execute(
                    "SELECT data FROM _logs WHERE data LIKE '%serviceTokenId%' ORDER BY created DESC LIMIT 2000"
                ).fetchall()
            finally:
                conn.close()
            logs = []
            seen = set()
            for (data_raw,) in rows:
                try:
                    data = json.loads(data_raw)
                except (json.JSONDecodeError, TypeError):
                    continue
                logs.append(data)
                meta = data.get("meta") or {}
                tid = meta.get("serviceTokenId")
                if tid in wanted_ids:
                    seen.add(tid)
            if wanted_ids <= seen:
                return logs
        except sqlite3.Error:
            pass
        time.sleep(0.5)
    return logs


if __name__ == "__main__":
    sys.exit(main())
