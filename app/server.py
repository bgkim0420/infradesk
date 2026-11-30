#!/usr/bin/env python3
"""InfraDesk 0.1.0 - 서버상면·자산 관리 웹앱 서버 (Python 표준 라이브러리 + SQLite)."""
import argparse, hashlib, hmac, ipaddress, json, logging, mimetypes, os, re, secrets, sqlite3, threading, time
from datetime import datetime, timezone
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

VERSION = "0.1.0"
STATIC = Path(__file__).resolve().parent / "static"
COOKIE = "infradesk_sid"
SESSION_TTL = int(os.environ.get("INFRADESK_SESSION_TTL", "28800"))
MAX_BODY = 20 * 1024 * 1024
PBKDF2_ITER = 200_000
ROLES = {"admin", "operator", "viewer"}
DEFAULT_POLICY = {"minLength": 8, "requireUppercase": True, "requireLowercase": True, "requireDigit": True,
                  "requireSymbol": True, "disallowWhitespace": True, "disallowLogin": True}
LOGIN_RE = re.compile(r"^[a-zA-Z0-9._-]{3,40}$")
log = logging.getLogger("infradesk")


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class ApiError(Exception):
    def __init__(self, status, msg):
        super().__init__(msg); self.status = status; self.msg = msg


def hash_pw(pw, salt=None):
    salt = salt or secrets.token_hex(16)
    return salt, hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), PBKDF2_ITER).hex()


def password_errors(pw, login, p):
    e = []
    if len(pw) < p["minLength"]: e.append(f"최소 {p['minLength']}자 이상 입력하세요.")
    if len(pw) > 128: e.append("최대 128자까지 입력하세요.")
    if p.get("requireUppercase") and not re.search(r"[A-Z]", pw): e.append("영문 대문자가 필요합니다.")
    if p.get("requireLowercase") and not re.search(r"[a-z]", pw): e.append("영문 소문자가 필요합니다.")
    if p.get("requireDigit") and not re.search(r"[0-9]", pw): e.append("숫자가 필요합니다.")
    if p.get("requireSymbol") and not any(33 <= ord(c) <= 47 or 58 <= ord(c) <= 64 or 91 <= ord(c) <= 96 or 123 <= ord(c) <= 126 for c in pw):
        e.append("ASCII 특수문자가 필요합니다.")
    if p.get("disallowWhitespace") and re.search(r"\s", pw): e.append("공백 문자는 사용할 수 없습니다.")
    if p.get("disallowLogin") and login and login.lower() in pw.lower(): e.append("아이디를 포함할 수 없습니다.")
    return e


class Store:
    def __init__(self, path):
        self.path = path
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL"); self.db.execute("PRAGMA foreign_keys=ON")
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
        CREATE TABLE IF NOT EXISTS document(id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL, body TEXT, updated_at TEXT, updated_by TEXT);
        CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, login TEXT UNIQUE NOT NULL, name TEXT NOT NULL, role TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1, allowed_sites TEXT, salt TEXT NOT NULL, hash TEXT NOT NULL,
            last_login TEXT, password_changed_at TEXT, created_at TEXT);
        CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            csrf TEXT NOT NULL, created REAL NOT NULL, expires REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS logs(id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT, user TEXT, text TEXT);
        """)
        self.db.execute("INSERT OR IGNORE INTO meta VALUES('schema','1')")
        self.db.execute("INSERT OR IGNORE INTO document VALUES(1,0,NULL,NULL,NULL)")

    # ---- users
    def bootstrap_admin(self):
        with self.lock:
            if self.db.execute("SELECT 1 FROM users WHERE role='admin' AND active=1").fetchone():
                return
            login = os.environ.get("INFRADESK_ADMIN_USER", "admin")
            pw = os.environ.get("INFRADESK_ADMIN_PASSWORD") or secrets.token_urlsafe(12) + "!A1a"
            s, h = hash_pw(pw)
            self.db.execute("INSERT OR REPLACE INTO users(id,login,name,role,active,allowed_sites,salt,hash,password_changed_at,created_at) VALUES(?,?,?,?,1,NULL,?,?,?,?)",
                            ("u" + secrets.token_hex(6), login, "관리자", "admin", s, h, now(), now()))
            self.add_log("시스템", f"최초 관리자 계정 생성: {login}")
            if not os.environ.get("INFRADESK_ADMIN_PASSWORD"):
                log.warning("최초 관리자 생성: %s / %s  (로그인 후 즉시 변경하세요)", login, pw)
            else:
                log.info("최초 관리자 생성: %s (INFRADESK_ADMIN_PASSWORD 사용)", login)

    @staticmethod
    def user_out(r):
        return {"id": r["id"], "login": r["login"], "name": r["name"], "role": r["role"], "active": bool(r["active"]),
                "allowedSites": None if r["allowed_sites"] is None else json.loads(r["allowed_sites"]),
                "lastLogin": r["last_login"], "passwordChangedAt": r["password_changed_at"]}

    def get_user(self, uid):
        return self.db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()

    def add_log(self, user, text):
        self.db.execute("INSERT INTO logs(at,user,text) VALUES(?,?,?)", (now(), user, str(text)[:500]))
        self.db.execute("DELETE FROM logs WHERE id NOT IN (SELECT id FROM logs ORDER BY id DESC LIMIT 1000)")

    def logs(self, n=300):
        return [dict(r) for r in self.db.execute("SELECT at,user,text FROM logs ORDER BY id DESC LIMIT ?", (n,))]

    def policy(self):
        doc = self.doc()[1]
        p = (doc or {}).get("settings", {}).get("passwordPolicy") or {}
        return {**DEFAULT_POLICY, **p}

    # ---- sessions
    def create_session(self, uid):
        t, c = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
        n = time.time()
        self.db.execute("DELETE FROM sessions WHERE expires<?", (n,))
        self.db.execute("INSERT INTO sessions VALUES(?,?,?,?,?)", (t, uid, c, n, n + SESSION_TTL))
        return t, c

    def session(self, token):
        if not token: return None
        r = self.db.execute("SELECT s.csrf, u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=? AND s.expires>? AND u.active=1",
                            (token, time.time())).fetchone()
        return r

    def drop_sessions(self, uid, keep=None):
        self.db.execute("DELETE FROM sessions WHERE user_id=? AND token IS NOT ?", (uid, keep))

    # ---- document
    def doc(self):
        r = self.db.execute("SELECT revision, body FROM document WHERE id=1").fetchone()
        return r["revision"], (json.loads(r["body"]) if r["body"] else None)

    def save_doc(self, rev, body, by):
        self.db.execute("UPDATE document SET revision=?, body=?, updated_at=?, updated_by=? WHERE id=1",
                        (rev, json.dumps(body, ensure_ascii=False), now(), by))


# ---------------- permission helpers / validation
def allowed_set(u, doc):
    if u["role"] == "admin" or u["allowed_sites"] is None:
        return {s["id"] for s in (doc or {}).get("sites", [])}
    return set(json.loads(u["allowed_sites"]))


def net_site(doc, nid):
    return next((n["site"] for n in doc.get("networks", []) if n.get("id") == nid), None)


def filter_doc(doc, u):
    if doc is None: return None
    a = allowed_set(u, doc)
    out = {k: v for k, v in doc.items() if k not in ("logs",)}
    out["sites"] = [s for s in doc["sites"] if s["id"] in a]
    for k in ("racks", "assets", "networks"):
        out[k] = [o for o in doc.get(k, []) if o.get("site") in a]
    nets = {n["id"] for n in out["networks"]}
    out["ips"] = [i for i in doc.get("ips", []) if i.get("net") in nets]
    return out


def validate_doc(d):
    for k in ("componentTypes", "sites", "racks", "assets", "networks", "ips"):
        if not isinstance(d.get(k), list): raise ApiError(400, f"자료 구조 오류: {k}")
    ids = set()
    for k in ("sites", "racks", "assets", "networks", "ips"):
        for o in d[k]:
            if not isinstance(o, dict) or not isinstance(o.get("id"), str) or not re.fullmatch(r"[-a-zA-Z0-9_]+", o["id"]) or o["id"] in ids:
                raise ApiError(400, "식별자 오류")
            ids.add(o["id"])
    sites = {s["id"] for s in d["sites"]}
    codes = [s.get("code", "").lower() for s in d["sites"]]
    if len(codes) != len(set(codes)): raise ApiError(400, "IDC 코드 중복")
    racks = {r["id"]: r for r in d["racks"]}
    for o in d["racks"] + d["assets"] + d["networks"]:
        if o.get("site") not in sites: raise ApiError(400, "존재하지 않는 IDC: " + str(o.get("name")))
    occ = {}
    for a in d["assets"]:
        if a.get("type") == "vm" or not a.get("rack"): continue
        r = racks.get(a["rack"])
        if not r or r["site"] != a["site"]: raise ApiError(400, "장비 / 랙 IDC 불일치: " + str(a.get("name")))
        u, s = a.get("u"), a.get("size")
        if not isinstance(u, int) or not isinstance(s, int) or u < 1 or s < 1 or u + s - 1 > r.get("units", 42):
            raise ApiError(400, "장비 U 범위 오류: " + str(a.get("name")))
        for x in range(u, u + s):
            key = (a["rack"], x)
            if key in occ: raise ApiError(400, f"U 중복: {a.get('name')} / {occ[key]}")
            occ[key] = a.get("name")
        if not isinstance(a.get("disks", []), list): raise ApiError(400, "Disk 정보 오류")
    nets = {}
    for n in d["networks"]:
        try: net = ipaddress.ip_network(n["cidr"], strict=True)
        except Exception: raise ApiError(400, "CIDR 형식 오류: " + str(n.get("cidr")))
        for o in nets.values():
            if o[0] == n["site"] and o[1].overlaps(net): raise ApiError(400, "같은 IDC 대역 중복: " + n["cidr"])
        nets[n["id"]] = (n["site"], net)
    seen = set()
    assets = {a["id"]: a for a in d["assets"]}
    for i in d["ips"]:
        if i.get("net") not in nets: raise ApiError(400, "IP 대역 없음")
        site, net = nets[i["net"]]
        try: ip = ipaddress.ip_address(i["ip"])
        except Exception: raise ApiError(400, "IPv4 형식 오류")
        if ip not in net or (site, ip) in seen: raise ApiError(400, "IP 범위 / 중복 오류: " + i["ip"])
        seen.add((site, ip))
        if i.get("asset") and (i["asset"] not in assets or assets[i["asset"]]["site"] != site):
            raise ApiError(400, "IP와 장비 IDC 불일치")
    p = (d.get("settings") or {}).get("passwordPolicy")
    if p is not None:
        if not isinstance(p.get("minLength"), int) or not 8 <= p["minLength"] <= 64: raise ApiError(400, "비밀번호 정책 오류")


def merge_for_user(stored, incoming, u):
    """운영자/조회자 저장 시 권한 밖 IDC 자료를 보존하고, 설정 영역 변경을 차단."""
    if u["role"] == "admin": return incoming
    stored = stored or {"componentTypes": [], "sites": [], "racks": [], "assets": [], "networks": [], "ips": [], "settings": {}}
    a = allowed_set(u, stored)
    view = filter_doc(stored, u)
    for k in ("sites", "componentTypes", "settings"):
        if json.dumps(incoming.get(k), sort_keys=True) != json.dumps(view.get(k), sort_keys=True):
            raise ApiError(403, "IDC·컴포넌트·정책 설정 변경은 관리자 전용")
    out = dict(stored)
    for k in ("racks", "assets", "networks"):
        for o in incoming.get(k, []):
            if o.get("site") not in a: raise ApiError(403, "허용되지 않은 IDC 변경")
        out[k] = [o for o in stored.get(k, []) if o.get("site") not in a] + incoming.get(k, [])
    in_nets = {n["id"] for n in incoming.get("networks", [])}
    for i in incoming.get("ips", []):
        if i.get("net") not in in_nets: raise ApiError(403, "허용되지 않은 IDC 변경")
    out["ips"] = [i for i in stored.get("ips", []) if net_site(stored, i.get("net")) not in a] + incoming.get("ips", [])
    return out


# ---------------- HTTP
class Handler(BaseHTTPRequestHandler):
    server_version = "InfraDesk/" + VERSION
    store: Store = None

    def log_message(self, fmt, *args):
        log.info("%s %s", self.address_string(), fmt % args)

    def send_json(self, status, obj, extra=None):
        b = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(b)))
        for k, v in (extra or []): self.send_header(k, v)
        self.end_headers(); self.wfile.write(b)

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > MAX_BODY: raise ApiError(413, "요청 크기 초과")
        try: return json.loads(self.rfile.read(n) or b"{}")
        except Exception: raise ApiError(400, "JSON 형식 오류")

    def token(self):
        c = cookies.SimpleCookie(self.headers.get("Cookie", ""))
        return c[COOKIE].value if COOKIE in c else None

    def auth(self, write=False):
        u = self.store.session(self.token())
        if not u: raise ApiError(401, "로그인이 필요합니다.")
        if write and not hmac.compare_digest(self.headers.get("X-CSRF-Token", ""), u["csrf"]):
            raise ApiError(403, "CSRF 토큰 오류")
        return u

    def cookie(self, val, age):
        secure = "; Secure" if os.environ.get("INFRADESK_SECURE_COOKIE") == "1" else ""
        return ("Set-Cookie", f"{COOKIE}={val}; Path=/; HttpOnly; SameSite=Strict; Max-Age={age}{secure}")

    def do_GET(self): self.route("GET")
    def do_POST(self): self.route("POST")
    def do_PUT(self): self.route("PUT")
    def do_DELETE(self): self.route("DELETE")

    def route(self, m):
        path = urlparse(self.path).path
        try:
            if not path.startswith("/api/"):
                if m != "GET": raise ApiError(405, "허용되지 않은 메서드")
                return self.static(path)
            S = self.store
            with S.lock:
                if path == "/api/health" and m == "GET":
                    return self.send_json(200, {"status": "ok", "version": VERSION})
                if path == "/api/login" and m == "POST": return self.login()
                if path == "/api/logout" and m == "POST":
                    t = self.token()
                    if t: S.db.execute("DELETE FROM sessions WHERE token=?", (t,))
                    return self.send_json(200, {"ok": True}, [self.cookie("", 0)])
                if path == "/api/session" and m == "GET":
                    u = self.auth()
                    return self.send_json(200, {"user": S.user_out(u), "csrf": u["csrf"], "version": VERSION})
                if path == "/api/data" and m == "GET": return self.get_data()
                if path == "/api/data" and m == "PUT": return self.put_data()
                if path == "/api/users" and m == "GET":
                    u = self.auth()
                    if u["role"] != "admin": raise ApiError(403, "관리자 전용")
                    return self.send_json(200, {"users": [S.user_out(r) for r in S.db.execute("SELECT * FROM users ORDER BY login")]})
                if path == "/api/users" and m == "POST": return self.save_user()
                if path.startswith("/api/users/") and m == "DELETE": return self.delete_user(path.rsplit("/", 1)[1])
                if path == "/api/password" and m == "POST": return self.change_password()
            raise ApiError(404, "없는 API")
        except ApiError as e:
            self.send_json(e.status, {"error": e.msg})
        except Exception as e:  # pragma: no cover
            log.exception("처리 오류")
            self.send_json(500, {"error": "서버 오류: " + type(e).__name__})

    def static(self, path):
        if path in ("", "/"): path = "/index.html"
        f = (STATIC / path.lstrip("/")).resolve()
        if STATIC not in f.parents or not f.is_file(): raise ApiError(404, "파일 없음")
        b = f.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", (mimetypes.guess_type(f.name)[0] or "application/octet-stream") + ("; charset=utf-8" if f.suffix in (".html", ".css", ".js") else ""))
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "same-origin")
        self.end_headers(); self.wfile.write(b)

    def login(self):
        S, b = self.store, self.body()
        r = S.db.execute("SELECT * FROM users WHERE login=? AND active=1", (str(b.get("login", "")).strip(),)).fetchone()
        if not r or not hmac.compare_digest(hash_pw(str(b.get("password", "")), r["salt"])[1], r["hash"]):
            time.sleep(0.3); raise ApiError(401, "아이디 / 비밀번호 확인")
        t, c = S.create_session(r["id"])
        S.db.execute("UPDATE users SET last_login=? WHERE id=?", (now(), r["id"]))
        S.add_log(r["name"], "로그인: " + r["login"])
        return self.send_json(200, {"user": S.user_out(S.get_user(r["id"])), "csrf": c}, [self.cookie(t, SESSION_TTL)])

    def get_data(self):
        u = self.auth(); rev, doc = self.store.doc()
        out = filter_doc(doc, u)
        if out is not None:
            out["revision"] = rev
            out["logs"] = self.store.logs() if u["role"] == "admin" else []
        return self.send_json(200, {"revision": rev, "doc": out,
                                    "seedMode": os.environ.get("INFRADESK_SEED", "sample")})

    def put_data(self):
        u = self.auth(write=True)
        if u["role"] not in ("admin", "operator"): raise ApiError(403, "수정 권한 없음")
        S, b = self.store, self.body()
        rev, stored = S.doc()
        if b.get("base") != rev:
            raise ApiError(409, "다른 사용자가 먼저 변경했습니다. 최신 자료를 다시 불러옵니다.")
        inc = b.get("doc")
        if not isinstance(inc, dict): raise ApiError(400, "자료 없음")
        inc.pop("logs", None)
        merged = merge_for_user(stored, inc, u)
        validate_doc(merged)
        merged["revision"] = rev + 1; merged["version"] = VERSION
        S.save_doc(rev + 1, merged, u["login"])
        removed = {s["id"] for s in (stored or {}).get("sites", [])} - {s["id"] for s in merged["sites"]}
        if removed:
            for r in S.db.execute("SELECT id, allowed_sites FROM users WHERE allowed_sites IS NOT NULL").fetchall():
                S.db.execute("UPDATE users SET allowed_sites=? WHERE id=?", (json.dumps([x for x in json.loads(r["allowed_sites"]) if x not in removed]), r["id"]))
        S.add_log(u["name"], str(b.get("log") or "자료 저장")[:300])
        return self.send_json(200, {"revision": rev + 1})

    def save_user(self):
        S = self.store; me = self.auth(write=True)
        if me["role"] != "admin": raise ApiError(403, "관리자 전용")
        b = self.body(); uid = b.get("id")
        login, name, role = str(b.get("login", "")), str(b.get("name", "")).strip(), b.get("role")
        if not LOGIN_RE.match(login) or not name or role not in ROLES: raise ApiError(400, "사용자 정보 오류")
        if S.db.execute("SELECT 1 FROM users WHERE login=? AND id IS NOT ?", (login, uid)).fetchone(): raise ApiError(400, "아이디 중복")
        allowed = None if role == "admin" or b.get("allowedSites") is None else [str(x) for x in b.get("allowedSites", [])]
        active = 1 if b.get("active", True) else 0
        pw = b.get("password") or ""
        old = S.get_user(uid) if uid else None
        if uid and not old: raise ApiError(404, "사용자 없음")
        if not old or pw:
            errs = password_errors(pw, login, S.policy())
            if errs: raise ApiError(400, "\n".join(errs))
        S.db.execute("BEGIN")
        try:
            if old:
                S.db.execute("UPDATE users SET login=?,name=?,role=?,active=?,allowed_sites=? WHERE id=?",
                             (login, name, role, active, None if allowed is None else json.dumps(allowed), uid))
            else:
                uid = "u" + secrets.token_hex(6)
                s, h = hash_pw(pw)
                S.db.execute("INSERT INTO users(id,login,name,role,active,allowed_sites,salt,hash,password_changed_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                             (uid, login, name, role, active, None if allowed is None else json.dumps(allowed), s, h, now(), now()))
            if old and pw:
                s, h = hash_pw(pw)
                S.db.execute("UPDATE users SET salt=?,hash=?,password_changed_at=? WHERE id=?", (s, h, now(), uid))
            if not S.db.execute("SELECT 1 FROM users WHERE role='admin' AND active=1").fetchone():
                raise ApiError(400, "활성 관리자 최소 1명 필요")
            S.db.execute("COMMIT")
        except Exception:
            S.db.execute("ROLLBACK"); raise
        if old: S.drop_sessions(uid, keep=self.token() if uid == me["id"] and not pw and role == old["role"] else None)
        S.add_log(me["name"], f"사용자 / IDC 저장{' · 비밀번호 설정' if pw else ''}: {login}")
        return self.send_json(200, {"user": S.user_out(S.get_user(uid))})

    def delete_user(self, uid):
        S = self.store; me = self.auth(write=True)
        if me["role"] != "admin": raise ApiError(403, "관리자 전용")
        if uid == me["id"]: raise ApiError(400, "본인 계정은 삭제할 수 없습니다.")
        r = S.get_user(uid)
        if not r: raise ApiError(404, "사용자 없음")
        if r["role"] == "admin" and r["active"] and S.db.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND active=1").fetchone()[0] <= 1:
            raise ApiError(400, "마지막 활성 관리자 삭제 불가")
        S.db.execute("DELETE FROM users WHERE id=?", (uid,))
        S.add_log(me["name"], "사용자 삭제: " + r["login"])
        return self.send_json(200, {"ok": True})

    def change_password(self):
        S = self.store; me = self.auth(write=True); b = self.body()
        if hash_pw(str(b.get("old", "")), me["salt"])[1] != me["hash"]: raise ApiError(400, "현재 비밀번호 오류")
        errs = password_errors(str(b.get("new", "")), me["login"], S.policy())
        if errs: raise ApiError(400, "\n".join(errs))
        s, h = hash_pw(b["new"])
        S.db.execute("UPDATE users SET salt=?,hash=?,password_changed_at=? WHERE id=?", (s, h, now(), me["id"]))
        S.drop_sessions(me["id"])
        S.add_log(me["name"], "내 비밀번호 변경: " + me["login"])
        return self.send_json(200, {"ok": True}, [self.cookie("", 0)])


def main():
    ap = argparse.ArgumentParser(description="InfraDesk " + VERSION)
    ap.add_argument("--host", default=os.environ.get("HOST", "0.0.0.0"), help="바인딩 호스트 (기본 0.0.0.0)")
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8080")), help="컨테이너 포트 (기본 8080)")
    ap.add_argument("--db", default=os.environ.get("INFRADESK_DB", str(Path(__file__).resolve().parent.parent / "data" / "infradesk.db")))
    a = ap.parse_args()
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(message)s")
    Handler.store = Store(a.db); Handler.store.bootstrap_admin()
    srv = ThreadingHTTPServer((a.host, a.port), Handler)
    log.info("InfraDesk %s listening on http://%s:%d  (db=%s)", VERSION, a.host, a.port, a.db)
    try: srv.serve_forever()
    except KeyboardInterrupt: pass


if __name__ == "__main__":
    main()
