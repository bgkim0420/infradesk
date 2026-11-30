"""InfraDesk API 통합 테스트: python3 -m unittest discover tests"""
import http.cookiejar, json, os, socket, subprocess, sys, tempfile, time, unittest, urllib.request, urllib.error
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


class Client:
    def __init__(self, base):
        self.base, self.csrf = base, ""
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def req(self, m, path, body=None, csrf=True):
        r = urllib.request.Request(self.base + path, method=m, data=None if body is None else json.dumps(body).encode(),
                                   headers={"Content-Type": "application/json", **({"X-CSRF-Token": self.csrf} if csrf else {})})
        try:
            with self.op.open(r) as f: return f.status, json.loads(f.read() or b"{}")
        except urllib.error.HTTPError as e: return e.code, json.loads(e.read() or b"{}")

    def login(self, l, p):
        s, j = self.req("POST", "/api/login", {"login": l, "password": p})
        if s == 200: self.csrf = j["csrf"]
        return s, j


def doc():
    return {"componentTypes": [], "settings": {"passwordPolicy": {"minLength": 8, "requireUppercase": True, "requireLowercase": True, "requireDigit": True, "requireSymbol": True, "disallowWhitespace": True, "disallowLogin": True}},
            "sites": [{"id": "a", "code": "SEOUL", "name": "서울", "centerType": "primary"}, {"id": "b", "code": "DR", "name": "DR", "centerType": "dr"}],
            "racks": [{"id": "r1", "site": "a", "name": "R1", "units": 42}, {"id": "r2", "site": "b", "name": "R2", "units": 42}],
            "assets": [{"id": "s1", "site": "a", "rack": "r1", "type": "server", "u": 1, "size": 2, "name": "srv1", "disks": [{"type": "SSD", "capacity": 960, "unit": "GB", "qty": 2}, {"type": "HDD", "capacity": 8, "unit": "TB", "qty": 6}]},
                       {"id": "s2", "site": "b", "rack": "r2", "type": "server", "u": 1, "size": 2, "name": "dr1", "disks": []}],
            "networks": [{"id": "n1", "site": "a", "name": "mgmt", "cidr": "10.0.0.0/24"}, {"id": "n2", "site": "b", "name": "mgmt", "cidr": "10.0.0.0/24"}],
            "ips": [{"id": "i1", "net": "n1", "ip": "10.0.0.10", "state": "할당", "asset": "s1"}]}


class ApiTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(); port = free_port(); cls.base = f"http://127.0.0.1:{port}"
        env = {**os.environ, "INFRADESK_ADMIN_PASSWORD": "Admin123!", "INFRADESK_DB": cls.tmp + "/t.db"}
        cls.p = subprocess.Popen([sys.executable, str(ROOT / "app/server.py"), "--host", "127.0.0.1", "--port", str(port)], env=env, stderr=subprocess.DEVNULL)
        for _ in range(50):
            try: urllib.request.urlopen(cls.base + "/api/health"); break
            except Exception: time.sleep(.1)
        cls.admin = Client(cls.base); cls.admin.login("admin", "Admin123!")
        s, _ = cls.admin.req("PUT", "/api/data", {"base": 0, "doc": doc(), "log": "init"}); assert s == 200
        for l, r, a in [("oper1", "operator", ["a"]), ("view1", "viewer", ["b"])]:
            s, j = cls.admin.req("POST", "/api/users", {"login": l, "name": l, "role": r, "active": True, "allowedSites": a, "password": "Passw0rd!x"}); assert s == 200, j

    @classmethod
    def tearDownClass(cls): cls.p.terminate(); cls.p.wait()

    def rev(self): return self.admin.req("GET", "/api/data")[1]["revision"]

    def test_01_unauth(self):
        self.assertEqual(Client(self.base).req("GET", "/api/data")[0], 401)

    def test_02_bad_login(self):
        self.assertEqual(Client(self.base).login("admin", "x")[0], 401)

    def test_03_no_hash_leak(self):
        s, j = self.admin.req("GET", "/api/users")
        self.assertEqual(s, 200); self.assertNotIn("hash", json.dumps(j)); self.assertNotIn("salt", json.dumps(j))

    def test_04_csrf(self):
        s, _ = self.admin.req("PUT", "/api/data", {"base": self.rev(), "doc": doc()}, csrf=False)
        self.assertEqual(s, 403)

    def test_05_scope_filter(self):
        c = Client(self.base); c.login("view1", "Passw0rd!x")
        d = c.req("GET", "/api/data")[1]["doc"]
        self.assertEqual([s["id"] for s in d["sites"]], ["b"]); self.assertEqual([a["id"] for a in d["assets"]], ["s2"]); self.assertEqual(d["logs"], [])

    def test_06_viewer_readonly(self):
        c = Client(self.base); c.login("view1", "Passw0rd!x")
        r, d = c.req("GET", "/api/data")[1]["revision"], c.req("GET", "/api/data")[1]["doc"]
        self.assertEqual(c.req("PUT", "/api/data", {"base": r, "doc": d})[0], 403)

    def test_07_operator_merge_keeps_other_idc(self):
        c = Client(self.base); c.login("oper1", "Passw0rd!x")
        j = c.req("GET", "/api/data")[1]; d = j["doc"]; d["assets"][0]["u"] = 10
        self.assertEqual(c.req("PUT", "/api/data", {"base": j["revision"], "doc": d})[0], 200)
        full = self.admin.req("GET", "/api/data")[1]["doc"]
        self.assertEqual({a["id"] for a in full["assets"]}, {"s1", "s2"})
        self.assertEqual(next(a for a in full["assets"] if a["id"] == "s1")["u"], 10)

    def test_08_operator_cannot_touch_other_idc(self):
        c = Client(self.base); c.login("oper1", "Passw0rd!x")
        j = c.req("GET", "/api/data")[1]; d = j["doc"]
        d["assets"].append({"id": "x9", "site": "b", "type": "server", "rack": "", "u": 0, "size": 1, "name": "evil", "disks": []})
        self.assertEqual(c.req("PUT", "/api/data", {"base": j["revision"], "doc": d})[0], 403)

    def test_09_operator_cannot_change_sites(self):
        c = Client(self.base); c.login("oper1", "Passw0rd!x")
        j = c.req("GET", "/api/data")[1]; d = j["doc"]; d["sites"][0]["name"] = "변경"
        self.assertEqual(c.req("PUT", "/api/data", {"base": j["revision"], "doc": d})[0], 403)

    def test_10_password_policy(self):
        s, j = self.admin.req("POST", "/api/users", {"login": "weak1", "name": "w", "role": "viewer", "allowedSites": [], "password": "short"})
        self.assertEqual(s, 400)

    def test_11_u_overlap(self):
        d = self.admin.req("GET", "/api/data")[1]["doc"]
        d["assets"].append({"id": "x1", "site": "a", "rack": "r1", "type": "server", "u": 10, "size": 1, "name": "dup", "disks": []})
        next(a for a in d["assets"] if a["id"] == "s1")["u"] = 10
        self.assertEqual(self.admin.req("PUT", "/api/data", {"base": self.rev(), "doc": d})[0], 400)

    def test_12_rack_site_mismatch(self):
        d = self.admin.req("GET", "/api/data")[1]["doc"]; next(a for a in d["assets"] if a["id"] == "s1")["rack"] = "r2"
        self.assertEqual(self.admin.req("PUT", "/api/data", {"base": self.rev(), "doc": d})[0], 400)

    def test_13_cidr_overlap(self):
        d = self.admin.req("GET", "/api/data")[1]["doc"]
        d["networks"].append({"id": "n9", "site": "a", "name": "x", "cidr": "10.0.0.128/25"})
        self.assertEqual(self.admin.req("PUT", "/api/data", {"base": self.rev(), "doc": d})[0], 400)

    def test_14_multi_disk_roundtrip(self):
        d = self.admin.req("GET", "/api/data")[1]["doc"]
        self.assertEqual(len(next(a for a in d["assets"] if a["id"] == "s1")["disks"]), 2)

    def test_15_conflict(self):
        d = self.admin.req("GET", "/api/data")[1]["doc"]
        self.assertEqual(self.admin.req("PUT", "/api/data", {"base": self.rev() - 1, "doc": d})[0], 409)

    def test_16_last_admin_protected(self):
        me = next(u for u in self.admin.req("GET", "/api/users")[1]["users"] if u["login"] == "admin")
        s, _ = self.admin.req("POST", "/api/users", {"id": me["id"], "login": "admin", "name": "관리자", "role": "viewer", "allowedSites": [], "active": True})
        self.assertEqual(s, 400)

    def test_17_role_change_kills_session(self):
        self.admin.req("POST", "/api/users", {"login": "tmp1", "name": "t", "role": "operator", "allowedSites": ["a"], "password": "Passw0rd!x"})
        c = Client(self.base); c.login("tmp1", "Passw0rd!x")
        u = next(u for u in self.admin.req("GET", "/api/users")[1]["users"] if u["login"] == "tmp1")
        self.admin.req("POST", "/api/users", {"id": u["id"], "login": "tmp1", "name": "t", "role": "viewer", "allowedSites": ["a"], "active": True})
        self.assertEqual(c.req("GET", "/api/data")[0], 401)

    def test_18_change_password(self):
        self.admin.req("POST", "/api/users", {"login": "pw1", "name": "p", "role": "viewer", "allowedSites": [], "password": "Passw0rd!x"})
        c = Client(self.base); c.login("pw1", "Passw0rd!x")
        self.assertEqual(c.req("POST", "/api/password", {"old": "Passw0rd!x", "new": "NewPassw0rd!"})[0], 200)
        self.assertEqual(Client(self.base).login("pw1", "NewPassw0rd!")[0], 200)

    def test_19_static_and_traversal(self):
        with urllib.request.urlopen(self.base + "/") as f: self.assertIn("InfraDesk", f.read().decode())
        for p in ("/user-manual.html", "/admin-manual.html", "/developer-manual.html", "/opensource.html"):
            with urllib.request.urlopen(self.base + p) as f: self.assertEqual(f.status, 200)
        with self.assertRaises(urllib.error.HTTPError): urllib.request.urlopen(self.base + "/../server.py")


if __name__ == "__main__": unittest.main()
