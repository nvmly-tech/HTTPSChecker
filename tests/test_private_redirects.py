"""Фикс №2: редирект во внутреннюю сеть."""
import http.server, ipaddress, os, socket, sqlite3, sys, tempfile, threading, time
from support import ROOT, require_internet  # noqa: F401 — добавляет корень в sys.path

require_internet()  # часть проверок идёт к example.com
from httpschecker.checker import perform_check, internal_address_of, _is_internal
from httpschecker.db import Database
from httpschecker.models import Target

print("-- классификация адресов --")
for addr, expect in [("127.0.0.1", True), ("10.1.2.3", True), ("192.168.0.1", True),
                     ("172.16.0.1", True), ("169.254.169.254", True), ("100.64.0.1", True),
                     ("0.0.0.0", True), ("224.0.0.1", True), ("::1", True), ("fd00::1", True),
                     ("8.8.8.8", False), ("93.184.215.14", False), ("2606:4700::1", False)]:
    got = _is_internal(ipaddress.ip_address(addr))
    assert got == expect, f"{addr}: {got}, ожидалось {expect}"
print("  петля, приватные, link-local, CGNAT, multicast, IPv6 ULA — внутренние; публичные — нет")
print("  localhost ->", internal_address_of("localhost"), "| example.com ->", internal_address_of("example.com"))
assert internal_address_of("example.com") is None
assert internal_address_of("несуществующее-имя.invalid") is None, "нерезолвящееся имя — не наш случай"

# «Внутренняя» цель, куда сервер попытается увести проверку
class Secret(http.server.BaseHTTPRequestHandler):
    hits = 0
    def do_GET(self):
        Secret.hits += 1
        self.send_response(200); self.send_header("Content-Length","6"); self.end_headers()
        self.wfile.write(b"SECRET")
    def log_message(self, *a): pass
secret = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Secret)
threading.Thread(target=secret.serve_forever, daemon=True).start()
sport = secret.server_address[1]

class Redirector(http.server.BaseHTTPRequestHandler):
    """Публичный по смыслу сервер, уводящий внутрь сети."""
    def do_GET(self):
        targets = {
            "/to-loopback": f"http://127.0.0.1:{sport}/secret",
            "/to-metadata": "http://169.254.169.254/latest/meta-data/",
            "/to-private":  "http://10.0.0.1/admin",
            "/to-public":   "http://example.com/",
            "/to-name":     f"http://localhost:{sport}/secret",   # имя вместо литерала
        }
        if self.path in targets:
            self.send_response(302); self.send_header("Location", targets[self.path]); self.end_headers()
        else:
            self.send_response(200); self.send_header("Content-Length","2"); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass
red = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Redirector)
threading.Thread(target=red.serve_forever, daemon=True).start()
base = f"http://127.0.0.1:{red.server_address[1]}"

def run(path, **kw):
    r = perform_check(Target(url=base + path, id=1, timeout_seconds=5, **kw))
    print(f"  {path:<14} ok={str(r.ok):<5} code={str(r.status_code):<4} final={r.final_url} err={r.error}")
    return r

print("-- переходы внутрь сети блокируются --")
for path, marker in (("/to-loopback", "127.0.0.1"), ("/to-metadata", "169.254.169.254"),
                     ("/to-private", "10.0.0.1"), ("/to-name", "127.0.0.1")):
    r = run(path)
    assert not r.ok, "заблокированный переход не может быть успехом"
    assert "внутреннюю сеть" in (r.error or "") and marker in r.error
assert Secret.hits == 0, f"внутренний сервер получил {Secret.hits} запрос(ов) — переход состоялся!"
print(f"  внутренний сервер запросов не получил: hits={Secret.hits}")

print("-- наружу и без редиректов всё работает --")
r = run("/to-public"); assert r.ok and r.status_code == 200 and "example.com" in r.final_url
r = run("/ok");        assert r.ok and r.status_code == 200
r = run("/to-loopback", follow_redirects=False)
assert r.status_code == 302 and r.ok, "без следования за редиректами 3xx — обычный ответ сервера"

print("-- сама цель во внутренней сети проверяется как обычно --")
r = perform_check(Target(url=f"http://127.0.0.1:{sport}/secret", id=1, timeout_seconds=5))
print(f"  прямая цель 127.0.0.1 -> ok={r.ok} code={r.status_code}")
assert r.ok and Secret.hits == 1, "следить за своим localhost — законно"

print("-- явное разрешение снимает запрет --")
r = run("/to-loopback", allow_private_redirects=True)
assert r.ok and r.status_code == 200 and Secret.hits == 2

print("-- миграция схемы v2 -> v3 --")
old = os.path.join(tempfile.mkdtemp(), "v2.db")
c = sqlite3.connect(old)
c.executescript("""
CREATE TABLE targets (id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT NOT NULL,
  interval_seconds INTEGER NOT NULL, timeout_seconds REAL NOT NULL,
  method TEXT NOT NULL DEFAULT 'GET', expected_status INTEGER,
  verify_tls INTEGER NOT NULL DEFAULT 1, follow_redirects INTEGER NOT NULL DEFAULT 1,
  enabled INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL);
CREATE TABLE checks (id INTEGER PRIMARY KEY AUTOINCREMENT, target_id INTEGER NOT NULL,
  started_at TEXT NOT NULL, ok INTEGER NOT NULL, status_code INTEGER, response_ms INTEGER,
  final_url TEXT, error TEXT, cert_expires_at TEXT, cert_days_left INTEGER, verify_tls INTEGER);
""")
c.execute("INSERT INTO targets VALUES (1,'https://old.example',60,10,'GET',NULL,1,1,1,'2026-01-01T00:00:00+00:00')")
c.execute("PRAGMA user_version=2"); c.commit(); c.close()
db = Database(old)
t = db.list_targets()[0]
print(f"  user_version={db._conn.execute('PRAGMA user_version').fetchone()[0]}, "
      f"allow_private_redirects={t.allow_private_redirects}")
assert t.allow_private_redirects is False, "у старых целей запрет должен быть по умолчанию"
t.allow_private_redirects = True
db.update_target(t)
assert db.get_target(t.id).allow_private_redirects is True
db.close()
Database(old).close()  # повторное открытие не должно падать

for s in (secret, red): s.shutdown()
print("ВСЁ ОК")
