"""Фикс №4: миграция схемы v1→v2 и отметка «TLS не проверялся»."""
import os, sqlite3, sys, tempfile, threading, http.server, csv
from support import ROOT, require_internet  # noqa: F401 — добавляет корень в sys.path

require_internet()  # часть проверок идёт к example.com
from httpschecker.db import Database
from httpschecker.models import CheckResult, Target
from httpschecker.checker import perform_check

# --- 1. база старой версии, созданная до появления колонки
old = os.path.join(tempfile.mkdtemp(), "old.db")
c = sqlite3.connect(old)
c.executescript("""
CREATE TABLE targets (id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT NOT NULL,
  interval_seconds INTEGER NOT NULL, timeout_seconds REAL NOT NULL,
  method TEXT NOT NULL DEFAULT 'GET', expected_status INTEGER,
  verify_tls INTEGER NOT NULL DEFAULT 1, follow_redirects INTEGER NOT NULL DEFAULT 1,
  enabled INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL);
CREATE TABLE checks (id INTEGER PRIMARY KEY AUTOINCREMENT, target_id INTEGER NOT NULL,
  started_at TEXT NOT NULL, ok INTEGER NOT NULL, status_code INTEGER, response_ms INTEGER,
  final_url TEXT, error TEXT, cert_expires_at TEXT, cert_days_left INTEGER);
""")
c.execute("INSERT INTO targets VALUES (1,'https://old.example',60,10,'GET',NULL,1,1,1,'2026-01-01T00:00:00+00:00')")
c.execute("INSERT INTO checks VALUES (1,1,'2026-01-01T00:00:00+00:00',1,200,50,'https://old.example',NULL,NULL,NULL)")
c.execute("PRAGMA user_version=1"); c.commit(); c.close()

db = Database(old)
print("user_version после миграции:", db._conn.execute("PRAGMA user_version").fetchone()[0])
print("колонки checks:", [r["name"] for r in db._conn.execute("PRAGMA table_info(checks)")])
old_row = db.list_checks(1)[0]
assert old_row.verify_tls is None, "старая запись не должна выдавать себя за проверенную"
assert db.list_targets()[0].last_verify_tls is None
print("старая запись: verify_tls =", old_row.verify_tls, "(неизвестно) ✓")

# новые записи в мигрированной базе
db.add_check(CheckResult(target_id=1, started_at="2026-07-30T10:00:00+00:00", ok=True, verify_tls=False))
db.add_check(CheckResult(target_id=1, started_at="2026-07-30T10:01:00+00:00", ok=True, verify_tls=True))
print("после дозаписи:", [r.verify_tls for r in db.list_checks(1)])
assert db.list_targets()[0].last_verify_tls is True
db.close()

# повторное открытие той же базы не должно падать на ALTER
db2 = Database(old); assert len(db2.list_checks(1)) == 3; db2.close()
print("повторное открытие мигрированной базы ✓")

# --- 2. что пишет сам checker
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length","2"); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
base = f"http://127.0.0.1:{srv.server_address[1]}/"

r = perform_check(Target(url=base, id=1, timeout_seconds=5))
print(f"http           -> ok={r.ok} verify_tls={r.verify_tls} (для http неприменимо)")
assert r.verify_tls is None
r = perform_check(Target(url="https://example.com", id=1, timeout_seconds=10, verify_tls=True))
print(f"https, проверка-> ok={r.ok} verify_tls={r.verify_tls} серт={r.cert_days_left} дн.")
assert r.verify_tls is True and r.cert_days_left is not None
r = perform_check(Target(url="https://example.com", id=1, timeout_seconds=10, verify_tls=False))
print(f"https, без пров-> ok={r.ok} verify_tls={r.verify_tls} серт={r.cert_days_left}")
# с фикса №6 сроки собираются и без проверки подлинности
assert r.ok and r.verify_tls is False and r.cert_days_left is not None
r = perform_check(Target(url="file:///etc/hostname", id=1))
assert r.verify_tls is None
srv.shutdown()
print("ВСЁ ОК")
