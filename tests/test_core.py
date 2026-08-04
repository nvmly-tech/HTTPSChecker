"""Проверка ядра без GUI: БД + checker + scheduler на локальном HTTP-сервере."""
import http.server, threading, time, sys, tempfile, os
from support import ROOT, require_internet  # noqa: F401 — добавляет корень в sys.path

require_internet()  # часть проверок идёт к example.com

from httpschecker.db import Database
from httpschecker.models import Target
from httpschecker.checker import perform_check
from httpschecker.urls import normalize_url, validate_url
from httpschecker.scheduler import Scheduler

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        code = 500 if self.path == "/fail" else 200
        self.send_response(code)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")
    do_HEAD = lambda self: self.send_response(200) or self.end_headers()
    def log_message(self, *a): pass

srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()

db = Database(os.path.join(tempfile.mkdtemp(), "t.db"))
t_ok = Target(url=f"http://127.0.0.1:{port}/", interval_seconds=2, timeout_seconds=5)
t_bad = Target(url=f"http://127.0.0.1:{port}/fail", interval_seconds=2, timeout_seconds=5)
t_dead = Target(url="http://127.0.0.1:1/", interval_seconds=2, timeout_seconds=2)
for t in (t_ok, t_bad, t_dead):
    db.add_target(t)

print("normalize:", normalize_url("example.com"), validate_url("ftp://x"))
for t in (t_ok, t_bad, t_dead):
    r = perform_check(t)
    print(f"  {t.url} -> ok={r.ok} code={r.status_code} ms={r.response_ms} err={r.error}")

got = []
sch = Scheduler(db, on_result=lambda t, r: got.append((t.url, r.ok)))
sch.start()
time.sleep(5.5)
sch.shutdown()
print("результатов от планировщика:", len(got))

targets = db.list_targets()
for t in targets:
    st = db.stats(t.id)
    print(f"  {t.url}: last_ok={t.last_ok} code={t.last_status_code} total={st['total']} uptime={st['uptime']}")
print("история первой цели:", len(db.list_checks(targets[0].id)))
print("только ошибки:", len(db.list_checks(targets[1].id, only_failures=True)))
db.set_setting("retention_days", "30")
print("purge:", db.purge_old_checks(30), "setting:", db.get_setting("retention_days"))
t_ok.interval_seconds = 60
db.update_target(t_ok)
print("после update:", db.get_target(t_ok.id).interval_seconds)
db.delete_target(t_dead.id)
print("целей осталось:", len(db.list_targets()))
db.close(); srv.shutdown()
print("OK")
