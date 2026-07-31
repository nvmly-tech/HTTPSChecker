"""Уникальность адреса цели: ограничение, слияние старых дублей, отказ в API."""
import json, os, sqlite3, subprocess, sys, tempfile, urllib.error, urllib.request
from support import ROOT, clean_env, free_port, wait_until

from httpschecker.db import Database
from httpschecker.models import CheckResult, Target
from httpschecker.web import WebApp

print("=== 1. повторный адрес не заводится ===")
db = Database(os.path.join(tempfile.mkdtemp(), "u.db"))
first = db.add_target(Target(url="https://example.com", interval_seconds=300, timeout_seconds=5))
try:
    db.add_target(Target(url="https://example.com", interval_seconds=60, timeout_seconds=5))
    raise AssertionError("дубликат создан")
except sqlite3.IntegrityError as exc:
    print("  база отвергла:", str(exc)[:60])
assert len(db.list_targets()) == 1

print("\n=== 2. поиск по адресу ===")
print("  найдено:", db.get_target_by_url("https://example.com").id, "· у чужого адреса:",
      db.get_target_by_url("https://нет.example"))
assert db.get_target_by_url("https://example.com").id == first
assert db.get_target_by_url("https://нет.example") is None
print("  уникальность — по строке адреса: "
      f"«https://example.com/» это другой адрес → {db.get_target_by_url('https://example.com/')}")
db.close()

print("\n=== 3. старая база с дублями: слияние без потери истории ===")
old = os.path.join(tempfile.mkdtemp(), "old.db")
raw = sqlite3.connect(old)
raw.executescript("""
CREATE TABLE targets (id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT NOT NULL,
  interval_seconds INTEGER NOT NULL, timeout_seconds REAL NOT NULL,
  method TEXT NOT NULL DEFAULT 'GET', expected_status INTEGER,
  verify_tls INTEGER NOT NULL DEFAULT 1, follow_redirects INTEGER NOT NULL DEFAULT 1,
  enabled INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL,
  allow_private_redirects INTEGER NOT NULL DEFAULT 0);
CREATE TABLE checks (id INTEGER PRIMARY KEY AUTOINCREMENT, target_id INTEGER NOT NULL,
  started_at TEXT NOT NULL, ok INTEGER NOT NULL, status_code INTEGER, response_ms INTEGER,
  final_url TEXT, error TEXT, cert_expires_at TEXT, cert_days_left INTEGER, verify_tls INTEGER);
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
""")
# три цели, две из них — один и тот же адрес, у каждой своя история
for i, url in enumerate(("https://dup.example", "https://alone.example", "https://dup.example"), start=1):
    raw.execute("INSERT INTO targets VALUES (?,?,300,10,'GET',NULL,1,1,1,'2026-01-01T00:00:00+00:00',0)",
                (i, url))
    for k in range(i):   # 1, 2 и 3 записи соответственно
        raw.execute("INSERT INTO checks (target_id, started_at, ok, status_code, response_ms) "
                    "VALUES (?,?,1,200,100)", (i, f"2026-07-30T0{k}:00:00+00:00"))
raw.execute("PRAGMA user_version=4"); raw.commit(); raw.close()

migrated = Database(old)
targets = migrated.list_targets()
print("  целей после открытия:", [t.url for t in targets])
assert [t.url for t in targets] == ["https://dup.example", "https://alone.example"]
kept = migrated.get_target_by_url("https://dup.example")
print(f"  осталась цель id={kept.id} (самая ранняя), записей истории у неё: "
      f"{migrated.stats(kept.id)['total']}")
assert kept.id == 1, "оставлять нужно самую первую цель"
assert migrated.stats(kept.id)["total"] == 1 + 3, "история второй копии не перенесена"
assert migrated.stats(migrated.get_target_by_url('https://alone.example').id)["total"] == 2
print("  индекс на месте:", [r[1] for r in migrated._conn.execute("PRAGMA index_list(targets)")])
assert any("idx_targets_url" in r[1] for r in migrated._conn.execute("PRAGMA index_list(targets)"))
print("  версия схемы:", migrated._conn.execute("PRAGMA user_version").fetchone()[0])
migrated.close()
Database(old).close()   # повторное открытие не должно падать
print("  повторное открытие мигрированной базы прошло")

print("\n=== 4. отказ в API вместо внутренней ошибки ===")
PORT = free_port(); tmp = tempfile.mkdtemp()
env = clean_env(HTTPSCHECKER_DB=os.path.join(tmp, "w.db"),
                HTTPSCHECKER_BIND="127.0.0.1", HTTPSCHECKER_PORT=str(PORT))
proc = subprocess.Popen([sys.executable, "server.py"], cwd=ROOT, env=env,
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
BASE = f"http://127.0.0.1:{PORT}"

def call(path, body=None):
    req = urllib.request.Request(BASE + path, headers={"X-HTTPSChecker": "1"})
    if body is not None:
        req.data = json.dumps(body).encode()
        req.add_header("Content-Type", "application/json"); req.method = "POST"
    with urllib.request.urlopen(req, timeout=15) as r:
        return r.status, json.loads(r.read())

try:
    assert wait_until(lambda: call("/healthz") and True), "служба не поднялась"
    payload = {"url": "https://one.example", "interval_seconds": 300, "timeout_seconds": 5}
    _, created = call("/api/targets", payload)
    print("  первая цель:", created)
    try:
        call("/api/targets", payload)
        raise AssertionError("дубликат принят")
    except urllib.error.HTTPError as e:
        msg = json.loads(e.read())["error"]
        print(f"  повтор -> {e.code} {msg}")
        assert e.code == 409 and "уже добавлен" in msg

    _, second = call("/api/targets", dict(payload, url="https://two.example"))
    try:
        call(f"/api/targets/{second['id']}", payload)   # переименовать во первый адрес
        raise AssertionError("переименование в занятый адрес принято")
    except urllib.error.HTTPError as e:
        print(f"  правка в занятый адрес -> {e.code} {json.loads(e.read())['error'][:48]}")
        assert e.code == 409

    # сохранение цели без смены адреса не должно спотыкаться о собственную запись
    _, same = call(f"/api/targets/{second['id']}", dict(payload, url="https://two.example",
                                                        interval_seconds=600))
    _, state = call("/api/state")
    kept = [t for t in state["targets"] if t["id"] == second["id"]][0]
    print(f"  правка самой себя: интервал {kept['interval_text']}")
    assert kept["interval_seconds"] == 600

    log = os.path.join(tmp, "errors.log")
    print("  трассировок в журнале:", open(log).read().count("Traceback") if os.path.exists(log) else 0)
    assert not os.path.exists(log), "отказ не должен считаться внутренней ошибкой"
finally:
    proc.terminate()
    try: proc.wait(timeout=10)
    except Exception: proc.kill()

print("\nВСЁ ОК")
