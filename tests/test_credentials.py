"""Фикс №3: пароль в адресе не принимается и нигде не выводится открытым.

После удаления окна те же места проверяются на веб-слое: WebApp формирует
ровно то, что уходит на страницу.
"""
import csv, io, os, sys, tempfile
from support import ROOT  # noqa: F401 — добавляет корень в sys.path
tmp = tempfile.mkdtemp()
os.environ["HTTPSCHECKER_DB"] = os.path.join(tmp, "c.db")

from httpschecker.config import db_path
from httpschecker.checker import perform_check
from httpschecker.urls import redact_url, validate_url
from httpschecker.db import Database
from httpschecker.export import write_history_csv
from httpschecker.models import CheckResult, Target
from httpschecker.web import ApiError, WebApp

SECRET = "FAKE-PASSWORD"

print("-- маскировка --")
cases = [
    (f"https://user:{SECRET}@host/path?q=1", "https://user:***@host/path?q=1"),
    (f"https://user:{SECRET}@host:8443/", "https://user:***@host:8443/"),
    (f"https://:{SECRET}@host/", "https://:***@host/"),
    ("https://user@host/", "https://user@host/"),          # логин без пароля — не секрет
    ("https://host/path@tail", "https://host/path@tail"),  # '@' в пути
    ("https://host/", "https://host/"),
    ("", ""), (None, None),
]
for raw, expect in cases:
    got = redact_url(raw)
    assert got == expect, f"{raw!r} -> {got!r}, ожидалось {expect!r}"
print("  пароль скрыт, логин сохранён, посторонние '@' не тронуты")
assert SECRET not in str(redact_url(f"https://user:{SECRET}@host:notaport/"))  # битый порт

print("-- адрес с паролем не принимается --")
err = validate_url(f"https://user:{SECRET}@example.com/")
print("  validate_url:", err)
assert err and "Логин и пароль" in err
r = perform_check(Target(url=f"https://user:{SECRET}@example.com/", id=1, timeout_seconds=5))
print(f"  perform_check: ok={r.ok} err={r.error}")
assert not r.ok and "Логин и пароль" in (r.error or "") and r.status_code is None

db = Database(db_path())
app = WebApp(db)
try:
    app.parse_target({"url": f"https://u:{SECRET}@x/", "interval_seconds": 60, "timeout_seconds": 5})
    raise AssertionError("форма приняла адрес с паролем")
except ApiError as exc:
    print(f"  веб-форма: {exc}")
    assert "Логин и пароль" in str(exc)

print("-- final_url от чужого сервера маскируется при записи --")
tid = db.add_target(Target(url="https://ok.example/", interval_seconds=60))
db.add_check(CheckResult(target_id=tid, started_at="2026-07-30T10:00:00+00:00", ok=True,
                         status_code=200, final_url=f"https://u:{SECRET}@evil.example/"))
stored = db.list_checks(tid)[0].final_url
print("  в базе:", stored)
assert SECRET not in stored and "u:***@" in stored

# цель с паролем, попавшая в базу прежней версией
legacy = db.add_target(Target(url=f"https://user:{SECRET}@legacy.example/", interval_seconds=60))
db.add_check(CheckResult(target_id=legacy, started_at="2026-07-30T11:00:00+00:00", ok=False,
                         error="Логин и пароль в адресе не поддерживаются"))

print("-- в ответах API и в выгрузке пароля нет --")
state = app.state_json()
urls = [t["url"] for t in state["targets"]]
print("  /api/state:", urls)
assert not any(SECRET in u for u in urls)
assert any("user:***@legacy.example" in u for u in urls)

for target_id in (tid, legacy):
    rows = app.history_json(target_id, only_failures=False)["rows"]
    infos = [r["info"] for r in rows]
    print(f"  история цели {target_id}: {infos}")
    assert rows and not any(SECRET in i for i in infos)

app._on_result(db.get_target(legacy), CheckResult(target_id=legacy, started_at="2026-07-30T12:00:00+00:00", ok=False))
assert not any(SECRET in e["url"] for e in app.events()), "лента событий"
print("  лента событий: пароля нет")

buf = io.StringIO()
exported = write_history_csv(db, buf)
text = buf.getvalue()
rows = list(csv.reader(io.StringIO(text), delimiter=";"))
print(f"  CSV ({exported} строк) url/final_url:", [(r[1], r[5]) for r in rows[1:]])
assert exported and SECRET not in text, "пароль утёк в выгрузку"

db.close()
print("ВСЁ ОК")
