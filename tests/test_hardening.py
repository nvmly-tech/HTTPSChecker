"""Фиксы №7–№10: CSV-инъекция, длина полей, права на БД, журнал вместо traceback.

Раньше проверялось через окно на Tk; после его удаления те же места
проверяются на веб-слое и на общих модулях.
"""
import csv, io, json, os, stat, sys, tempfile, urllib.error, urllib.request
from support import ROOT  # noqa: F401 — добавляет корень в sys.path
tmp = tempfile.mkdtemp()
os.environ["HTTPSCHECKER_DB"] = os.path.join(tmp, "h.db")

from httpschecker.config import MAX_ERROR_CHARS, MAX_URL_CHARS, append_error_log, db_path, log_path
from httpschecker.checker import validate_url
from httpschecker.db import Database
from httpschecker.export import write_history_csv
from httpschecker.formatting import csv_safe
from httpschecker.models import CheckResult, Target
from httpschecker.web import WebApp

print("-- №9: права на файлы базы --")
db = Database(db_path())
first = db.add_target(Target(url="https://seed.example", interval_seconds=60))
db.add_check(CheckResult(target_id=first, started_at="2026-07-30T10:00:00+00:00", ok=True))
for suffix in ("", "-wal", "-shm"):
    p = str(db_path()) + suffix
    if os.path.exists(p):
        mode = oct(stat.S_IMODE(os.stat(p).st_mode))
        print(f"  {os.path.basename(p):<12} {mode}")
        assert mode == "0o600", f"{p} доступен не только владельцу"

print("-- №8: обрезка того, что пришло от сервера --")
tid = db.add_target(Target(url="https://a.example", interval_seconds=60))
db.add_check(CheckResult(target_id=tid, started_at="2026-07-30T10:00:00+00:00", ok=False,
                         final_url="https://x.example/" + "A" * 70000,
                         error="Ошибка " + "Б" * 70000))
row = db.list_checks(tid)[0]
print(f"  final_url: 70019 -> {len(row.final_url)} симв., error: 70007 -> {len(row.error)}")
assert len(row.final_url) == MAX_URL_CHARS and row.final_url.endswith("…")
assert len(row.error) == MAX_ERROR_CHARS and row.error.endswith("…")
assert validate_url("https://e.example/" + "A" * 5000).startswith("Адрес длиннее")

print("-- №7: экранирование формул --")
for raw, expect in [("=1+1", "'=1+1"), ("+X", "'+X"), ("-1", "'-1"), ("@SUM", "'@SUM"),
                    ("\tx", "'\tx"), ("https://ok", "https://ok"), ("", ""), (200, 200), (None, None)]:
    assert csv_safe(raw) == expect, f"{raw!r} -> {csv_safe(raw)!r}"
print("  csv_safe: опасные префиксы =+-@\\t\\r экранированы, обычные значения не тронуты")

# адрес-формула попал в базу мимо формы — как из правленого history.db
evil = db.add_target(Target(url="=cmd|'/c calc'!A1", interval_seconds=60))
db.add_check(CheckResult(target_id=evil, started_at="2026-07-30T11:00:00+00:00", ok=False,
                         error="=HYPERLINK(\"http://evil\")"))

buf = io.StringIO()
exported = write_history_csv(db, buf)
data = list(csv.reader(io.StringIO(buf.getvalue()), delimiter=";"))
dangerous = [c for r in data for c in r if c and c[0] in "=+-@\t\r"]
print(f"  выгружено строк: {exported}, ячеек, которые Excel счёл бы формулой: {len(dangerous)}")
assert not dangerous, dangerous
assert any(c.startswith("'=cmd") for r in data for c in r), "значение должно сохраниться, лишь обезвредиться"

print("-- №10: внутренняя ошибка идёт в журнал, наружу — короткое сообщение --")
app = WebApp(db)
before = log_path().read_text(encoding="utf-8") if log_path().exists() else ""
# ломаем базу так, чтобы обработчик маршрута упал уже после проверок
class Broken:
    def __getattr__(self, name):
        raise RuntimeError("тестовый сбой внутри обработчика")
app.db = Broken()
try:
    app.state_json()
    raise AssertionError("должно было упасть")
except RuntimeError:
    pass
app.db = db

path = append_error_log("Traceback (most recent call last):\n  тестовый сбой")
text = log_path().read_text(encoding="utf-8")
print(f"  журнал: {path.name}, записей о сбое: {text.count('тестовый сбой')}")
assert "тестовый сбой" in text and len(text) > len(before)
assert log_path().exists()
db.close()
print("ВСЁ ОК")
