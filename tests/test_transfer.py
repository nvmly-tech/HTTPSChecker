"""Перенос настроек и адресов: экспорт, импорт, объединение и замена."""
import copy, json, os, socket, subprocess, sys, tempfile, time, urllib.error, urllib.request
from support import ROOT, clean_env, free_port, wait_until

from httpschecker.db import Database
from httpschecker.models import CheckResult, Target
from httpschecker.config import MAX_TARGETS, MAX_URL_CHARS
from httpschecker.transfer import EXPORT_FORMAT, TransferError, export_bundle, import_bundle
from httpschecker.web import WebApp

FAKE_TOKEN = "000:FAKE-BOT-TOKEN"


def fresh(name):
    db = Database(os.path.join(tempfile.mkdtemp(), name))
    return db, WebApp(db)


def fill(db):
    ids = {}
    ids["a"] = db.add_target(Target(url="https://example.com", interval_seconds=300, timeout_seconds=10))
    ids["b"] = db.add_target(Target(url="https://b.example", interval_seconds=60, timeout_seconds=7,
                                    method="HEAD", expected_status=204, verify_tls=False,
                                    follow_redirects=False, allow_private_redirects=True, enabled=False))
    for i in range(5):
        db.add_check(CheckResult(target_id=ids["a"], started_at=f"2026-07-30T1{i}:00:00+00:00",
                                 ok=True, status_code=200, response_ms=100 + i))
    db.set_setting("retention_days", "45")
    db.set_setting("telegram_chat_id", "42")
    db.set_setting("telegram_threshold", "3")
    db.set_setting("telegram_token", FAKE_TOKEN)
    return ids


src, src_app = fresh("src.db")
src_ids = fill(src)
bundle = export_bundle(src)

print("=== 1. содержимое выгрузки ===")
print("  формат:", bundle["format"], "· целей:", len(bundle["targets"]),
      "· настроек:", sorted(bundle["settings"]))
assert bundle["format"] == EXPORT_FORMAT and len(bundle["targets"]) == 2
assert "checks" not in bundle and "history" not in bundle, "история в файл попадать не должна"

print("\n=== 2. токен не утекает ===")
raw = json.dumps(bundle, ensure_ascii=False)
print("  строка выгрузки содержит токен:", FAKE_TOKEN in raw)
assert FAKE_TOKEN not in raw and "telegram_token" not in bundle["settings"]

print("\n=== 3. круговой перенос: все девять полей ===")
dst, dst_app = fresh("dst.db")
summary = import_bundle(dst, bundle, dst_app.parse_target)
print(" ", summary)
assert summary["added"] == 2 and summary["updated"] == 0 and summary["settings"] == 3
assert summary["private_redirects"] == 1 and summary["unverified_tls"] == 1, summary
before = {t.url: t for t in src.list_targets()}
after = {t.url: t for t in dst.list_targets()}
fields = ("interval_seconds", "timeout_seconds", "method", "expected_status",
          "verify_tls", "follow_redirects", "allow_private_redirects", "enabled")
for url, want in before.items():
    got = after[url]
    for f in fields:
        assert getattr(got, f) == getattr(want, f), f"{url}.{f}: {getattr(got, f)} != {getattr(want, f)}"
print("  адреса и все поля совпали")
for key in ("retention_days", "telegram_chat_id", "telegram_threshold"):
    assert dst.get_setting(key) == src.get_setting(key)
assert dst.get_setting("telegram_token", "") == "", "токен не должен переноситься"
print("  настройки перенеслись, токен — нет")

print("\n=== 4. повторный импорт ничего не ломает ===")
again = import_bundle(dst, bundle, dst_app.parse_target)
print(" ", again)
assert again["added"] == 0 and again["removed"] == 0 and len(dst.list_targets()) == 2

print("\n=== 5. объединение: обновляет цель, не трогая историю ===")
changed = copy.deepcopy(bundle)
changed["targets"][0]["interval_seconds"] = 900
changed["targets"][0]["method"] = "HEAD"
extra = dict(changed["targets"][0], url="https://new.example", interval_seconds=120)
changed["targets"].append(extra)
checks_before = src.stats(src_ids["a"])["total"]
summary = import_bundle(src, changed, src_app.parse_target)
print(" ", summary)
assert summary["added"] == 1 and summary["updated"] == 2
same = src.get_target(src_ids["a"])
print(f"  id цели: {same.id} (был {src_ids['a']}), интервал {same.interval_seconds}, "
      f"записей истории {src.stats(src_ids['a'])['total']} (было {checks_before})")
assert same.interval_seconds == 900 and same.method == "HEAD"
assert src.stats(src_ids["a"])["total"] == checks_before, "история пострадала при объединении"

print("\n=== 6. замена удаляет лишние цели вместе с историей ===")
only_new = {"format": EXPORT_FORMAT, "targets": [dict(bundle["targets"][0])], "settings": {}}
forgotten = []
summary = import_bundle(src, only_new, src_app.parse_target, replace=True,
                        on_remove=forgotten.append)
print(" ", summary, "· снято с расписания:", len(forgotten))
left = [t.url for t in src.list_targets()]
print("  осталось:", left)
assert summary["removed"] == 2 and left == ["https://example.com"] and len(forgotten) == 2
assert not src.list_checks(src_ids["b"]), "история удалённой цели осталась"

print("\n=== 7. испорченный файл не меняет базу ===")
probe, probe_app = fresh("probe.db")
import_bundle(probe, bundle, probe_app.parse_target)
snapshot = [(t.url, t.interval_seconds) for t in probe.list_targets()]
broken = copy.deepcopy(bundle)
broken["targets"].append({"url": "https://ok.example", "interval_seconds": 300, "timeout_seconds": 5})
broken["targets"].append({"url": "ftp://bad.example", "interval_seconds": 300, "timeout_seconds": 5})
try:
    import_bundle(probe, broken, probe_app.parse_target)
    raise AssertionError("испорченный файл принят")
except TransferError as exc:
    print("  ошибка:", exc)
    assert "№4" in str(exc), "сообщение должно называть позицию"
assert [(t.url, t.interval_seconds) for t in probe.list_targets()] == snapshot
print("  база не изменилась, хотя третья запись была верной")

print("\n=== 8. отбраковка негодных файлов ===")
cases = [
    ({"format": 99, "targets": []}, "версия"),
    ({"format": EXPORT_FORMAT, "targets": {}}, "списком"),
    ({"format": EXPORT_FORMAT, "targets": [], "settings": []}, "объектом"),
    ("не объект", "объект JSON"),
    ({"format": EXPORT_FORMAT, "targets": [{"url": "https://u:p@x.example",
                                            "interval_seconds": 60, "timeout_seconds": 5}]}, "Логин"),
    ({"format": EXPORT_FORMAT, "targets": [{"url": "https://x.example",
                                            "interval_seconds": 1, "timeout_seconds": 5}]}, "интервал"),
    ({"format": EXPORT_FORMAT, "targets": [
        {"url": "https://x.example", "interval_seconds": 60, "timeout_seconds": 5},
        {"url": "https://x.example", "interval_seconds": 60, "timeout_seconds": 5}]}, "повторяется"),
    ({"format": EXPORT_FORMAT, "targets": [], "settings": {"retention_days": "99999"}}, "допустимо"),
    ({"format": EXPORT_FORMAT, "targets": [], "settings": {"telegram_threshold": "0"}}, "допустимо"),
]
for payload, marker in cases:
    try:
        import_bundle(probe, payload, probe_app.parse_target)
        raise AssertionError(f"принято зря: {payload}")
    except TransferError as exc:
        print(f"  {marker:<12} -> {str(exc)[:64]}")
        assert marker.lower() in str(exc).lower()

print("\n=== 9. незнакомые настройки пропускаются, а не ломают импорт ===")
future = {"format": EXPORT_FORMAT, "targets": [],
          "settings": {"retention_days": "10", "какая_то_будущая": "значение"}}
print(" ", import_bundle(probe, future, probe_app.parse_target))
assert probe.get_setting("retention_days") == "10"
assert probe.get_setting("какая_то_будущая", "") == ""

print("\n=== 10. старая цель с паролем выгружается замаскированной ===")
legacy, legacy_app = fresh("legacy.db")
legacy.add_target(Target(url="https://user:FAKE-PASSWORD@old.example/", interval_seconds=300, timeout_seconds=5))
out = export_bundle(legacy)
print("  в файле:", out["targets"][0]["url"])
assert "FAKE-PASSWORD" not in json.dumps(out) and "user:***@" in out["targets"][0]["url"]
try:
    import_bundle(probe, out, probe_app.parse_target)
    raise AssertionError("замаскированный адрес принят")
except TransferError as exc:
    print("  при импорте:", str(exc)[:70])

for app in (src_app, dst_app, probe_app, legacy_app):
    app.close()

print("\n=== 11. предел на число целей ===")
capped, cap_app = fresh("cap.db")
def make_bundle(start, count):
    return {"format": EXPORT_FORMAT, "settings": {}, "targets": [
        {"url": f"https://h{i}.example", "interval_seconds": 300, "timeout_seconds": 5}
        for i in range(start, start + count)]}

full = make_bundle(0, MAX_TARGETS)
assert import_bundle(capped, full, cap_app.parse_target)["added"] == MAX_TARGETS
print(f"  ровно {MAX_TARGETS} принято, в базе {capped.count_targets()}")
try:
    import_bundle(capped, make_bundle(0, MAX_TARGETS + 1), cap_app.parse_target)
    raise AssertionError("предел на файл не сработал")
except TransferError as exc:
    print(" ", str(exc)[:92])
    assert str(MAX_TARGETS) in str(exc)

# Главное: предел на файл сам по себе ничего не держит — до этой правки
# вторая порция просто добавлялась к первой.
try:
    import_bundle(capped, make_bundle(MAX_TARGETS, 10), cap_app.parse_target)
    raise AssertionError("вторым импортом целей стало больше предела")
except TransferError as exc:
    print(" ", str(exc)[:92])
assert capped.count_targets() == MAX_TARGETS, "отказ всё же что-то записал"

# Повторный импорт того же файла ничего не добавляет и потому проходит,
# хотя целей уже ровно предел.
assert import_bundle(capped, full, cap_app.parse_target)["added"] == 0
print(f"  повторный импорт того же файла проходит: целей по-прежнему {capped.count_targets()}")

# Замена ставит ровно содержимое файла, поэтому меньший файл проходит.
summary = import_bundle(capped, make_bundle(0, 5), cap_app.parse_target, replace=True)
print(f"  замена на файл из 5 адресов: удалено {summary['removed']}, "
      f"осталось {capped.count_targets()}")
assert capped.count_targets() == 5

# Установка, переросшая предел до его появления (база от старой версии),
# не должна оказаться запертой: импорт, который целей не добавляет, обязан
# проходить, иначе такой список нельзя даже привести в порядок.
for i in range(MAX_TARGETS + 20):
    if capped.get_target_by_url(f"https://old{i}.example") is None:
        capped.add_target(Target(url=f"https://old{i}.example", interval_seconds=300,
                                 timeout_seconds=5))
over = capped.count_targets()
existing_urls = [t.url for t in capped.list_targets()][:50]
same = {"format": EXPORT_FORMAT, "settings": {}, "targets": [
    {"url": url, "interval_seconds": 600, "timeout_seconds": 5} for url in existing_urls]}
summary = import_bundle(capped, same, cap_app.parse_target)
print(f"  при {over} целях (сверх предела) импорт без добавления проходит: "
      f"обновлено {summary['updated']}, целей осталось {capped.count_targets()}")
assert summary["added"] == 0 and capped.count_targets() == over
try:
    import_bundle(capped, make_bundle(9000, 1), cap_app.parse_target)
    raise AssertionError("сверх предела всё же добавилось")
except TransferError as exc:
    print(" ", str(exc)[:92])

print("\n=== 12. сбой посреди записи откатывает импорт целиком ===")
tx, tx_app = fresh("tx.db")
tx.add_target(Target(url="https://was-here.example", interval_seconds=300, timeout_seconds=5))
before_urls = [t.url for t in tx.list_targets()]
real_add, calls = tx.add_target, {"n": 0}
def flaky(target):
    calls["n"] += 1
    if calls["n"] == 3:
        raise RuntimeError("сбой на третьей записи")
    return real_add(target)
five = {"format": EXPORT_FORMAT, "settings": {}, "targets": [
    {"url": f"https://n{i}.example", "interval_seconds": 300, "timeout_seconds": 5} for i in range(5)]}
for mode in (False, True):
    tx.add_target, calls["n"] = flaky, 0
    try:
        import_bundle(tx, five, tx_app.parse_target, replace=mode)
        raise AssertionError("сбой не всплыл")
    except RuntimeError:
        pass
    tx.add_target = real_add
    now = [t.url for t in tx.list_targets()]
    print(f"  replace={str(mode):<5} -> в базе {now}")
    assert now == before_urls, "часть импорта осталась применённой"
for app in (cap_app, tx_app):
    app.close()

print("\n=== 13. по HTTP на живой службе ===")
PORT = free_port()
tmp = tempfile.mkdtemp()
env = clean_env(HTTPSCHECKER_DB=os.path.join(tmp, "web.db"),
                HTTPSCHECKER_BIND="127.0.0.1", HTTPSCHECKER_PORT=str(PORT))
proc = subprocess.Popen([sys.executable, "server.py"], cwd=ROOT, env=env,
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
BASE = f"http://127.0.0.1:{PORT}"

def call(path, body=None, guard=True, raw=False):
    req = urllib.request.Request(BASE + path)
    if body is not None:
        req.data = body if isinstance(body, bytes) else json.dumps(body).encode()
        req.add_header("Content-Type", "application/json")
        req.method = "POST"
    if guard:
        req.add_header("X-HTTPSChecker", "1")
    with urllib.request.urlopen(req, timeout=15) as r:
        data = r.read()
        return (r, data) if raw else (r, json.loads(data))

try:
    assert wait_until(lambda: call("/healthz") and True), "служба не поднялась"

    r, _ = call("/api/import", dict(bundle, replace=False))
    print("  импорт:", _)
    assert _["added"] == 2

    r, data = call("/export.json", raw=True)
    print("  /export.json:", r.status, r.headers["Content-Type"],
          "·", r.headers["Content-Disposition"])
    assert r.status == 200 and "attachment" in r.headers["Content-Disposition"]
    assert json.loads(data)["format"] == EXPORT_FORMAT and len(json.loads(data)["targets"]) == 2

    try:
        call("/api/import", {"format": EXPORT_FORMAT, "targets": []}, guard=False)
        raise AssertionError("прошло без защитного заголовка")
    except urllib.error.HTTPError as e:
        print("  без X-HTTPSChecker:", e.code)
        assert e.code == 403

    try:
        call("/api/import", b"x" * (2 * 1024 * 1024))
        raise AssertionError("огромное тело принято")
    except urllib.error.HTTPError as e:
        print("  тело 2 МБ:", e.code)
        assert e.code == 413

    # Тело должно быть заведомо больше общего предела в 64 КБ, иначе проверка
    # не докажет, что для импорта поднят собственный. Предельное число целей
    # с обычными адресами весит всего 7 КБ, поэтому берём худший случай —
    # адреса предельной длины: так выглядит настоящий тяжёлый файл переноса.
    padding = "x" * (MAX_URL_CHARS - 40)
    big = {"format": EXPORT_FORMAT, "settings": {}, "targets": [
        {"url": f"https://host{i}.example/{padding}", "interval_seconds": 300,
         "timeout_seconds": 5}
        for i in range(MAX_TARGETS)]}
    size = len(json.dumps(big))
    assert size > 64 * 1024, f"тело всего {size} байт — общий предел бы не сработал"
    # Замена, а не объединение: в базе уже есть цели из импорта выше, и вместе
    # с этими ста вышло бы больше общего предела.
    r, summary = call("/api/import", dict(big, replace=True))
    print(f"  {MAX_TARGETS} адресов предельной длины ({size // 1024} КБ, "
          f"общий предел тела 64 КБ):", summary["added"], "добавлено")
    assert summary["added"] == MAX_TARGETS, "большой список не прошёл — предел тела слишком мал"
finally:
    proc.terminate()
    try: proc.wait(timeout=10)
    except Exception: proc.kill()

print("\nВСЁ ОК")
