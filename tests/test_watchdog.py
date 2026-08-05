"""Надзор за собой: зависание превращается в падение, и служба поднимается.

Проверяется и решение сторожа (без ожидания реального времени), и настоящее
зависание в живом процессе: планировщик замирает, HTTP при этом отвечает —
случай, которого не заметил бы никакой внешний HEALTHCHECK.
"""
import json, os, subprocess, sys, tempfile, textwrap, time
import urllib.error, urllib.request

from support import ROOT, clean_env, free_port, wait_until

from httpschecker.config import STALL_SECONDS, WATCHDOG_SECONDS
from httpschecker.watchdog import Watchdog, http_alive, make_probe

print("=== 1. решение сторожа ===")
state = {"reason": None}
fired = []
wd = Watchdog(probe=lambda: state["reason"], on_stall=fired.append, limit=30, interval=1)

assert wd.check(now=0) is None and wd.firing_in is None
print("  всё в порядке -> тревоги нет, отсчёт не идёт")

state["reason"] = "планировщик молчит"
assert wd.check(now=100) is None, "тревога с первого же осмотра"
print(f"  неполадка замечена -> отсчёт пошёл, до тревоги {wd.firing_in:.0f} с")
assert wd.check(now=120) is None, "тревога раньше предела"
print("  через 20 с при пределе 30 — молчит")

# Неполадка прошла сама: отсчёт обязан начаться заново, иначе редкие
# одиночные заминки однажды сложились бы в перезапуск.
state["reason"] = None
assert wd.check(now=125) is None and wd.firing_in is None
state["reason"] = "снова молчит"
assert wd.check(now=126) is None
assert wd.check(now=150) is None, "отсчёт не сбросился после исчезновения неполадки"
print("  неполадка прошла и вернулась -> отсчёт с нуля")

reason = wd.check(now=160)
print(f"  через 34 с -> тревога: {reason}")
assert reason is not None and "держится" in reason
assert wd.check(now=200) is None, "тревога поднята дважды"

print("\n=== 2. проба сторожа не падает вместе со службой ===")
def angry():
    raise RuntimeError("проба сломалась")
broken = Watchdog(probe=angry, on_stall=lambda r: None, limit=10)
first = broken.check(now=0)
second = broken.check(now=100)
print(f"  исключение внутри пробы -> {second}")
assert first is None and second is not None and "проба не отработала" in second

print("\n=== 3. что считается зависанием ===")
cases = [
    ("мониторинг остановлен кнопкой", lambda: None, True, None),
    ("планировщик тикает", lambda: 1.0, True, None),
    ("планировщик молчит", lambda: STALL_SECONDS + 5, True, "планировщик молчит"),
    ("служба не отвечает", lambda: 1.0, False, "не отвечает"),
]
for label, stalled, alive, expect in cases:
    probe = make_probe(stalled, STALL_SECONDS, lambda alive=alive: alive)
    got = probe()
    print(f"  {label:<32} -> {got or 'в порядке'}")
    assert (expect is None and got is None) or (expect and expect in got)

print("\n=== 4. живость службы: любой ответ считается признаком жизни ===")
port = free_port()
print(f"  никто не слушает порт {port} -> жив: {http_alive(port, timeout=1)}")
assert not http_alive(port, timeout=1)

import http.server, threading
class Refusing(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'{"ok": false}'
        self.send_response(503)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Refusing)
threading.Thread(target=srv.serve_forever, daemon=True).start()
try:
    alive = http_alive(srv.server_address[1], timeout=2)
    print(f"  служба отвечает 503 -> жив: {alive} (проверяется живость, а не здоровье)")
    assert alive
finally:
    srv.shutdown()

print("\n=== 5. настоящее зависание в живом процессе ===")
# Планировщик встаёт внутри своего тика, HTTP при этом обслуживается: снаружи
# служба выглядит здоровой, и без проверки пульса это осталось бы незамеченным.
work = tempfile.mkdtemp()
port = free_port()
helper = os.path.join(work, "hang.py")
# Проводка та же, что в server.py: пороги берутся из config, а config — из
# окружения. Тест ужимает их до секунд, но проверяет настоящую связку, а не
# выдуманные числа.
with open(helper, "w", encoding="utf-8") as fh:
    fh.write(textwrap.dedent(f"""
        import sys, threading, time
        sys.path.insert(0, {str(ROOT)!r})
        from httpschecker.config import STALL_SECONDS
        from httpschecker.db import Database
        from httpschecker.watchdog import Watchdog, exit_process, http_alive, make_probe
        from httpschecker.web import build_server

        db = Database({os.path.join(work, "w.db")!r})
        server, app = build_server(db, "127.0.0.1", {port})
        threading.Thread(target=server.serve_forever, daemon=True).start()
        app.scheduler.start()

        stopping = threading.Event()
        watchdog = Watchdog(
            probe=make_probe(app.scheduler.stalled_for, STALL_SECONDS,
                             lambda: http_alive({port})),
            on_stall=lambda reason: exit_process(reason, graceful=stopping.set,
                                                 grace_seconds=1),
        )
        watchdog.start()
        print("ГОТОВ", flush=True)

        time.sleep(1.5)
        # Настоящее зависание: тик планировщика уходит в выборку целей и не
        # возвращается. Никаких особых крючков в рабочем коде для этого нет.
        stuck = threading.Event()
        real = db.list_targets
        db.list_targets = lambda *a, **k: (stuck.wait(), real(*a, **k))[1]
        print("ПЛАНИРОВЩИК ЗАВИС", flush=True)

        time.sleep(120)
        print("СТОРОЖ НЕ СРАБОТАЛ", flush=True)
    """))

proc = subprocess.Popen(
    [sys.executable, helper], cwd=ROOT,
    env=clean_env(HTTPSCHECKER_STALL_SECONDS="2", HTTPSCHECKER_WATCHDOG_SECONDS="4",
                  HTTPSCHECKER_WATCHDOG_INTERVAL="1"),
    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
base = f"http://127.0.0.1:{port}"

def healthz():
    try:
        with urllib.request.urlopen(base + "/healthz", timeout=3) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())

try:
    assert wait_until(lambda: healthz()[0] == 200), "служба не поднялась"
    status, body = healthz()
    print(f"  до зависания:  /healthz -> {status} {body}")
    assert status == 200 and body["ok"]

    started = time.monotonic()
    ok = wait_until(lambda: healthz()[0] == 503, attempts=100, delay=0.2)
    status, body = healthz()
    print(f"  после:         /healthz -> {status} {body}")
    assert ok, "замерший планировщик не отражён в /healthz"
    assert not body["ok"] and "планировщик" in body["error"]
    print("  HTTP при этом отвечает — то есть служба выглядела бы здоровой")

    code = proc.wait(timeout=60)
    took = time.monotonic() - started
    out = proc.stdout.read()
    line = next((l for l in out.splitlines() if "Сторож" in l), "")
    print(f"  процесс вышел через {took:.0f} с с кодом {code}")
    print("  " + line)
    assert code != 0, "выход с нулевым кодом — Docker счёл бы это штатной остановкой"
    assert "Сторож" in out and "СТОРОЖ НЕ СРАБОТАЛ" not in out

    # За проверками живости ходят и сторож, и HEALTHCHECK; в журнале от удачных
    # остаётся только шум. Неудачные — наоборот, самое важное в нём.
    good = len([l for l in out.splitlines() if "/healthz" in l and " 200 " in l])
    bad = len([l for l in out.splitlines() if "/healthz" in l and " 503 " in l])
    print(f"  в журнале: удачных проверок живости {good}, неудачных {bad}")
    assert good == 0, "удачные проверки живости засоряют журнал"
    assert bad >= 1, "неудачную проверку живости журнал обязан сохранить"
finally:
    if proc.poll() is None:
        proc.kill()

print("\n=== 6. надзор отключается нулём ===")
db_file = os.path.join(tempfile.mkdtemp(), "off.db")
off_port = free_port()
env = clean_env(HTTPSCHECKER_DB=db_file, HTTPSCHECKER_BIND="127.0.0.1",
                HTTPSCHECKER_PORT=str(off_port), HTTPSCHECKER_WATCHDOG_SECONDS="0")
off = subprocess.Popen([sys.executable, "server.py"], cwd=ROOT, env=env,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
try:
    assert wait_until(lambda: urllib.request.urlopen(
        f"http://127.0.0.1:{off_port}/healthz", timeout=2).status == 200), "не поднялась"
    off.terminate()
    text = off.stdout.read()
    print("  " + next(l for l in text.splitlines() if "слушает" in l))
    assert "сторож отключён" in text
    default = subprocess.run([sys.executable, "-c",
                              "from httpschecker.config import WATCHDOG_SECONDS as w; print(w)"],
                             cwd=ROOT, capture_output=True, text=True).stdout.strip()
    print(f"  по умолчанию сторож включён: {default} с (порог отчёта {STALL_SECONDS} с)")
    assert int(default) == WATCHDOG_SECONDS > STALL_SECONDS, "тревога должна быть позже отчёта"
finally:
    if off.poll() is None:
        off.kill()

print("\nВСЁ ОК")
