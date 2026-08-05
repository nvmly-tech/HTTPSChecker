"""Веб-версия: API, страница, защита от подделки запросов, выгрузка."""
import http.server, json, os, socket, subprocess, sys, tempfile, threading, time
import urllib.request, urllib.error

from support import ROOT
tmp = tempfile.mkdtemp()

# цель, которую будем проверять
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        code = 500 if self.path == "/fail" else 200
        self.send_response(code); self.send_header("Content-Length","2"); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass
site = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
threading.Thread(target=site.serve_forever, daemon=True).start()
SITE = f"http://127.0.0.1:{site.server_address[1]}"

with socket.socket() as s:
    s.bind(("127.0.0.1", 0)); PORT = s.getsockname()[1]

env = dict(os.environ, HTTPSCHECKER_DB=os.path.join(tmp, "web.db"),
           HTTPSCHECKER_BIND="127.0.0.1", HTTPSCHECKER_PORT=str(PORT))
proc = subprocess.Popen([sys.executable, "server.py"], cwd=ROOT, env=env,
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
BASE = f"http://127.0.0.1:{PORT}"

def call(path, body=None, guard=True, raw=False):
    req = urllib.request.Request(BASE + path)
    if body is not None:
        req.data = json.dumps(body).encode(); req.add_header("Content-Type", "application/json")
        req.method = "POST"
    if guard:
        req.add_header("X-HTTPSChecker", "1")
    with urllib.request.urlopen(req, timeout=10) as r:
        data = r.read()
        return (r.status, data) if raw else (r.status, json.loads(data))

# ждём старта
for _ in range(80):
    try:
        call("/healthz"); break
    except Exception:
        time.sleep(0.1)
else:
    print(proc.stdout.read()); raise SystemExit("служба не поднялась")

try:
    print("-- служба поднялась --")
    st, health = call("/healthz")
    print(f"  /healthz -> {st} {health}")
    assert health["ok"] and health["monitoring"], "мониторинг должен стартовать сам"

    st, page = call("/", raw=True)
    print(f"  / -> {st}, HTML {len(page)} байт, внешних ссылок: "
          f"{page.count(b'src=\"http') + page.count(b'href=\"http')}")
    assert st == 200 and b"<title>HTTPSChecker</title>" in page
    assert page.count(b'src="http') + page.count(b'href="http') == 0, "страница обязана быть автономной"

    print("-- добавление и проверка адреса --")
    st, r = call("/api/targets", {"url": SITE + "/", "interval_seconds": 5, "timeout_seconds": 5,
                                  "method": "GET", "allow_private_redirects": True})
    tid = r["id"]
    st, r2 = call("/api/targets", {"url": SITE + "/fail", "interval_seconds": 5, "timeout_seconds": 5,
                                   "method": "GET", "allow_private_redirects": True})
    print(f"  созданы цели: {tid}, {r2['id']}")

    deadline = time.time() + 20
    while time.time() < deadline:
        st, state = call("/api/state")
        # Ждём и ленту событий тоже: планировщик пишет результат в базу
        # раньше, чем тот доходит до ленты, и по одному признаку можно
        # застать промежуточное состояние.
        if all(t["last_status_code"] for t in state["targets"]) and state["events"]:
            break
        time.sleep(0.5)
    for t in state["targets"]:
        print(f"  {t['url']:<28} {t['state']:<12} код={t['last_status_code']} "
              f"ответ={t['last_response_ms']} мс, следующая через {t['next_run_in']} с")
    assert [t["state"] for t in state["targets"]] == ["доступен", "ошибка"]
    assert state["monitoring"] and state["events"], "лента событий должна наполняться"

    st, hist = call(f"/api/targets/{tid}/history")
    print(f"  история: {hist['stats']}, строк {len(hist['rows'])}, итог первой {hist['rows'][0]['verdict']}")
    assert hist["rows"] and hist["stats"]["total"] >= 1

    print("-- проверка на месте, выключение, изменение --")
    call(f"/api/targets/{tid}/check", {})
    st, r = call(f"/api/targets/{tid}/toggle", {})
    assert r["enabled"] is False
    st, state = call("/api/state")
    assert [t for t in state["targets"] if t["id"] == tid][0]["state"] == "выключен"
    call(f"/api/targets/{tid}/toggle", {})
    call(f"/api/targets/{tid}", {"url": SITE + "/", "interval_seconds": 900, "timeout_seconds": 7,
                                 "method": "HEAD", "allow_private_redirects": True})
    st, state = call("/api/state")
    t = [x for x in state["targets"] if x["id"] == tid][0]
    print(f"  после правки: интервал {t['interval_text']}, таймаут {t['timeout_seconds']}, метод {t['method']}")
    assert t["interval_text"] == "15 мин" and t["method"] == "HEAD"

    print("-- проверка данных формы --")
    for payload, expect in [
        ({"url": "ftp://x/", "interval_seconds": 60, "timeout_seconds": 5}, "Схема"),
        ({"url": "https://u:p@x/", "interval_seconds": 60, "timeout_seconds": 5}, "Логин"),
        ({"url": "https://x/", "interval_seconds": 1, "timeout_seconds": 5}, "интервал"),
        ({"url": "https://x/", "interval_seconds": 60, "timeout_seconds": 999}, "Таймаут"),
        ({"url": "https://x/", "interval_seconds": 60, "timeout_seconds": 5, "expected_status": 42}, "код"),
        ({"url": "", "interval_seconds": 60, "timeout_seconds": 5}, "адрес"),
    ]:
        try:
            call("/api/targets", payload); raise AssertionError(f"принято зря: {payload}")
        except urllib.error.HTTPError as e:
            msg = json.loads(e.read())["error"]
            print(f"  {str(payload.get('url'))[:24]:<26} -> {e.code} {msg[:46]}")
            assert e.code == 400 and expect.lower() in msg.lower()

    print("-- общий предел на число целей --")
    from httpschecker.config import MAX_TARGETS
    st, state = call("/api/state")
    have = len(state["targets"])
    print(f"  сейчас {have} из {state['targets_max']}, добираем до предела")
    for i in range(MAX_TARGETS - have):
        call("/api/targets", {"url": f"https://cap{i}.example", "interval_seconds": 300,
                              "timeout_seconds": 5, "enabled": False})
    st, state = call("/api/state")
    assert len(state["targets"]) == MAX_TARGETS, f"завелось {len(state['targets'])}"
    try:
        call("/api/targets", {"url": "https://one-more.example", "interval_seconds": 300,
                              "timeout_seconds": 5})
        raise AssertionError("цель сверх предела заведена")
    except urllib.error.HTTPError as e:
        msg = json.loads(e.read())["error"]
        print(f"  ещё один адрес -> {e.code} {msg[:60]}")
        assert e.code == 409 and str(MAX_TARGETS) in msg
    # Предел не должен мешать править уже заведённые цели.
    st, r = call(f"/api/targets/{tid}", {"url": SITE + "/", "interval_seconds": 900,
                                         "timeout_seconds": 7, "method": "HEAD",
                                         "allow_private_redirects": True})
    print(f"  правка существующей при полном списке -> {st}")
    call(f"/api/targets/{state['targets'][-1]['id']}/delete", {})
    st, r = call("/api/targets", {"url": "https://one-more.example", "interval_seconds": 300,
                                  "timeout_seconds": 5, "enabled": False})
    print(f"  после удаления одной место освободилось -> {st}")
    call(f"/api/targets/{r['id']}/delete", {})
    for i in range(MAX_TARGETS - have):
        t = [x for x in call("/api/state")[1]["targets"] if x["url"] == f"https://cap{i}.example"]
        if t:
            call(f"/api/targets/{t[0]['id']}/delete", {})
    print(f"  прибрано, целей снова {len(call('/api/state')[1]['targets'])}")

    print("-- запрос без служебного заголовка отклоняется --")
    try:
        call("/api/targets", {"url": "https://x/", "interval_seconds": 60, "timeout_seconds": 5}, guard=False)
        raise AssertionError("прошёл запрос без заголовка")
    except urllib.error.HTTPError as e:
        print(f"  POST без X-HTTPSChecker -> {e.code} {json.loads(e.read())['error']}")
        assert e.code == 403

    print("-- настройки хранения: границы --")
    st, r = call("/api/settings", {"retention_days": 30})
    print(f"  30 дней -> {st} {r}")
    for bad in (-1, 10**9):
        try:
            call("/api/settings", {"retention_days": bad}); raise AssertionError(f"принято зря: {bad}")
        except urllib.error.HTTPError as e:
            msg = json.loads(e.read())["error"]
            print(f"  {bad} -> {e.code} {msg}")
            assert e.code == 400, "огромное значение должно отсекаться, а не ронять обработчик"

    print("-- внутренняя ошибка: без traceback наружу, с записью в журнал --")
    try:
        call("/api/history/clear", {"target_id": "не число"})
        raise AssertionError("ожидалась ошибка")
    except urllib.error.HTTPError as e:
        msg = json.loads(e.read())["error"]
        print(f"  {e.code} {msg}")
        assert e.code == 500 and "журнале" in msg
        assert "Traceback" not in msg and ".py" not in msg, "внутренности наружу не показываем"

    print("-- глубоко вложенный JSON: отказ, а не трассировка в журнале --")
    from httpschecker.config import log_path
    before = log_path().read_text(encoding="utf-8") if log_path().exists() else ""
    bomb = ('{"format":1,"targets":' + "[" * 100000 + "]" * 100000 + "}").encode()
    for attempt in range(3):
        req = urllib.request.Request(BASE + "/api/import", data=bomb, method="POST",
                                     headers={"X-HTTPSChecker": "1", "Content-Type": "application/json"})
        try:
            urllib.request.urlopen(req, timeout=15)
            raise AssertionError("бомба принята")
        except urllib.error.HTTPError as e:
            msg = json.loads(e.read())["error"]
            if attempt == 0:
                print(f"  {e.code} {msg}")
            assert e.code == 400, f"ожидался отказ клиенту, пришло {e.code}"
    after = log_path().read_text(encoding="utf-8") if log_path().exists() else ""
    print(f"  журнал вырос на {len(after) - len(before)} байт после трёх попыток")
    assert len(after) == len(before), "негодный ввод не должен писать трассировки"
    assert json.loads(urllib.request.urlopen(BASE + "/healthz", timeout=5).read())["ok"]

    print("-- выгрузка CSV --")
    st, csv_bytes = call(f"/export.csv?target={tid}", raw=True)
    head = csv_bytes.decode("utf-8-sig").splitlines()[0]
    print(f"  {st}, {len(csv_bytes)} байт, заголовок: {head[:60]}…")
    assert st == 200 and head.startswith("время (UTC);url")

    print("-- удаление и неизвестные маршруты --")
    call(f"/api/targets/{r2['id']}/delete", {})
    st, state = call("/api/state")
    assert len(state["targets"]) == 1
    for path in ("/api/targets/999999/history", "/nope"):
        try:
            call(path); raise AssertionError(path)
        except urllib.error.HTTPError as e:
            print(f"  {path} -> {e.code}")
            assert e.code == 404

    print("-- корректная остановка по SIGTERM --")
    proc.terminate()
    proc.wait(timeout=15)
    out = proc.stdout.read()
    print("  " + " | ".join(l for l in out.splitlines() if "сигнал" in l or "Остановлено" in l))
    assert proc.returncode == 0 and "Остановлено" in out
finally:
    if proc.poll() is None:
        proc.kill()
    site.shutdown()
print("ВСЁ ОК")
