"""№6: политика без 'unsafe-inline' — проверка настоящим браузером.

Хеши можно посчитать и сверить на глаз, но единственное честное доказательство —
что Chromium страницу принял и скрипт отработал.
"""
import os, re, shutil, socket, subprocess, sys, tempfile, time, urllib.request
from support import ROOT, require_browser

BROWSER = require_browser()
from httpschecker.config import MAX_TARGETS
from httpschecker.web_page import DATA_CSP, FAVICON, LOGIN_CSP, LOGIN_PAGE, PAGE, PAGE_CSP

print("=== политика ===")
for part in PAGE_CSP.split("; "):
    print("  ", part)
for name, page, csp in (("главной", PAGE, PAGE_CSP), ("входа", LOGIN_PAGE, LOGIN_CSP)):
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp, name
    assert 'style="' not in page, f"на странице {name} остался inline-атрибут style="
    assert not re.search(r"<[^>]+ on[a-z]+=", page), f"на странице {name} остался inline-обработчик"
assert LOGIN_CSP != PAGE_CSP, "у страницы входа обязаны быть свои хеши, а не чужие"
print("  у страницы входа своя политика, хеши считаются из неё самой")
print("  данные:", DATA_CSP)

with socket.socket() as s:
    s.bind(("127.0.0.1", 0)); PORT = s.getsockname()[1]
tmp = tempfile.mkdtemp()
env = dict(os.environ, HTTPSCHECKER_DB=os.path.join(tmp, "c.db"),
           HTTPSCHECKER_BIND="127.0.0.1", HTTPSCHECKER_PORT=str(PORT))
env.pop("TELEGRAM_BOT_TOKEN", None)
proc = subprocess.Popen([sys.executable, "server.py"], cwd=ROOT, env=env,
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
BASE = f"http://127.0.0.1:{PORT}"
for _ in range(80):
    try:
        urllib.request.urlopen(BASE + "/healthz", timeout=2); break
    except Exception: time.sleep(0.1)

try:
    print("\n=== заголовок в ответе ===")
    with urllib.request.urlopen(BASE + "/", timeout=5) as r:
        sent = r.headers["Content-Security-Policy"]
    print("  ", sent[:96], "…")
    assert sent == PAGE_CSP
    with urllib.request.urlopen(urllib.request.Request(
            BASE + "/api/state", headers={"X-HTTPSChecker": "1"}), timeout=5) as r:
        assert r.headers["Content-Security-Policy"] == DATA_CSP
    print("   у JSON — политика без единого источника")

    browser = BROWSER
    print(f"\n=== загрузка в {os.path.basename(browser)} ===")
    profile = tempfile.mkdtemp()
    res = subprocess.run(
        [browser, "--headless", "--no-sandbox", "--disable-gpu",
         f"--user-data-dir={profile}", "--enable-logging=stderr", "--v=0",
         "--virtual-time-budget=6000", "--dump-dom", BASE + "/"],
        capture_output=True, text=True, timeout=90)
    dom, log = res.stdout, res.stderr

    refused = [l for l in log.splitlines() if "Refused to" in l or "Content Security Policy" in l]
    print(f"  нарушений политики в консоли: {len(refused)}")
    for l in refused[:6]:
        print("   ", l.strip()[:150])
    assert not refused, "браузер что-то отверг"

    # если бы скрипт не выполнился, кнопка осталась бы с исходным «…»
    monitor = re.search(r'<button id="monitor"[^>]*>([^<]*)</button>', dom)
    state = re.search(r'<span id="monitor-state"[^>]*>([^<]*)</span>', dom)
    db_line = re.search(r'<span id="db"[^>]*>([^<]*)</span>', dom)
    print(f"  кнопка мониторинга: {monitor.group(1)!r}")
    print(f"  состояние:          {state.group(1)!r}")
    print(f"  путь к базе:        {db_line.group(1)!r}")
    assert monitor.group(1) not in ("…", ""), "скрипт не выполнился — политика его заблокировала"
    assert "мониторинг" in monitor.group(1).lower()
    assert db_line.group(1).endswith("c.db"), "fetch к API не прошёл"

    print("\n=== иконка вкладки ===")
    import re as _re
    link = _re.search(r'<link rel="icon"[^>]*>', PAGE)
    print("  объявление:", link.group() if link else "НЕТ")
    assert link, "страница не объявляет иконку — вкладка останется пустой"
    assert "img-src 'self'" in PAGE_CSP, "при default-src 'none' картинку без img-src не загрузить"
    for path in ("/favicon.svg", "/favicon.ico"):
        with urllib.request.urlopen(BASE + path, timeout=5) as r:
            body = r.read()
        print(f"  {path:<14} {r.status} · {r.headers['Content-Type']} · {len(body)} байт")
        assert r.status == 200 and body.startswith(b"<svg") and body == FAVICON.encode()

    print("\n=== контрольный опыт: внедрённый скрипт ===")
    evil = PAGE.replace("</body>", '<script>document.title="ВЗЛОМАНО"</script></body>')

    def load(html, csp):
        """Отдаёт страницу с заданной политикой и возвращает (заголовок, DOM)."""
        import http.server, threading
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = html.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                if csp:
                    self.send_header("Content-Security-Policy", csp)
                self.end_headers(); self.wfile.write(body)
            def log_message(self, *a): pass
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            out = subprocess.run(
                [browser, "--headless", "--no-sandbox", "--disable-gpu",
                 f"--user-data-dir={tempfile.mkdtemp()}", "--virtual-time-budget=5000",
                 "--dump-dom", f"http://127.0.0.1:{srv.server_address[1]}/"],
                capture_output=True, text=True, timeout=90)
            title = re.search(r"<title>([^<]*)</title>", out.stdout).group(1)
            return title, out.stdout
        finally:
            srv.shutdown()

    control = load(evil, None)[0]
    treated = load(evil, PAGE_CSP)[0]
    print(f"  без политики: {control!r}")
    print(f"  с политикой:  {treated!r}")
    assert control == "ВЗЛОМАНО", "контроль не сработал — проверка ничего не доказывает"
    assert treated == "HTTPSChecker", "политика не заблокировала внедрённый скрипт"
    print("  разница только в заголовке — блокирует именно политика")

    print("\n=== страница входа в браузере ===")
    # Скрипт формы прячет надпись «нужен JavaScript» — по ней и видно, выполнил
    # ли его браузер. Контроль тут же: с чужой политикой хеш не сойдётся,
    # скрипт будет отвергнут и надпись останется на месте.
    ran = re.compile(r'<p id="nojs"[^>]*\bhidden\b')
    own_title, own_dom = load(LOGIN_PAGE, LOGIN_CSP)
    wrong_title, wrong_dom = load(LOGIN_PAGE, PAGE_CSP)
    print(f"  со своей политикой: {own_title!r}, скрипт выполнился: {bool(ran.search(own_dom))}")
    print(f"  с чужой политикой:  {wrong_title!r}, скрипт выполнился: {bool(ran.search(wrong_dom))}")
    assert ran.search(own_dom), "хеш разошёлся с содержимым — браузер отверг скрипт формы входа"
    assert not ran.search(wrong_dom), "чужая политика не заблокировала — проверка ничего не доказывает"
    print("  разница только в заголовке — хеш действительно проверяется")

    print("\n=== интерфейс при включённом входе ===")
    # Настоящую cookie сессии в headless Chromium из командной строки не занести,
    # поэтому состояние отдаёт подставной API. Проверяется именно отрисовка:
    # ошибка в ней остановила бы весь цикл обновления страницы, и признаком
    # служит то, что кнопка мониторинга успела смениться с «…».
    import http.server, json, threading

    def dump_with_state(auth, probe=""):
        """Страница с подставным состоянием. probe — скрипт-измеритель.

        Атрибут hidden сам по себе ничего не доказывает: правило с display в
        нашей же таблице стилей перебивает браузерное [hidden]{display:none},
        и «скрытая» кнопка остаётся на виду. Поэтому спрашиваем у браузера
        вычисленный стиль. Измеритель дописывается к странице и отдаётся без
        политики — сама страница при этом та же, что в службе.
        """
        state = {"app": "HTTPSChecker", "db": "/data/history.db", "monitoring": True,
                 "retention_days": 30, "targets": [], "targets_max": MAX_TARGETS, "events": [],
                 "telegram": {"configured": False, "active": False, "enabled": True,
                              "token_set": False, "token_source": "", "chat_id": "",
                              "chat_source": "", "threshold": 2, "repeat_minutes": 60,
                              "sent": 0, "last_error": None},
                 "auth": auth}
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path.startswith("/api/state"):
                    body, ctype, csp = json.dumps(state).encode(), "application/json", DATA_CSP
                elif self.path.startswith("/favicon"):
                    body, ctype, csp = FAVICON.encode(), "image/svg+xml", DATA_CSP
                else:
                    html = PAGE.replace("</body>", probe + "</body>") if probe else PAGE
                    body, ctype = html.encode(), "text/html; charset=utf-8"
                    csp = None if probe else PAGE_CSP
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                if csp:
                    self.send_header("Content-Security-Policy", csp)
                self.end_headers(); self.wfile.write(body)
            def log_message(self, *a): pass
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            return subprocess.run(
                [browser, "--headless", "--no-sandbox", "--disable-gpu",
                 f"--user-data-dir={tempfile.mkdtemp()}", "--virtual-time-budget=6000",
                 "--dump-dom", f"http://127.0.0.1:{srv.server_address[1]}/"],
                capture_output=True, text=True, timeout=90).stdout
        finally:
            srv.shutdown()

    for auth, expect_pill, expect_logout in (
        ({"enabled": True, "password_set": True, "password_source": "настройки",
          "token_set": False, "sessions": 1}, "вход по паролю", True),
        ({"enabled": False, "password_set": False, "password_source": "",
          "token_set": False, "sessions": 0}, "вход не настроен", False),
    ):
        # Измеритель пишет вычисленный стиль кнопки в её же текст: атрибут
        # hidden браузер мог и проигнорировать, а display — это то, что
        # человек действительно увидит.
        probe = ('<script>setTimeout(() => { const b = document.getElementById("logout");'
                 ' b.textContent = getComputedStyle(b).display; }, 3000)</script>')
        dom = dump_with_state(auth, probe)
        pill = re.search(r'<span id="auth-state"[^>]*>([^<]*)</span>', dom)
        logout = re.search(r'<button id="logout"[^>]*>([^<]*)</button>', dom)
        monitor = re.search(r'<button id="monitor"[^>]*>([^<]*)</button>', dom)
        display = logout.group(1).strip()
        shown = display != "none"
        count = re.search(r'<span id="count"[^>]*>([^<]*)</span>', dom)
        print(f"  enabled={auth['enabled']}: плашка {pill.group(1)!r}, "
              f"кнопка «Выйти» display={display!r} (видна: {shown}), счётчик {count.group(1)!r}")
        assert monitor.group(1) != "…", "обновление страницы прервалось — ошибка в отрисовке"
        assert pill.group(1) == expect_pill
        assert shown is expect_logout, (
            f"при enabled={auth['enabled']} кнопка «Выйти» должна быть "
            f"{'видна' if expect_logout else 'скрыта'}, а display={display!r}"
        )
        assert count.group(1) == f"0 из {MAX_TARGETS}", "счётчик целей не отрисовался"
finally:
    proc.terminate()
    try: proc.wait(timeout=10)
    except Exception: proc.kill()
print("\nВСЁ ОК")
