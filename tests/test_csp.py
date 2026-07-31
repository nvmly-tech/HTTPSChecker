"""№6: политика без 'unsafe-inline' — проверка настоящим браузером.

Хеши можно посчитать и сверить на глаз, но единственное честное доказательство —
что Chromium страницу принял и скрипт отработал.
"""
import os, re, shutil, socket, subprocess, sys, tempfile, time, urllib.request
from support import ROOT, require_browser

BROWSER = require_browser()
from httpschecker.web_page import DATA_CSP, FAVICON, PAGE, PAGE_CSP

print("=== политика ===")
for part in PAGE_CSP.split("; "):
    print("  ", part)
assert "unsafe-inline" not in PAGE_CSP and "unsafe-eval" not in PAGE_CSP
assert 'style="' not in PAGE, "в разметке остался inline-атрибут style="
assert not re.search(r"<[^>]+ on[a-z]+=", PAGE), "в разметке остался inline-обработчик"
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

    def load_evil(csp):
        import http.server, threading
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = evil.encode()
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
                capture_output=True, text=True, timeout=90).stdout
            return re.search(r"<title>([^<]*)</title>", out).group(1)
        finally:
            srv.shutdown()

    control = load_evil(None)
    treated = load_evil(PAGE_CSP)
    print(f"  без политики: {control!r}")
    print(f"  с политикой:  {treated!r}")
    assert control == "ВЗЛОМАНО", "контроль не сработал — проверка ничего не доказывает"
    assert treated == "HTTPSChecker", "политика не заблокировала внедрённый скрипт"
    print("  разница только в заголовке — блокирует именно политика")
finally:
    proc.terminate()
    try: proc.wait(timeout=10)
    except Exception: proc.kill()
print("\nВСЁ ОК")
