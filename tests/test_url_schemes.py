"""Проверка фикса №1: никаких схем кроме http/https, в том числе через редирект."""
import os, sys, threading, http.server
from support import ROOT, require_internet  # noqa: F401 — добавляет корень в sys.path

require_internet()  # часть проверок идёт к example.com
from httpschecker.checker import perform_check, _build_opener
from httpschecker.models import Target

class H(http.server.BaseHTTPRequestHandler):
    ROUTES = {"/r-ok": "/ok", "/r-ftp": "ftp://127.0.0.1:21/secret",
              "/r-file": "file:///etc/hostname", "/r-data": "data:text/plain,pwned"}
    def do_GET(self):
        if self.path in self.ROUTES:
            self.send_response(302); self.send_header("Location", self.ROUTES[self.path]); self.end_headers()
        else:
            self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers()
            self.wfile.write(b"ok")
    def do_HEAD(self):
        self.send_response(200); self.end_headers()
    def log_message(self, *a): pass

srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
base = f"http://127.0.0.1:{port}"

def names(t):
    from httpschecker.checker import _RedirectPolicy
    return sorted(type(h).__name__ for h in _build_opener(t, 0, _RedirectPolicy(False)).handlers)
print("обработчики без прокси:", names(Target(url=base)))
os.environ["http_proxy"] = "http://127.0.0.1:3128"
print("обработчики с http_proxy:", names(Target(url=base)))
del os.environ["http_proxy"]

def run(url, **kw):
    # Тестовый стенд целиком на 127.0.0.1, поэтому запрет внутренних переходов
    # здесь снят — проверяется именно фильтр схем (фикс №1), а не фикс №2.
    kw.setdefault("allow_private_redirects", True)
    r = perform_check(Target(url=url, id=1, timeout_seconds=5, **kw))
    print(f"  {url:<40} ok={str(r.ok):<5} code={str(r.status_code):<5} final={r.final_url} err={r.error}")
    return r

print("-- запрещённые схемы напрямую --")
for u in ("file:///etc/hostname", "data:text/plain,hello", "ftp://127.0.0.1/x", "gopher://x/1", "://x"):
    r = run(u)
    assert r.error and "Недопустимый адрес" in r.error and r.status_code is None

print("-- обычная работа не сломана --")
r = run(base + "/ok");     assert r.ok and r.status_code == 200
r = run(base + "/r-ok");   assert r.ok and r.status_code == 200 and r.final_url.endswith("/ok")
r = run(base + "/ok", method="HEAD"); assert r.ok

print("-- редиректы на чужие схемы заблокированы и видны в истории --")
for path, scheme in (("/r-ftp", "ftp"), ("/r-file", "file"), ("/r-data", "data")):
    r = run(base + path)
    assert r.ok is False, "заблокированный редирект не должен считаться успехом"
    assert "заблокирован" in (r.error or ""), "в истории должна остаться причина"
    assert r.final_url == base + path, "итоговым URL не должен быть запрещённый адрес"
    assert scheme in r.error

print("-- follow_redirects=False: 3xx по-прежнему просто ответ сервера --")
r = run(base + "/r-ok", follow_redirects=False); assert r.status_code == 302 and r.ok and not r.error
r = run(base + "/r-ftp", follow_redirects=False); assert r.status_code == 302 and r.ok and not r.error

print("-- реальный HTTPS --")
r = perform_check(Target(url="https://example.com", id=1, timeout_seconds=10))
print("  https://example.com ->", r.ok, r.status_code, "| серт:", r.cert_days_left, "дн.")
assert r.ok and r.cert_days_left is not None

srv.shutdown()
print("ВСЁ ОК")
