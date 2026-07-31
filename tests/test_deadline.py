"""Фикс №5: общий лимит времени на проверку, а не на отдельную операцию."""
import socketserver, sys, threading, time, http.server
from support import ROOT, require_internet  # noqa: F401 — добавляет корень в sys.path

require_internet()  # часть проверок идёт к example.com
from httpschecker.checker import perform_check, fetch_cert_info, _response_socket
from httpschecker.models import Target

class Drip(socketserver.BaseRequestHandler):
    """Отдаёт заголовки сразу, потом по байту в 0.4 с — «капающее» тело."""
    def handle(self):
        self.request.recv(4096)
        self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n")
        while True:
            try:
                self.request.sendall(b"x"); time.sleep(0.4)
            except OSError:
                return

class TlsDrip(socketserver.BaseRequestHandler):
    """Принимает ClientHello и капает байты внутри длинной, но допустимой TLS-записи.

    Длина 0x3ff0 < 16384, иначе OpenSSL сразу отвергает пакет и дедлайн не проверяется.
    """
    def handle(self):
        self.request.recv(4096)
        self.request.sendall(b"\x16\x03\x03\x3f\xf0")
        while True:
            try:
                self.request.sendall(b"\x00"); time.sleep(0.3)
            except OSError:
                return

class HeaderDrip(socketserver.BaseRequestHandler):
    """Строку статуса отдаёт сразу, а заголовки капают и никогда не кончаются."""
    def handle(self):
        self.request.recv(4096)
        self.request.sendall(b"HTTP/1.1 200 OK\r\n")
        while True:
            try:
                self.request.sendall(b"X-Pad: y\r\n"); time.sleep(0.3)
            except OSError:
                return

class ConnectSilent(socketserver.BaseRequestHandler):
    """Принимает соединение и не отвечает вообще ничего."""
    def handle(self):
        time.sleep(60)

class TlsSilent(socketserver.BaseRequestHandler):
    """Принимает соединение и не отвечает ничего — рукопожатие висит."""
    def handle(self):
        self.request.recv(4096)
        time.sleep(60)

class TS(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

def serve(handler):
    s = TS(("127.0.0.1", 0), handler)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s, s.server_address[1]

drip, dport = serve(Drip)
tls_drip, tport = serve(TlsDrip)
tls_silent, sport = serve(TlsSilent)
hdrip, hport = serve(HeaderDrip)
mute, mport = serve(ConnectSilent)

class Fast(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length","2"); self.end_headers(); self.wfile.write(b"ok")
    def do_HEAD(self):
        self.send_response(200); self.end_headers()
    def log_message(self, *a): pass
fast = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fast)
threading.Thread(target=fast.serve_forever, daemon=True).start()
fport = fast.server_address[1]

def timed(fn, *a, **k):
    t0 = time.monotonic(); r = fn(*a, **k); return r, time.monotonic() - t0

print("-- сокет ответа доступен для урезания таймаута --")
import urllib.request
resp = urllib.request.urlopen(f"http://127.0.0.1:{fport}/", timeout=5)
print("  _response_socket ->", type(_response_socket(resp)).__name__)
assert _response_socket(resp) is not None, "иначе settimeout не на что вешать"
resp.close()

print("-- медленно капающее тело, timeout=2 --")
r, el = timed(perform_check, Target(url=f"http://127.0.0.1:{dport}/", id=1, timeout_seconds=2))
print(f"  за {el:.2f} с: ok={r.ok} code={r.status_code} err={r.error}")
assert el < 6, f"проверка не должна висеть дольше бюджета, а заняла {el:.1f} с"
assert el >= 2, "и не должна обрываться раньше бюджета"
assert r.ok is False and "лимит" in (r.error or "")
assert r.status_code == 200, "код ответа сервер успел отдать — он должен остаться в истории"

print("-- капающие заголовки, timeout=2 (раньше висело вечно) --")
r, el = timed(perform_check, Target(url=f"http://127.0.0.1:{hport}/", id=1, timeout_seconds=2))
print(f"  за {el:.2f} с: ok={r.ok} code={r.status_code} err={r.error}")
assert 1.9 < el < 5, f"заняло {el:.1f} с"
assert not r.ok and "лимит" in (r.error or "")

print("-- сервер молчит после connect, timeout=2 --")
r, el = timed(perform_check, Target(url=f"http://127.0.0.1:{mport}/", id=1, timeout_seconds=2))
print(f"  за {el:.2f} с: ok={r.ok} err={r.error}")
assert 1.9 < el < 5 and not r.ok

print("-- TLS-рукопожатие: молчащий и капающий сервер, бюджет 1.5 с --")
for name, port in (("молчит", sport), ("капает", tport)):
    (exp, days, err), el = timed(fetch_cert_info, f"https://127.0.0.1:{port}/", 1.5)
    print(f"  {name}: за {el:.2f} с err={err}")
    assert 1.4 < el < 3.5, f"рукопожатие висело {el:.1f} с вместо бюджета 1.5"
    assert err and "лимит" in err.lower() and exp is None and days is None

print("-- цель с капающим TLS: проверка целиком укладывается в бюджет --")
r, el = timed(perform_check, Target(url=f"https://127.0.0.1:{sport}/", id=1, timeout_seconds=2))
print(f"  за {el:.2f} с: ok={r.ok} err={r.error} серт={r.cert_days_left}")
assert el < 2 + 1.0 + 1.5, f"худший случай вышел за timeout + запас: {el:.1f} с"
assert not r.ok

print("-- обычная работа не сломана --")
r, el = timed(perform_check, Target(url=f"http://127.0.0.1:{fport}/", id=1, timeout_seconds=5))
print(f"  http  за {el:.2f} с: ok={r.ok} code={r.status_code} ms={r.response_ms}")
assert r.ok and el < 1
r, _ = timed(perform_check, Target(url=f"http://127.0.0.1:{fport}/", id=1, timeout_seconds=5, method="HEAD"))
assert r.ok and r.status_code == 200
r, el = timed(perform_check, Target(url="https://example.com", id=1, timeout_seconds=10))
print(f"  https за {el:.2f} с: ok={r.ok} code={r.status_code} серт={r.cert_days_left} дн.")
assert r.ok and r.cert_days_left is not None, "сертификат должен собираться как раньше"

print("-- недоступный порт: ошибка приходит быстро --")
r, el = timed(perform_check, Target(url="http://127.0.0.1:1/", id=1, timeout_seconds=3))
print(f"  за {el:.2f} с: err={r.error}")
assert el < 3 and not r.ok

for s in (drip, tls_drip, tls_silent, hdrip, mute, fast): s.shutdown()
print("ВСЁ ОК")
