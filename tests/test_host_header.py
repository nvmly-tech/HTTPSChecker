"""№1 и №4: проверка Host против перепривязки DNS и заголовки против кликджекинга."""
import json, os, socket, subprocess, sys, tempfile, time
from support import ROOT
from httpschecker.web import request_host

print("=== разбор заголовка Host ===")
for raw, expect in [
    ("127.0.0.1", "127.0.0.1"), ("127.0.0.1:55667", "127.0.0.1"),
    ("localhost:8080", "localhost"), ("LOCALHOST", "localhost"),
    ("[::1]:55667", "::1"), ("[::1]", "::1"), ("::1", "::1"),
    ("evil.example.com:55667", "evil.example.com"), ("", ""), (None, ""),
]:
    got = request_host(raw)
    assert got == expect, f"{raw!r} -> {got!r}, ожидалось {expect!r}"
print("  порт отбрасывается, IPv6 в скобках разбирается, регистр приводится")

with socket.socket() as s:
    s.bind(("127.0.0.1", 0)); PORT = s.getsockname()[1]
tmp = tempfile.mkdtemp()
env = dict(os.environ, HTTPSCHECKER_DB=os.path.join(tmp, "h.db"),
           HTTPSCHECKER_BIND="127.0.0.1", HTTPSCHECKER_PORT=str(PORT),
           HTTPSCHECKER_ALLOWED_HOSTS="checker.internal")
env.pop("TELEGRAM_BOT_TOKEN", None); env.pop("TELEGRAM_API_BASE", None)
proc = subprocess.Popen([sys.executable, "server.py"], cwd=ROOT, env=env,
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

def raw_request(payload, wait=0.4):
    s = socket.create_connection(("127.0.0.1", PORT), timeout=5)
    s.sendall(payload); time.sleep(wait)
    try: data = s.recv(8192)
    except Exception: data = b""
    s.close(); return data

for _ in range(80):
    try:
        if raw_request(b"GET /healthz HTTP/1.0\r\n\r\n", 0.2): break
    except OSError:
        pass
    time.sleep(0.1)
else:
    proc.terminate(); print(proc.stdout.read()); raise SystemExit("служба не поднялась")

try:
    print("\n=== №1: обращение с чужим Host отбивается ===")
    checks = [
        (b"127.0.0.1",            True,  "петля"),
        (b"127.0.0.1:%d" % PORT,  True,  "петля с портом"),
        (b"localhost",            True,  "localhost"),
        (b"[::1]",                True,  "IPv6-петля"),
        (b"checker.internal",     True,  "разрешено переменной окружения"),
        (b"evil.example.com",     False, "домен атакующего (перепривязка DNS)"),
        (b"169.254.169.254",      False, "чужой адрес"),
        (b"CHECKER.INTERNAL.evil.tld", False, "похожее имя"),
    ]
    for host, allowed, label in checks:
        data = raw_request(b"GET /api/state HTTP/1.1\r\nHost: " + host +
                           b"\r\nConnection: close\r\n\r\n")
        code = int(data.split(b" ")[1]) if data else 0
        mark = "разрешено" if code == 200 else f"отбито ({code})"
        print(f"  {host.decode():<28} {mark:<14} {label}")
        assert (code == 200) == allowed, f"{host!r}: код {code}, ожидалось allowed={allowed}"

    print("\n=== №1: изменяющий запрос с чужим Host тоже отбивается ===")
    body = json.dumps({"url": "http://x/", "interval_seconds": 60, "timeout_seconds": 5}).encode()
    data = raw_request(b"POST /api/targets HTTP/1.1\r\nHost: evil.example.com\r\n"
                       b"X-HTTPSChecker: 1\r\nContent-Type: application/json\r\n"
                       b"Content-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
    code = int(data.split(b" ")[1])
    print(f"  POST /api/targets с Host: evil.example.com -> {code}")
    assert code == 421, f"код {code}: заголовок X-HTTPSChecker не спасает при перепривязке"

    # и цель не создалась
    data = raw_request(b"GET /api/state HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
    state = json.loads(data.split(b"\r\n\r\n", 1)[1])
    print(f"  целей в базе: {len(state['targets'])}")
    assert not state["targets"], "цель всё-таки создалась"

    print("\n=== пустой Host (HTTP/1.0) пропускается ===")
    data = raw_request(b"GET /healthz HTTP/1.0\r\n\r\n")
    print("  ", data.split(b"\r\n")[0].decode())
    assert b"200" in data.split(b"\r\n")[0]

    print("\n=== №4: заголовки против кликджекинга и кеширования ===")
    data = raw_request(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
    headers = data.split(b"\r\n\r\n", 1)[0].decode()
    for line in headers.splitlines():
        if any(k in line.lower() for k in ("security-policy", "frame-options", "cache-control",
                                           "content-type-options", "referrer")):
            print("  ", line)
    assert "frame-ancestors 'none'" in headers
    assert "X-Frame-Options: DENY" in headers
    assert "Cache-Control: no-store" in headers
finally:
    proc.terminate()
    try: proc.wait(timeout=10)
    except Exception: proc.kill()
print("\nВСЁ ОК")
