"""№8: управляющие символы от клиента не попадают в журнал как есть."""
import os, socket, subprocess, sys, tempfile, time
from support import ROOT  # noqa: F401 — добавляет корень в sys.path
from httpschecker.config import safe_log_text

print("=== очистка текста ===")
cases = [
    ("обычная строка", "обычная строка"),
    ("\x1b[2J\x1b[H очистка экрана", "\\x1b[2J\\x1b[H очистка экрана"),
    ("строка\rзатирание", "строка\\x0dзатирание"),
    ("звонок\x07", "звонок\\x07"),
    ("DEL\x7fи C1\x9b", "DEL\\x7fи C1\\x9b"),
    ("нуль\x00байт", "нуль\\x00байт"),
    ("таб\tсохраняется", "таб\tсохраняется"),
    ("перевод\nстроки сохраняется", "перевод\nстроки сохраняется"),
    ("кириллица и юникод: щ ✓ 🙂", "кириллица и юникод: щ ✓ 🙂"),
    ("", ""),
]
for raw, expect in cases:
    got = safe_log_text(raw)
    label = raw.replace("\x1b", "ESC").replace("\r", "CR").replace("\x00", "NUL")[:36]
    print(f"  {label:<38} -> {got[:44]!r}")
    assert got == expect, f"{raw!r} -> {got!r}, ожидалось {expect!r}"

long = safe_log_text("щ" * 5000)
print(f"  длинная строка: 5000 -> {len(long)} символов")
assert len(long) == 1001 and long.endswith("…")

print("\n=== строка запроса в журнале службы ===")
with socket.socket() as s:
    s.bind(("127.0.0.1", 0)); PORT = s.getsockname()[1]
tmp = tempfile.mkdtemp()
env = dict(os.environ, HTTPSCHECKER_DB=os.path.join(tmp, "g.db"),
           HTTPSCHECKER_BIND="127.0.0.1", HTTPSCHECKER_PORT=str(PORT))
for k in list(env):
    if k.startswith("TELEGRAM_"): del env[k]
proc = subprocess.Popen([sys.executable, "server.py"], cwd=ROOT,
                        env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
def raw(payload):
    s = socket.create_connection(("127.0.0.1", PORT), timeout=5)
    s.sendall(payload); time.sleep(0.3); s.close()
for _ in range(80):
    try:
        raw(b"GET /healthz HTTP/1.0\r\n\r\n"); break
    except OSError: time.sleep(0.1)

try:
    # путь с escape-последовательностью: очистка экрана и подделка «зелёного» вывода
    raw(b"GET /\x1b[2J\x1b[32mFAKE-OK\x1b[0m HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
    raw(b"GET /\x07\x00tail HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
    time.sleep(0.6)
finally:
    proc.terminate()
    out = proc.stdout.read()
    try: proc.wait(timeout=10)
    except Exception: proc.kill()

lines = [l for l in out.splitlines() if "FAKE-OK" in l or "tail" in l]
for l in lines:
    print("  ", l[:110])
assert lines, "запрос не попал в журнал"
assert "\x1b" not in out, "escape-последовательность ушла в журнал как есть"
assert "\x07" not in out and "\x00" not in out
assert "\\x1b[2J" in out and "\\x07" in out and "\\x00" in out
print("\n  управляющие символы записаны как \\xNN, терминал их не исполнит")
print("\nВСЁ ОК")
