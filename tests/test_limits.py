"""№9: предел одновременных соединений и таймаут на бездействующие."""
import json, os, socket, urllib.error, sys, tempfile, threading, time, urllib.request
from support import ROOT  # noqa: F401 — добавляет корень в sys.path
tmp = tempfile.mkdtemp()
os.environ["HTTPSCHECKER_DB"] = os.path.join(tmp, "l.db")
os.environ.pop("TELEGRAM_BOT_TOKEN", None)

from httpschecker.config import db_path
from httpschecker.db import Database
from httpschecker.web import BoundedHTTPServer, Handler, build_server

LIMIT, IDLE = 5, 2
BoundedHTTPServer.max_connections = LIMIT   # вместо 64, чтобы тест был быстрым
Handler.timeout = IDLE                      # вместо 30

db = Database(db_path())
server, app = build_server(db, "127.0.0.1", 0)
PORT = server.server_address[1]
threading.Thread(target=server.serve_forever, daemon=True).start()
BASE = f"http://127.0.0.1:{PORT}"

def get(path="/healthz", timeout=5):
    with urllib.request.urlopen(BASE + path, timeout=timeout) as r:
        return r.status, json.loads(r.read())

def hold():
    """Соединение, которое подключилось и молчит — занимает слот."""
    s = socket.create_connection(("127.0.0.1", PORT), timeout=10)
    s.sendall(b"GET /healthz HTTP/1.1\r\n")   # запрос не дописан
    return s

try:
    print(f"=== предел {LIMIT} соединений, таймаут бездействия {IDLE} с ===")
    print("  обычный запрос:", get()[0])

    held = [hold() for _ in range(LIMIT)]
    time.sleep(0.5)
    print(f"  удерживается соединений: {len(held)}")

    print("\n=== сверх предела приходит явный отказ ===")
    s = socket.create_connection(("127.0.0.1", PORT), timeout=5)
    s.sendall(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
    data = s.recv(4096); s.close()
    head, _, body = data.partition(b"\r\n\r\n")
    print("  ", head.split(b"\r\n")[0].decode())
    print("  ", body.decode())
    assert b"503" in head, f"ожидался 503, пришло: {head[:60]}"
    assert "Слишком много" in body.decode()

    print("\n=== служба жива: после освобождения слотов отвечает снова ===")
    for s in held:
        s.close()
    time.sleep(0.5)
    status, health = get()
    print(f"  /healthz -> {status}, отказов зафиксировано: {health['connections_refused']}")
    assert status == 200 and health["connections_refused"] >= 1

    print("\n=== бездействующее соединение закрывается по таймауту ===")
    s = socket.create_connection(("127.0.0.1", PORT), timeout=IDLE + 5)
    t0 = time.monotonic()
    chunk = s.recv(4096)          # ждём, пока сервер сам закроет
    elapsed = time.monotonic() - t0
    s.close()
    print(f"  соединение закрыто через {elapsed:.1f} с (таймаут {IDLE} с), получено байт: {len(chunk)}")
    assert chunk == b"" and IDLE - 0.5 <= elapsed <= IDLE + 3, f"закрылось через {elapsed:.1f} с"

    print("\n=== слот после таймаута возвращается ===")
    idle = [socket.create_connection(("127.0.0.1", PORT), timeout=10) for _ in range(LIMIT)]
    time.sleep(0.3)
    try:
        get(timeout=2); raise AssertionError("предел не сработал")
    except urllib.error.HTTPError as e:
        print("  при занятых слотах:", e.code)
        assert e.code == 503
    time.sleep(IDLE + 1.5)        # молчащие отвалятся сами
    print("  после таймаута:", get()[0])
    assert get()[0] == 200, "слоты не вернулись"
    for s in idle:
        s.close()

    print("\n=== оборванные соединения не пишут traceback в журнал ===")
    from httpschecker.config import log_path
    before = log_path().read_text(encoding="utf-8") if log_path().exists() else ""
    for _ in range(5):
        s = socket.create_connection(("127.0.0.1", PORT), timeout=5)
        s.sendall(b"GET /healthz HTTP/1.1\r\n")   # запрос не дописан
        time.sleep(0.05); s.close()
    time.sleep(0.6)
    after = log_path().read_text(encoding="utf-8") if log_path().exists() else ""
    print(f"  журнал вырос на {len(after) - len(before)} байт (traceback был бы килобайтами)")
    assert len(after) == len(before), "оборванное соединение всё ещё пишет трассировку"

    print("\n=== параллельная нагрузка не роняет службу ===")
    ok, errors = [], []
    def worker():
        try:
            if get(timeout=10)[0] == 200: ok.append(1)
        except Exception as e:
            errors.append(type(e).__name__)
    threads = [threading.Thread(target=worker) for _ in range(60)]
    for t in threads: t.start()
    for t in threads: t.join()
    print(f"  из 60 запросов успешно: {len(ok)}, отказов: {len(errors)}")
    assert len(ok) + len(errors) == 60
    assert get()[0] == 200, "служба не отвечает после нагрузки"
finally:
    server.shutdown(); server.server_close(); app.close()
print("\nВСЁ ОК")
