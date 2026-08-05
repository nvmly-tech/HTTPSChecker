"""Уведомления в Telegram сквозь всю службу, на поддельном API."""
import http.server, json, os, socket, subprocess, sys, tempfile, threading, time
import urllib.request, urllib.error

from support import ROOT
tmp = tempfile.mkdtemp()
FAKE_TOKEN = "000:FAKE-BOT-TOKEN"   # вымышленный, см. пояснение в support.py
SENT, MODE = [], {"value": "ok"}

class FakeTelegram(http.server.BaseHTTPRequestHandler):
    """Записывает вызовы sendMessage; режим задаёт поведение."""
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        SENT.append({"path": self.path, "body": body, "headers": dict(self.headers)})
        mode = MODE["value"]
        if mode == "hang":
            time.sleep(30); return
        if mode == "fail":
            self.send_response(500); self.send_header("Content-Length", "2"); self.end_headers()
            self.wfile.write(b"{}"); return
        payload = json.dumps({"ok": True}).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(payload)))
        self.end_headers(); self.wfile.write(payload)
    def log_message(self, *a): pass

tg = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeTelegram)
threading.Thread(target=tg.serve_forever, daemon=True).start()
TG = f"http://127.0.0.1:{tg.server_address[1]}"

# цель, состоянием которой управляем
STATE = {"code": 200}
class Site(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(STATE["code"]); self.send_header("Content-Length","2")
        self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass
site = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
threading.Thread(target=site.serve_forever, daemon=True).start()
SITE = f"http://127.0.0.1:{site.server_address[1]}/"

with socket.socket() as s:
    s.bind(("127.0.0.1", 0)); PORT = s.getsockname()[1]

env = dict(os.environ,
           HTTPSCHECKER_DB=os.path.join(tmp, "tg.db"),
           HTTPSCHECKER_BIND="127.0.0.1", HTTPSCHECKER_PORT=str(PORT),
           TELEGRAM_API_BASE=TG, TELEGRAM_BOT_TOKEN=FAKE_TOKEN, TELEGRAM_CHAT_ID="42",
           TELEGRAM_FAIL_THRESHOLD="2", TELEGRAM_REPEAT_MINUTES="0")
proc = subprocess.Popen([sys.executable, "server.py"], cwd=ROOT, env=env,
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
BASE = f"http://127.0.0.1:{PORT}"

def call(path, body=None):
    req = urllib.request.Request(BASE + path, headers={"X-HTTPSChecker": "1"})
    if body is not None:
        req.data = json.dumps(body).encode(); req.add_header("Content-Type", "application/json")
        req.method = "POST"
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read())

def wait(cond, limit=25, step=0.3):
    end = time.time() + limit
    while time.time() < end:
        if cond(): return True
        time.sleep(step)
    return False

for _ in range(80):
    try: call("/healthz"); break
    except Exception: time.sleep(0.1)
else:
    print(proc.stdout.read()); raise SystemExit("служба не поднялась")

try:
    print("-- настройки прочитаны из окружения --")
    tgs = call("/api/state")["telegram"]
    print(f"  {tgs}")
    assert tgs["configured"] and tgs["active"] and tgs["token_source"] == "env"
    assert "token" not in json.dumps(tgs).lower() or not tgs.get("token"), "токен не должен отдаваться"
    assert FAKE_TOKEN not in json.dumps(call("/api/state")), "токен утёк в /api/state"

    print("-- цель отвечает 200: уведомлений нет --")
    tid = call("/api/targets", {"url": SITE, "interval_seconds": 5, "timeout_seconds": 5,
                                "method": "GET", "allow_private_redirects": True})["id"]
    assert wait(lambda: call(f"/api/targets/{tid}/history")["stats"]["total"] >= 1)
    time.sleep(1)
    print(f"  отправлено сообщений: {len(SENT)}")
    assert not SENT

    print("-- падение: первая неудача молчит, вторая шлёт --")
    STATE["code"] = 500
    call(f"/api/targets/{tid}/check", {})
    assert wait(lambda: call(f"/api/targets/{tid}/history")["stats"]["total"] >= 2)
    time.sleep(1.5)
    print(f"  после первой неудачи сообщений: {len(SENT)} (порог 2)")
    assert not SENT, "одиночный сбой не должен будить"

    call(f"/api/targets/{tid}/check", {})
    assert wait(lambda: len(SENT) >= 1), "второй сбой подряд должен дать уведомление"
    msg = SENT[0]
    print(f"  путь: {msg['path']}")
    print("  текст:"); [print("   ", l) for l in msg["body"]["text"].splitlines()]
    assert msg["path"] == f"/bot{FAKE_TOKEN}/sendMessage"
    assert msg["body"]["chat_id"] == "42"
    assert "parse_mode" not in msg["body"], "разметка не используется намеренно"
    assert "🔴" in msg["body"]["text"] and "HTTP 500" in msg["body"]["text"]

    print("-- продолжает падать: повторов нет (напоминания выключены) --")
    for _ in range(3):
        call(f"/api/targets/{tid}/check", {})
        time.sleep(1)
    print(f"  сообщений всего: {len(SENT)}")
    assert len(SENT) == 1, f"ожидалось одно сообщение, стало {len(SENT)}"

    print("-- восстановление --")
    STATE["code"] = 200
    call(f"/api/targets/{tid}/check", {})
    assert wait(lambda: len(SENT) >= 2), "о восстановлении не сообщили"
    print("  текст:"); [print("   ", l) for l in SENT[1]["body"]["text"].splitlines()]
    assert "🟢" in SENT[1]["body"]["text"]

    print("-- отказ Telegram не мешает проверкам --")
    MODE["value"] = "hang"
    STATE["code"] = 503
    before = call(f"/api/targets/{tid}/history")["stats"]["total"]
    t0 = time.time()
    for _ in range(4):
        call(f"/api/targets/{tid}/check", {}); time.sleep(0.7)
    after = call(f"/api/targets/{tid}/history")["stats"]["total"]
    print(f"  за {time.time()-t0:.1f} с проверок: было {before}, стало {after}")
    assert after - before >= 3, "мониторинг встал из-за зависшего Telegram"
    MODE["value"] = "ok"

    print("-- состояние переживает перезапуск --")
    sent_before = len(SENT)
    proc.terminate(); proc.wait(timeout=15)
    proc = subprocess.Popen([sys.executable, "server.py"], cwd=ROOT, env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    for _ in range(80):
        try: call("/healthz"); break
        except Exception: time.sleep(0.1)
    call(f"/api/targets/{tid}/check", {})
    time.sleep(2)
    print(f"  сообщений было {sent_before}, стало {len(SENT)}")
    assert len(SENT) == sent_before, "после перезапуска пришло повторное уведомление о том же сбое"

    print("-- переопределение через интерфейс и проверка связи --")
    tgs = call("/api/telegram", {"chat_id": "77", "threshold": 3, "repeat_minutes": 15, "enabled": True})
    print(f"  chat_id={tgs['chat_id']} ({tgs['chat_source']}), порог={tgs['threshold']}, "
          f"напоминания={tgs['repeat_minutes']} мин")
    assert tgs["chat_id"] == "77" and tgs["chat_source"] == "настройки" and tgs["threshold"] == 3

    print("-- смена получателя: прежний чат предупреждён --")
    # Подменить chat_id может тот, кто добрался до настроек, и заметить это
    # иначе нечем: сообщения просто перестают приходить, а это выглядит как
    # «всё в порядке». Предупреждение обязано уйти по прежнему адресу.
    def notices(chat):
        return [m for m in SENT if m["body"]["chat_id"] == chat and "изменены" in m["body"]["text"]]
    assert wait(lambda: notices("42")), "прежний чат не предупредили о смене получателя"
    warn = notices("42")[-1]
    print("  ушло в чат 42:"); [print("   ", l) for l in warn["body"]["text"].splitlines()]
    assert "42 → 77" in warn["body"]["text"], "в предупреждении не назван новый получатель"
    assert FAKE_TOKEN not in warn["body"]["text"], "токен в тексте предупреждения"
    assert not notices("77"), "предупреждение ушло тому, кто адрес и подменил"

    res = call("/api/telegram/test", {})
    assert res["sent"]
    to_new = [m for m in SENT if m["body"]["chat_id"] == "77"]
    assert to_new, "тестовое сообщение не ушло новому получателю"
    print("  тестовое сообщение:", to_new[-1]["body"]["text"][:60])

    for bad, field in (({"threshold": 0}, "Порог"), ({"repeat_minutes": 99999}, "напоминаний")):
        try:
            call("/api/telegram", bad); raise AssertionError(f"принято зря: {bad}")
        except urllib.error.HTTPError as e:
            msg = json.loads(e.read())["error"]
            print(f"  {bad} -> {e.code} {msg}")
            assert e.code == 400 and field.lower() in msg.lower()

    print("-- сброс возвращает значения из окружения --")
    tgs = call("/api/telegram", {"reset": True})
    print(f"  chat_id={tgs['chat_id']} ({tgs['chat_source']})")
    assert tgs["chat_id"] == "42" and tgs["chat_source"] == "env"
    assert wait(lambda: notices("77")), "сброс тоже меняет получателя, а чат 77 не предупреждён"

    print("-- подмена получателя файлом импорта --")
    # chat_id входит в переносимые настройки, поэтому файл — второй путь
    # перенаправить уведомления. Закрыть один и оставить другой бессмысленно.
    n42 = len(notices("42"))
    call("/api/import", {"format": 1, "targets": [], "settings": {"telegram_chat_id": "99"}})
    assert call("/api/state")["telegram"]["chat_id"] == "99", "импорт не применил chat_id"
    assert wait(lambda: len(notices("42")) > n42), "импорт перенаправил уведомления молча"
    print("  ушло в чат 42:", notices("42")[-1]["body"]["text"].splitlines()[1])

    print("-- выключенные уведомления не прячут подмену --")
    # Выключить уведомления перед подменой — очевидный способ проделать её
    # тихо, поэтому предупреждение уходит и при выключенных.
    call("/api/telegram", {"enabled": False})
    n99 = len(notices("99"))
    call("/api/telegram", {"chat_id": "100"})
    assert wait(lambda: len(notices("99")) > n99), "при выключенных уведомлениях подмена прошла молча"
    print("  ушло в чат 99:", notices("99")[-1]["body"]["text"].splitlines()[1])

    # Возврат на прежний чат — тоже смена, и её предупреждение уходит в 100.
    # Дожидаемся, иначе оно прилетит посреди следующей проверки и та
    # обвинит в лишнем сообщении не тот код.
    call("/api/telegram", {"chat_id": "42", "enabled": True})
    assert wait(lambda: notices("100")), "возврат на прежний чат прошёл молча"

    print("-- смена, которой не было, никого не будит --")
    quiet = len(SENT)
    call("/api/telegram", {"threshold": 2, "repeat_minutes": 0})
    time.sleep(2)
    print(f"  правка порога без смены получателя -> сообщений {len(SENT) - quiet}")
    assert len(SENT) == quiet, "предупреждение на пустом месте"

    print("-- выключение уведомлений --")
    call("/api/telegram", {"enabled": False})
    n = len(SENT)
    STATE["code"] = 500
    for _ in range(3):
        call(f"/api/targets/{tid}/check", {}); time.sleep(0.6)
    time.sleep(1)
    print(f"  сообщений: было {n}, стало {len(SENT)}")
    assert len(SENT) == n, "выключатель не работает"
finally:
    if proc.poll() is None:
        proc.terminate()
        try: proc.wait(timeout=10)
        except Exception: proc.kill()
    tg.shutdown(); site.shutdown()
print("ВСЁ ОК")
