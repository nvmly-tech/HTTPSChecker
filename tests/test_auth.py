"""Вход в интерфейс: пароль, сессии, блокировка перебора, токен для скриптов.

Первая половина — без сервера: хеш, сессии и счётчик неудач проверяются
напрямую. Вторая поднимает две службы: одну с паролем, другую без него —
вторая доказывает, что без пароля всё работает ровно как раньше.
"""
import json, os, re, subprocess, sys, tempfile, time
import urllib.error, urllib.request

from support import ROOT, clean_env, free_port, wait_until

from httpschecker.auth import (
    AuthConfig, LoginGuard, SessionStore, hash_password, password_problem,
    token_matches, verify_password,
)
from httpschecker.transfer import EXPORTED_SETTINGS

PASSWORD = "FAKE-пароль-для-теста"
# Токен латиницей: заголовки HTTP переносят латиницу, и многие клиенты —
# в том числе urllib из стандартной библиотеки — просто откажутся отправить
# кириллический. Что сервер и такой разберёт правильно, проверяется отдельно,
# без сети (группа 4): байты с провода приходят декодированными как latin-1.
TOKEN = "FAKE-API-TOKEN-FOR-SCRIPTS"
UNICODE_TOKEN = "FAKE-ТОКЕН-КИРИЛЛИЦЕЙ"

print("=== 1. хеш пароля ===")
h = hash_password(PASSWORD)
print(f"  {h[:52]}… ({len(h)} символов)")
assert h.startswith("scrypt$16384$8$1$"), "параметры стоимости должны быть в самой строке"
assert PASSWORD not in h, "пароль в открытом виде внутри хеша"
assert verify_password(h, PASSWORD), "правильный пароль не сошёлся"
assert not verify_password(h, PASSWORD + "!"), "сошёлся неправильный пароль"
assert hash_password(PASSWORD) != h, "две соли дали одинаковый хеш"
for bad in ("", "scrypt", "scrypt$16384$8$1$AAAA", "pbkdf2$1$1$1$AA==$AA==",
            "scrypt$16385$8$1$AA==$AA==", "scrypt$1073741824$8$1$AA==$AA==",
            "scrypt$16384$8$1$не-base64$AA==", "scrypt$x$8$1$AA==$AA=="):
    assert not verify_password(bad, PASSWORD), f"негодная строка принята: {bad!r}"
print(f"  8 испорченных строк отвергнуты, огромная стоимость ({1 << 30}) тоже")
print("  короткий пароль:", password_problem("кор") or "принят")
assert password_problem("кор") and not password_problem(PASSWORD)

print("\n=== 2. сессии ===")
store = SessionStore(ttl=0.3, limit=3)
first = store.create()
print(f"  идентификатор: {len(first)} символов, годен: {store.validate(first)}")
assert len(first) >= 40 and store.validate(first)
assert not store.validate("подделка") and not store.validate("")
issued = [store.create() for _ in range(5)]
print(f"  выдано ещё 5 при потолке 3 -> хранится {store.count()}")
assert store.count() == 3, "потолок числа сессий не держится"
assert store.validate(issued[-1]), "свежая сессия вытеснена вместо старой"
time.sleep(0.35)
print(f"  после срока жизни: {store.validate(issued[-1])}, хранится {store.count()}")
assert not store.validate(issued[-1]) and store.count() == 0
alive = store.create()
store.drop(alive)
assert not store.validate(alive)
again = store.create()
store.drop_all()
print(f"  drop_all -> {store.count()} сессий (так делает смена пароля)")
assert not store.validate(again) and store.count() == 0

print("\n=== 3. блокировка перебора ===")
guard = LoginGuard(attempts=3, lockout=0.4)
for _ in range(3):
    assert guard.retry_after("10.0.0.1") == 0
    guard.failure("10.0.0.1")
left = guard.retry_after("10.0.0.1")
print(f"  после 3 неудач ждать {left:.2f} с, чужой адрес: {guard.retry_after('10.0.0.2')}")
assert left > 0 and guard.retry_after("10.0.0.2") == 0, "блокировка задела чужой адрес"
time.sleep(0.45)
assert guard.retry_after("10.0.0.1") == 0, "блокировка не снялась по времени"
guard.failure("10.0.0.3"); guard.failure("10.0.0.3"); guard.success("10.0.0.3")
for _ in range(2):
    guard.failure("10.0.0.3")
print(f"  успешный вход сбросил счётчик: ждать {guard.retry_after('10.0.0.3')}")
assert guard.retry_after("10.0.0.3") == 0
big = LoginGuard(attempts=1, lockout=3600, limit=64)
for i in range(500):
    big.failure(f"10.1.{i // 256}.{i % 256}")
print(f"  500 адресов при пределе 64 -> в памяти {len(big._fails)}")
assert len(big._fails) <= 64, "словарь неудач растёт без предела"

print("\n=== 4. настройки: приоритет источников ===")
tmp = tempfile.mkdtemp()
os.environ["HTTPSCHECKER_DB"] = os.path.join(tmp, "u.db")
from httpschecker.config import db_path
from httpschecker.db import Database

db = Database(db_path())
assert not AuthConfig.load(db).enabled, "без пароля и токена вход не нужен"
os.environ["HTTPSCHECKER_PASSWORD"] = PASSWORD
started = time.perf_counter()
cfg = AuthConfig.load(db)
first_ms = (time.perf_counter() - started) * 1000
started = time.perf_counter()
AuthConfig.load(db)
second_ms = (time.perf_counter() - started) * 1000
print(f"  открытый пароль из окружения: источник {cfg.password_source!r}, "
      f"хеширование {first_ms:.0f} мс, повтор {second_ms:.1f} мс")
assert cfg.enabled and verify_password(cfg.password_hash, PASSWORD)
assert second_ms < first_ms / 5, "хеш пересчитывается на каждый запрос"
assert db.get_setting("auth_password_hash", "") == "", "открытый пароль осел в базе"
db.set_setting("auth_password_hash", hash_password("FAKE-другой-пароль"))
cfg = AuthConfig.load(db)
print(f"  заданный в интерфейсе перекрывает окружение: {cfg.password_source!r}")
assert cfg.password_source == "настройки" and verify_password(cfg.password_hash, "FAKE-другой-пароль")
db.set_setting("auth_password_hash", "")
del os.environ["HTTPSCHECKER_PASSWORD"]
os.environ["HTTPSCHECKER_API_TOKEN"] = TOKEN
cfg = AuthConfig.load(db)
print(f"  один токен без пароля тоже включает проверку: enabled={cfg.enabled}")
assert cfg.enabled and not cfg.has_password, "токен молча ничего не значил бы"
assert token_matches(cfg, "Bearer " + TOKEN) and not token_matches(cfg, "Bearer чужой")
assert token_matches(cfg, "bearer " + TOKEN), "схема нечувствительна к регистру"
assert not token_matches(cfg, TOKEN), "схема Bearer обязательна"
assert not token_matches(cfg, "Bearer "), "пустой токен не должен подходить"
# Кириллический токен: с провода он приходит декодированным как latin-1,
# и сравнение обязано сойтись, а не свалиться в TypeError.
os.environ["HTTPSCHECKER_API_TOKEN"] = UNICODE_TOKEN
wire = UNICODE_TOKEN.encode("utf-8").decode("latin-1")  # так его увидит http.server
uni = AuthConfig.load(db)
print(f"  кириллический токен, как его видит сервер: {wire[:18]}…")
assert token_matches(uni, "Bearer " + wire), "кириллический токен не сошёлся"
assert not token_matches(uni, "Bearer " + UNICODE_TOKEN.replace("КИРИЛЛИЦЕЙ", "ДРУГИМ"))
del os.environ["HTTPSCHECKER_API_TOKEN"]
db.close()

print("\n=== 5. настройка входа не уезжает в файл переноса ===")
print("  EXPORTED_SETTINGS:", ", ".join(EXPORTED_SETTINGS))
assert "auth_password_hash" not in EXPORTED_SETTINGS
assert not any("auth" in key or "password" in key for key in EXPORTED_SETTINGS)

# ---------------------------------------------------------------- по-настоящему

def serve(name, **env_extra):
    """Поднимает службу и возвращает (процесс, адрес, каталог)."""
    home = tempfile.mkdtemp()
    port = free_port()
    env = clean_env(HTTPSCHECKER_DB=os.path.join(home, f"{name}.db"),
                    HTTPSCHECKER_BIND="127.0.0.1", HTTPSCHECKER_PORT=str(port), **env_extra)
    proc = subprocess.Popen([sys.executable, "server.py"], cwd=ROOT, env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    base = f"http://127.0.0.1:{port}"
    if not wait_until(lambda: urllib.request.urlopen(base + "/healthz", timeout=2).status == 200):
        proc.kill()
        raise SystemExit(f"служба {name} не поднялась:\n{proc.stdout.read()}")
    return proc, base, home


def call(base, path, body=None, cookie="", token="", guard=True, raw=False):
    """Запрос к службе. Возвращает (код, тело, заголовки), не бросая на 4xx."""
    req = urllib.request.Request(base + path)
    if body is not None:
        req.data = json.dumps(body).encode()
        req.add_header("Content-Type", "application/json")
        req.method = "POST"
    if guard:
        req.add_header("X-HTTPSChecker", "1")
    if cookie:
        req.add_header("Cookie", cookie)
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            data = r.read()
            return r.status, (data if raw else json.loads(data)), r.headers
    except urllib.error.HTTPError as e:
        data = e.read()
        try:
            return e.code, json.loads(data), e.headers
        except json.JSONDecodeError:
            return e.code, data, e.headers


locked, secured, home = serve("secured", HTTPSCHECKER_PASSWORD=PASSWORD,
                              HTTPSCHECKER_API_TOKEN=TOKEN)
plain_proc, plain, _ = serve("plain")
try:
    print("\n=== 6. без входа API закрыт ===")
    for path in ("/api/state", "/export.json", "/export.csv", "/api/targets/1/history"):
        code, payload, _ = call(secured, path)
        print(f"  {path:<26} -> {code} {payload.get('error') if isinstance(payload, dict) else ''}")
        assert code == 401, f"{path} отдался без входа"
    code, payload, _ = call(secured, "/api/targets",
                            {"url": "https://example.com/", "interval_seconds": 60,
                             "timeout_seconds": 5})
    print(f"  POST /api/targets          -> {code} {payload['error']}")
    assert code == 401, "цель заведена без входа"

    print("\n=== 7. открытые пути и страница входа ===")
    code, body, _ = call(secured, "/", raw=True)
    title = re.search(rb"<title>([^<]*)</title>", body).group(1).decode()
    print(f"  GET /        -> {code}, страница {title!r}, {len(body)} байт")
    assert code == 200 and title.startswith("Вход")
    assert b'type="password"' in body, "на форме входа нет поля пароля"
    code, health, _ = call(secured, "/healthz")
    print(f"  GET /healthz -> {code} {health}")
    assert code == 200 and health == {"ok": True}, "healthz раскрывает состояние службы"
    code, icon, _ = call(secured, "/favicon.svg", raw=True)
    print(f"  GET /favicon.svg -> {code}, {len(icon)} байт")
    assert code == 200 and icon.startswith(b"<svg")

    print("\n=== 8. вход по паролю ===")
    code, payload, _ = call(secured, "/api/login", {"password": PASSWORD}, guard=False)
    print(f"  без служебного заголовка -> {code} {payload['error']}")
    assert code == 403, "вход прошёл бы простой формой с чужого сайта"
    code, payload, _ = call(secured, "/api/login", {"password": "не тот"})
    print(f"  неверный пароль -> {code} {payload['error']}")
    assert code == 401
    code, payload, headers = call(secured, "/api/login", {"password": PASSWORD})
    raw_cookie = headers["Set-Cookie"]
    print(f"  верный пароль   -> {code}, cookie: {raw_cookie[:40]}…")
    print("   ", "; ".join(raw_cookie.split("; ")[1:]))
    assert code == 200
    assert "HttpOnly" in raw_cookie, "скрипт на странице сможет прочитать сессию"
    assert "SameSite=Strict" in raw_cookie, "cookie уедет с запросом с чужого сайта"
    assert "Path=/" in raw_cookie and "Max-Age=" in raw_cookie
    session = raw_cookie.split(";")[0]

    code, state, _ = call(secured, "/api/state", cookie=session)
    print(f"  с cookie /api/state -> {code}, вход: {state['auth']}")
    assert code == 200 and state["auth"]["enabled"] and state["auth"]["password_set"]
    code, body, _ = call(secured, "/", cookie=session, raw=True)
    assert b"<title>HTTPSChecker</title>" in body, "после входа должен открываться интерфейс"
    print("  GET / с cookie -> интерфейс, а не форма входа")

    print("\n=== 9. токен для скриптов ===")
    code, state, _ = call(secured, "/api/state", token=TOKEN)
    print(f"  верный токен  -> {code}")
    assert code == 200
    code, payload, _ = call(secured, "/api/state", token="another-" + TOKEN)
    print(f"  чужой токен   -> {code} {payload['error']}")
    assert code == 401
    code, _, _ = call(secured, "/api/targets", {"url": "https://example.com/",
                                                "interval_seconds": 300, "timeout_seconds": 5},
                      token=TOKEN)
    print(f"  POST по токену -> {code} (скрипт может заводить цели)")
    assert code == 200

    print("\n=== 10. ничего не утекает ===")
    # Без этого набор настроек в файле переноса пуст, и «пароля там нет»
    # доказывало бы ровно ничего.
    call(secured, "/api/settings", {"retention_days": 7}, cookie=session)
    secrets = {"пароль": PASSWORD, "токен": TOKEN}
    code, state, _ = call(secured, "/api/state", cookie=session)
    dump = json.dumps(state, ensure_ascii=False)
    code, bundle, _ = call(secured, "/export.json", cookie=session, raw=True)
    bundle = bundle.decode()
    code, csv_body, _ = call(secured, "/export.csv", cookie=session, raw=True)
    for name, value in secrets.items():
        for where, text in (("/api/state", dump), ("/export.json", bundle),
                            ("/export.csv", csv_body.decode("utf-8-sig"))):
            assert value not in text, f"{name} нашёлся в {where}"
    print(f"  {len(dump)} байт состояния, {len(bundle)} байт файла переноса — "
          "ни пароля, ни токена, ни хеша")
    assert "scrypt$" not in dump and "scrypt$" not in bundle, "хеш пароля уехал наружу"
    assert "auth_password_hash" not in bundle
    exported = json.loads(bundle)["settings"]
    print("  состав файла переноса:", ", ".join(exported) or "настроек нет")
    assert exported, "в файле нет ни одной настройки — проверка на утечку пустая"

    # Трассировка в журнале не должна содержать секретов
    call(secured, "/api/history/clear", {"target_id": "не число"}, cookie=session)
    log = os.path.join(home, "errors.log")
    text = open(log, encoding="utf-8").read() if os.path.exists(log) else ""
    print(f"  журнал ошибок: {len(text)} байт, записей о трассировке: {text.count('Traceback')}")
    assert text.count("Traceback") >= 1, "нужна хотя бы одна трассировка, иначе проверка пустая"
    for name, value in secrets.items():
        assert value not in text, f"{name} попал в журнал"
    assert "scrypt$" not in text

    print("\n=== 11. смена пароля сбрасывает сессии ===")
    code, payload, _ = call(secured, "/api/auth", {"password": "FAKE-новый-пароль"}, cookie=session)
    print(f"  без текущего пароля -> {code} {payload.get('error')}")
    assert code == 403, "пароль сменился без подтверждения"
    code, payload, _ = call(secured, "/api/auth",
                            {"current": PASSWORD, "password": "кор"}, cookie=session)
    print(f"  короткий новый      -> {code} {payload['error']}")
    assert code == 400
    other = call(secured, "/api/login", {"password": PASSWORD})[2]["Set-Cookie"].split(";")[0]
    assert call(secured, "/api/state", cookie=other)[0] == 200
    code, payload, headers = call(secured, "/api/auth",
                                  {"current": PASSWORD, "password": "FAKE-новый-пароль"},
                                  cookie=session)
    fresh = headers["Set-Cookie"].split(";")[0]
    print(f"  смена пароля        -> {code}, выдана новая сессия")
    assert code == 200 and fresh != session
    print(f"  сессия сменившего работает: {call(secured, '/api/state', cookie=fresh)[0]}")
    print(f"  старая сессия:              {call(secured, '/api/state', cookie=session)[0]}")
    print(f"  чужая открытая сессия:      {call(secured, '/api/state', cookie=other)[0]}")
    assert call(secured, "/api/state", cookie=fresh)[0] == 200
    assert call(secured, "/api/state", cookie=session)[0] == 401
    assert call(secured, "/api/state", cookie=other)[0] == 401, "смена пароля не выгнала вошедших"
    assert call(secured, "/api/login", {"password": PASSWORD})[0] == 401, "старый пароль ещё работает"
    assert call(secured, "/api/login", {"password": "FAKE-новый-пароль"})[0] == 200

    # Теперь хеш лежит в той же таблице настроек, что и переносимые значения:
    # самое время убедиться, что белый список действительно его не пускает.
    code, state, _ = call(secured, "/api/state", cookie=fresh)
    assert state["auth"]["password_source"] == "настройки"
    bundle = call(secured, "/export.json", cookie=fresh, raw=True)[1].decode()
    print(f"  хеш в базе, а в файле переноса: {', '.join(json.loads(bundle)['settings'])}")
    assert "scrypt$" not in bundle and "auth_password_hash" not in bundle
    assert "FAKE-новый-пароль" not in bundle

    print("\n=== 12. выход ===")
    code, _, headers = call(secured, "/api/logout", {}, cookie=fresh)
    print(f"  POST /api/logout -> {code}, cookie: {headers['Set-Cookie'][:46]}…")
    assert code == 200 and "Max-Age=0" in headers["Set-Cookie"]
    code, payload, _ = call(secured, "/api/state", cookie=fresh)
    print(f"  та же cookie после выхода -> {code} {payload['error']}")
    assert code == 401, "сессия пережила выход"

    print("\n=== 13. без пароля всё работает как раньше ===")
    code, health, _ = call(plain, "/healthz")
    print(f"  /healthz -> {code} {health}")
    assert code == 200 and health["monitoring"] is True, "без пароля healthz показывает состояние"
    code, state, _ = call(plain, "/api/state")
    print(f"  /api/state без всякой cookie -> {code}, вход: {state['auth']}")
    assert code == 200 and state["auth"] == {
        "enabled": False, "password_set": False, "password_source": "",
        "token_set": False, "sessions": 0,
    }
    code, body, _ = call(plain, "/", raw=True)
    assert b"<title>HTTPSChecker</title>" in body, "без пароля сразу открывается интерфейс"
    code, payload, headers = call(plain, "/api/auth", {"password": "FAKE-первый-пароль"})
    print(f"  задание первого пароля без подтверждения -> {code}")
    assert code == 200 and "Set-Cookie" in headers
    new_session = headers["Set-Cookie"].split(";")[0]
    print(f"  теперь без cookie: {call(plain, '/api/state')[0]}, "
          f"с cookie: {call(plain, '/api/state', cookie=new_session)[0]}")
    assert call(plain, "/api/state")[0] == 401 and call(plain, "/api/state", cookie=new_session)[0] == 200
    code, payload, _ = call(plain, "/api/auth", {"current": "FAKE-первый-пароль", "reset": True},
                            cookie=new_session)
    print(f"  снятие пароля -> {code}, /api/state без cookie: {call(plain, '/api/state')[0]}")
    assert code == 200 and call(plain, "/api/state")[0] == 200

    print("\n=== 14. блокировка перебора по HTTP ===")
    codes = [call(secured, "/api/login", {"password": f"мимо-{i}"})[0] for i in range(6)]
    print(f"  шесть попыток подряд -> {codes}")
    assert codes.count(401) == 5 and codes[-1] == 429, "порог блокировки не сработал"
    code, payload, _ = call(secured, "/api/login", {"password": "FAKE-новый-пароль"})
    print(f"  верный пароль во время блокировки -> {code} {payload['error']}")
    assert code == 429, "блокировка обходится верным паролем"

    print("\n=== 15. запрос не отравляет соединение ===")
    # Тело запроса может остаться непрочитанным двумя путями: отказ случился
    # раньше чтения, либо обработчику тело не нужно (toggle, delete, check).
    # Оставленное в сокете, оно разберётся как начало следующего запроса —
    # а браузеры соединения переиспользуют, и пользователь видит «501
    # Unsupported method» после успешного действия. Проверяем на живом
    # сокете: через urllib, который всегда закрывает соединение, не увидеть.
    import socket

    def read_response(stream):
        line = stream.readline()
        if not line:
            return None, {}
        headers = {}
        while True:
            raw = stream.readline()
            if raw in (b"\r\n", b"\n", b""):
                break
            key, _, value = raw.decode("latin-1").partition(":")
            headers[key.strip().lower()] = value.strip()
        stream.read(int(headers.get("content-length", 0)))
        return line.decode().strip(), headers

    def reuse(label, request):
        host, port = secured.removeprefix("http://").split(":")
        sock = socket.create_connection((host, int(port)), timeout=10)
        sock.settimeout(10)
        stream = sock.makefile("rb")
        try:
            sock.sendall(request)
            line, headers = read_response(stream)
            sock.sendall(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            try:
                following = read_response(stream)[0] or "соединение закрыто"
            except OSError:
                following = "соединение закрыто"
            closed = headers.get("connection") == "close"
            print(f"  {label:<30} {line:<26} далее: {following}")
            return line, closed, following
        finally:
            sock.close()

    payload = b'{"url":"https://example.com/","interval_seconds":300,"timeout_seconds":5}'

    def post_raw(path, body, extra=b""):
        return (b"POST " + path + b" HTTP/1.1\r\nHost: 127.0.0.1\r\n" + extra +
                b"Content-Type: application/json\r\n"
                b"Content-Length: %d\r\n\r\n" % len(body)) + body

    for label, request, expect_code in (
        ("отказ без входа", post_raw(b"/api/targets", payload, b"X-HTTPSChecker: 1\r\n"), "401"),
        ("нет служебного заголовка", post_raw(b"/api/targets", payload), "401"),
        ("несуществующий путь", post_raw(b"/api/nope", payload, b"X-HTTPSChecker: 1\r\n"), "404"),
        ("чужой Host", (b"POST /api/targets HTTP/1.1\r\nHost: evil.example\r\n"
                        b"X-HTTPSChecker: 1\r\nContent-Length: %d\r\n\r\n" % len(payload)) + payload,
         "421"),
    ):
        line, closed, following = reuse(label, request)
        assert expect_code in line, f"{label}: пришло {line!r}"
        assert not closed, f"{label}: соединение закрыто, хотя тело можно было дочитать"
        assert following.endswith("200 OK"), (
            f"{label}: следующий запрос по тому же соединению разобран как {following!r}"
        )

    # Удачный запрос к обработчику, которому тело не нужно. Именно этот путь
    # долго был дырой: отказы тело дочитывали, а успешные ответы — нет.
    target_id = call(secured, "/api/state", token=TOKEN)[1]["targets"][0]["id"]
    for label, path in (("toggle", f"/api/targets/{target_id}/toggle"),
                        ("check", f"/api/targets/{target_id}/check"),
                        ("logout", "/api/logout")):
        request = (f"POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nX-HTTPSChecker: 1\r\n"
                   f"Authorization: Bearer {TOKEN}\r\nContent-Type: application/json\r\n"
                   "Content-Length: 2\r\n\r\n{}").encode()
        line, closed, following = reuse(f"успешный {label}", request)
        assert "200" in line, f"{label}: пришло {line!r}"
        assert following.endswith("200 OK"), (
            f"{label}: следующий запрос разобран как {following!r} — "
            "тело осталось в сокете и склеилось со строкой запроса"
        )

    # Тело сверх предела не читается целиком, но пока его размер в пределах
    # разумного, ответ до клиента доходит: файл на пару мегабайт — обычная
    # ошибка человека, и «слишком большой запрос» полезнее обрыва связи.
    oversized = b'{"format":1,"targets":[]' + b" " * (3 * 1024 * 1024) + b"}"
    for label, headers, expect in (
        ("3 МБ без входа", {}, 401),                       # отказ до чтения тела
        ("3 МБ с токеном", {"Authorization": "Bearer " + TOKEN}, 413),  # отказ по пределу
    ):
        request = urllib.request.Request(
            secured + "/api/import", data=oversized, method="POST",
            headers={"X-HTTPSChecker": "1", "Content-Type": "application/json", **headers})
        try:
            urllib.request.urlopen(request, timeout=20)
            raise AssertionError(f"{label}: тело принято")
        except urllib.error.HTTPError as exc:
            print(f"  {label:<30} HTTP/1.1 {exc.code} {json.loads(exc.read())['error']}")
            assert exc.code == expect, f"{label}: пришло {exc.code}"
        except urllib.error.URLError as exc:
            raise AssertionError(f"{label}: ответ до клиента не дошёл ({exc.reason})") from None
    assert call(secured, "/healthz")[0] == 200, "служба не пережила большой запрос"
finally:
    for proc in (locked, plain_proc):
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except Exception:
            proc.kill()
print("\nВСЁ ОК")
