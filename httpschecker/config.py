"""Пути к пользовательским данным, значения по умолчанию, чтение секретов.

Нижний слой: модуль не импортирует ничего из соседей и потому доступен всем.
"""

from __future__ import annotations

import os
import re
import sys
import threading
from datetime import datetime
from pathlib import Path

from . import APP_NAME

def env_int(name: str, default: int) -> int:
    """Целое из переменной окружения; при мусоре — умолчание и жалоба в вывод."""
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        print(f"{name}={raw!r} — не число, беру {default}", file=sys.stderr, flush=True)
        return default


DEFAULT_INTERVAL_SECONDS = 300
DEFAULT_TIMEOUT_SECONDS = 10.0
DEFAULT_RETENTION_DAYS = 30
# Десять лет. Ограничение не косметическое: на очень больших значениях
# timedelta при вычислении границы очистки переполняется.
MAX_RETENTION_DAYS = 3650
MIN_INTERVAL_SECONDS = 5
MAX_WORKERS = 8
USER_AGENT = f"{APP_NAME}/1.0 (+https://localhost)"

# Пределы на длину того, что приходит извне и оседает в базе.
# Заголовок ответа может быть до 64 КБ — без обрезки такой Location
# добавлял бы по 64 КБ на каждую запись истории.
MAX_URL_CHARS = 2048
MAX_ERROR_CHARS = 512
MAX_LOG_BYTES = 512 * 1024

# За сколько дней до истечения сертификата подсвечивать запись в истории.
CERT_WARN_DAYS = 14

# Границы настроек уведомлений. Вынесены сюда, чтобы маршрут API и импорт
# из файла проверяли значения одинаково, а не каждый по-своему.
MAX_NOTIFY_THRESHOLD = 100
MAX_REPEAT_MINUTES = 10080  # неделя

# Сколько целей держать всего. Планировщик перебирает весь список раз в секунду,
# и при нескольких тысячах целей одна эта выборка занимает уже заметную долю
# ядра. Предела на файл импорта для этого мало: повторными импортами целей
# накапливается сколько угодно, — поэтому предел общий и проверяется при каждом
# добавлении. Тем же числом ограничен и файл: список длиннее в базу всё равно
# не поместится, и отказать до разбора дешевле.
MAX_TARGETS = 100

# Веб-версия. Умолчание — петля: пароль включается по желанию, и служба без
# него, доступная из сети, становится чужим инструментом для запросов от вашего
# имени. В контейнере это переопределяется на 0.0.0.0 (иначе проброс порта не
# работает), а ограничение обеспечивается публикацией порта на 127.0.0.1.
WEB_PORT = 55667
WEB_BIND = "127.0.0.1"

# Вход в интерфейс. Значения здесь, а не в auth.py, по той же причине, по какой
# здесь границы уведомлений: их читает и веб-слой, и модуль входа.
# Срок жизни сессии. Полсуток — чтобы рабочий день не прерывался повторным
# входом, но оставленная открытой вкладка не жила вечно.
SESSION_TTL_SECONDS = 12 * 60 * 60
# Потолок числа сессий. Каждая — это запись в словаре, но без предела поток
# входов раздул бы его неограниченно; при переполнении вытесняется самая старая.
MAX_SESSIONS = 64
# Сколько неудачных попыток подряд с одного адреса допустимо и на сколько
# затем закрывается вход. Проверка пароля стоит ~70 мс, то есть перебор и без
# того медленный; блокировка добивает остаток смысла в нём.
LOGIN_ATTEMPTS = 5
LOCKOUT_SECONDS = 15 * 60
SESSION_COOKIE = "httpschecker_session"
# Короткий пароль обесценивает всё остальное: перебор идёт не через сеть,
# а по украденному хешу, и там 70 мс на попытку уже никого не держат.
MIN_PASSWORD_CHARS = 8

# Имена, с которыми разрешено обращаться к службе. Проверка нужна против
# перепривязки DNS: чужая страница может завести домен, который сначала ведёт
# на её адрес, а потом на 127.0.0.1 — и тогда браузер считает её тем же
# источником, обходя разом и привязку к петле, и защиту от подделки запросов.
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

# Сколько соединений обслуживать одновременно. На каждое приходится поток,
# и без предела десяток тысяч подключений исчерпал бы память ещё до того,
# как служба успела бы что-то ответить.
MAX_CONNECTIONS = 64
# Сколько ждать данных в соединении, прежде чем закрыть его. Без этого
# подключившийся и молчащий клиент удерживает поток бесконечно.
CONNECTION_TIMEOUT_SECONDS = 30
# Очередь принятых, но ещё не обслуженных подключений.
LISTEN_BACKLOG = 32

# Надзор за собой. Служба — один процесс, и restart: unless-stopped поднимает её
# после падения, но не после зависания: политика перезапуска смотрит на код
# выхода, а не на HEALTHCHECK. Поэтому зависание нужно превратить в падение.
#
# Планировщик тикает раз в секунду. Молчание дольше минуты — это уже не задержка,
# а остановка: он либо умер, либо стоит на блокировке.
STALL_SECONDS = env_int("HTTPSCHECKER_STALL_SECONDS", 60)
# Через сколько секунд подтверждённого зависания выходить, чтобы Docker поднял
# заново. Больше порога отчёта намеренно: сообщать о неполадке лучше рано,
# а перезапускать — поздно, потому что перезапуск сам по себе разрушителен.
# Ноль отключает надзор.
WATCHDOG_SECONDS = env_int("HTTPSCHECKER_WATCHDOG_SECONDS", 180)
# Как часто сторож смотрит на службу.
WATCHDOG_INTERVAL_SECONDS = env_int("HTTPSCHECKER_WATCHDOG_INTERVAL", 10)


def env_flag(name: str, default: bool = False) -> bool:
    """Булево значение из переменной окружения."""
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    return raw not in ("0", "false", "no", "off", "нет")


def allowed_hosts() -> frozenset[str]:
    """Петля плюс имена из HTTPSCHECKER_ALLOWED_HOSTS (через запятую).

    Расширять список нужно при работе за обратным прокси: туда браузер
    придёт с доменным именем, а не с 127.0.0.1.
    """
    extra = os.environ.get("HTTPSCHECKER_ALLOWED_HOSTS", "")
    names = {part.strip().lower() for part in extra.split(",") if part.strip()}
    return frozenset(LOOPBACK_HOSTS | names)


def data_dir() -> Path:
    """Каталог для БД: %APPDATA%\\HTTPSChecker на Windows, XDG-каталог на прочих ОС."""
    if sys.platform == "win32":
        base = Path(os.environ.get("APPDATA") or Path.home() / "AppData" / "Roaming")
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
    path = base / APP_NAME
    path.mkdir(parents=True, exist_ok=True)
    return path


def db_path() -> Path:
    """Путь к файлу БД. Переопределяется переменной окружения HTTPSCHECKER_DB."""
    override = os.environ.get("HTTPSCHECKER_DB")
    if override:
        p = Path(override).expanduser()
        p.parent.mkdir(parents=True, exist_ok=True)
        return p
    return data_dir() / "history.db"


def log_path() -> Path:
    """Файл журнала ошибок — рядом с базой."""
    return db_path().parent / "errors.log"


# Управляющие символы, кроме табуляции и перевода строки: на них держится
# читаемость traceback, а вот возврат каретки и escape-последовательности —
# нет. \x7f-\x9f — это DEL и однобайтовые управляющие C1.
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def safe_log_text(text: str, limit: int = 1000) -> str:
    """Обезвреживает текст перед записью в журнал.

    Строку запроса и заголовки задаёт клиент, а журнал читают в терминале:
    escape-последовательности умеют перекрашивать вывод, чистить экран и
    прятать строки, а возврат каретки — затирать уже написанное.
    """
    if not text:
        return text
    cleaned = _CONTROL_CHARS.sub(lambda m: f"\\x{ord(m.group()):02x}", text)
    return cleaned if len(cleaned) <= limit else cleaned[:limit] + "…"


def append_error_log(message: str) -> Path:
    """Дописывает запись в журнал и возвращает путь к нему.

    Traceback не показываем пользователю целиком — там пути и структура
    каталогов; наружу уходит короткое сообщение со ссылкой на этот файл.
    """
    path = log_path()
    stamp = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S")
    try:
        if path.exists() and path.stat().st_size > MAX_LOG_BYTES:
            path.replace(path.with_suffix(".log.old"))
        with open(path, "a", encoding="utf-8") as fh:
            # В трассировку попадают строки от чужих серверов, а файл потом
            # читают в терминале — управляющие символы обезвреживаем и здесь.
            fh.write(f"\n===== {stamp} =====\n{safe_log_text(message, limit=20000)}\n")
    except OSError:
        pass  # некуда писать — не повод падать ещё раз
    return path


# Кэш прочитанных файлов с секретами. Настройки перечитываются часто — на каждый
# результат проверки и на каждый запрос к службе, — а секрет меняется раз в
# жизни: читать файл каждый раз незачем. Ключ кэша — время изменения и размер,
# так что подмена файла подхватывается без перезапуска.
_file_lock = threading.Lock()
_file_cache: dict[str, tuple[int, int, str]] = {}
_file_complaints: set[str] = set()


def read_secret_file(path: str) -> str:
    """Значение секрета из файла; пустая строка, если прочитать не удалось."""
    try:
        info = os.stat(path)
        stamp = (info.st_mtime_ns, info.st_size)
        with _file_lock:
            cached = _file_cache.get(path)
            if cached is not None and cached[:2] == stamp:
                return cached[2]
        with open(path, encoding="utf-8") as handle:
            value = handle.read().strip()
        with _file_lock:
            _file_cache[path] = (*stamp, value)
            _file_complaints.discard(path)
        return value
    except OSError as exc:
        # Жалуемся один раз на путь: иначе журнал заполнится за минуты.
        with _file_lock:
            first = path not in _file_complaints
            _file_complaints.add(path)
        if first:
            append_error_log(f"Не удалось прочитать секрет из {path}: {exc}")
        return ""


def resolve_secret(
    stored: str, env_name: str, sources: tuple[str, str, str] = ("настройки", "файл", "env")
) -> tuple[str, str]:
    """Значение и его источник: настройки → файл *_FILE → переменная окружения.

    Соглашение *_FILE: в окружении остаётся путь, а не сам секрет, поэтому он
    не виден ни в docker inspect, ни в /proc/1/environ. Порядок общий для
    токена бота и пароля от интерфейса — заданное через интерфейс перекрывает
    файл, а тот перекрывает переменную.
    """
    stored = (stored or "").strip()
    if stored:
        return stored, sources[0]
    path = (os.environ.get(env_name + "_FILE", "") or "").strip()
    if path:
        value = read_secret_file(path)
        if value:
            return value, sources[1]
    env = (os.environ.get(env_name, "") or "").strip()
    return env, sources[2] if env else ""
