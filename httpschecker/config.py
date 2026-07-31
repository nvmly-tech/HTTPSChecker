"""Пути к пользовательским данным и значения по умолчанию."""

from __future__ import annotations

import os
import re
import sys
from datetime import datetime
from pathlib import Path

from . import APP_NAME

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

# Сколько целей принимать из одного файла. Планировщик перебирает весь список
# раз в секунду, и при нескольких тысячах целей одна эта выборка занимает уже
# заметную долю ядра. Предел превращает «один запрос — тысячи целей» обратно
# в осознанное действие.
MAX_IMPORT_TARGETS = 1000

# Веб-версия. Умолчание — петля: у интерфейса нет аутентификации, и служба,
# доступная из сети, становится чужим инструментом для запросов от вашего имени.
# В контейнере это переопределяется на 0.0.0.0 (иначе проброс порта не работает),
# а ограничение обеспечивается публикацией порта на 127.0.0.1.
WEB_PORT = 55667
WEB_BIND = "127.0.0.1"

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
