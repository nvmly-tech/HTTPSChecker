"""Вход в интерфейс: пароль, сессии, защита от перебора и токен для скриптов.

HTTP здесь нет намеренно — всё, что ниже, проверяется напрямую, без сервера.

Почему сессия, а не HTTP Basic. Проверка пароля стоит около 70 мс, и это не
недостаток, а весь смысл scrypt: столько же она стоит и для перебирающего.
Но страница опрашивает API каждые три секунды, и проверять пароль на каждом
запросе — значит жечь на этом заметную долю ядра без всякой пользы. Пароль
проверяется один раз, при входе; дальше работает случайный идентификатор
сессии, сравнение которого стоит микросекунды.

Хеш хранится в самоописывающемся виде — с параметрами стоимости внутри
строки. Это нужно, чтобы позже ужесточить их, не обесценив уже заданные
пароли: старый хеш останется проверяемым по своим параметрам.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Optional

from .config import (
    LOCKOUT_SECONDS,
    LOGIN_ATTEMPTS,
    MAX_SESSIONS,
    MIN_PASSWORD_CHARS,
    SESSION_TTL_SECONDS,
    resolve_secret,
)
from .db import Database

# Стоимость по умолчанию. N=16384, r=8 — классический набор из статьи о scrypt;
# на обычной машине это ~70 мс и 16 МиБ памяти на одну проверку.
_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SALT_BYTES = 16
_KEY_BYTES = 32

# Потолок памяти на одну проверку. Параметры берутся из хранимой строки, а её
# может задать кто-то другой (переменная окружения, чужой файл): без потолка
# N=2**30 в чужом хеше означал бы не отказ во входе, а съеденную память.
_MAX_MEMORY_BYTES = 64 * 1024 * 1024

SETTING_HASH = "auth_password_hash"
ENV_HASH = "HTTPSCHECKER_PASSWORD_HASH"
ENV_PASSWORD = "HTTPSCHECKER_PASSWORD"
ENV_TOKEN = "HTTPSCHECKER_API_TOKEN"


# ---------------------------------------------------------------------- пароль


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def _affordable(n: int, r: int, p: int) -> bool:
    """Параметры стоимости, которые мы согласны считать."""
    if n < 2 or n & (n - 1):  # N обязан быть степенью двойки, иначе scrypt откажет
        return False
    if not 1 <= r <= 32 or not 1 <= p <= 16:
        return False
    return 128 * n * r * p <= _MAX_MEMORY_BYTES


def _derive(password: str, salt: bytes, n: int, r: int, p: int, length: int) -> bytes:
    return hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        dklen=length,
        maxmem=_MAX_MEMORY_BYTES,
    )


def hash_password(
    password: str, n: int = _SCRYPT_N, r: int = _SCRYPT_R, p: int = _SCRYPT_P
) -> str:
    """Хеш в формате scrypt$N$r$p$соль$ключ (соль и ключ — base64)."""
    if not _affordable(n, r, p):
        raise ValueError("недопустимые параметры стоимости scrypt")
    salt = secrets.token_bytes(_SALT_BYTES)
    key = _derive(password, salt, n, r, p, _KEY_BYTES)
    return "$".join(("scrypt", str(n), str(r), str(p), _b64(salt), _b64(key)))


def verify_password(stored: str, password: str) -> bool:
    """Сходится ли пароль с хранимым хешем. Испорченная строка — просто «нет»."""
    try:
        kind, raw_n, raw_r, raw_p, raw_salt, raw_key = (stored or "").split("$")
        if kind != "scrypt":
            return False
        n, r, p = int(raw_n), int(raw_r), int(raw_p)
        salt, expected = _unb64(raw_salt), _unb64(raw_key)
    except (ValueError, binascii.Error):
        # Хеш мог прийти из переменной окружения или из чужого файла: любая
        # неожиданность в нём — отказ во входе, а не исключение на весь запрос.
        return False
    if not _affordable(n, r, p) or not salt or not expected:
        return False
    try:
        actual = _derive(password, salt, n, r, p, len(expected))
    except ValueError:
        return False
    return hmac.compare_digest(actual, expected)


def password_problem(password: str) -> str:
    """Почему такой пароль не годится; пустая строка — годится."""
    if len(password) < MIN_PASSWORD_CHARS:
        return f"Пароль короче {MIN_PASSWORD_CHARS} символов"
    return ""


# Хеширование пароля из переменной окружения стоит те же 70 мс, а настройки
# перечитываются на каждый запрос — считаем один раз и держим результат.
# Открытый пароль в памяти новой утечкой не является: он и так лежит в
# окружении процесса, откуда его сюда и взяли.
_plain_lock = threading.Lock()
_plain_cache: tuple[str, str] = ("", "")


def _hash_of_plain(password: str) -> str:
    global _plain_cache
    with _plain_lock:
        cached_password, cached_hash = _plain_cache
        if cached_hash and hmac.compare_digest(
            cached_password.encode("utf-8"), password.encode("utf-8")
        ):
            return cached_hash
    value = hash_password(password)
    with _plain_lock:
        _plain_cache = (password, value)
    return value


# --------------------------------------------------------------------- настройки


@dataclass(frozen=True)
class AuthConfig:
    """Откуда берутся пароль и токен. Наружу отдаётся только признак «задан»."""

    password_hash: str = ""
    password_source: str = ""
    token: str = ""
    token_source: str = ""

    @property
    def has_password(self) -> bool:
        return bool(self.password_hash)

    @property
    def enabled(self) -> bool:
        """Проверять ли вход вообще.

        Один только токен тоже включает проверку. Если бы он молча ничего не
        значил без пароля, служба, которую владелец считает закрытой, осталась
        бы открытой — это худший из возможных исходов.
        """
        return bool(self.password_hash or self.token)

    @classmethod
    def load(cls, db: Database) -> "AuthConfig":
        stored = db.get_setting(SETTING_HASH, "")
        password_hash, source = resolve_secret(stored, ENV_HASH)
        if not password_hash:
            # Открытый пароль — для удобства compose. В базу он не попадает
            # никогда: хранится только производный от него хеш, и только в памяти.
            plain, plain_source = resolve_secret("", ENV_PASSWORD)
            if plain:
                password_hash, source = _hash_of_plain(plain), plain_source
        token, token_source = resolve_secret("", ENV_TOKEN)
        return cls(
            password_hash=password_hash,
            password_source=source,
            token=token,
            token_source=token_source,
        )


def _wire_bytes(text: str) -> bytes:
    """Байты, которые прислал клиент.

    Заголовки http.server декодирует как latin-1, то есть каждый символ строки
    — это ровно один байт с провода, и обратное кодирование возвращает их без
    искажений. Через utf-8 сошёлся бы только чисто латинский токен. Запасной
    путь — для строк, собранных в коде, а не пришедших по сети: такие латиницей
    не кодируются, и брать их надо как есть.
    """
    try:
        return text.encode("latin-1")
    except UnicodeEncodeError:
        return text.encode("utf-8")


def token_matches(config: AuthConfig, header: Optional[str]) -> bool:
    """Проверяет заголовок Authorization: Bearer <токен>.

    Токен не хешируется: он и так случайный, а перебирать 256 бит энтропии
    некому. Сравнение всё равно постоянного времени — дешевле, чем думать,
    достаточно ли энтропии.
    """
    if not config.token:
        return False
    scheme, _, value = (header or "").partition(" ")
    if scheme.strip().lower() != "bearer":
        return False
    # Сравниваем байты, а не строки: compare_digest на строках требует ASCII
    # и на кириллическом токене возбудил бы TypeError — то есть 500 на каждый
    # запрос вместо отказа.
    return hmac.compare_digest(_wire_bytes(value.strip()), config.token.encode("utf-8"))


# ---------------------------------------------------------------------- сессии


class SessionStore:
    """Выданные сессии. Только в памяти: перезапуск службы — это разлогин.

    Хранить их в базе значило бы получить файл, кража которого даёт вход без
    пароля. Для службы, которую перезапускают раз в месяц, обмен честный.
    """

    def __init__(self, ttl: float = SESSION_TTL_SECONDS, limit: int = MAX_SESSIONS):
        self._ttl = ttl
        self._limit = limit
        self._lock = threading.Lock()
        self._expires: dict[str, float] = {}

    def create(self, now: Optional[float] = None) -> str:
        now = time.monotonic() if now is None else now
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._sweep(now)
            while len(self._expires) >= self._limit:
                # Вытесняем ближайшую к истечению: поток входов не должен
                # раздувать словарь без предела.
                oldest = min(self._expires, key=self._expires.__getitem__)
                del self._expires[oldest]
            self._expires[token] = now + self._ttl
        return token

    def validate(self, token: str, now: Optional[float] = None) -> bool:
        """Действительна ли сессия. Успешная проверка продлевает срок."""
        if not token:
            return False
        now = time.monotonic() if now is None else now
        with self._lock:
            expires = self._expires.get(token)
            if expires is None:
                return False
            if expires <= now:
                del self._expires[token]
                return False
            self._expires[token] = now + self._ttl
            return True

    def drop(self, token: str) -> None:
        with self._lock:
            self._expires.pop(token, None)

    def drop_all(self) -> None:
        """Вызывается при смене пароля: иначе смена не выгоняет уже вошедших."""
        with self._lock:
            self._expires.clear()

    def count(self, now: Optional[float] = None) -> int:
        now = time.monotonic() if now is None else now
        with self._lock:
            self._sweep(now)
            return len(self._expires)

    def _sweep(self, now: float) -> None:
        for token in [t for t, exp in self._expires.items() if exp <= now]:
            del self._expires[token]


# ------------------------------------------------------------ защита от перебора


class LoginGuard:
    """Блокирует вход с адреса после нескольких неудач подряд.

    Адрес берётся из сокета, а не из X-Forwarded-For: этот заголовок задаёт
    клиент, и доверять ему значило бы дать перебирающему новый «адрес» на
    каждую попытку. Обратная сторона — за прокси все клиенты выглядят одним
    адресом, и блокировка становится общей; об этом сказано в README.
    """

    def __init__(
        self,
        attempts: int = LOGIN_ATTEMPTS,
        lockout: float = LOCKOUT_SECONDS,
        limit: int = 1024,
    ):
        self._attempts = attempts
        self._lockout = lockout
        self._limit = limit
        self._lock = threading.Lock()
        self._fails: dict[str, tuple[int, float]] = {}

    def retry_after(self, address: str, now: Optional[float] = None) -> float:
        """Сколько секунд осталось ждать; 0 — можно пробовать."""
        now = time.monotonic() if now is None else now
        with self._lock:
            count, last = self._fails.get(address, (0, 0.0))
            if count < self._attempts:
                return 0.0
            left = last + self._lockout - now
            if left <= 0:
                del self._fails[address]
                return 0.0
            return left

    def failure(self, address: str, now: Optional[float] = None) -> None:
        now = time.monotonic() if now is None else now
        with self._lock:
            self._sweep(now)
            count, _ = self._fails.get(address, (0, 0.0))
            self._fails[address] = (count + 1, now)

    def success(self, address: str) -> None:
        with self._lock:
            self._fails.pop(address, None)

    def _sweep(self, now: float) -> None:
        if len(self._fails) < self._limit:
            return
        stale = [a for a, (_, last) in self._fails.items() if last + self._lockout <= now]
        for address in stale:
            del self._fails[address]
        if len(self._fails) >= self._limit:
            # Все записи свежие — значит идёт распределённый перебор. Место
            # освобождаем от самых старых: терять счётчик хуже, чем словарь,
            # но неограниченный словарь хуже обоих.
            for address in sorted(self._fails, key=lambda a: self._fails[a][1])[: self._limit // 4]:
                del self._fails[address]
