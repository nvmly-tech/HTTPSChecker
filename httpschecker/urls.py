"""Разбор и проверка адресов — без единого обращения к сети.

Раньше эти функции жили в checker.py, и из-за одной из них (redact_url,
маскировка пароля при записи в историю) слой хранилища зависел от слоя
проверок: `import httpschecker.db` тянул за собой ssl, socket и весь
urllib — ровно чтобы обработать строку. Здесь только работа со строкой,
поэтому модуль ничего тяжёлого не подключает.
"""

from __future__ import annotations

from urllib.parse import urlparse, urlsplit, urlunsplit

from .config import MAX_URL_CHARS

# Единственные схемы, которые приложению вообще позволено открывать.
ALLOWED_SCHEMES = ("http", "https")


def normalize_url(url: str) -> str:
    """Дописывает схему, если пользователь ввёл голый хост."""
    url = url.strip()
    if not url:
        return url
    if "://" not in url:
        url = "https://" + url
    return url


def redact_url(url: str | None) -> str | None:
    """Прячет пароль в адресе вида https://user:secret@host/.

    Логин оставляем — по нему цель узнаётся, секретом он не является.
    Применяется везде, где адрес показывается или выгружается.
    """
    if not url or "@" not in url:
        return url
    try:
        parsed = urlsplit(url)
        if not parsed.password:
            return url
        # hostname и port разбираются лениво и тоже могут бросить ValueError,
        # поэтому весь разбор идёт под одним try.
        host = parsed.hostname or ""
        if parsed.port:
            host = f"{host}:{parsed.port}"
        netloc = f"{parsed.username or ''}:***@{host}"
        return urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment))
    except ValueError:
        # Адрес не разбирается (например, битый порт) — прячем всё до «@».
        head, _, rest = url.partition("@")
        scheme, sep, _ = head.partition("//")
        return f"{scheme}{sep}***@{rest}"


def validate_url(url: str) -> str | None:
    """Возвращает текст ошибки или None, если URL пригоден."""
    if len(url) > MAX_URL_CHARS:
        return f"Адрес длиннее {MAX_URL_CHARS} символов"
    parsed = urlparse(url)
    if parsed.scheme not in ALLOWED_SCHEMES:
        return "Схема должна быть http или https"
    if not parsed.hostname:
        return "В адресе не указан хост"
    try:
        has_credentials = bool(parsed.username or parsed.password)
    except ValueError:
        has_credentials = False
    if has_credentials:
        # urllib и так не умеет userinfo: «user:pass@host» уходит в DNS целиком
        # и проверка падает. Зато пароль оседал бы в базе и выгрузках открытым.
        return "Логин и пароль в адресе не поддерживаются — уберите часть до «@»"
    return None
