"""Представление данных: состояния целей, вердикты проверок, сроки и интервалы.

Отделено от веб-слоя намеренно: здесь только преобразование значений в текст,
без HTTP и разметки, поэтому логику можно проверять без поднятия сервера.
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from .config import CERT_WARN_DAYS
from .models import CheckResult, Target

_UNITS = [("секунд", 1), ("минут", 60), ("часов", 3600)]


def csv_safe(value: object) -> object:
    """Обезвреживает ячейку, которую Excel мог бы принять за формулу.

    Значение, начинающееся с =, +, -, @, таба или возврата каретки,
    в Excel и LibreOffice исполняется при открытии файла.
    """
    if not isinstance(value, str) or not value:
        return value
    if value[0] in "=+-@\t\r":
        return "'" + value
    return value


def format_interval(seconds: int) -> str:
    if seconds % 3600 == 0 and seconds >= 3600:
        return f"{seconds // 3600} ч"
    if seconds % 60 == 0 and seconds >= 60:
        return f"{seconds // 60} мин"
    return f"{seconds} с"


def format_countdown(seconds: Optional[float]) -> str:
    if seconds is None:
        return "—"
    total = int(seconds)
    if total >= 3600:
        return f"{total // 3600:d}:{(total % 3600) // 60:02d}:{total % 60:02d}"
    return f"{total // 60:02d}:{total % 60:02d}"


def iso_to_local(value: Optional[str]) -> str:
    if not value:
        return "—"
    try:
        return datetime.fromisoformat(value).astimezone().strftime("%d.%m.%Y %H:%M:%S")
    except ValueError:
        return value


def split_interval(seconds: int) -> tuple[int, str]:
    """Подбирает наиболее наглядную единицу измерения для интервала."""
    for label, factor in reversed(_UNITS):
        if factor > 1 and seconds >= factor and seconds % factor == 0:
            return seconds // factor, label
    return seconds, _UNITS[0][0]


def target_state(target: Target) -> tuple[str, str]:
    """Текст и метка состояния цели по её последней проверке."""
    if not target.enabled:
        return "выключен", "off"
    if target.last_ok is None:
        return "нет данных", ""
    if target.last_ok:
        # Успех без проверки сертификата — не то же самое, что успех с ней.
        if target.last_verify_tls is False:
            return "доступен, TLS не проверен", "warn"
        return "доступен", "ok"
    return "ошибка", "fail"


def check_verdict(row: CheckResult) -> str:
    if not row.ok:
        return "СБОЙ"
    return "OK*" if row.verify_tls is False else "OK"


def check_tag(row: CheckResult) -> str:
    """Метка строки истории: провал, предупреждение или норма."""
    if not row.ok:
        return "fail"
    days = row.cert_days_left
    if row.verify_tls is False or (days is not None and days < CERT_WARN_DAYS):
        return "warn"
    return "ok"


def format_cert(row: CheckResult, date_text: Optional[str] = None) -> str:
    """Срок действия сертификата; отрицательный остаток означает «истёк»."""
    days = row.cert_days_left
    if days is None:
        return "—"
    on = date_text if date_text is not None else iso_to_local(row.cert_expires_at)[:10]
    if days < 0:
        return f"истёк {on} ({-days} дн. назад)"
    return f"{on} ({days} дн.)"
