"""Модели данных приложения."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

from .config import DEFAULT_INTERVAL_SECONDS, DEFAULT_TIMEOUT_SECONDS


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class Target:
    """Проверяемый адрес и параметры его проверки."""

    url: str
    id: Optional[int] = None
    interval_seconds: int = DEFAULT_INTERVAL_SECONDS
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    method: str = "GET"
    # Если задан — успехом считается только точное совпадение кода ответа.
    expected_status: Optional[int] = None
    verify_tls: bool = True
    follow_redirects: bool = True
    # Позволить серверу увести проверку на адрес внутренней сети.
    # По умолчанию запрещено: сам адрес цели при этом может быть любым.
    allow_private_redirects: bool = False
    enabled: bool = True
    created_at: str = field(default_factory=utc_now_iso)

    # Денормализованные поля последней проверки (заполняются при чтении списка).
    last_started_at: Optional[str] = None
    last_ok: Optional[bool] = None
    last_status_code: Optional[int] = None
    last_response_ms: Optional[int] = None
    last_error: Optional[str] = None
    last_verify_tls: Optional[bool] = None


@dataclass(frozen=True)
class NotifyState:
    """Что уже сообщено по цели — чтобы не слать одно и то же повторно.

    Хранится в базе, а не в памяти: перезапуск службы во время аварии иначе
    порождал бы второе уведомление о том же сбое.
    """

    target_id: int
    state: str = "ok"                     # 'ok' | 'down'
    failures: int = 0                     # неудач подряд
    since: Optional[str] = None           # когда перешли в текущее состояние
    last_notified: Optional[str] = None   # когда последний раз отправляли


@dataclass
class CheckResult:
    """Результат одной проверки — строка истории."""

    target_id: int
    started_at: str
    ok: bool
    id: Optional[int] = None
    status_code: Optional[int] = None
    response_ms: Optional[int] = None
    final_url: Optional[str] = None
    error: Optional[str] = None
    cert_expires_at: Optional[str] = None
    cert_days_left: Optional[int] = None
    # Проверялась ли подлинность сертификата. None — запись, сделанная
    # версией приложения, которая этого не фиксировала.
    verify_tls: Optional[bool] = None
