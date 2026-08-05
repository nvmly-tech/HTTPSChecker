"""Уведомления в Telegram о падении и восстановлении целей.

Модуль состоит из трёх частей, которые проверяются независимо:

* TelegramConfig — откуда берутся токен, chat_id и пороги;
* decide()      — чистая функция решения: что делать с очередным результатом;
* TelegramNotifier — очередь и поток отправки.

Отправка идёт через собственный поток намеренно. Воркеров проверок всего
MAX_WORKERS, и время каждой проверки жёстко ограничено; блокировать воркер
на медленном ответе Telegram — значит терять эти ограничения.
"""

from __future__ import annotations

import json
import os
import queue
import ssl
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlparse

from . import APP_NAME, __version__
from .urls import redact_url
from .config import append_error_log, resolve_secret
from .db import Database
from .formatting import iso_to_local
from .models import CheckResult, NotifyState, Target

# Telegram обрезает сообщения длиннее 4096 символов.
MAX_MESSAGE_CHARS = 3500
SEND_TIMEOUT_SECONDS = 10.0
SEND_ATTEMPTS = 3
QUEUE_LIMIT = 200

DEFAULT_THRESHOLD = 2
DEFAULT_REPEAT_MINUTES = 60
DEFAULT_API_BASE = "https://api.telegram.org"

# Ключ в settings -> переменная окружения. Значение из settings (задано через
# интерфейс) перекрывает файл секрета, а тот — переменную окружения; пустое
# значение означает «не задано».
_KEYS = {
    "telegram_token": "TELEGRAM_BOT_TOKEN",
    "telegram_chat_id": "TELEGRAM_CHAT_ID",
    "telegram_threshold": "TELEGRAM_FAIL_THRESHOLD",
    "telegram_repeat_minutes": "TELEGRAM_REPEAT_MINUTES",
    "telegram_enabled": "TELEGRAM_ENABLED",
}

DOWN = "down"
RECOVERED = "recovered"
STILL_DOWN = "still_down"

ALLOWED_API_SCHEMES = ("http", "https")


class _ApiRedirect(urllib.request.HTTPRedirectHandler):
    """Не даёт переходу увести отправку на другую схему."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        if urlparse(newurl).scheme not in ALLOWED_API_SCHEMES:
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _build_opener(context: ssl.SSLContext) -> urllib.request.OpenerDirector:
    """Opener только для http(s).

    build_opener() добавляет FileHandler, FTPHandler и DataHandler — с ними
    адрес API вида file:///… был бы честно открыт, а токен из пути попал бы
    в текст ошибки. Набор перечислен явно, как и в checker.py.
    """
    opener = urllib.request.OpenerDirector()
    for handler in (
        urllib.request.ProxyHandler(),
        urllib.request.HTTPHandler(),
        urllib.request.HTTPSHandler(context=context),
        urllib.request.HTTPDefaultErrorHandler(),
        urllib.request.HTTPErrorProcessor(),
        urllib.request.UnknownHandler(),
        _ApiRedirect(),
    ):
        opener.add_handler(handler)
    return opener


@dataclass(frozen=True)
class TelegramConfig:
    token: str = ""
    chat_id: str = ""
    threshold: int = DEFAULT_THRESHOLD
    repeat_minutes: int = DEFAULT_REPEAT_MINUTES
    enabled: bool = True
    api_base: str = DEFAULT_API_BASE
    # Откуда пришли токен и chat_id — показывается в интерфейсе.
    token_source: str = ""
    chat_source: str = ""

    @property
    def configured(self) -> bool:
        return bool(self.token and self.chat_id)

    def mask(self, text: str) -> str:
        """Убирает токен из текста, который может попасть в журнал или в API.

        Токен лежит в пути URL, а сообщения об ошибках у urllib местами этот
        путь содержат — например, когда адрес API указывает не туда.
        """
        if not text or not self.token:
            return text
        masked = text.replace(self.token, "***")
        # На случай, если в текст попал только идентификатор бота без секрета.
        bot_id, _, secret = self.token.partition(":")
        if secret and bot_id:
            masked = masked.replace(secret, "***")
        return masked

    @property
    def active(self) -> bool:
        return self.configured and self.enabled

    @classmethod
    def load(cls, db: Database) -> "TelegramConfig":
        def resolve(key: str) -> tuple[str, str]:
            """Значение и его источник, от самого приоритетного к запасному."""
            return resolve_secret(db.get_setting(key, ""), _KEYS[key])

        token, token_source = resolve("telegram_token")
        chat_id, chat_source = resolve("telegram_chat_id")
        threshold, _ = resolve("telegram_threshold")
        repeat, _ = resolve("telegram_repeat_minutes")
        enabled, _ = resolve("telegram_enabled")

        return cls(
            token=token,
            chat_id=chat_id,
            threshold=max(1, _to_int(threshold, DEFAULT_THRESHOLD)),
            repeat_minutes=max(0, _to_int(repeat, DEFAULT_REPEAT_MINUTES)),
            enabled=_to_bool(enabled, True),
            api_base=(os.environ.get("TELEGRAM_API_BASE", "") or DEFAULT_API_BASE).rstrip("/"),
            token_source=token_source,
            chat_source=chat_source,
        )


def _to_int(raw: str, default: int) -> int:
    try:
        return int(raw)
    except (TypeError, ValueError):
        return default


def _to_bool(raw: str, default: bool) -> bool:
    if not raw:
        return default
    return raw.strip().lower() not in ("0", "false", "no", "off", "нет")


def decide(
    state: NotifyState,
    result: CheckResult,
    config: TelegramConfig,
    now: Optional[datetime] = None,
) -> tuple[NotifyState, Optional[str]]:
    """Решает, что делать с очередным результатом проверки.

    Чистая функция: ни сети, ни базы. Возвращает новое состояние и событие
    (DOWN / RECOVERED / STILL_DOWN) либо None, если сообщать не о чем.
    """
    now = now or datetime.now(timezone.utc)
    stamp = now.isoformat(timespec="seconds")

    if result.ok:
        if state.state == DOWN:
            return NotifyState(target_id=state.target_id, state="ok", failures=0, since=stamp), RECOVERED
        return NotifyState(target_id=state.target_id, state="ok", failures=0, since=state.since), None

    failures = state.failures + 1

    if state.state != DOWN:
        if failures < config.threshold:
            # Одиночный сбой — ждём подтверждения, чтобы не будить на каждый блип.
            return replace(state, failures=failures), None
        return NotifyState(
            target_id=state.target_id, state=DOWN, failures=failures,
            since=stamp, last_notified=stamp,
        ), DOWN

    if config.repeat_minutes <= 0:
        return replace(state, failures=failures), None

    elapsed = _seconds_since(state.last_notified, now)
    if elapsed is None or elapsed >= config.repeat_minutes * 60:
        return replace(state, failures=failures, last_notified=stamp), STILL_DOWN
    return replace(state, failures=failures), None


def _seconds_since(stamp: Optional[str], now: datetime) -> Optional[float]:
    if not stamp:
        return None
    try:
        return (now - datetime.fromisoformat(stamp)).total_seconds()
    except ValueError:
        return None


def _humanize(seconds: float) -> str:
    minutes = int(seconds // 60)
    if minutes < 60:
        return f"{max(1, minutes)} мин"
    hours, minutes = divmod(minutes, 60)
    if hours < 24:
        return f"{hours} ч {minutes:02d} мин" if minutes else f"{hours} ч"
    days, hours = divmod(hours, 24)
    return f"{days} дн {hours} ч" if hours else f"{days} дн"


def build_message(
    event: str,
    target: Target,
    result: CheckResult,
    state: NotifyState,
    now: Optional[datetime] = None,
) -> str:
    """Текст сообщения. Без разметки — см. комментарий в _send."""
    now = now or datetime.now(timezone.utc)
    url = redact_url(target.url) or target.url
    code = f"HTTP {result.status_code}" if result.status_code else ""
    detail = result.error or code or "нет ответа"
    # Код не дублируем: он часто уже назван в тексте ошибки.
    if code and result.error and code not in result.error:
        detail = f"{code} · {result.error}"

    if event == DOWN:
        head = "🔴 Недоступен"
    elif event == STILL_DOWN:
        downtime = _seconds_since(state.since, now)
        head = "🔴 Всё ещё недоступен" + (f" ({_humanize(downtime)})" if downtime else "")
    else:
        downtime = _seconds_since(state.since, now)
        head = "🟢 Восстановлен" + (f" (был недоступен {_humanize(downtime)})" if downtime else "")
        detail = f"HTTP {result.status_code}" if result.status_code else "ответ получен"

    lines = [head, url, detail]
    if result.response_ms is not None:
        lines[-1] += f" · {result.response_ms} мс"
    lines.append(iso_to_local(result.started_at))
    return "\n".join(lines)[:MAX_MESSAGE_CHARS]


def build_redirect_notice(
    before: "TelegramConfig", after: "TelegramConfig", now: Optional[datetime] = None
) -> str:
    """Предупреждение прежнему получателю о том, что адрес уведомлений сменили.

    Смысл — сделать перенаправление громким. Подменить chat_id может тот, кто
    добрался до настроек, и заметить это иначе трудно: сообщения просто
    перестают приходить, а «перестали приходить» выглядит как «всё в порядке».
    Уходит по прежним настройкам, то есть тому, у кого их и увели.
    """
    now = now or datetime.now(timezone.utc)
    lines = [f"⚠️ {APP_NAME}: настройки уведомлений изменены"]
    if before.chat_id != after.chat_id:
        where = after.chat_id or "не задан"
        lines.append(f"Получатель: {before.chat_id} → {where}")
    if before.token != after.token:
        # Значение токена не называем — ни старое, ни новое.
        lines.append("Токен бота заменён" if after.token else "Токен бота убран")
    lines.append("Это последнее сообщение сюда.")
    lines.append("Если меняли не вы — откройте интерфейс и проверьте настройки.")
    lines.append(iso_to_local(now.isoformat(timespec="seconds")))
    return "\n".join(lines)[:MAX_MESSAGE_CHARS]


class TelegramNotifier:
    """Принимает результаты проверок и отправляет сообщения в отдельном потоке."""

    def __init__(self, db: Database):
        self._db = db
        # В очереди не только текст: сообщение может быть привязано к тем
        # настройкам, которые действовали в момент постановки. Иначе
        # предупреждение о смене адреса ушло бы по новому адресу — то есть
        # тому, кто адрес и подменил.
        self._queue: queue.Queue[Optional[tuple[str, Optional[TelegramConfig]]]] = queue.Queue(
            maxsize=QUEUE_LIMIT
        )
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._last_error: Optional[str] = None
        self._sent = 0

    # ------------------------------------------------------------------ статус

    @property
    def last_error(self) -> Optional[str]:
        with self._lock:
            return self._last_error

    @property
    def sent_count(self) -> int:
        with self._lock:
            return self._sent

    def config(self) -> TelegramConfig:
        return TelegramConfig.load(self._db)

    # ------------------------------------------------------------ жизненный цикл

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="telegram", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        thread = self._thread
        if thread is not None:
            self._queue.put(None)  # разбудить поток, если он ждёт на очереди
            thread.join(timeout=timeout)
        self._thread = None

    # ------------------------------------------------------------------ приём

    def handle(self, target: Target, result: CheckResult) -> None:
        """Вызывается из воркера проверок. Не должна ни падать, ни задерживать."""
        if target.id is None:
            return
        config = self.config()
        state = self._db.get_notify_state(target.id)
        new_state, event = decide(state, result, config)
        if new_state != state:
            self._db.set_notify_state(new_state)
        if event is None or not config.active:
            return
        self.enqueue(build_message(event, target, result, new_state))

    def enqueue(self, text: str, config: Optional[TelegramConfig] = None) -> None:
        """Ставит сообщение в очередь.

        config — настройки, которыми его отправить, вместо текущих. Нужен там,
        где сообщение адресовано именно прежнему получателю.
        """
        try:
            self._queue.put_nowait((text, config))
        except queue.Full:
            # Очередь переполнена — значит Telegram недоступен долго.
            # Теряем сообщение, но не мониторинг.
            self._note_error("очередь уведомлений переполнена, сообщение отброшено")

    def send_now(self, text: str) -> Optional[str]:
        """Синхронная отправка для кнопки «проверить связь». None — успех."""
        config = self.config()
        if not config.configured:
            return "Токен или chat_id не заданы"
        return self._send(config, text)

    # ------------------------------------------------------------------ отправка

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                item = self._queue.get(timeout=0.5)
            except queue.Empty:
                continue
            if item is None:
                break
            text, pinned = item
            if pinned is not None:
                # Привязанное сообщение уходит по прежнему адресу, даже если
                # уведомления только что выключили: выключить их — тоже способ
                # сменить адрес незаметно.
                if not pinned.configured:
                    continue
                config = pinned
            else:
                config = self.config()
                if not config.active:
                    continue
            error = self._send(config, text)
            if error is None:
                with self._lock:
                    self._sent += 1
                    self._last_error = None
            else:
                self._note_error(error)
            # Telegram ограничивает частоту сообщений в один чат.
            self._stop.wait(1.0)

    def _send(self, config: TelegramConfig, text: str) -> Optional[str]:
        error = self._send_raw(config, text)
        # Единая точка: что бы ни оказалось в тексте ошибки, токена там не будет.
        return config.mask(error) if error else None

    def _send_raw(self, config: TelegramConfig, text: str) -> Optional[str]:
        if urlparse(config.api_base).scheme not in ALLOWED_API_SCHEMES:
            return "TELEGRAM_API_BASE должен начинаться с http:// или https://"

        url = f"{config.api_base}/bot{config.token}/sendMessage"
        # Без parse_mode: в текст попадают строки от проверяемого сервера
        # (адрес перехода, сообщение об ошибке), и разметка позволила бы им
        # сломать сообщение или подставить ссылку.
        payload = json.dumps({"chat_id": config.chat_id, "text": text}).encode("utf-8")
        context = ssl.create_default_context()

        for attempt in range(1, SEND_ATTEMPTS + 1):
            request = urllib.request.Request(
                url,
                data=payload,
                method="POST",
                headers={
                    "Content-Type": "application/json",
                    "User-Agent": f"{APP_NAME}/{__version__}",
                },
            )
            try:
                with _build_opener(context).open(request, timeout=SEND_TIMEOUT_SECONDS) as response:
                    response.read(4096)
                return None
            except urllib.error.HTTPError as exc:
                body = _read_body(exc)
                if exc.code == 429 and attempt < SEND_ATTEMPTS:
                    self._stop.wait(_retry_after(body))
                    continue
                return f"Telegram ответил {exc.code}: {_describe(body) or exc.reason}"
            except Exception as exc:  # noqa: BLE001 — сеть даёт разные исключения
                if attempt < SEND_ATTEMPTS:
                    self._stop.wait(2.0 * attempt)
                    continue
                return f"{type(exc).__name__}: {exc}"
        return "не удалось отправить сообщение"

    def _note_error(self, message: str) -> None:
        with self._lock:
            self._last_error = message
        append_error_log(f"Уведомление в Telegram не отправлено: {message}")


def _read_body(exc: urllib.error.HTTPError) -> dict:
    try:
        return json.loads(exc.read(4096).decode("utf-8", "replace"))
    except Exception:  # noqa: BLE001
        return {}


def _describe(body: dict) -> str:
    return str(body.get("description", ""))[:200]


def _retry_after(body: dict) -> float:
    try:
        return min(30.0, float(body.get("parameters", {}).get("retry_after", 1)))
    except (TypeError, ValueError):
        return 1.0
