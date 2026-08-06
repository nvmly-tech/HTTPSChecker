"""Веб-интерфейс: тот же движок проверок, управление через HTTP.

Собран на http.server из стандартной библиотеки — приложение остаётся без
внешних зависимостей, а образ получается минимальным. Страница отдаётся
одним документом, без внешних ресурсов: контейнеру не нужен доступ в интернет
ради шрифтов и скриптов.
"""

from __future__ import annotations

import io
import json
import re
import sys
import threading
import traceback
from collections import deque
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Optional
from urllib.parse import parse_qs, urlparse

from . import APP_NAME, __version__
from .urls import normalize_url, redact_url, validate_url
from .auth import (
    SETTING_HASH,
    AuthConfig,
    LoginGuard,
    SessionStore,
    hash_password,
    password_problem,
    token_matches,
    verify_password,
)
from .config import (
    CONNECTION_TIMEOUT_SECONDS,
    DEFAULT_RETENTION_DAYS,
    LISTEN_BACKLOG,
    MAX_CONNECTIONS,
    MAX_RETENTION_DAYS,
    MAX_TARGETS,
    MIN_INTERVAL_SECONDS,
    SESSION_COOKIE,
    SESSION_TTL_SECONDS,
    STALL_SECONDS,
    allowed_hosts,
    append_error_log,
    env_flag,
    safe_log_text,
)
from .db import Database
from .export import write_history_csv
from .formatting import check_tag, check_verdict, format_cert, format_interval, target_state
from .models import CheckResult, Target
from .notifications import TelegramConfig, TelegramNotifier, build_redirect_notice
from .scheduler import Scheduler
from .transfer import EXPORT_FILENAME, TransferError, export_bundle, import_bundle
from .web_page import DATA_CSP, FAVICON, LOGIN_CSP, LOGIN_PAGE, PAGE, PAGE_CSP

_HISTORY_LIMIT = 500
_MAX_BODY_BYTES = 64 * 1024
# Импорт — единственный случай, когда тело законно большое: сотня адресов
# не умещается в предел, рассчитанный на короткие формы.
_MAX_IMPORT_BYTES = 1024 * 1024
# Сколько дочитывать у отвергнутого запроса (см. _drain_body). С запасом над
# пределом импорта: файл на пару мегабайт — обычная ошибка человека, и на неё
# лучше ответить «слишком большой запрос», чем оборвать соединение.
_MAX_DRAIN_BYTES = 8 * 1024 * 1024
# Заголовок, который нельзя подделать простой формой с чужого сайта: браузер
# потребует preflight-запрос и получит отказ. Дешёвая защита от CSRF; вместе
# с SameSite=Strict на cookie сессии это два независимых рубежа.
_GUARD_HEADER = "X-HTTPSChecker"

# Пути, доступные без входа. /healthz нужен HEALTHCHECK контейнера, иконку
# браузер просит сам ещё до всякой страницы, /api/login — сама форма входа,
# а «/» отдаёт страницу входа вместо интерфейса (решает _page).
_OPEN_PATHS = (
    r"^/$",
    r"^/healthz$",
    r"^/favicon\.(svg|ico)$",
    r"^/api/login$",
)


def request_host(raw: Optional[str]) -> str:
    """Имя из заголовка Host без порта, в нижнем регистре."""
    host = (raw or "").strip()
    if host.startswith("["):  # IPv6 в скобках: [::1]:55667
        return host[1:].split("]", 1)[0].lower()
    if host.count(":") == 1:  # host:port; голый IPv6 содержит больше двоеточий
        host = host.rsplit(":", 1)[0]
    return host.lower()


class ApiError(Exception):
    """Ошибка, которую нужно показать пользователю как есть."""

    def __init__(self, message: str, status: int = HTTPStatus.BAD_REQUEST):
        super().__init__(message)
        self.status = status


class WebApp:
    """Состояние службы: база, планировщик и лента последних событий."""

    def __init__(self, db: Database):
        self.db = db
        self.notifier = TelegramNotifier(db)
        self.scheduler = Scheduler(db, on_result=self._on_result, notifier=self.notifier)
        self.sessions = SessionStore()
        self.login_guard = LoginGuard()
        self._events: deque[dict[str, Any]] = deque(maxlen=30)
        self._lock = threading.Lock()
        self.notifier.start()

    def auth_config(self) -> AuthConfig:
        return AuthConfig.load(self.db)

    def _on_result(self, target: Target, result: CheckResult) -> None:
        with self._lock:
            self._events.appendleft(
                {
                    "at": result.started_at,
                    "url": redact_url(target.url),
                    "ok": result.ok,
                    "status_code": result.status_code,
                    "response_ms": result.response_ms,
                    "error": result.error,
                }
            )

    def events(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._events)

    def close(self) -> None:
        self.scheduler.shutdown()
        self.notifier.stop()
        self.db.close()

    # ------------------------------------------------------------------ данные

    def target_json(self, target: Target) -> dict[str, Any]:
        state, tag = target_state(target)
        countdown = None
        if target.enabled and target.id is not None and self.scheduler.running:
            countdown = self.scheduler.next_run_in(target.id)
        return {
            "id": target.id,
            "url": redact_url(target.url),
            "interval_seconds": target.interval_seconds,
            "interval_text": format_interval(target.interval_seconds),
            "timeout_seconds": target.timeout_seconds,
            "method": target.method,
            "expected_status": target.expected_status,
            "verify_tls": target.verify_tls,
            "follow_redirects": target.follow_redirects,
            "allow_private_redirects": target.allow_private_redirects,
            "enabled": target.enabled,
            "state": state,
            "tag": tag,
            "last_started_at": target.last_started_at,
            "last_status_code": target.last_status_code,
            "last_response_ms": target.last_response_ms,
            "next_run_in": None if countdown is None else int(countdown),
        }

    def check_json(self, row: CheckResult) -> dict[str, Any]:
        info = row.error or (redact_url(row.final_url) or "")
        if row.verify_tls is False:
            info = "Подлинность сертификата не проверялась" + (f" · {info}" if info else "")
        return {
            "id": row.id,
            "started_at": row.started_at,
            "verdict": check_verdict(row),
            "tag": check_tag(row),
            "status_code": row.status_code,
            "response_ms": row.response_ms,
            "cert": format_cert(row, date_text=(row.cert_expires_at or "")[:10]),
            "info": info,
        }

    def state_json(self) -> dict[str, Any]:
        targets = [self.target_json(t) for t in self.db.list_targets()]
        return {
            "app": f"{APP_NAME} {__version__}",
            "db": str(self.db.path),
            "monitoring": self.scheduler.running,
            "retention_days": int(self.db.get_setting("retention_days", str(DEFAULT_RETENTION_DAYS)) or 0),
            "targets": targets,
            "targets_max": MAX_TARGETS,
            "events": self.events(),
            "telegram": self.telegram_json(),
            "auth": self.auth_json(),
        }

    def auth_json(self) -> dict[str, Any]:
        """Состояние входа. Ни хеша, ни токена — только признаки «задан»."""
        config = self.auth_config()
        return {
            "enabled": config.enabled,
            "password_set": config.has_password,
            "password_source": config.password_source,
            "token_set": bool(config.token),
            "sessions": self.sessions.count(),
        }

    def telegram_json(self) -> dict[str, Any]:
        """Состояние уведомлений. Токен не отдаётся — только признак «задан»."""
        config = self.notifier.config()
        return {
            "configured": config.configured,
            "active": config.active,
            "enabled": config.enabled,
            "token_set": bool(config.token),
            "token_source": config.token_source,
            "chat_id": config.chat_id,
            "chat_source": config.chat_source,
            "threshold": config.threshold,
            "repeat_minutes": config.repeat_minutes,
            "sent": self.notifier.sent_count,
            "last_error": self.notifier.last_error,
        }

    def history_json(self, target_id: int, only_failures: bool) -> dict[str, Any]:
        if self.db.get_target(target_id) is None:
            raise ApiError("Адрес не найден", HTTPStatus.NOT_FOUND)
        rows = self.db.list_checks(target_id, limit=_HISTORY_LIMIT, only_failures=only_failures)
        stats = self.db.stats(target_id)
        return {
            "stats": {
                "total": stats["total"],
                "ok": stats["ok"],
                "uptime": None if stats["uptime"] is None else round(stats["uptime"], 1),
                "avg_ms": None if stats["avg_ms"] is None else round(stats["avg_ms"]),
            },
            "rows": [self.check_json(r) for r in rows],
        }

    # ------------------------------------------------------------- изменения

    def parse_target(self, payload: dict[str, Any], existing: Optional[Target] = None) -> Target:
        """Разбирает и проверяет данные формы.

        Проверка на сервере, а не только в разметке: поля формы легко обойти,
        а цель из базы потом уйдёт в реальный запрос.
        """
        url = normalize_url(str(payload.get("url", "")))
        if not url:
            raise ApiError("Укажите адрес")
        error = validate_url(url)
        if error:
            raise ApiError(error)

        interval = _as_int(payload.get("interval_seconds"), "Интервал")
        if interval < MIN_INTERVAL_SECONDS:
            raise ApiError(f"Минимальный интервал — {MIN_INTERVAL_SECONDS} с")

        timeout = _as_float(payload.get("timeout_seconds"), "Таймаут")
        if not 0.5 <= timeout <= 300:
            raise ApiError("Таймаут допустим в диапазоне 0.5–300 с")

        method = str(payload.get("method", "GET")).upper()
        if method not in ("GET", "HEAD"):
            raise ApiError("Метод должен быть GET или HEAD")

        expected_raw = payload.get("expected_status")
        expected: Optional[int] = None
        if expected_raw not in (None, "", "null"):
            expected = _as_int(expected_raw, "Ожидаемый код")
            if not 100 <= expected <= 599:
                raise ApiError("Ожидаемый код — число от 100 до 599")

        return Target(
            id=existing.id if existing else None,
            url=url,
            interval_seconds=interval,
            timeout_seconds=timeout,
            method=method,
            expected_status=expected,
            verify_tls=bool(payload.get("verify_tls", True)),
            follow_redirects=bool(payload.get("follow_redirects", True)),
            allow_private_redirects=bool(payload.get("allow_private_redirects", False)),
            enabled=bool(payload.get("enabled", True)),
            created_at=existing.created_at if existing else Target(url="").created_at,
        )

    def require_free_url(self, url: str, allow_id: Optional[int] = None) -> None:
        """Отбивает повтор адреса понятным сообщением.

        Уникальность обеспечивает индекс в базе, но без этой проверки
        пользователь увидел бы не «адрес уже добавлен», а внутреннюю ошибку.
        """
        other = self.db.get_target_by_url(url)
        if other is not None and other.id != allow_id:
            raise ApiError(f"Такой адрес уже добавлен: {redact_url(url)}", HTTPStatus.CONFLICT)

    def warn_if_redirected(self, before: TelegramConfig) -> None:
        """Предупреждает прежний чат, если адрес уведомлений сменился.

        Вызывается из всех путей, которыми настройки меняются, — а их два:
        форма уведомлений и импорт файла переноса (chat_id входит в
        переносимые настройки). Пропустить второй значило бы оставить
        подмену одним файлом.

        Предупреждение уходит по прежним настройкам и в том случае, если
        уведомления были выключены: выключить их перед подменой — тоже
        способ проделать её тихо.
        """
        after = self.notifier.config()
        if (before.token, before.chat_id) == (after.token, after.chat_id):
            return
        # В журнал — без значения токена: сам факт замены и адреса чатов.
        append_error_log(
            "Настройки уведомлений изменены: chat_id "
            f"{before.chat_id or 'не задан'} → {after.chat_id or 'не задан'}"
            + (", токен заменён" if before.token != after.token else "")
        )
        if not before.configured:
            return  # некому предупреждать: прежнего получателя не было
        self.notifier.enqueue(build_redirect_notice(before, after), config=before)

    def require_capacity(self) -> None:
        """Отбивает добавление сверх общего предела.

        Планировщик перебирает весь список раз в секунду — при тысячах целей
        одна эта выборка съедает заметную долю ядра.
        """
        count = self.db.count_targets()
        if count >= MAX_TARGETS:
            raise ApiError(
                f"Больше {MAX_TARGETS} адресов держать нельзя, сейчас их {count}. "
                "Удалите ненужные или выключите проверку у лишних.",
                HTTPStatus.CONFLICT,
            )

    def require_target(self, target_id: int) -> Target:
        target = self.db.get_target(target_id)
        if target is None:
            raise ApiError("Адрес не найден", HTTPStatus.NOT_FOUND)
        return target


def _as_int(value: Any, label: str) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        raise ApiError(f"{label}: нужно целое число") from None


def _as_float(value: Any, label: str) -> float:
    try:
        return float(str(value).strip().replace(",", "."))
    except (TypeError, ValueError):
        raise ApiError(f"{label}: нужно число") from None


class Handler(BaseHTTPRequestHandler):
    server_version = f"{APP_NAME}/{__version__}"
    protocol_version = "HTTP/1.1"
    # Соединение живёт с keep-alive, поэтому без таймаута молчащий клиент
    # держал бы свой поток занятым до перезапуска службы.
    timeout = CONNECTION_TIMEOUT_SECONDS
    # Прочитано ли тело текущего запроса. Сбрасывается в _dispatch на каждый
    # запрос: экземпляр обработчика один на всё соединение.
    _body_consumed = False

    @property
    def app(self) -> WebApp:
        return self.server.app  # type: ignore[attr-defined]

    # ------------------------------------------------------------ маршрутизация

    def do_GET(self) -> None:  # noqa: N802 — имя от BaseHTTPRequestHandler
        self._dispatch(
            [
                (r"^/$", self._page),
                (r"^/favicon\.(svg|ico)$", self._favicon),
                (r"^/healthz$", self._healthz),
                (r"^/api/state$", self._state),
                (r"^/api/targets/(\d+)/history$", self._history),
                (r"^/export\.csv$", self._export),
                (r"^/export\.json$", self._export_bundle),
            ]
        )

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch(
            [
                (r"^/api/targets$", self._create),
                (r"^/api/targets/(\d+)$", self._update),
                (r"^/api/targets/(\d+)/delete$", self._delete),
                (r"^/api/targets/(\d+)/check$", self._check_now),
                (r"^/api/targets/(\d+)/toggle$", self._toggle),
                (r"^/api/monitoring$", self._monitoring),
                (r"^/api/history/clear$", self._clear_history),
                (r"^/api/settings$", self._settings),
                (r"^/api/import$", self._import),
                (r"^/api/telegram$", self._telegram_settings),
                (r"^/api/telegram/test$", self._telegram_test),
                (r"^/api/login$", self._login),
                (r"^/api/logout$", self._logout),
                (r"^/api/auth$", self._auth_settings),
            ],
            guard=True,
        )

    def _check_host(self) -> None:
        """Отбивает обращения с чужим именем в Host.

        Привязка к петле защищает от подключения из сети, но не от перепривязки
        DNS: чужая страница на домене, который резолвится в 127.0.0.1, стала бы
        для браузера тем же источником — и заголовок X-HTTPSChecker перестал бы
        что-либо значить. Пустой Host (HTTP/1.0) пропускаем: браузеры его всегда
        отправляют, а простые клиенты вроде curl --http1.0 — нет.
        """
        host = request_host(self.headers.get("Host"))
        if host and host not in allowed_hosts():
            raise ApiError(
                f"Обращение с недопустимым Host: {host[:100]}. "
                "Разрешённые имена задаются переменной HTTPSCHECKER_ALLOWED_HOSTS.",
                HTTPStatus.MISDIRECTED_REQUEST,
            )

    def _cookie(self, name: str) -> str:
        """Значение cookie по имени. Разбор вручную — SimpleCookie на
        испорченном заголовке молча теряет и остальные значения."""
        for part in (self.headers.get("Cookie") or "").split(";"):
            key, _, value = part.partition("=")
            if key.strip() == name:
                return value.strip().strip('"')
        return ""

    def _authenticated(self, config: Optional[AuthConfig] = None) -> bool:
        config = self.app.auth_config() if config is None else config
        if not config.enabled:
            return True
        if token_matches(config, self.headers.get("Authorization")):
            return True
        return self.app.sessions.validate(self._cookie(SESSION_COOKIE))

    def _require_auth(self, path: str) -> None:
        """Третье звено цепочки: Host → вход → служебный заголовок."""
        config = self.app.auth_config()
        if not config.enabled:
            return
        if any(re.match(pattern, path) for pattern in _OPEN_PATHS):
            return
        if not self._authenticated(config):
            raise ApiError("Требуется вход", HTTPStatus.UNAUTHORIZED)

    def _error(self, message: str, status: int) -> None:
        """Ответ об ошибке — с непрочитанным телом запроса на руках.

        Отказать можно и не читая тело: так делают проверки Host, входа и
        служебного заголовка. Оставленное в сокете, оно разобралось бы как
        начало следующего запроса по тому же соединению — а браузеры их
        переиспользуют, — и клиент получил бы 501 на строку, склеенную из
        собственного JSON. Просто закрыть соединение мало: закрытие с
        непрочитанными данными на входе даёт RST, и тогда клиент теряет ещё
        и сам ответ. Поэтому тело дочитываем, а закрываем только когда его
        слишком много.
        """
        self._drain_body()
        self._send_json({"error": message}, status=status)

    def _body_pending(self) -> bool:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return True  # непонятная длина — считаем, что в сокете что-то есть
        return length > 0 and not self._body_consumed

    def _drain_body(self) -> None:
        if not self._body_pending():
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.close_connection = True
            return
        if length > _MAX_DRAIN_BYTES:
            # Столько уже не вычитываем — соединение придётся закрыть, и ответ
            # до клиента может не дойти. Дальше этой границы он и не заслужил
            # объяснений: законное тело в разы меньше.
            self.close_connection = True
            return
        try:
            self.rfile.read(length)
            self._body_consumed = True
        except OSError:
            self.close_connection = True

    def _dispatch(self, routes: list[tuple[str, Callable]], guard: bool = False) -> None:
        path = urlparse(self.path).path
        # Экземпляр обработчика живёт всё соединение, и признак нужно сбрасывать
        # на каждый запрос, а не один раз при создании.
        self._body_consumed = False
        for pattern, handler in routes:
            match = re.match(pattern, path)
            if not match:
                continue
            try:
                self._check_host()
                self._require_auth(path)
                if guard and self.headers.get(_GUARD_HEADER) != "1":
                    raise ApiError(
                        "Запрос отклонён: нет служебного заголовка", HTTPStatus.FORBIDDEN
                    )
                handler(*match.groups())
                # И после удачного ответа тоже: обработчикам вроде toggle или
                # delete тело не нужно, они его не читают, — а страница шлёт
                # пустой объект. Эти два байта иначе остаются в сокете и
                # склеиваются со следующим запросом по тому же соединению.
                self._drain_body()
            except ApiError as exc:
                self._error(str(exc), exc.status)
            except (BrokenPipeError, ConnectionResetError, TimeoutError):
                # Клиент отсоединился, не дождавшись ответа: отвечать некому,
                # и записывать в журнал нечего — это рядовое событие, а при
                # потоке соединений трассировки забили бы весь журнал.
                self.close_connection = True
            except Exception:  # noqa: BLE001 — служба не должна падать от одного запроса
                log = append_error_log(traceback.format_exc())
                self._error(
                    f"Внутренняя ошибка, подробности в журнале: {log}",
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                )
            return
        self._error("Не найдено", HTTPStatus.NOT_FOUND)

    # ---------------------------------------------------------------- страницы

    def _page(self) -> None:
        # «/» открыт для всех, но не вошедшему отдаёт форму входа, а не
        # интерфейс: так закладка на страницу продолжает работать и после
        # включения пароля.
        if not self._authenticated():
            self._send_bytes(
                LOGIN_PAGE.encode("utf-8"), "text/html; charset=utf-8", csp=LOGIN_CSP
            )
            return
        self._send_bytes(PAGE.encode("utf-8"), "text/html; charset=utf-8", csp=PAGE_CSP)

    def _favicon(self, _suffix: str = "svg") -> None:
        # На /favicon.ico отвечаем тем же SVG: браузер ориентируется на
        # Content-Type, а страница и так указывает адрес явно.
        self._send_bytes(FAVICON.encode("utf-8"), "image/svg+xml; charset=utf-8")

    def _healthz(self) -> None:
        # «Живой» и «работающий» — разные вещи. Процесс, который отвечает, но
        # перестал проверять адреса, снаружи выглядит здоровым, и без этой
        # проверки замерший планировщик не заметил бы никто.
        stalled = self.app.scheduler.stalled_for()
        broken = stalled is not None and stalled > STALL_SECONDS
        status = HTTPStatus.SERVICE_UNAVAILABLE if broken else HTTPStatus.OK

        # Путь открыт без входа — его дёргает HEALTHCHECK контейнера, которому
        # неоткуда взять пароль. Поэтому при включённой аутентификации он
        # сообщает только исход: состояние мониторинга и счётчик отказов — это
        # уже сведения о службе.
        if self.app.auth_config().enabled and not self._authenticated():
            self._send_json({"ok": not broken}, status=status)
            return
        payload: dict[str, Any] = {
            "ok": not broken,
            "monitoring": self.app.scheduler.running,
            "connections_refused": getattr(self.server, "refused", 0),
        }
        if stalled is not None:
            payload["scheduler_idle_seconds"] = int(stalled)
        if broken:
            payload["error"] = f"планировщик молчит {int(stalled)} с"
        self._send_json(payload, status=status)

    def _state(self) -> None:
        self._send_json(self.app.state_json())

    def _history(self, target_id: str) -> None:
        query = parse_qs(urlparse(self.path).query)
        only_failures = query.get("failures", ["0"])[0] == "1"
        self._send_json(self.app.history_json(int(target_id), only_failures))

    def _export(self) -> None:
        query = parse_qs(urlparse(self.path).query)
        raw = query.get("target", [""])[0]
        target_id = int(raw) if raw.isdigit() else None
        buffer = io.StringIO()
        write_history_csv(self.app.db, buffer, target_id)
        # BOM — чтобы Excel открыл кириллицу без плясок с кодировкой.
        body = buffer.getvalue().encode("utf-8-sig")
        self._send_bytes(
            body,
            "text/csv; charset=utf-8",
            extra={"Content-Disposition": 'attachment; filename="httpschecker_history.csv"'},
        )

    def _export_bundle(self) -> None:
        body = json.dumps(
            export_bundle(self.app.db), ensure_ascii=False, indent=2
        ).encode("utf-8")
        self._send_bytes(
            body,
            "application/json; charset=utf-8",
            extra={"Content-Disposition": f'attachment; filename="{EXPORT_FILENAME}"'},
        )

    # --------------------------------------------------------------- изменения

    def _import(self) -> None:
        # Свой предел: общий рассчитан на короткие формы, а список из сотни
        # адресов легко перерастает 64 КБ.
        payload = self._json_body(limit=_MAX_IMPORT_BYTES)
        replace = bool(payload.pop("replace", False))
        # chat_id входит в переносимые настройки, то есть файл тоже способен
        # перенаправить уведомления — снимок нужен и здесь.
        before = self.app.notifier.config()
        try:
            summary = import_bundle(
                self.app.db,
                payload,
                self.app.parse_target,
                replace=replace,
                on_change=self.app.scheduler.reschedule_now,
                on_remove=self.app.scheduler.forget,
            )
        except TransferError as exc:
            raise ApiError(str(exc)) from None
        self.app.warn_if_redirected(before)
        self._send_json(summary)

    def _create(self) -> None:
        target = self.app.parse_target(self._json_body())
        self.app.require_capacity()
        self.app.require_free_url(target.url)
        target_id = self.app.db.add_target(target)
        self._send_json({"id": target_id})

    def _update(self, target_id: str) -> None:
        existing = self.app.require_target(int(target_id))
        target = self.app.parse_target(self._json_body(), existing)
        self.app.require_free_url(target.url, allow_id=existing.id)
        self.app.db.update_target(target)
        # Интервал мог измениться — пересчитываем расписание от текущего момента.
        self.app.scheduler.reschedule_now(existing.id)
        self._send_json({"id": existing.id})

    def _delete(self, target_id: str) -> None:
        target = self.app.require_target(int(target_id))
        self.app.scheduler.forget(target.id)
        self.app.db.delete_target(target.id)
        self._send_json({"deleted": target.id})

    def _check_now(self, target_id: str) -> None:
        target = self.app.require_target(int(target_id))
        self.app.scheduler.check_now(target)
        self._send_json({"queued": target.id})

    def _toggle(self, target_id: str) -> None:
        target = self.app.require_target(int(target_id))
        self.app.db.set_enabled(target.id, not target.enabled)
        if target.enabled:
            self.app.scheduler.forget(target.id)
        else:
            self.app.scheduler.reschedule_now(target.id)
        self._send_json({"enabled": not target.enabled})

    def _monitoring(self) -> None:
        run = bool(self._json_body().get("running", True))
        if run:
            self.app.scheduler.start()
        else:
            self.app.scheduler.stop()
        self._send_json({"monitoring": self.app.scheduler.running})

    def _clear_history(self) -> None:
        payload = self._json_body()
        raw = payload.get("target_id")
        target_id = int(raw) if raw not in (None, "", "all") else None
        removed = self.app.db.clear_history(target_id)
        self._send_json({"removed": removed})

    def _settings(self) -> None:
        payload = self._json_body()
        days = _as_int(payload.get("retention_days", DEFAULT_RETENTION_DAYS), "Срок хранения")
        # Верхняя граница не косметическая: без неё timedelta переполняется
        # и обработчик падает вместо внятного ответа.
        if not 0 <= days <= MAX_RETENTION_DAYS:
            raise ApiError(f"Срок хранения — от 0 до {MAX_RETENTION_DAYS} дней")
        self.app.db.set_setting("retention_days", str(days))
        removed = self.app.db.purge_old_checks(days)
        self._send_json({"retention_days": days, "removed": removed})

    def _telegram_settings(self) -> None:
        payload = self._json_body()
        db = self.app.db
        # Снимок до правки: по нему потом видно, сменился ли получатель.
        before = self.app.notifier.config()

        if payload.get("reset"):
            # Сброс переопределений — возвращаемся к переменным окружения.
            for key in ("telegram_token", "telegram_chat_id"):
                db.set_setting(key, "")
            self.app.warn_if_redirected(before)
            self._send_json(self.app.telegram_json())
            return

        # Пустое поле токена означает «оставить как есть»: интерфейс его
        # не показывает, и стирать секрет молчаливой отправкой формы нельзя.
        token = str(payload.get("token", "")).strip()
        if token:
            db.set_setting("telegram_token", token)

        if "chat_id" in payload:
            db.set_setting("telegram_chat_id", str(payload["chat_id"]).strip())

        if "threshold" in payload:
            threshold = _as_int(payload["threshold"], "Порог")
            if not 1 <= threshold <= 100:
                raise ApiError("Порог — от 1 до 100 неудач подряд")
            db.set_setting("telegram_threshold", str(threshold))

        if "repeat_minutes" in payload:
            repeat = _as_int(payload["repeat_minutes"], "Интервал напоминаний")
            if not 0 <= repeat <= 10080:
                raise ApiError("Интервал напоминаний — от 0 до 10080 минут (неделя)")
            db.set_setting("telegram_repeat_minutes", str(repeat))

        if "enabled" in payload:
            db.set_setting("telegram_enabled", "1" if payload["enabled"] else "0")

        self.app.warn_if_redirected(before)
        self._send_json(self.app.telegram_json())

    def _telegram_test(self) -> None:
        config = self.app.notifier.config()
        if not config.configured:
            raise ApiError("Сначала укажите токен и chat_id")
        error = self.app.notifier.send_now(
            f"✅ {APP_NAME} {__version__}: проверка связи. Уведомления настроены."
        )
        if error:
            raise ApiError(f"Не отправилось: {error}", HTTPStatus.BAD_GATEWAY)
        self._send_json({"sent": True})

    # ---------------------------------------------------------------------- вход

    def _session_cookie(self, token: str, ttl: int = SESSION_TTL_SECONDS) -> str:
        parts = [
            f"{SESSION_COOKIE}={token}",
            "Path=/",
            f"Max-Age={ttl}",
            "HttpOnly",       # скрипт на странице до неё не дотянется
            "SameSite=Strict",  # запрос с чужого сайта придёт без cookie
        ]
        # Служба сама не знает, стоит ли перед ней TLS: за прокси — да,
        # на петле обычно нет. С флагом Secure на http:// браузер cookie
        # просто не сохранит, поэтому решает тот, кто настраивает.
        if env_flag("HTTPSCHECKER_COOKIE_SECURE"):
            parts.append("Secure")
        return "; ".join(parts)

    def _login(self) -> None:
        config = self.app.auth_config()
        if not config.has_password:
            # Такое бывает, когда задан только токен: проверка входа включена,
            # а входить нечем — форма должна сказать это прямо.
            raise ApiError(
                "Пароль не задан" + (": вход возможен только по токену" if config.enabled else ""),
                HTTPStatus.BAD_REQUEST,
            )

        address = self.client_address[0] if self.client_address else "?"
        wait = self.app.login_guard.retry_after(address)
        if wait:
            raise ApiError(
                f"Слишком много неудачных попыток. Повторите через {int(wait // 60) + 1} мин",
                HTTPStatus.TOO_MANY_REQUESTS,
            )

        password = str(self._json_body().get("password", ""))
        if not verify_password(config.password_hash, password):
            self.app.login_guard.failure(address)
            raise ApiError("Неверный пароль", HTTPStatus.UNAUTHORIZED)

        self.app.login_guard.success(address)
        self._start_session()

    def _start_session(self) -> None:
        token = self.app.sessions.create()
        self._send_json({"ok": True}, extra={"Set-Cookie": self._session_cookie(token)})

    def _logout(self) -> None:
        self.app.sessions.drop(self._cookie(SESSION_COOKIE))
        self._send_json({"ok": True}, extra={"Set-Cookie": self._session_cookie("", ttl=0)})

    def _auth_settings(self) -> None:
        """Задать, сменить или снять пароль.

        Когда вход ещё не настроен, пароль задаётся без подтверждения — иначе
        включить его из интерфейса было бы нечем. Это осознанно: пока пароля
        нет, любой, кто дотянулся до порта, и так распоряжается службой целиком.
        """
        payload = self._json_body()
        config = self.app.auth_config()

        # Подтверждение спрашиваем, только когда пароль есть: сюда и так не
        # попасть без входа, а требование ввести несуществующий пароль сделало
        # бы невозможным задать первый — например, при входе по токену.
        if config.has_password and not verify_password(
            config.password_hash, str(payload.get("current", ""))
        ):
            raise ApiError("Текущий пароль указан неверно", HTTPStatus.FORBIDDEN)

        if payload.get("reset"):
            if not config.has_password:
                raise ApiError("Пароль и так не задан")
            if config.password_source != "настройки":
                raise ApiError(
                    "Пароль задан не здесь, а через "
                    f"{config.password_source}: убрать его можно только там же"
                )
            self.app.db.set_setting(SETTING_HASH, "")
        else:
            password = str(payload.get("password", ""))
            problem = password_problem(password)
            if problem:
                raise ApiError(problem)
            self.app.db.set_setting(SETTING_HASH, hash_password(password))

        # Смена пароля обязана выгнать всех, иначе она ничего не меняет для
        # того, кто уже вошёл — а именно от него пароль обычно и меняют.
        self.app.sessions.drop_all()
        if self.app.auth_config().enabled:
            self._start_session()  # себя не выгоняем: выдаём новую сессию сразу
        else:
            self._send_json({"ok": True}, extra={"Set-Cookie": self._session_cookie("", ttl=0)})

    # ----------------------------------------------------------------- утилиты

    def _json_body(self, limit: int = _MAX_BODY_BYTES) -> dict[str, Any]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise ApiError("Некорректный Content-Length") from None
        if length > limit:
            raise ApiError("Слишком большой запрос", HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
        if length <= 0:
            self._body_consumed = True
            return {}
        raw = self.rfile.read(length)
        self._body_consumed = True  # в сокете ничего не осталось, см. _error
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ApiError("Тело запроса не является корректным JSON") from None
        except RecursionError:
            # Тысячи вложенных скобок упирают разбор в предел рекурсии.
            # Это негодный ввод, а не сбой службы: без отдельной ветки он
            # уходил бы в обобщённый обработчик, отвечал 500 и на каждый
            # такой запрос писал в журнал полную трассировку.
            raise ApiError("Слишком глубокая вложенность в JSON") from None
        if not isinstance(payload, dict):
            raise ApiError("Ожидался объект JSON")
        return payload

    def _send_json(
        self,
        payload: dict[str, Any],
        status: int = HTTPStatus.OK,
        extra: Optional[dict[str, str]] = None,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(body, "application/json; charset=utf-8", status=status, extra=extra)

    def _send_bytes(
        self,
        body: bytes,
        content_type: str,
        status: int = HTTPStatus.OK,
        extra: Optional[dict[str, str]] = None,
        csp: Optional[str] = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        # Страница целиком локальная: запрещаем ей тянуть что-либо извне.
        # Встроенные стили и скрипт разрешены не оптом ('unsafe-inline'),
        # а по хешам — чужой скрипт на странице выполнить не удастся.
        # frame-ancestors — против кликджекинга: интерфейс без аутентификации,
        # встроенный в прозрачный iframe, кликается вслепую.
        self.send_header("Content-Security-Policy", csp or DATA_CSP)
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        # История — сведения о ваших сервисах, оседать в кеше им незачем.
        self.send_header("Cache-Control", "no-store")
        # Молча оборвать соединение — значит заставить клиента гадать.
        if self.close_connection:
            self.send_header("Connection", "close")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def log_request(self, code: Any = "-", size: Any = "-") -> None:
        """Удачные проверки живости в журнал не пишем.

        За ними ходят двое — HEALTHCHECK контейнера раз в 30 секунд и
        собственный сторож раз в 10, — и это одиннадцать тысяч строк в сутки,
        за которыми не видно настоящих обращений. Неудачные остаются: они как
        раз то, ради чего журнал читают.
        """
        try:
            numeric = int(code)
        except (TypeError, ValueError):
            numeric = 0
        if numeric < 400 and urlparse(self.path).path == "/healthz":
            return
        super().log_request(code, size)

    def log_message(self, fmt: str, *args: Any) -> None:
        # Свой формат: журнал контейнера читают как поток, без имени хоста.
        # Строку запроса задаёт клиент, поэтому она проходит через очистку.
        print(f"{self.address_string()} {safe_log_text(fmt % args)}", flush=True)


class BoundedHTTPServer(ThreadingHTTPServer):
    """Сервер с потолком по числу одновременных соединений.

    ThreadingHTTPServer заводит поток на каждое подключение и ничем их не
    ограничивает. Служба слушает только петлю, но сорвавшийся скрипт на этой
    же машине способен открыть тысячи соединений — и она ляжет раньше, чем
    успеет ответить. Сверх предела отвечаем 503 и закрываем: явный отказ
    понятнее молчаливого зависания.
    """

    daemon_threads = True
    max_connections = MAX_CONNECTIONS
    request_queue_size = LISTEN_BACKLOG

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._slots = threading.Semaphore(self.max_connections)
        self._refused_lock = threading.Lock()
        self.refused = 0

    def process_request(self, request, client_address) -> None:
        if not self._slots.acquire(blocking=False):
            self._refuse(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            # Поток не запустился — место нужно вернуть, иначе оно утечёт.
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()

    def handle_error(self, request, client_address) -> None:
        """Оборванное соединение — не событие, traceback ради него не пишем.

        По умолчанию socketserver печатает полную трассировку на каждый такой
        случай; при потоке соединений это само по себе забивает журнал.
        """
        exc = sys.exc_info()[1]
        if isinstance(exc, (BrokenPipeError, ConnectionResetError, TimeoutError)):
            return
        log = append_error_log(traceback.format_exc())
        print(f"Ошибка при обработке соединения, подробности в журнале: {log}", flush=True)

    def _refuse(self, request) -> None:
        with self._refused_lock:
            self.refused += 1
            first = self.refused == 1
        if first:
            print(
                f"Достигнут предел одновременных соединений ({self.max_connections}), "
                "лишние отклоняются с кодом 503",
                flush=True,
            )
        body = json.dumps({"error": "Слишком много соединений"}, ensure_ascii=False).encode("utf-8")
        head = (
            "HTTP/1.1 503 Service Unavailable\r\n"
            "Content-Type: application/json; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        try:
            request.sendall(head + body)
        except OSError:
            pass
        finally:
            self.shutdown_request(request)


def build_server(db: Database, bind: str, port: int) -> tuple[BoundedHTTPServer, WebApp]:
    app = WebApp(db)
    server = BoundedHTTPServer((bind, port), Handler)
    server.app = app  # type: ignore[attr-defined]
    return server, app
