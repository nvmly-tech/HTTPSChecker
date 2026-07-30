"""Выполнение одной HTTP(S)-проверки средствами стандартной библиотеки."""

from __future__ import annotations

import http.client
import ipaddress
import select
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse, urlsplit, urlunsplit

from .config import MAX_URL_CHARS, USER_AGENT
from .models import CheckResult, Target, utc_now_iso

# Сколько байт тела читаем, чтобы убедиться, что соединение живое.
_BODY_PROBE_BYTES = 2048

# Единственные схемы, которые приложению вообще позволено открывать.
ALLOWED_SCHEMES = ("http", "https")

# Сколько минимум секунд оставить на сбор сертификата, если HTTP-фаза
# израсходовала весь бюджет. Ограничивает и худший случай: timeout + это значение.
CERT_MIN_BUDGET_SECONDS = 1.0


class _DeadlineExceeded(Exception):
    """Общий лимит времени проверки исчерпан."""


class _PrivateRedirectBlocked(Exception):
    """Переход увёл на адрес внутренней сети."""


def _is_internal(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Всё, что не является публичным адресом интернета.

    is_global разом покрывает петлю, приватные диапазоны, link-local
    (включая 169.254.169.254 облачных метаданных), CGNAT и зарезервированное.
    Multicast в него не попадает — его приходится добавлять отдельно.
    """
    return not ip.is_global or ip.is_multicast


def internal_address_of(host: str | None) -> str | None:
    """Возвращает первый внутренний адрес, в который разрешается имя, иначе None."""
    if not host:
        return None
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError:
        # Имя не разрешается — соединение всё равно не состоится,
        # и понятнее отдать обычную ошибку DNS, чем «заблокировано».
        return None
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
        except ValueError:
            continue
        if _is_internal(ip):
            return str(ip)
    return None


class _RedirectPolicy:
    """Состояние проверки, общее для обработчиков одного запроса."""

    def __init__(self, allow_private: bool):
        self.allow_private = allow_private
        # За прокси реальным собеседником всегда оказывается сам прокси,
        # нередко с адресом 10.x, — сверять его с политикой бессмысленно.
        self.proxied = bool(urllib.request.getproxies())
        self.redirected = False
        self.blocked: str | None = None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Отключает автоматическое следование за 3xx: ответ приходит как HTTPError."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        return None


def _force_close(sock: socket.socket) -> None:
    """Обрывает соединение так, чтобы разбудить зависшее чтение.

    Одного close() мало: recv в другом потоке может его не заметить,
    а shutdown() гарантированно возвращает управление.
    """
    for action in (lambda: sock.shutdown(socket.SHUT_RDWR), sock.close):
        try:
            action()
        except OSError:
            pass


class _DeadlineConnectionMixin:
    """Ставит сторожевой таймер на сокет с момента подключения.

    Таймаут сокета отмеряется заново на каждой операции, поэтому сервер,
    отдающий по байту, растягивает чтение статуса и заголовков сколь угодно
    долго — а туда, внутрь getresponse(), уже не дотянуться. Единственная
    надёжная точка — сам сокет сразу после connect().
    """

    def __init__(self, *args, deadline: float | None = None, policy=None, **kwargs):
        super().__init__(*args, **kwargs)
        self._deadline = deadline
        self._policy = policy
        self._watchdog: threading.Timer | None = None

    def _check_peer(self) -> None:
        """Сверяет с политикой того, с кем соединение установлено на самом деле.

        Имя проверяется ещё до перехода, но между проверкой и соединением ответ
        DNS может смениться. Здесь берётся фактический адрес — подменить его уже
        нечем. Начальную цель не трогаем: следить за своим 192.168.x — законное
        занятие, ограничение касается только переходов, навязанных сервером.
        """
        policy = self._policy
        if policy is None or policy.allow_private or policy.proxied or not policy.redirected:
            return
        try:
            ip = ipaddress.ip_address(self.sock.getpeername()[0])
        except (OSError, ValueError, IndexError):
            return
        if _is_internal(ip):
            policy.blocked = f"соединение с {ip}"
            self.close()
            raise _PrivateRedirectBlocked(str(ip))

    def connect(self) -> None:
        super().connect()
        self._check_peer()
        if self._deadline is not None and self.sock is not None:
            left = max(0.0, self._deadline - time.monotonic())
            self._watchdog = threading.Timer(left, _force_close, args=(self.sock,))
            self._watchdog.daemon = True
            self._watchdog.start()

    def getresponse(self):
        response = super().getresponse()
        # Чтобы вызывающий код мог снять сторож, когда ответ уже получен.
        response._deadline_watchdog = self._watchdog
        return response

    def close(self) -> None:
        if self._watchdog is not None:
            self._watchdog.cancel()
            self._watchdog = None
        super().close()


class _DeadlineHTTPConnection(_DeadlineConnectionMixin, http.client.HTTPConnection):
    pass


class _DeadlineHTTPSConnection(_DeadlineConnectionMixin, http.client.HTTPSConnection):
    pass


class _DeadlineHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, deadline: float, policy: _RedirectPolicy):
        super().__init__()
        self._deadline = deadline
        self._policy = policy

    def http_open(self, req):  # noqa: D102
        return self.do_open(
            _DeadlineHTTPConnection, req, deadline=self._deadline, policy=self._policy
        )


class _DeadlineHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, deadline: float, context: ssl.SSLContext, policy: _RedirectPolicy):
        super().__init__(context=context)
        self._deadline = deadline
        self._policy = policy

    def https_open(self, req):  # noqa: D102
        return self.do_open(
            _DeadlineHTTPSConnection,
            req,
            context=self._context,
            deadline=self._deadline,
            policy=self._policy,
        )


def _disarm_watchdog(obj: object) -> None:
    """Снимает сторожевой таймер: ответ получен, обрывать больше нечего."""
    for candidate in (obj, getattr(obj, "fp", None)):
        timer = getattr(candidate, "_deadline_watchdog", None)
        if timer is not None:
            timer.cancel()


class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    """Разрешает переход только на http/https и только наружу.

    Штатный обработчик urllib пропускает ещё и ftp, то есть чужой сервер может
    увести проверку на другой протокол. Он же спокойно уводит на 127.0.0.1 или
    169.254.169.254 — превращая монитор в инструмент разведки внутренней сети.
    Возврат None превращает такой 3xx в HTTPError: он будет записан в историю
    как ответ сервера, а перехода не случится.
    """

    def __init__(self, policy: _RedirectPolicy):
        super().__init__()
        self.policy = policy

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        if urlparse(newurl).scheme not in ALLOWED_SCHEMES:
            return None
        if not self.policy.allow_private:
            internal = internal_address_of(urlparse(newurl).hostname)
            if internal is not None:
                self.policy.blocked = f"{newurl[:200]} ({internal})"
                return None
        self.policy.redirected = True
        return super().redirect_request(req, fp, code, msg, headers, newurl)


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


def _build_opener(
    target: Target, deadline: float, policy: _RedirectPolicy
) -> urllib.request.OpenerDirector:
    """Собирает opener вручную.

    build_opener() всегда добавляет обработчики по умолчанию, среди которых
    FileHandler, FTPHandler и DataHandler, — с ними адрес вида file:///etc/passwd
    из базы был бы честно открыт. Поэтому набор перечислен явно.
    ProxyHandler оставлен: без него перестанут работать корпоративные прокси,
    а сам по себе он ничего, кроме http(s), открыть не может.
    Обработчики http(s) — свои: им нужен общий дедлайн на соединение.
    """
    context = ssl.create_default_context()
    if not target.verify_tls:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

    handlers: list[urllib.request.BaseHandler] = [
        urllib.request.ProxyHandler(),
        _DeadlineHTTPHandler(deadline, policy),
        _DeadlineHTTPSHandler(deadline, context, policy),
        urllib.request.HTTPDefaultErrorHandler(),
        urllib.request.HTTPErrorProcessor(),
        # Даёт внятный URLError вместо падения, если схема всё же не наша.
        urllib.request.UnknownHandler(),
        _SafeRedirect(policy) if target.follow_redirects else _NoRedirect(),
    ]

    opener = urllib.request.OpenerDirector()
    for handler in handlers:
        opener.add_handler(handler)
    return opener


def _der_tlv(data: bytes, pos: int) -> tuple[int, int, int]:
    """Разбирает один элемент DER: возвращает (тег, начало значения, конец значения)."""
    if pos + 2 > len(data):
        raise ValueError("DER обрывается")
    tag = data[pos]
    length = data[pos + 1]
    pos += 2
    if length & 0x80:
        count = length & 0x7F
        if not 1 <= count <= 4 or pos + count > len(data):
            raise ValueError("неподдерживаемая длина DER")
        length = int.from_bytes(data[pos : pos + count], "big")
        pos += count
    end = pos + length
    if end > len(data):
        raise ValueError("длина DER выходит за пределы данных")
    return tag, pos, end


def _der_time(tag: int, raw: bytes) -> datetime:
    """UTCTime (тег 0x17) или GeneralizedTime (0x18) из поля validity."""
    text = raw.decode("ascii")
    if tag == 0x17:
        # Двузначный год: по X.509 значения 50..99 относятся к 20 веку.
        year = int(text[:2])
        text = ("19" if year >= 50 else "20") + text
    elif tag != 0x18:
        raise ValueError(f"неожиданный тег времени: {tag:#x}")
    for fmt in ("%Y%m%d%H%M%SZ", "%Y%m%d%H%MZ"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    raise ValueError(f"не разобрать время сертификата: {text!r}")


def parse_cert_validity(der: bytes) -> tuple[datetime, datetime]:
    """Достаёт notBefore и notAfter прямо из DER.

    ssl.getpeercert() отдаёт разобранные поля только после успешной проверки —
    то есть никогда для просроченного или самоподписанного сертификата, а это
    ровно те случаи, ради которых срок действия и нужен. Поэтому идём по
    структуре сами:

        Certificate  ::= SEQUENCE { tbsCertificate TBSCertificate, ... }
        TBSCertificate ::= SEQUENCE { [0] version OPTIONAL, serialNumber,
                                      signature, issuer, validity, ... }
        Validity     ::= SEQUENCE { notBefore Time, notAfter Time }
    """
    _, start, _ = _der_tlv(der, 0)          # Certificate
    _, pos, tbs_end = _der_tlv(der, start)  # tbsCertificate

    tag, _, end = _der_tlv(der, pos)
    if tag == 0xA0:  # [0] EXPLICIT version — необязательное поле
        pos = end
    for _ in range(3):  # serialNumber, signature, issuer
        _, _, pos = _der_tlv(der, pos)

    tag, vpos, vend = _der_tlv(der, pos)
    if tag != 0x30 or vend > tbs_end:
        raise ValueError("не найдено поле validity")
    tag_before, sb, eb = _der_tlv(der, vpos)
    tag_after, sa, ea = _der_tlv(der, eb)
    return _der_time(tag_before, der[sb:eb]), _der_time(tag_after, der[sa:ea])


def _handshake_until(sock: socket.socket, context: ssl.SSLContext, host: str, deadline: float):
    """TLS-рукопожатие с ограничением на всё время, а не на отдельный шаг.

    Блокирующий wrap_socket отмеряет таймаут каждой операции заново, поэтому
    сервер, растягивающий обмен записями, удерживает поток сколь угодно долго.
    Здесь сокет неблокирующий, а ожидание идёт по остатку бюджета.
    """
    sock.setblocking(False)
    tls = context.wrap_socket(sock, server_hostname=host, do_handshake_on_connect=False)
    while True:
        try:
            tls.do_handshake()
            return tls
        except ssl.SSLWantReadError:
            readers, writers = [tls], []
        except ssl.SSLWantWriteError:
            readers, writers = [], [tls]
        except BaseException:
            tls.close()
            raise
        left = deadline - time.monotonic()
        if left <= 0 or not any(select.select(readers, writers, [], left)[:2]):
            tls.close()
            raise _DeadlineExceeded("Превышен лимит времени TLS-рукопожатия")


def fetch_cert_info(url: str, budget: float) -> tuple[str | None, int | None, str | None]:
    """Отдельное TLS-рукопожатие ради срока действия сертификата.

    budget — предел на всю операцию целиком, включая соединение и рукопожатие.
    Возвращает (expires_at_iso, days_left, error). Для http:// — (None, None, None).
    Отрицательный days_left означает, что сертификат уже просрочен.

    Подлинность здесь намеренно не проверяется — этим занят основной запрос,
    и его ошибка попадает в историю. Задача рукопожатия одна: получить сроки,
    причём они нужнее всего как раз тогда, когда сертификат невалиден.
    """
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        return None, None, None
    host = parsed.hostname
    port = parsed.port or 443
    deadline = time.monotonic() + budget
    sock = tls = None
    try:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        sock = socket.create_connection((host, port), timeout=budget)
        tls = _handshake_until(sock, context, host, deadline)
        der = tls.getpeercert(binary_form=True)
    except Exception as exc:  # noqa: BLE001 — сеть/TLS дают самые разные исключения
        return None, None, _describe_exception(exc)
    finally:
        for closeable in (tls, sock):
            if closeable is not None:
                try:
                    closeable.close()
                except OSError:
                    pass

    if not der:
        return None, None, None
    try:
        _, expires = parse_cert_validity(der)
    except (ValueError, IndexError, UnicodeDecodeError):
        # Сертификат нестандартной формы — не повод считать проверку неудачной.
        return None, None, None
    days_left = (expires - datetime.now(timezone.utc)).days
    return expires.isoformat(timespec="seconds"), days_left, None


def _describe_exception(exc: BaseException) -> str:
    if isinstance(exc, _DeadlineExceeded):
        return str(exc) or "Превышен общий лимит времени проверки"
    if isinstance(exc, urllib.error.URLError) and not isinstance(exc, urllib.error.HTTPError):
        reason = exc.reason
        if isinstance(reason, ssl.SSLCertVerificationError):
            return f"Ошибка проверки сертификата: {reason.verify_message or reason}"
        if isinstance(reason, socket.timeout):
            return "Таймаут соединения"
        if isinstance(reason, socket.gaierror):
            return f"DNS: имя не разрешается ({reason})"
        return f"{type(reason).__name__}: {reason}"
    if isinstance(exc, socket.timeout):
        return "Таймаут ответа"
    return f"{type(exc).__name__}: {exc}"


def _response_socket(response) -> socket.socket | None:
    """Достаёт сокет ответа, чтобы урезать таймаут до остатка бюджета."""
    raw = getattr(getattr(response, "fp", None), "raw", None)
    sock = getattr(raw, "_sock", None)
    return sock if isinstance(sock, socket.socket) else None


def _read_body(response, limit: int, deadline: float) -> None:
    """Читает начало тела, не давая медленному серверу удерживать поток.

    read1() выполняет ровно один recv, поэтому между итерациями можно
    пересчитывать остаток бюджета — в отличие от read(n), который внутри
    себя может ждать сколько угодно раз по полному таймауту.
    """
    sock = _response_socket(response)
    read_once = getattr(response, "read1", None) or response.read
    received = 0
    while received < limit:
        left = deadline - time.monotonic()
        if left <= 0:
            raise _DeadlineExceeded()
        if sock is not None:
            try:
                sock.settimeout(left)
            except OSError:
                pass
        try:
            chunk = read_once(limit - received)
        except TimeoutError:
            # Таймаут выставлен ровно по остатку бюджета, так что это он и есть.
            if time.monotonic() >= deadline:
                raise _DeadlineExceeded() from None
            raise
        if not chunk:
            return
        received += len(chunk)


def _blocked_redirect_target(target: Target, exc: urllib.error.HTTPError) -> str | None:
    """Если 3xx вёл на чужую схему и переход не состоялся — возвращает этот адрес.

    Такой ответ приходит как HTTPError: либо наш _SafeRedirect вернул None,
    либо сам urllib отказался идти на file://. Без отдельной отметки запись
    выглядела бы в истории как успешный 302.
    """
    if not target.follow_redirects or not 300 <= exc.code < 400:
        return None
    location = (exc.headers.get("Location") or exc.headers.get("URI") or "").strip()
    if not location:
        return None
    if urlparse(urljoin(target.url, location)).scheme in ALLOWED_SCHEMES:
        return None
    return location[:512]


def perform_check(target: Target) -> CheckResult:
    """Делает запрос и возвращает результат. Исключения наружу не выпускает."""
    started_at = utc_now_iso()
    url = target.url
    result = CheckResult(target_id=target.id or 0, started_at=started_at, ok=False)

    # Диалог проверяет ввод, но цель могла попасть в базу и мимо него
    # (правка history.db, чужой файл в HTTPSCHECKER_DB), поэтому проверяем здесь.
    invalid = validate_url(url)
    if invalid:
        result.error = f"Недопустимый адрес: {invalid}"
        result.response_ms = 0
        return result

    # Для http:// вопрос «проверялся ли сертификат» не имеет смысла — оставляем None.
    is_https = urlparse(url).scheme == "https"
    result.verify_tls = target.verify_tls if is_https else None

    request = urllib.request.Request(
        url,
        method=target.method.upper(),
        headers={"User-Agent": USER_AGENT, "Accept": "*/*", "Connection": "close"},
    )
    # timeout_seconds — предел на всю проверку, а не на каждую операцию с сокетом.
    deadline = time.monotonic() + target.timeout_seconds
    policy = _RedirectPolicy(target.allow_private_redirects)
    opener = _build_opener(target, deadline, policy)
    blocked_redirect: str | None = None
    deadline_hit = False
    transport_error = False
    probe: object = None

    start = time.perf_counter()
    try:
        with opener.open(request, timeout=target.timeout_seconds) as response:
            probe = response
            # Код и адрес фиксируем до чтения тела: даже если сервер начнёт тянуть
            # время, в истории останется, что именно он успел ответить.
            result.status_code = response.status
            result.final_url = response.geturl()
            if target.method.upper() != "HEAD":
                _read_body(response, _BODY_PROBE_BYTES, deadline)
            if time.monotonic() > deadline:
                raise _DeadlineExceeded()
    except _DeadlineExceeded:
        deadline_hit = True
    except _PrivateRedirectBlocked:
        pass  # причина уже записана в policy.blocked
    except urllib.error.HTTPError as exc:
        # 4xx/5xx (и 3xx при выключенных редиректах) — это валидный ответ сервера.
        probe = exc
        result.status_code = exc.code
        result.final_url = exc.url
        blocked_redirect = _blocked_redirect_target(target, exc)
        if blocked_redirect:
            # exc.url может указывать на сам запрещённый адрес — не выдаём его за итоговый.
            result.final_url = url
        try:
            _read_body(exc, _BODY_PROBE_BYTES, deadline)
        except _DeadlineExceeded:
            deadline_hit = True
        except Exception:  # noqa: BLE001
            pass
        finally:
            exc.close()
    except Exception as exc:  # noqa: BLE001
        # Сработавший сторож рвёт соединение, и наружу это выходит обычной
        # ошибкой сокета — по остатку бюджета отличаем её от настоящего сбоя.
        if time.monotonic() >= deadline:
            deadline_hit = True
        else:
            result.error = _describe_exception(exc)
            transport_error = True
    finally:
        _disarm_watchdog(probe)
        result.response_ms = int((time.perf_counter() - start) * 1000)

    if result.status_code is not None:
        if target.expected_status is not None:
            result.ok = result.status_code == target.expected_status
            if not result.ok:
                result.error = f"Ожидался код {target.expected_status}, получен {result.status_code}"
        else:
            result.ok = 200 <= result.status_code < 400
            if not result.ok:
                result.error = f"Неуспешный код ответа: HTTP {result.status_code}"

    if transport_error:
        # Код ответа фиксируется до чтения тела, поэтому обрыв или таймаут на теле
        # иначе оставил бы запись успешной с текстом ошибки рядом.
        result.ok = False

    if blocked_redirect:
        # Иначе заблокированный переход осел бы в истории как обычный «302 / OK».
        result.ok = False
        result.error = f"Редирект на запрещённую схему заблокирован: {blocked_redirect}"

    if policy.blocked:
        result.ok = False
        result.error = f"Редирект во внутреннюю сеть заблокирован: {policy.blocked}"

    if deadline_hit:
        result.ok = False
        result.error = f"Превышен общий лимит времени проверки ({target.timeout_seconds:g} с)"

    # Сроки собираем для любого https — в том числе когда проверка подлинности
    # отключена: знать, когда истекает сертификат, полезно и в этом случае.
    if is_https:
        # Остаток общего бюджета, но не меньше секунды: иначе после медленного
        # ответа сертификат перестал бы собираться вовсе.
        cert_budget = max(
            CERT_MIN_BUDGET_SECONDS,
            min(target.timeout_seconds, deadline - time.monotonic()),
        )
        expires_at, days_left, cert_error = fetch_cert_info(url, cert_budget)
        result.cert_expires_at = expires_at
        result.cert_days_left = days_left
        if cert_error and result.error is None and not result.ok:
            result.error = cert_error

    return result
