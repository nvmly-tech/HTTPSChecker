"""Сторож: превращает зависание в падение.

Служба — один процесс, и надзор за ней внешний: `restart: unless-stopped`
поднимает контейнер после падения. Но политика перезапуска смотрит на код
выхода, а HEALTHCHECK — только красит контейнер в «unhealthy» и никого не
трогает. Между ними дыра: процесс жив, но ничего не делает, и так может
стоять неделями.

Дыра закрывается изнутри: сторож замечает, что служба замерла, и выходит.
Дальше работает то, что и так настроено, — Docker поднимает её заново.

Проверять умеет две вещи, и обе нужны:

* планировщик молчит — тогда мониторинга нет, хотя страница отвечает и
  снаружи всё выглядит здоровым; этого не заметил бы никакой HEALTHCHECK;
* служба не отвечает по своему же порту — это как раз то, что HEALTHCHECK
  видит, но чего перезапуск не касается.

Ни того, ни другого сторож не решает «на всякий случай»: тревога поднимается
только после того, как неполадка продержалась заданное время. Перезапуск
разрушителен сам по себе, и ложная тревога здесь хуже пропущенной.

Модуль ничего не знает ни о планировщике, ни о сервере: состояние ему
сообщает переданная функция. Поэтому его можно проверить целиком, не поднимая
службу и не устраивая настоящих зависаний.
"""

from __future__ import annotations

import os
import threading
import time
import urllib.error
import urllib.request
from typing import Callable, Optional

from .config import (
    WATCHDOG_INTERVAL_SECONDS,
    WATCHDOG_SECONDS,
    append_error_log,
)

# Функция проверки: возвращает причину неполадки или None, если всё в порядке.
Probe = Callable[[], Optional[str]]


def http_alive(port: int, host: str = "127.0.0.1", timeout: float = 5.0) -> bool:
    """Отвечает ли служба на своём порту.

    Любой ответ считается признаком жизни, включая 503 и 401: проверяется
    не здоровье, а то, что процесс вообще обслуживает соединения. Отказ —
    только когда соединение не установилось или истекло время.
    """
    url = f"http://{host}:{port}/healthz"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            response.read(200)
        return True
    except urllib.error.HTTPError:
        return True
    except Exception:  # noqa: BLE001 — отказ соединения, таймаут, что угодно
        return False


class Watchdog:
    """Следит за пробой и выходит, если неполадка держится дольше предела."""

    def __init__(
        self,
        probe: Probe,
        on_stall: Callable[[str], None],
        limit: float = WATCHDOG_SECONDS,
        interval: float = WATCHDOG_INTERVAL_SECONDS,
    ):
        self._probe = probe
        self._on_stall = on_stall
        self._limit = limit
        self._interval = interval
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        # Когда неполадка замечена впервые; None — всё в порядке.
        self._since: Optional[float] = None
        self._fired = False

    @property
    def firing_in(self) -> Optional[float]:
        """Сколько секунд осталось до тревоги; None — поводов нет."""
        if self._since is None:
            return None
        return max(0.0, self._since + self._limit - time.monotonic())

    def start(self) -> None:
        if self._limit <= 0:
            return  # надзор отключён
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="watchdog", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        thread = self._thread
        if thread is not None:
            thread.join(timeout=self._interval + 1)
        self._thread = None

    def check(self, now: Optional[float] = None) -> Optional[str]:
        """Один осмотр. Возвращает причину, если пора бить тревогу.

        Отдельный метод, а не тело цикла: так проверяется решение без ожидания
        реального времени.
        """
        now = time.monotonic() if now is None else now
        try:
            reason = self._probe()
        except Exception as exc:  # noqa: BLE001 — сторож не должен падать от пробы
            reason = f"проба не отработала: {type(exc).__name__}: {exc}"

        if reason is None:
            # Неполадка прошла сама — забываем о ней и ждём снова с нуля.
            self._since = None
            return None
        if self._since is None:
            self._since = now
            return None
        if now - self._since < self._limit:
            return None
        if self._fired:
            return None  # тревога уже поднята, второй раз не бьём
        self._fired = True
        return f"{reason} (держится {int(now - self._since)} с)"

    def _loop(self) -> None:
        while not self._stop.is_set():
            self._stop.wait(self._interval)
            if self._stop.is_set():
                return
            reason = self.check()
            if reason is not None:
                self._on_stall(reason)
                return


def exit_process(
    reason: str,
    graceful: Optional[Callable[[], None]] = None,
    grace_seconds: float = 5.0,
) -> None:
    """Выходит так, чтобы служба поднялась заново.

    Сначала обычный путь: graceful() просит службу остановиться, и она успевает
    закрыть базу. Если через grace_seconds процесс всё ещё жив, значит
    закрыться ему мешает то же зависание, — тогда os._exit, минуя всё. Терять
    нечего: SQLite в режиме WAL переживает и внезапную остановку.
    """
    message = f"Сторож: служба замерла — {reason}. Выхожу, чтобы подняться заново."
    print(message, flush=True)
    append_error_log(message)

    if graceful is not None:
        try:
            graceful()
        except Exception:  # noqa: BLE001 — путь и так аварийный
            pass
        deadline = time.monotonic() + grace_seconds
        while time.monotonic() < deadline:
            time.sleep(0.2)   # успел выйти сам — этот поток умрёт вместе с процессом

    os._exit(1)


def make_probe(scheduler_stalled_for: Callable[[], Optional[float]],
               stall_limit: float,
               http_check: Optional[Callable[[], bool]] = None) -> Probe:
    """Собирает пробу службы из двух признаков.

    Вынесено сюда, а не в server.py, чтобы правило «что считать зависанием»
    лежало рядом со сторожем и проверялось вместе с ним.
    """

    def probe() -> Optional[str]:
        stalled = scheduler_stalled_for()
        if stalled is not None and stalled > stall_limit:
            return f"планировщик молчит {int(stalled)} с"
        if http_check is not None and not http_check():
            return "служба не отвечает на своём порту"
        return None

    return probe
