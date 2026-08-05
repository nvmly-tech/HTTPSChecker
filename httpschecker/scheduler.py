"""Фоновый планировщик проверок.

Один диспетчерский поток раз в секунду смотрит, какие цели «созрели», и отдаёт
их пулу воркеров. Результат пишется в БД и передаётся наружу через callback
(UI кладёт его в очередь и разбирает в главном потоке).
"""

from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Optional

from .checker import perform_check
from .config import MAX_WORKERS
from .db import Database
from .models import CheckResult, Target

ResultCallback = Callable[[Target, CheckResult], None]

_TICK_SECONDS = 1.0


class Scheduler:
    def __init__(
        self,
        db: Database,
        on_result: ResultCallback,
        max_workers: int = MAX_WORKERS,
        notifier: Optional[object] = None,
    ):
        self._db = db
        self._on_result = on_result
        # Уведомитель подключается здесь, а не в веб-слое: через _run_check
        # проходит любой результат, включая запущенный кнопкой «проверить».
        self._notifier = notifier
        self._pool = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="check")
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._state_lock = threading.Lock()
        self._next_run: dict[int, float] = {}   # target_id -> monotonic-время следующего запуска
        self._inflight: set[int] = set()
        # Пульс для надзора. Читается и пишется без блокировки намеренно: если
        # цикл встал именно на _state_lock, сторож, взявший ту же блокировку,
        # встал бы вместе с ним и молчал вместо тревоги. Присваивание float
        # атомарно, и большей точности здесь не нужно.
        self._last_tick = 0.0
        self._wanted = False   # мониторинг должен работать (а не «остановлен кнопкой»)

    # ----------------------------------------------------------- жизненный цикл

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if self.running:
            return
        self._stop.clear()
        self._last_tick = time.monotonic()   # до старта потока: иначе он мгновенно «замерший»
        self._wanted = True
        self._thread = threading.Thread(target=self._loop, name="scheduler", daemon=True)
        self._thread.start()

    def stop(self, wait: bool = True) -> None:
        self._wanted = False
        self._stop.set()
        thread = self._thread
        if wait and thread is not None:
            thread.join(timeout=_TICK_SECONDS * 3)
        self._thread = None

    def stalled_for(self) -> Optional[float]:
        """Сколько секунд планировщик не подавал признаков жизни.

        None — мониторинг остановлен намеренно, следить не за чем. Разница
        существенная: без неё нажатая кнопка «Остановить» выглядела бы
        поломкой, а сторож перезапускал бы службу за то, что её попросили
        не работать. Умерший поток и вставший на блокировке дают одно и то
        же число — обоих видно по молчанию.
        """
        if not self._wanted:
            return None
        return max(0.0, time.monotonic() - self._last_tick)

    def shutdown(self) -> None:
        self.stop()
        self._pool.shutdown(wait=False, cancel_futures=True)

    # ------------------------------------------------------------- планирование

    def reschedule_now(self, target_id: int) -> None:
        """Сбрасывает таймер цели — ближайший тик запустит её сразу."""
        with self._state_lock:
            self._next_run[target_id] = time.monotonic()

    def forget(self, target_id: int) -> None:
        with self._state_lock:
            self._next_run.pop(target_id, None)

    def next_run_in(self, target_id: int) -> Optional[float]:
        """Сколько секунд осталось до следующей проверки (None — не запланирована)."""
        with self._state_lock:
            due = self._next_run.get(target_id)
        if due is None:
            return None
        return max(0.0, due - time.monotonic())

    def check_now(self, target: Target) -> None:
        """Внеочередная проверка по кнопке — не зависит от того, запущен ли мониторинг."""
        if target.id is None:
            return
        with self._state_lock:
            if target.id in self._inflight:
                return
            self._inflight.add(target.id)
        self._pool.submit(self._run_check, target)

    # ---------------------------------------------------------------- внутренее

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self._tick()
            except Exception:  # noqa: BLE001 — планировщик не должен умирать от одной ошибки
                pass
            # Отметка после тика, а не до: она означает «оборот завершён».
            # Зависший внутри _tick цикл так и останется молчащим.
            self._last_tick = time.monotonic()
            self._stop.wait(_TICK_SECONDS)

    def _tick(self) -> None:
        targets = self._db.list_targets(enabled_only=True)
        now = time.monotonic()
        alive_ids = {t.id for t in targets if t.id is not None}

        with self._state_lock:
            for stale in set(self._next_run) - alive_ids:
                self._next_run.pop(stale, None)
            due_targets = []
            for target in targets:
                if target.id is None or target.id in self._inflight:
                    continue
                due = self._next_run.get(target.id)
                if due is None:
                    # Новая или только что включённая цель — проверяем немедленно.
                    due = now
                    self._next_run[target.id] = now
                if due <= now:
                    self._inflight.add(target.id)
                    due_targets.append(target)

        for target in due_targets:
            self._pool.submit(self._run_check, target)

    def _run_check(self, target: Target) -> None:
        try:
            result = perform_check(target)
            try:
                self._db.add_check(result)
            except Exception:  # noqa: BLE001 — не теряем результат из-за проблем с БД
                pass
            if self._notifier is not None:
                try:
                    self._notifier.handle(target, result)
                except Exception:  # noqa: BLE001 — уведомления не должны ломать проверки
                    pass
            try:
                self._on_result(target, result)
            except Exception:  # noqa: BLE001
                pass
        finally:
            with self._state_lock:
                if target.id is not None:
                    self._inflight.discard(target.id)
                    self._next_run[target.id] = time.monotonic() + max(1, target.interval_seconds)
