"""Точка входа веб-версии — то, что запускается в контейнере.

    python server.py                 # http://127.0.0.1:55667
    HTTPSCHECKER_PORT=8080 python server.py
"""

from __future__ import annotations

import os
import signal
import sys
import threading
import traceback

from httpschecker import APP_NAME, __version__
from httpschecker.config import (
    DEFAULT_RETENTION_DAYS,
    STALL_SECONDS,
    WATCHDOG_SECONDS,
    WEB_BIND,
    WEB_PORT,
    append_error_log,
    db_path,
    env_int,
)
from httpschecker.db import Database
from httpschecker.watchdog import Watchdog, exit_process, http_alive, make_probe
from httpschecker.web import build_server


def main() -> int:
    bind = os.environ.get("HTTPSCHECKER_BIND", WEB_BIND).strip() or WEB_BIND
    port = env_int("HTTPSCHECKER_PORT", WEB_PORT)

    db = Database(db_path())
    removed = db.purge_old_checks(
        int(db.get_setting("retention_days", str(DEFAULT_RETENTION_DAYS)) or 0)
    )

    try:
        server, app = build_server(db, bind, port)
    except OSError as exc:
        print(f"Не удалось занять {bind}:{port} — {exc}", file=sys.stderr, flush=True)
        db.close()
        return 1

    # В службе мониторинг нужен сразу: кнопку нажимать некому.
    app.scheduler.start()

    stopping = threading.Event()
    failed = False

    def serve() -> None:
        nonlocal failed
        try:
            server.serve_forever()
        except Exception:  # noqa: BLE001
            failed = True
            log = append_error_log(traceback.format_exc())
            print(f"Сбой HTTP-сервера, подробности в журнале: {log}", file=sys.stderr, flush=True)
        finally:
            stopping.set()

    # serve_forever живёт в отдельном потоке намеренно: shutdown() ждёт, пока
    # цикл завершится, и вызов его из обработчика сигнала в том же потоке
    # приводит к взаимоблокировке — процесс не отвечает на docker stop.
    worker = threading.Thread(target=serve, name="http", daemon=True)
    worker.start()

    def stop(signum, _frame):
        # docker stop присылает SIGTERM; без обработки контейнер убьют
        # через 10 секунд, не дав закрыть базу.
        print(f"Получен сигнал {signum}, останавливаюсь", flush=True)
        stopping.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, stop)

    # Надзор за собой: restart: unless-stopped поднимает контейнер после
    # падения, но зависание падением не считается — политика смотрит на код
    # выхода, а HEALTHCHECK лишь красит контейнер и никого не трогает.
    # Сторож превращает одно в другое.
    watchdog = Watchdog(
        probe=make_probe(app.scheduler.stalled_for, STALL_SECONDS,
                         lambda: http_alive(port)),
        on_stall=lambda reason: exit_process(reason, graceful=stopping.set),
    )
    watchdog.start()

    print(
        f"{APP_NAME} {__version__} слушает http://{bind}:{port} · база {db.path}"
        + (f" · удалено старых записей: {removed}" if removed else "")
        + (f" · сторож: {WATCHDOG_SECONDS} с" if WATCHDOG_SECONDS > 0 else " · сторож отключён"),
        flush=True,
    )

    stopping.wait()
    watchdog.stop()
    server.shutdown()
    worker.join(timeout=10)
    server.server_close()
    app.close()
    print("Остановлено", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
