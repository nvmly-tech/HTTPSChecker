"""Точка входа HTTPSChecker.

Запуск:  python main.py
"""

from __future__ import annotations

import sys
import traceback

from httpschecker import APP_NAME
from httpschecker.config import append_error_log, db_path
from httpschecker.db import Database
from httpschecker.ui import App


def enable_dpi_awareness() -> None:
    """Чёткий текст на HiDPI-экранах Windows 10/11."""
    if sys.platform != "win32":
        return
    try:
        import ctypes

        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)  # PROCESS_SYSTEM_DPI_AWARE
        except (AttributeError, OSError):
            ctypes.windll.user32.SetProcessDPIAware()
    except Exception:  # noqa: BLE001 — на DPI не стоит ронять запуск
        pass


def main() -> int:
    enable_dpi_awareness()
    db = Database(db_path())
    try:
        app = App(db)
        app.mainloop()
    except Exception:  # noqa: BLE001
        # Пользователю — короткое сообщение: в traceback видны пути и структура
        # каталогов. Подробности уходят в журнал рядом с базой.
        log = append_error_log(traceback.format_exc())
        traceback.print_exc()
        try:
            from tkinter import messagebox

            messagebox.showerror(
                APP_NAME,
                f"Произошла непредвиденная ошибка, программа будет закрыта.\n\n"
                f"Подробности записаны в журнал:\n{log}",
            )
        except Exception:  # noqa: BLE001
            pass
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
