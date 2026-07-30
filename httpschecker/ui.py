"""Графический интерфейс на tkinter/ttk."""

from __future__ import annotations

import csv
import queue
import tkinter as tk
import traceback
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Optional

from . import APP_NAME, __version__
from .checker import normalize_url, redact_url, validate_url
from .config import (
    CERT_WARN_DAYS,
    DEFAULT_INTERVAL_SECONDS,
    DEFAULT_RETENTION_DAYS,
    DEFAULT_TIMEOUT_SECONDS,
    MIN_INTERVAL_SECONDS,
    append_error_log,
)
from .db import Database
from .models import CheckResult, Target
from .scheduler import Scheduler

_UNITS = [("секунд", 1), ("минут", 60), ("часов", 3600)]
_HISTORY_LIMIT = 500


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


class TargetDialog(tk.Toplevel):
    """Модальное окно добавления/редактирования цели."""

    def __init__(self, parent: tk.Misc, title: str, target: Optional[Target] = None):
        super().__init__(parent)
        self.result: Optional[Target] = None
        self._source = target
        self.title(title)
        self.resizable(False, False)
        self.transient(parent)

        base = target or Target(url="")
        amount, unit = split_interval(base.interval_seconds)

        self.var_url = tk.StringVar(value=base.url)
        self.var_amount = tk.StringVar(value=str(amount))
        self.var_unit = tk.StringVar(value=unit)
        self.var_timeout = tk.StringVar(value=f"{base.timeout_seconds:g}")
        self.var_method = tk.StringVar(value=base.method)
        self.var_expected = tk.StringVar(value="" if base.expected_status is None else str(base.expected_status))
        self.var_verify = tk.BooleanVar(value=base.verify_tls)
        self.var_redirects = tk.BooleanVar(value=base.follow_redirects)
        self.var_private = tk.BooleanVar(value=base.allow_private_redirects)
        self.var_enabled = tk.BooleanVar(value=base.enabled)

        body = ttk.Frame(self, padding=12)
        body.grid(row=0, column=0, sticky="nsew")
        body.columnconfigure(1, weight=1)

        ttk.Label(body, text="URL:").grid(row=0, column=0, sticky="w", pady=4)
        entry_url = ttk.Entry(body, textvariable=self.var_url, width=52)
        entry_url.grid(row=0, column=1, columnspan=3, sticky="ew", pady=4)

        ttk.Label(body, text="Проверять каждые:").grid(row=1, column=0, sticky="w", pady=4)
        ttk.Spinbox(body, from_=1, to=100000, textvariable=self.var_amount, width=10).grid(
            row=1, column=1, sticky="w", pady=4
        )
        ttk.Combobox(
            body,
            textvariable=self.var_unit,
            values=[label for label, _ in _UNITS],
            state="readonly",
            width=10,
        ).grid(row=1, column=2, sticky="w", pady=4)

        ttk.Label(body, text="Таймаут, с:").grid(row=2, column=0, sticky="w", pady=4)
        ttk.Spinbox(body, from_=1, to=300, increment=1, textvariable=self.var_timeout, width=10).grid(
            row=2, column=1, sticky="w", pady=4
        )

        ttk.Label(body, text="Метод:").grid(row=3, column=0, sticky="w", pady=4)
        ttk.Combobox(
            body,
            textvariable=self.var_method,
            values=["GET", "HEAD"],
            state="readonly",
            width=10,
        ).grid(row=3, column=1, sticky="w", pady=4)

        ttk.Label(body, text="Ожидаемый код:").grid(row=4, column=0, sticky="w", pady=4)
        ttk.Entry(body, textvariable=self.var_expected, width=10).grid(row=4, column=1, sticky="w", pady=4)
        ttk.Label(body, text="пусто — успехом считается 2xx/3xx", foreground="gray40").grid(
            row=4, column=2, columnspan=2, sticky="w", pady=4
        )

        options = ttk.LabelFrame(body, text="Параметры", padding=8)
        options.grid(row=5, column=0, columnspan=4, sticky="ew", pady=(10, 4))
        ttk.Checkbutton(options, text="Проверять TLS-сертификат", variable=self.var_verify).grid(
            row=0, column=0, sticky="w"
        )
        ttk.Checkbutton(options, text="Следовать за редиректами", variable=self.var_redirects).grid(
            row=1, column=0, sticky="w"
        )
        ttk.Checkbutton(
            options,
            text="Разрешать редиректы во внутреннюю сеть (127.x, 10.x, 192.168.x…)",
            variable=self.var_private,
        ).grid(row=2, column=0, sticky="w")
        ttk.Checkbutton(options, text="Проверка включена", variable=self.var_enabled).grid(
            row=3, column=0, sticky="w"
        )

        buttons = ttk.Frame(body)
        buttons.grid(row=6, column=0, columnspan=4, sticky="e", pady=(12, 0))
        ttk.Button(buttons, text="Отмена", command=self.destroy).pack(side="right", padx=(6, 0))
        ttk.Button(buttons, text="Сохранить", command=self._on_save).pack(side="right")

        self.bind("<Return>", lambda _e: self._on_save())
        self.bind("<Escape>", lambda _e: self.destroy())
        entry_url.focus_set()
        entry_url.selection_range(0, "end")

        self.update_idletasks()
        self._center_on(parent)
        self.grab_set()
        self.wait_window(self)

    def _center_on(self, parent: tk.Misc) -> None:
        try:
            x = parent.winfo_rootx() + (parent.winfo_width() - self.winfo_width()) // 2
            y = parent.winfo_rooty() + (parent.winfo_height() - self.winfo_height()) // 3
            self.geometry(f"+{max(0, x)}+{max(0, y)}")
        except tk.TclError:
            pass

    def _on_save(self) -> None:
        url = normalize_url(self.var_url.get())
        error = validate_url(url) if url else "Укажите адрес"
        if error:
            messagebox.showerror(APP_NAME, error, parent=self)
            return

        try:
            amount = int(self.var_amount.get())
            factor = dict(_UNITS)[self.var_unit.get()]
            interval = amount * factor
        except (ValueError, KeyError):
            messagebox.showerror(APP_NAME, "Интервал должен быть целым числом", parent=self)
            return
        if interval < MIN_INTERVAL_SECONDS:
            messagebox.showerror(APP_NAME, f"Минимальный интервал — {MIN_INTERVAL_SECONDS} с", parent=self)
            return

        try:
            timeout = float(self.var_timeout.get().replace(",", "."))
        except ValueError:
            messagebox.showerror(APP_NAME, "Таймаут должен быть числом", parent=self)
            return
        if not 0.5 <= timeout <= 300:
            messagebox.showerror(APP_NAME, "Таймаут допустим в диапазоне 0.5–300 с", parent=self)
            return

        expected_raw = self.var_expected.get().strip()
        expected: Optional[int] = None
        if expected_raw:
            if not expected_raw.isdigit() or not 100 <= int(expected_raw) <= 599:
                messagebox.showerror(APP_NAME, "Ожидаемый код — число от 100 до 599", parent=self)
                return
            expected = int(expected_raw)

        if not self.var_verify.get() and url.lower().startswith("https://"):
            confirmed = messagebox.askokcancel(
                APP_NAME,
                "Проверка сертификата отключена.\n\n"
                "Подлинность сервера и совпадение имени хоста проверяться не будут: "
                "подмена соединения останется незамеченной, а срок действия "
                "сертификата собираться не сможет. Такие проверки помечаются "
                "в истории как «OK*».\n\nПродолжить?",
                icon="warning",
                default="cancel",
                parent=self,
            )
            if not confirmed:
                return

        self.result = Target(
            id=self._source.id if self._source else None,
            url=url,
            interval_seconds=interval,
            timeout_seconds=timeout,
            method=self.var_method.get(),
            expected_status=expected,
            verify_tls=self.var_verify.get(),
            follow_redirects=self.var_redirects.get(),
            allow_private_redirects=self.var_private.get(),
            enabled=self.var_enabled.get(),
            created_at=self._source.created_at if self._source else Target(url="").created_at,
        )
        self.destroy()


class SettingsDialog(tk.Toplevel):
    """Настройки хранения истории и автозапуска мониторинга."""

    def __init__(self, parent: tk.Misc, retention_days: int, autostart: bool):
        super().__init__(parent)
        self.result: Optional[tuple[int, bool]] = None
        self.title("Настройки")
        self.resizable(False, False)
        self.transient(parent)

        self.var_retention = tk.StringVar(value=str(retention_days))
        self.var_autostart = tk.BooleanVar(value=autostart)

        body = ttk.Frame(self, padding=12)
        body.grid(row=0, column=0, sticky="nsew")

        ttk.Label(body, text="Хранить историю, дней:").grid(row=0, column=0, sticky="w", pady=4)
        ttk.Spinbox(body, from_=0, to=3650, textvariable=self.var_retention, width=10).grid(
            row=0, column=1, sticky="w", pady=4, padx=(8, 0)
        )
        ttk.Label(body, text="0 — хранить бессрочно", foreground="gray40").grid(
            row=1, column=0, columnspan=2, sticky="w"
        )
        ttk.Checkbutton(
            body, text="Запускать мониторинг при старте программы", variable=self.var_autostart
        ).grid(row=2, column=0, columnspan=2, sticky="w", pady=(10, 4))

        buttons = ttk.Frame(body)
        buttons.grid(row=3, column=0, columnspan=2, sticky="e", pady=(12, 0))
        ttk.Button(buttons, text="Отмена", command=self.destroy).pack(side="right", padx=(6, 0))
        ttk.Button(buttons, text="ОК", command=self._on_ok).pack(side="right")

        self.bind("<Escape>", lambda _e: self.destroy())
        self.grab_set()
        self.wait_window(self)

    def _on_ok(self) -> None:
        raw = self.var_retention.get().strip()
        if not raw.isdigit():
            messagebox.showerror(APP_NAME, "Срок хранения — целое число дней", parent=self)
            return
        self.result = (int(raw), self.var_autostart.get())
        self.destroy()


class App(tk.Tk):
    def __init__(self, db: Database):
        super().__init__()
        self.db = db
        self.results: queue.Queue[tuple[Target, CheckResult]] = queue.Queue()
        self.scheduler = Scheduler(db, on_result=lambda t, r: self.results.put((t, r)))
        self._selected_target_id: Optional[int] = None
        self._only_failures = tk.BooleanVar(value=False)

        self.title(f"{APP_NAME} {__version__}")
        self.geometry("1060x680")
        self.minsize(860, 520)

        self._build_menu()
        self._build_widgets()
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        retention = int(self.db.get_setting("retention_days", str(DEFAULT_RETENTION_DAYS)) or 0)
        removed = self.db.purge_old_checks(retention)
        self.refresh_targets()
        self._set_status(f"База: {self.db.path}" + (f" · удалено старых записей: {removed}" if removed else ""))

        if self.db.get_setting("autostart", "0") == "1":
            self.start_monitoring()

        self.after(200, self._drain_results)
        self.after(1000, self._tick_ui)

    # ------------------------------------------------------------- построение UI

    def _build_menu(self) -> None:
        menubar = tk.Menu(self)

        file_menu = tk.Menu(menubar, tearoff=0)
        file_menu.add_command(label="Экспорт истории в CSV…", command=self.export_csv)
        file_menu.add_separator()
        file_menu.add_command(label="Выход", command=self._on_close)
        menubar.add_cascade(label="Файл", menu=file_menu)

        tools_menu = tk.Menu(menubar, tearoff=0)
        tools_menu.add_command(label="Настройки…", command=self.open_settings)
        tools_menu.add_command(label="Очистить историю выбранной цели", command=lambda: self.clear_history(False))
        tools_menu.add_command(label="Очистить всю историю", command=lambda: self.clear_history(True))
        menubar.add_cascade(label="Инструменты", menu=tools_menu)

        help_menu = tk.Menu(menubar, tearoff=0)
        help_menu.add_command(label="О программе", command=self.show_about)
        menubar.add_cascade(label="Справка", menu=help_menu)

        self.config(menu=menubar)

    def _build_widgets(self) -> None:
        style = ttk.Style(self)
        if "vista" in style.theme_names():
            style.theme_use("vista")
        elif "clam" in style.theme_names():
            style.theme_use("clam")

        toolbar = ttk.Frame(self, padding=(8, 6))
        toolbar.pack(side="top", fill="x")
        ttk.Button(toolbar, text="Добавить", command=self.add_target).pack(side="left")
        ttk.Button(toolbar, text="Изменить", command=self.edit_target).pack(side="left", padx=(6, 0))
        ttk.Button(toolbar, text="Удалить", command=self.delete_target).pack(side="left", padx=(6, 0))
        ttk.Separator(toolbar, orient="vertical").pack(side="left", fill="y", padx=10)
        ttk.Button(toolbar, text="Проверить сейчас", command=self.check_now).pack(side="left")
        ttk.Button(toolbar, text="Вкл/выкл", command=self.toggle_enabled).pack(side="left", padx=(6, 0))
        ttk.Separator(toolbar, orient="vertical").pack(side="left", fill="y", padx=10)
        self.btn_monitor = ttk.Button(toolbar, text="Запустить мониторинг", command=self.toggle_monitoring)
        self.btn_monitor.pack(side="left")
        self.lbl_monitor = ttk.Label(toolbar, text="остановлен", foreground="gray30")
        self.lbl_monitor.pack(side="left", padx=(10, 0))

        paned = ttk.PanedWindow(self, orient="vertical")
        paned.pack(side="top", fill="both", expand=True, padx=8, pady=(0, 6))

        # --- список целей
        targets_frame = ttk.LabelFrame(paned, text="Проверяемые адреса", padding=6)
        paned.add(targets_frame, weight=3)

        columns = ("url", "interval", "state", "code", "ms", "last", "next")
        self.tree_targets = ttk.Treeview(targets_frame, columns=columns, show="headings", selectmode="browse")
        for col, title, width, anchor in (
            ("url", "URL", 380, "w"),
            ("interval", "Интервал", 90, "center"),
            ("state", "Статус", 110, "center"),
            ("code", "Код", 60, "center"),
            ("ms", "Ответ, мс", 90, "e"),
            ("last", "Последняя проверка", 170, "center"),
            ("next", "Следующая через", 130, "center"),
        ):
            self.tree_targets.heading(col, text=title)
            self.tree_targets.column(col, width=width, anchor=anchor, stretch=(col == "url"))
        scroll_t = ttk.Scrollbar(targets_frame, orient="vertical", command=self.tree_targets.yview)
        self.tree_targets.configure(yscrollcommand=scroll_t.set)
        self.tree_targets.pack(side="left", fill="both", expand=True)
        scroll_t.pack(side="right", fill="y")

        self.tree_targets.tag_configure("ok", foreground="#0a7a28")
        self.tree_targets.tag_configure("fail", foreground="#b00020")
        self.tree_targets.tag_configure("warn", foreground="#a05a00")
        self.tree_targets.tag_configure("off", foreground="gray50")
        self.tree_targets.bind("<<TreeviewSelect>>", self._on_target_selected)
        self.tree_targets.bind("<Double-1>", lambda _e: self.edit_target())

        # --- история
        history_frame = ttk.LabelFrame(paned, text="История проверок", padding=6)
        paned.add(history_frame, weight=2)

        header = ttk.Frame(history_frame)
        header.pack(side="top", fill="x", pady=(0, 4))
        self.lbl_stats = ttk.Label(header, text="Выберите адрес, чтобы увидеть историю")
        self.lbl_stats.pack(side="left")
        ttk.Checkbutton(
            header, text="только ошибки", variable=self._only_failures, command=self.refresh_history
        ).pack(side="right")

        hist_columns = ("time", "result", "code", "ms", "cert", "info")
        self.tree_history = ttk.Treeview(history_frame, columns=hist_columns, show="headings", selectmode="browse")
        for col, title, width, anchor in (
            ("time", "Время", 160, "center"),
            ("result", "Итог", 80, "center"),
            ("code", "Код", 60, "center"),
            ("ms", "Ответ, мс", 90, "e"),
            ("cert", "Сертификат", 150, "center"),
            ("info", "Подробности", 400, "w"),
        ):
            self.tree_history.heading(col, text=title)
            self.tree_history.column(col, width=width, anchor=anchor, stretch=(col == "info"))
        scroll_h = ttk.Scrollbar(history_frame, orient="vertical", command=self.tree_history.yview)
        self.tree_history.configure(yscrollcommand=scroll_h.set)
        self.tree_history.pack(side="left", fill="both", expand=True)
        scroll_h.pack(side="right", fill="y")
        self.tree_history.tag_configure("ok", foreground="#0a7a28")
        self.tree_history.tag_configure("fail", foreground="#b00020")
        self.tree_history.tag_configure("warn", foreground="#a05a00")

        self.status = ttk.Label(self, text="", relief="sunken", anchor="w", padding=(8, 3))
        self.status.pack(side="bottom", fill="x")

    # ------------------------------------------------------------------ действия

    def add_target(self) -> None:
        dialog = TargetDialog(self, "Новый адрес")
        if dialog.result is None:
            return
        target_id = self.db.add_target(dialog.result)
        self.refresh_targets(select_id=target_id)
        self._set_status(f"Добавлен адрес {dialog.result.url}")

    def edit_target(self) -> None:
        target = self.selected_target()
        if target is None:
            return
        dialog = TargetDialog(self, "Изменение адреса", target)
        if dialog.result is None:
            return
        self.db.update_target(dialog.result)
        # Интервал мог измениться — пересчитываем расписание от текущего момента.
        if dialog.result.id is not None:
            self.scheduler.reschedule_now(dialog.result.id)
        self.refresh_targets(select_id=dialog.result.id)
        self._set_status(f"Сохранено: {dialog.result.url}")

    def delete_target(self) -> None:
        target = self.selected_target()
        if target is None or target.id is None:
            return
        if not messagebox.askyesno(
            APP_NAME, f"Удалить адрес и всю его историю?\n\n{redact_url(target.url)}", parent=self
        ):
            return
        self.scheduler.forget(target.id)
        self.db.delete_target(target.id)
        self._selected_target_id = None
        self.refresh_targets()
        self.refresh_history()
        self._set_status(f"Удалён адрес {redact_url(target.url)}")

    def toggle_enabled(self) -> None:
        target = self.selected_target()
        if target is None or target.id is None:
            return
        self.db.set_enabled(target.id, not target.enabled)
        if target.enabled:
            self.scheduler.forget(target.id)
        else:
            self.scheduler.reschedule_now(target.id)
        self.refresh_targets(select_id=target.id)

    def check_now(self) -> None:
        target = self.selected_target()
        if target is None:
            return
        self.scheduler.check_now(target)
        self._set_status(f"Проверяю {redact_url(target.url)}…")

    def toggle_monitoring(self) -> None:
        if self.scheduler.running:
            self.stop_monitoring()
        else:
            self.start_monitoring()

    def start_monitoring(self) -> None:
        self.scheduler.start()
        self.btn_monitor.config(text="Остановить мониторинг")
        self.lbl_monitor.config(text="работает", foreground="#0a7a28")

    def stop_monitoring(self) -> None:
        self.scheduler.stop()
        self.btn_monitor.config(text="Запустить мониторинг")
        self.lbl_monitor.config(text="остановлен", foreground="gray30")

    def open_settings(self) -> None:
        retention = int(self.db.get_setting("retention_days", str(DEFAULT_RETENTION_DAYS)) or 0)
        autostart = self.db.get_setting("autostart", "0") == "1"
        dialog = SettingsDialog(self, retention, autostart)
        if dialog.result is None:
            return
        retention_days, autostart = dialog.result
        self.db.set_setting("retention_days", str(retention_days))
        self.db.set_setting("autostart", "1" if autostart else "0")
        removed = self.db.purge_old_checks(retention_days)
        self.refresh_history()
        self._set_status(f"Настройки сохранены. Удалено записей: {removed}")

    def clear_history(self, everything: bool) -> None:
        target = self.selected_target()
        if not everything and (target is None or target.id is None):
            return
        question = (
            "Удалить всю историю по всем адресам?"
            if everything
            else f"Удалить историю адреса {redact_url(target.url)}?"  # type: ignore[union-attr]
        )
        if not messagebox.askyesno(APP_NAME, question, parent=self):
            return
        removed = self.db.clear_history(None if everything else target.id)  # type: ignore[union-attr]
        self.refresh_targets(select_id=self._selected_target_id)
        self.refresh_history()
        self._set_status(f"Удалено записей: {removed}")

    def export_csv(self) -> None:
        target = self.selected_target()
        path = filedialog.asksaveasfilename(
            parent=self,
            title="Экспорт истории",
            defaultextension=".csv",
            filetypes=[("CSV", "*.csv"), ("Все файлы", "*.*")],
            initialfile="httpschecker_history.csv",
        )
        if not path:
            return
        rows = self.db.list_checks(
            target_id=target.id if target else None, limit=1_000_000, only_failures=False
        )
        urls = {t.id: redact_url(t.url) for t in self.db.list_targets()}
        try:
            with open(path, "w", newline="", encoding="utf-8-sig") as fh:
                writer = csv.writer(fh, delimiter=";")
                writer.writerow(
                    ["время (UTC)", "url", "успех", "код", "ответ, мс", "итоговый url",
                     "ошибка", "сертификат до", "дней до истечения", "TLS проверялся"]
                )
                for row in rows:
                    writer.writerow(
                        [
                            csv_safe(cell)
                            for cell in (
                                row.started_at,
                                urls.get(row.target_id, ""),
                                "да" if row.ok else "нет",
                                row.status_code or "",
                                row.response_ms or "",
                                redact_url(row.final_url) or "",
                                row.error or "",
                                row.cert_expires_at or "",
                                "" if row.cert_days_left is None else row.cert_days_left,
                                {True: "да", False: "нет", None: "н/д"}[row.verify_tls],
                            )
                        ]
                    )
        except OSError as exc:
            messagebox.showerror(APP_NAME, f"Не удалось сохранить файл:\n{exc}", parent=self)
            return
        self._set_status(f"Экспортировано записей: {len(rows)} → {Path(path).name}")

    def show_about(self) -> None:
        messagebox.showinfo(
            APP_NAME,
            f"{APP_NAME} {__version__}\n\n"
            "Периодическая проверка доступности HTTP(S)-адресов\n"
            "с журналом в SQLite.\n\n"
            f"База данных:\n{self.db.path}",
            parent=self,
        )

    # -------------------------------------------------------------- обновление UI

    def selected_target(self) -> Optional[Target]:
        selection = self.tree_targets.selection()
        if not selection:
            return None
        return self.db.get_target(int(selection[0]))

    def refresh_targets(self, select_id: Optional[int] = None) -> None:
        keep = select_id if select_id is not None else self._selected_target_id
        self.tree_targets.delete(*self.tree_targets.get_children())
        targets = self.db.list_targets()
        for target in targets:
            if not target.enabled:
                state, tag = "выключен", "off"
            elif target.last_ok is None:
                state, tag = "нет данных", ""
            elif target.last_ok:
                # Успех без проверки сертификата — не то же самое, что успех с ней.
                if target.last_verify_tls is False:
                    state, tag = "доступен, TLS не проверен", "warn"
                else:
                    state, tag = "доступен", "ok"
            else:
                state, tag = "ошибка", "fail"
            countdown = self.scheduler.next_run_in(target.id) if target.enabled and target.id else None
            self.tree_targets.insert(
                "",
                "end",
                iid=str(target.id),
                values=(
                    redact_url(target.url),
                    format_interval(target.interval_seconds),
                    state,
                    target.last_status_code if target.last_status_code is not None else "—",
                    target.last_response_ms if target.last_response_ms is not None else "—",
                    iso_to_local(target.last_started_at),
                    format_countdown(countdown) if self.scheduler.running else "—",
                ),
                tags=(tag,) if tag else (),
            )
        if keep is not None and self.tree_targets.exists(str(keep)):
            self.tree_targets.selection_set(str(keep))
            self._selected_target_id = keep
        elif targets:
            first = str(targets[0].id)
            self.tree_targets.selection_set(first)

    def refresh_history(self) -> None:
        self.tree_history.delete(*self.tree_history.get_children())
        target_id = self._selected_target_id
        if target_id is None:
            self.lbl_stats.config(text="Выберите адрес, чтобы увидеть историю")
            return
        rows = self.db.list_checks(target_id, limit=_HISTORY_LIMIT, only_failures=self._only_failures.get())
        for row in rows:
            days = row.cert_days_left
            expires_on = iso_to_local(row.cert_expires_at)[:10]
            if days is None:
                cert = "—"
            elif days < 0:
                cert = f"истёк {expires_on} ({-days} дн. назад)"
            else:
                cert = f"{expires_on} ({days} дн.)"
            info = row.error or (redact_url(row.final_url) or "")
            if row.verify_tls is False:
                info = ("Подлинность сертификата не проверялась" + (f" · {info}" if info else ""))
            if not row.ok:
                tag = "fail"
            elif row.verify_tls is False or (days is not None and days < CERT_WARN_DAYS):
                tag = "warn"
            else:
                tag = "ok"
            self.tree_history.insert(
                "",
                "end",
                iid=str(row.id),
                values=(
                    iso_to_local(row.started_at),
                    "OK*" if row.ok and row.verify_tls is False else ("OK" if row.ok else "СБОЙ"),
                    row.status_code if row.status_code is not None else "—",
                    row.response_ms if row.response_ms is not None else "—",
                    cert,
                    info,
                ),
                tags=(tag,),
            )
        stats = self.db.stats(target_id)
        if stats["total"]:
            uptime = f"{stats['uptime']:.1f}%"
            avg = f"{stats['avg_ms']:.0f} мс" if stats["avg_ms"] is not None else "—"
            self.lbl_stats.config(
                text=f"Проверок: {stats['total']} · успешных: {stats['ok']} · "
                f"доступность: {uptime} · среднее время ответа: {avg}"
            )
        else:
            self.lbl_stats.config(text="Проверок ещё не было")

    def _on_target_selected(self, _event: object = None) -> None:
        selection = self.tree_targets.selection()
        self._selected_target_id = int(selection[0]) if selection else None
        self.refresh_history()

    def _drain_results(self) -> None:
        """Забирает результаты воркеров и обновляет таблицы (главный поток)."""
        updated = False
        last: Optional[tuple[Target, CheckResult]] = None
        try:
            while True:
                last = self.results.get_nowait()
                updated = True
        except queue.Empty:
            pass

        if updated and last is not None:
            target, result = last
            self.refresh_targets()
            if self._selected_target_id is not None:
                self.refresh_history()
            verdict = f"HTTP {result.status_code}" if result.status_code else (result.error or "нет ответа")
            self._set_status(
                f"{iso_to_local(result.started_at)} · {redact_url(target.url)} · "
                f"{'OK' if result.ok else 'СБОЙ'} · {verdict} · {result.response_ms} мс"
            )
        self.after(200, self._drain_results)

    def _tick_ui(self) -> None:
        """Раз в секунду обновляет колонку обратного отсчёта."""
        if self.scheduler.running:
            for iid in self.tree_targets.get_children():
                countdown = self.scheduler.next_run_in(int(iid))
                self.tree_targets.set(iid, "next", format_countdown(countdown))
        self.after(1000, self._tick_ui)

    def report_callback_exception(self, exc, val, tb) -> None:  # noqa: N802 — имя от Tk
        """Ошибка внутри обработчика Tk.

        По умолчанию tkinter печатает traceback в консоль, которой у собранного
        .exe нет, — сбой оставался бы вовсе незаметным. Пишем в журнал, а на
        экран выводим короткое сообщение без внутренних путей.
        """
        log = append_error_log("".join(traceback.format_exception(exc, val, tb)))
        self._set_status(f"Ошибка: {type(val).__name__}. Подробности в журнале: {log}")
        try:
            messagebox.showerror(
                APP_NAME,
                f"Не удалось выполнить действие: {type(val).__name__}.\n\n"
                f"Подробности записаны в журнал:\n{log}",
                parent=self,
            )
        except Exception:  # noqa: BLE001 — сообщать уже нечем
            pass

    def _set_status(self, text: str) -> None:
        self.status.config(text=text)

    def _on_close(self) -> None:
        self.scheduler.shutdown()
        self.db.close()
        self.destroy()
