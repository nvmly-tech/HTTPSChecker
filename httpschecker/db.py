"""Хранилище на SQLite: цели проверки, история запусков, настройки.

Экземпляр Database разделяется между потоком UI и воркерами планировщика,
поэтому соединение открыто с check_same_thread=False, а все обращения
сериализованы через RLock.
"""

from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

from .urls import redact_url
from .config import MAX_ERROR_CHARS, MAX_URL_CHARS
from .models import CheckResult, NotifyState, Target, utc_now_iso

SCHEMA_VERSION = 5

_SCHEMA = """
CREATE TABLE IF NOT EXISTS targets (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    url               TEXT    NOT NULL,
    interval_seconds  INTEGER NOT NULL,
    timeout_seconds   REAL    NOT NULL,
    method            TEXT    NOT NULL DEFAULT 'GET',
    expected_status   INTEGER,
    verify_tls        INTEGER NOT NULL DEFAULT 1,
    follow_redirects  INTEGER NOT NULL DEFAULT 1,
    enabled           INTEGER NOT NULL DEFAULT 1,
    created_at        TEXT    NOT NULL,
    -- Разрешить переход по редиректу на адрес внутренней сети.
    allow_private_redirects INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS checks (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id       INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    started_at      TEXT    NOT NULL,
    ok              INTEGER NOT NULL,
    status_code     INTEGER,
    response_ms     INTEGER,
    final_url       TEXT,
    error           TEXT,
    cert_expires_at TEXT,
    cert_days_left  INTEGER,
    -- Проверялся ли сертификат в этот раз. NULL — запись из схемы v1,
    -- где ответ на этот вопрос не сохранялся.
    verify_tls      INTEGER
);

CREATE INDEX IF NOT EXISTS idx_checks_target_time
    ON checks(target_id, started_at DESC);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- Состояние уведомлений по каждой цели: о чём уже сообщено.
CREATE TABLE IF NOT EXISTS notify_state (
    target_id     INTEGER PRIMARY KEY REFERENCES targets(id) ON DELETE CASCADE,
    state         TEXT    NOT NULL DEFAULT 'ok',
    failures      INTEGER NOT NULL DEFAULT 0,
    since         TEXT,
    last_notified TEXT
);
"""


def _clip(value: Optional[str], limit: int) -> Optional[str]:
    """Обрезает строку, пришедшую от чужого сервера, до разумной длины."""
    if value is None or len(value) <= limit:
        return value
    return value[: limit - 1] + "…"


def _row_to_target(row: sqlite3.Row) -> Target:
    keys = row.keys()
    return Target(
        id=row["id"],
        url=row["url"],
        interval_seconds=row["interval_seconds"],
        timeout_seconds=row["timeout_seconds"],
        method=row["method"],
        expected_status=row["expected_status"],
        verify_tls=bool(row["verify_tls"]),
        follow_redirects=bool(row["follow_redirects"]),
        allow_private_redirects=bool(row["allow_private_redirects"]),
        enabled=bool(row["enabled"]),
        created_at=row["created_at"],
        last_started_at=row["last_started_at"] if "last_started_at" in keys else None,
        last_ok=None if "last_ok" not in keys or row["last_ok"] is None else bool(row["last_ok"]),
        last_status_code=row["last_status_code"] if "last_status_code" in keys else None,
        last_response_ms=row["last_response_ms"] if "last_response_ms" in keys else None,
        last_error=row["last_error"] if "last_error" in keys else None,
        last_verify_tls=(
            None
            if "last_verify_tls" not in keys or row["last_verify_tls"] is None
            else bool(row["last_verify_tls"])
        ),
    )


def _row_to_check(row: sqlite3.Row) -> CheckResult:
    return CheckResult(
        id=row["id"],
        target_id=row["target_id"],
        started_at=row["started_at"],
        ok=bool(row["ok"]),
        status_code=row["status_code"],
        response_ms=row["response_ms"],
        final_url=row["final_url"],
        error=row["error"],
        cert_expires_at=row["cert_expires_at"],
        cert_days_left=row["cert_days_left"],
        verify_tls=None if row["verify_tls"] is None else bool(row["verify_tls"]),
    )


# Подзапрос последней проверки — используется в списке целей.
_LAST_CHECK_JOIN = """
LEFT JOIN (
    SELECT c.target_id, c.started_at, c.ok, c.status_code, c.response_ms, c.error, c.verify_tls
    FROM checks c
    JOIN (
        SELECT target_id, MAX(id) AS id FROM checks GROUP BY target_id
    ) m ON m.id = c.id
) lc ON lc.target_id = t.id
"""


class Database:
    def __init__(self, path: Path | str):
        self.path = Path(path)
        self._lock = threading.RLock()
        self._tx_depth = 0   # >0 — идёт transaction(), промежуточные коммиты не нужны
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._restrict_permissions()
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.executescript(_SCHEMA)
            self._migrate()
            self._conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
            self._commit()
        # Повторно: файлы WAL появляются только после включения журнала.
        self._restrict_permissions()

    def _commit(self) -> None:
        """Фиксирует изменения, если мы не внутри transaction()."""
        if not self._tx_depth:
            self._conn.commit()

    @contextmanager
    def transaction(self):
        """Несколько изменений одной операцией: либо всё, либо ничего.

        Нужен там, где частично применённая правка хуже неприменённой —
        например, при импорте списка целей: сбой на середине оставил бы
        половину нового списка вперемешку со старым.
        """
        with self._lock:
            self._tx_depth += 1
            try:
                yield
            except BaseException:
                self._tx_depth -= 1
                if not self._tx_depth:
                    self._conn.rollback()
                raise
            self._tx_depth -= 1
            if not self._tx_depth:
                self._conn.commit()

    def _restrict_permissions(self) -> None:
        """Оставляет доступ к базе только владельцу.

        В %APPDATA% на Windows каталог и так закрыт ACL пользователя, а на
        Linux/macOS файл по умолчанию создаётся с 0644 и виден всем в системе.
        Журнальные файлы WAL появляются позже, поэтому обрабатываются тоже.
        """
        for suffix in ("", "-wal", "-shm"):
            candidate = self.path.with_name(self.path.name + suffix)
            try:
                if candidate.exists():
                    candidate.chmod(0o600)
            except OSError:
                pass  # права — не то, из-за чего стоит не запускаться

    def _migrate(self) -> None:
        """Доводит базу, созданную прежней версией, до текущей схемы.

        Проверяем фактический состав колонок, а не только user_version:
        CREATE TABLE IF NOT EXISTS не трогает уже существующую таблицу.
        """
        columns = {row["name"] for row in self._conn.execute("PRAGMA table_info(checks)")}
        if "verify_tls" not in columns:
            # Без DEFAULT: у старых записей значение неизвестно, и выдавать
            # их за проверенные нельзя.
            self._conn.execute("ALTER TABLE checks ADD COLUMN verify_tls INTEGER")

        columns = {row["name"] for row in self._conn.execute("PRAGMA table_info(targets)")}
        if "allow_private_redirects" not in columns:
            # Умолчание — запрет: у существующих целей никто такого не разрешал.
            self._conn.execute(
                "ALTER TABLE targets ADD COLUMN allow_private_redirects "
                "INTEGER NOT NULL DEFAULT 0"
            )

        # Уникальность адреса. Индекс создаём только после слияния дублей:
        # на таблице с повторами он не создастся, и служба не запустится.
        # Поэтому же его нет в _SCHEMA, который выполняется раньше миграции.
        merged = self._merge_duplicate_targets()
        if merged:
            print(f"Объединено дублирующихся адресов: {merged}", flush=True)
        self._conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_targets_url ON targets(url)")

    def _merge_duplicate_targets(self) -> int:
        """Сводит цели с одинаковым адресом в одну, сохраняя всю историю.

        Раньше одинаковые адреса можно было завести дважды: сопоставление по
        адресу при импорте видело только одну из таких целей, а вторая тихо
        оставалась и продолжала опрашивать тот же сервер. Оставляем самую
        первую (наименьший id) и переносим на неё историю остальных.
        """
        duplicates = self._conn.execute(
            "SELECT url, MIN(id) AS keep FROM targets GROUP BY url HAVING COUNT(*) > 1"
        ).fetchall()
        merged = 0
        for row in duplicates:
            extra = self._conn.execute(
                "SELECT id FROM targets WHERE url = ? AND id <> ?", (row["url"], row["keep"])
            ).fetchall()
            for item in extra:
                self._conn.execute(
                    "UPDATE checks SET target_id = ? WHERE target_id = ?", (row["keep"], item["id"])
                )
                # notify_state и остатки истории уберёт каскад по внешнему ключу.
                self._conn.execute("DELETE FROM targets WHERE id = ?", (item["id"],))
                merged += 1
        return merged

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ---------------------------------------------------------------- targets

    def list_targets(self, enabled_only: bool = False) -> list[Target]:
        sql = f"""
            SELECT t.*, lc.started_at AS last_started_at, lc.ok AS last_ok,
                   lc.status_code AS last_status_code, lc.response_ms AS last_response_ms,
                   lc.error AS last_error, lc.verify_tls AS last_verify_tls
            FROM targets t
            {_LAST_CHECK_JOIN}
            {"WHERE t.enabled = 1" if enabled_only else ""}
            ORDER BY t.id
        """
        with self._lock:
            rows = self._conn.execute(sql).fetchall()
        return [_row_to_target(r) for r in rows]

    def count_targets(self) -> int:
        """Сколько целей заведено. Отдельный запрос вместо len(list_targets()):
        для проверки предела не нужны ни объединение с историей, ни объекты."""
        with self._lock:
            return int(self._conn.execute("SELECT COUNT(*) FROM targets").fetchone()[0])

    def get_target_by_url(self, url: str) -> Optional[Target]:
        """Цель с таким адресом или None. Адрес уникален начиная со схемы 5."""
        with self._lock:
            row = self._conn.execute("SELECT * FROM targets WHERE url = ?", (url,)).fetchone()
        return _row_to_target(row) if row else None

    def get_target(self, target_id: int) -> Optional[Target]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM targets WHERE id = ?", (target_id,)).fetchone()
        return _row_to_target(row) if row else None

    def add_target(self, target: Target) -> int:
        with self._lock:
            cur = self._conn.execute(
                """INSERT INTO targets (url, interval_seconds, timeout_seconds, method,
                                        expected_status, verify_tls, follow_redirects,
                                        allow_private_redirects, enabled, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    target.url,
                    target.interval_seconds,
                    target.timeout_seconds,
                    target.method,
                    target.expected_status,
                    int(target.verify_tls),
                    int(target.follow_redirects),
                    int(target.allow_private_redirects),
                    int(target.enabled),
                    target.created_at or utc_now_iso(),
                ),
            )
            self._commit()
            target.id = int(cur.lastrowid)
            return target.id

    def update_target(self, target: Target) -> None:
        if target.id is None:
            raise ValueError("update_target: у цели нет id")
        with self._lock:
            self._conn.execute(
                """UPDATE targets
                   SET url = ?, interval_seconds = ?, timeout_seconds = ?, method = ?,
                       expected_status = ?, verify_tls = ?, follow_redirects = ?,
                       allow_private_redirects = ?, enabled = ?
                   WHERE id = ?""",
                (
                    target.url,
                    target.interval_seconds,
                    target.timeout_seconds,
                    target.method,
                    target.expected_status,
                    int(target.verify_tls),
                    int(target.follow_redirects),
                    int(target.allow_private_redirects),
                    int(target.enabled),
                    target.id,
                ),
            )
            self._commit()

    def set_enabled(self, target_id: int, enabled: bool) -> None:
        with self._lock:
            self._conn.execute("UPDATE targets SET enabled = ? WHERE id = ?", (int(enabled), target_id))
            self._commit()

    def delete_target(self, target_id: int) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM checks WHERE target_id = ?", (target_id,))
            self._conn.execute("DELETE FROM notify_state WHERE target_id = ?", (target_id,))
            self._conn.execute("DELETE FROM targets WHERE id = ?", (target_id,))
            self._commit()

    # ---------------------------------------------------------------- history

    def add_check(self, result: CheckResult) -> int:
        with self._lock:
            cur = self._conn.execute(
                """INSERT INTO checks (target_id, started_at, ok, status_code, response_ms,
                                       final_url, error, cert_expires_at, cert_days_left,
                                       verify_tls)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    result.target_id,
                    result.started_at,
                    int(result.ok),
                    result.status_code,
                    result.response_ms,
                    # Адрес перехода задаёт чужой сервер — он тоже может
                    # содержать пароль, и в базу тот попадать не должен.
                    _clip(redact_url(result.final_url), MAX_URL_CHARS),
                    _clip(result.error, MAX_ERROR_CHARS),
                    result.cert_expires_at,
                    result.cert_days_left,
                    None if result.verify_tls is None else int(result.verify_tls),
                ),
            )
            self._commit()
            result.id = int(cur.lastrowid)
            return result.id

    def list_checks(
        self,
        target_id: Optional[int] = None,
        limit: int = 500,
        only_failures: bool = False,
    ) -> list[CheckResult]:
        where: list[str] = []
        params: list[Any] = []
        if target_id is not None:
            where.append("target_id = ?")
            params.append(target_id)
        if only_failures:
            where.append("ok = 0")
        clause = f"WHERE {' AND '.join(where)}" if where else ""
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM checks {clause} ORDER BY id DESC LIMIT ?", params
            ).fetchall()
        return [_row_to_check(r) for r in rows]

    def stats(self, target_id: int) -> dict[str, Any]:
        """Сводка по цели: всего проверок, успешных, аптайм и среднее время ответа."""
        with self._lock:
            row = self._conn.execute(
                """SELECT COUNT(*) AS total,
                          SUM(ok) AS ok_count,
                          AVG(CASE WHEN ok = 1 THEN response_ms END) AS avg_ms
                   FROM checks WHERE target_id = ?""",
                (target_id,),
            ).fetchone()
        total = row["total"] or 0
        ok_count = row["ok_count"] or 0
        return {
            "total": total,
            "ok": ok_count,
            "uptime": (ok_count / total * 100.0) if total else None,
            "avg_ms": row["avg_ms"],
        }

    def clear_history(self, target_id: Optional[int] = None) -> int:
        with self._lock:
            if target_id is None:
                cur = self._conn.execute("DELETE FROM checks")
            else:
                cur = self._conn.execute("DELETE FROM checks WHERE target_id = ?", (target_id,))
            self._commit()
            return cur.rowcount

    def purge_old_checks(self, retention_days: int) -> int:
        """Удаляет записи старше retention_days. 0 — хранить бессрочно."""
        if retention_days <= 0:
            return 0
        cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat(timespec="seconds")
        with self._lock:
            cur = self._conn.execute("DELETE FROM checks WHERE started_at < ?", (cutoff,))
            self._commit()
            return cur.rowcount

    # -------------------------------------------------------- состояние уведомлений

    def get_notify_state(self, target_id: int) -> NotifyState:
        """Возвращает сохранённое состояние или исходное «всё в порядке»."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM notify_state WHERE target_id = ?", (target_id,)
            ).fetchone()
        if row is None:
            return NotifyState(target_id=target_id)
        return NotifyState(
            target_id=row["target_id"],
            state=row["state"],
            failures=row["failures"],
            since=row["since"],
            last_notified=row["last_notified"],
        )

    def set_notify_state(self, state: NotifyState) -> None:
        with self._lock:
            self._conn.execute(
                """INSERT INTO notify_state (target_id, state, failures, since, last_notified)
                   VALUES (?, ?, ?, ?, ?)
                   ON CONFLICT(target_id) DO UPDATE SET
                       state = excluded.state,
                       failures = excluded.failures,
                       since = excluded.since,
                       last_notified = excluded.last_notified""",
                (state.target_id, state.state, state.failures, state.since, state.last_notified),
            )
            self._commit()

    # --------------------------------------------------------------- settings

    def get_setting(self, key: str, default: str = "") -> str:
        with self._lock:
            row = self._conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else default

    def set_setting(self, key: str, value: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, str(value)),
            )
            self._commit()
