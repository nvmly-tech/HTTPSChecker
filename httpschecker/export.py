"""Выгрузка истории в CSV — общая для окна на Tk и веб-интерфейса."""

from __future__ import annotations

import csv
from typing import IO, Optional

from .checker import redact_url
from .db import Database
from .formatting import csv_safe

HEADER = [
    "время (UTC)",
    "url",
    "успех",
    "код",
    "ответ, мс",
    "итоговый url",
    "ошибка",
    "сертификат до",
    "дней до истечения",
    "TLS проверялся",
]

_TLS_LABEL = {True: "да", False: "нет", None: "н/д"}


def write_history_csv(db: Database, stream: IO[str], target_id: Optional[int] = None) -> int:
    """Пишет историю в поток и возвращает число выгруженных строк.

    target_id=None выгружает все цели. Значения пропускаются через csv_safe:
    ячейка, начинающаяся с «=», иначе исполнилась бы в Excel как формула.
    """
    rows = db.list_checks(target_id=target_id, limit=1_000_000)
    urls = {t.id: redact_url(t.url) for t in db.list_targets()}

    writer = csv.writer(stream, delimiter=";")
    writer.writerow(HEADER)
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
                    _TLS_LABEL[row.verify_tls],
                )
            ]
        )
    return len(rows)
