"""Перенос настроек и списка адресов между установками.

История в файл не входит — для неё есть выгрузка в CSV. Здесь только то,
что человек настраивал руками и не захочет вводить заново.

Логика отделена от HTTP намеренно: её можно проверять напрямую, без сервера.
Разбор и проверку данных цели выполняет parse_target из веб-слоя — он
передаётся аргументом, поэтому модуль от веб-слоя не зависит, а импорт
получает все проверки готовыми, включая запрет учётных данных в адресе.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable, Optional

from . import APP_NAME, __version__
from .urls import normalize_url, redact_url
from .config import (
    MAX_NOTIFY_THRESHOLD,
    MAX_REPEAT_MINUTES,
    MAX_RETENTION_DAYS,
    MAX_TARGETS,
)
from .db import Database
from .models import Target

EXPORT_FORMAT = 1
EXPORT_FILENAME = "httpschecker-export.json"

# Белый список, а не перечень исключений: при таком порядке новая настройка
# с секретом не утечёт в файл из-за того, что её забыли вычеркнуть.
# Токена бота здесь нет и быть не должно — файл пересылают и кладут в git.
EXPORTED_SETTINGS = (
    "retention_days",
    "telegram_chat_id",
    "telegram_threshold",
    "telegram_repeat_minutes",
    "telegram_enabled",
)

# Те же границы, что проверяют маршруты /api/settings и /api/telegram.
_SETTING_RANGES = {
    "retention_days": (0, MAX_RETENTION_DAYS),
    "telegram_threshold": (1, MAX_NOTIFY_THRESHOLD),
    "telegram_repeat_minutes": (0, MAX_REPEAT_MINUTES),
}
_MAX_SETTING_CHARS = 200


class TransferError(Exception):
    """Файл не годится для импорта."""


def export_bundle(db: Database) -> dict[str, Any]:
    """Собирает переносимую часть состояния: адреса и настройки."""
    targets = [
        {
            # Пароль в адресе мог остаться от старых версий; такую цель всё
            # равно не примет проверка при импорте, так что маскировка ничего
            # не ломает, зато секрет не уезжает в файл.
            "url": redact_url(target.url),
            "interval_seconds": target.interval_seconds,
            "timeout_seconds": target.timeout_seconds,
            "method": target.method,
            "expected_status": target.expected_status,
            "verify_tls": target.verify_tls,
            "follow_redirects": target.follow_redirects,
            "allow_private_redirects": target.allow_private_redirects,
            "enabled": target.enabled,
        }
        for target in db.list_targets()
    ]
    settings = {
        key: value for key in EXPORTED_SETTINGS if (value := db.get_setting(key, ""))
    }
    return {
        "format": EXPORT_FORMAT,
        "app": f"{APP_NAME} {__version__}",
        "exported_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "targets": targets,
        "settings": settings,
    }


def import_bundle(
    db: Database,
    payload: Any,
    parse_target: Callable[[dict[str, Any], Optional[Target]], Target],
    replace: bool = False,
    on_change: Optional[Callable[[int], None]] = None,
    on_remove: Optional[Callable[[int], None]] = None,
) -> dict[str, int]:
    """Применяет файл к базе и возвращает сводку сделанного.

    replace=False — объединение по адресу: совпавшая цель обновляется, новая
    добавляется, остальные не трогаются, история сохраняется. Повторный импорт
    того же файла ничего не меняет.

    replace=True — после применения удаляются цели, которых в файле нет,
    вместе со всей их историей.
    """
    raw_targets, raw_settings = _validate_shape(payload)

    # Сначала разбираем весь файл и только потом пишем: иначе испорченная
    # запись в середине оставила бы импорт применённым наполовину.
    existing = {target.url: target for target in db.list_targets()}
    parsed: list[tuple[Optional[Target], Target]] = []
    seen: set[str] = set()
    risky = {"private_redirects": 0, "unverified_tls": 0}

    for index, item in enumerate(raw_targets, start=1):
        if not isinstance(item, dict):
            raise TransferError(f"Адрес №{index}: ожидался объект")
        url = normalize_url(str(item.get("url", "")))
        if url in seen:
            raise TransferError(f"Адрес №{index}: {url} повторяется в файле")
        current = existing.get(url)
        try:
            target = parse_target(item, current)
        except Exception as exc:  # noqa: BLE001 — сообщение отдаём как есть, добавив позицию
            raise TransferError(f"Адрес №{index}: {exc}") from None
        seen.add(target.url)
        parsed.append((current, target))
        # Считаем цели с ослабленной защитой: файл мог прийти со стороны,
        # и о таком нужно сказать вслух, а не применить молча.
        if target.allow_private_redirects:
            risky["private_redirects"] += 1
        if not target.verify_tls:
            risky["unverified_tls"] += 1

    settings = _parse_settings(raw_settings)

    # Предел на файл сам по себе ничего не держит: повторными импортами целей
    # накапливается сколько угодно. Считаем, сколько их станет после этого
    # импорта, — при замене в базе остаётся ровно содержимое файла.
    total = len(parsed) if replace else len(existing) + sum(1 for cur, _ in parsed if cur is None)
    if total > MAX_TARGETS and total > len(existing):
        # Условие двойное намеренно: если целей уже больше предела (список
        # достался от старой версии), импорт, который их не добавляет, должен
        # проходить — иначе такую установку нельзя было бы даже привести
        # в порядок.
        raise TransferError(
            f"После импорта целей стало бы {total}, а держать можно не больше "
            f"{MAX_TARGETS}: сейчас их {len(existing)}"
        )

    added = updated = removed = 0
    changed_ids: list[int] = []
    removed_ids: list[int] = []

    # Запись одной операцией: сбой на середине не оставит половину нового
    # списка вперемешку со старым.
    with db.transaction():
        for current, target in parsed:
            if current is None:
                target_id = db.add_target(target)
                added += 1
            else:
                db.update_target(target)
                target_id = current.id
                updated += 1
            if target_id is not None:
                changed_ids.append(target_id)

        if replace:
            for url, target in existing.items():
                if url in seen or target.id is None:
                    continue
                db.delete_target(target.id)
                removed_ids.append(target.id)
                removed += 1

        for key, value in settings.items():
            db.set_setting(key, value)

    # Планировщику сообщаем только после успешной фиксации: иначе при откате
    # он остался бы с расписанием для целей, которых нет.
    for target_id in changed_ids:
        if on_change is not None:
            on_change(target_id)
    for target_id in removed_ids:
        if on_remove is not None:
            on_remove(target_id)

    return {
        "added": added,
        "updated": updated,
        "removed": removed,
        "settings": len(settings),
        **risky,
    }


def _validate_shape(payload: Any) -> tuple[list, dict]:
    if not isinstance(payload, dict):
        raise TransferError("Файл должен содержать объект JSON")

    version = payload.get("format")
    if version != EXPORT_FORMAT:
        raise TransferError(
            f"Неизвестная версия формата: {version!r}. Поддерживается {EXPORT_FORMAT}"
        )

    targets = payload.get("targets", [])
    if not isinstance(targets, list):
        raise TransferError("Поле targets должно быть списком")
    if len(targets) > MAX_TARGETS:
        raise TransferError(
            f"В файле {len(targets)} адресов, а всего их можно держать не больше "
            f"{MAX_TARGETS}: планировщик перебирает весь список каждую секунду"
        )

    settings = payload.get("settings", {})
    if not isinstance(settings, dict):
        raise TransferError("Поле settings должно быть объектом")

    return targets, settings


def _parse_settings(raw: dict[str, Any]) -> dict[str, str]:
    result: dict[str, str] = {}
    for key, value in raw.items():
        if key not in EXPORTED_SETTINGS:
            continue  # незнакомое пропускаем молча — файл может быть от новой версии
        text = str(value).strip()[:_MAX_SETTING_CHARS]
        if key in _SETTING_RANGES:
            low, high = _SETTING_RANGES[key]
            try:
                number = int(text)
            except ValueError:
                raise TransferError(f"Настройка {key}: нужно целое число") from None
            if not low <= number <= high:
                raise TransferError(f"Настройка {key}: допустимо от {low} до {high}")
            text = str(number)
        result[key] = text
    return result
