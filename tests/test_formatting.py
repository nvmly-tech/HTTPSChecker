"""Представление данных — то, что раньше проверялось через таблицы Tk.

Перенесено из smoke_gui.py и smoke_tls_gui.py после удаления окна: сами
проверки содержательные, а виджеты для них были лишь способом добраться
до формата строки.
"""
import sys
from support import ROOT  # noqa: F401 — добавляет корень в sys.path
from httpschecker.formatting import (
    check_tag, check_verdict, csv_safe, format_cert, format_countdown,
    format_interval, split_interval, target_state,
)
from httpschecker.models import CheckResult, Target

def row(**kw):
    kw.setdefault("target_id", 1)
    kw.setdefault("started_at", "2026-07-30T10:00:00+00:00")
    return CheckResult(**kw)

print("-- интервалы и обратный отсчёт --")
print("  format_interval:", format_interval(90), "|", format_interval(300), "|", format_interval(7200))
assert (format_interval(90), format_interval(300), format_interval(7200)) == ("90 с", "5 мин", "2 ч")
assert (split_interval(300), split_interval(90), split_interval(7200)) == ((5, "минут"), (90, "секунд"), (2, "часов"))
print("  format_countdown:", format_countdown(None), "|", format_countdown(75), "|", format_countdown(3661))
assert (format_countdown(None), format_countdown(75), format_countdown(3661)) == ("—", "01:15", "1:01:01")

print("-- состояние цели --")
cases = [
    (Target(url="x", enabled=False), ("выключен", "off")),
    (Target(url="x"), ("нет данных", "")),
    (Target(url="x", last_ok=True, last_verify_tls=True), ("доступен", "ok")),
    (Target(url="x", last_ok=True, last_verify_tls=False), ("доступен, TLS не проверен", "warn")),
    (Target(url="x", last_ok=False), ("ошибка", "fail")),
]
for target, expect in cases:
    got = target_state(target)
    print(f"  {str(expect[0]):<28} -> {got[1]}")
    assert got == expect, f"{got} != {expect}"

print("-- вердикт и подсветка строки истории --")
checks = [
    (row(ok=True, verify_tls=True, cert_days_left=89), "OK", "ok"),
    (row(ok=True, verify_tls=False), "OK*", "warn"),          # проверка подлинности отключена
    (row(ok=True, verify_tls=True, cert_days_left=2), "OK", "warn"),   # сертификат вот-вот истечёт
    (row(ok=True, verify_tls=True, cert_days_left=14), "OK", "ok"),    # ровно на границе порога
    (row(ok=False, verify_tls=True), "СБОЙ", "fail"),
    (row(ok=True), "OK", "ok"),                                # запись схемы v1: verify_tls неизвестен
]
for r, verdict, tag in checks:
    got = (check_verdict(r), check_tag(r))
    print(f"  ok={str(r.ok):<5} verify_tls={str(r.verify_tls):<5} дней={str(r.cert_days_left):<5} -> {got}")
    assert got == (verdict, tag), f"{got} != {(verdict, tag)}"

print("-- срок сертификата --")
fmt = [
    (row(ok=True, cert_expires_at="2026-10-28T09:00:00+00:00", cert_days_left=89), "28.10.2026 (89 дн.)"),
    (row(ok=True, cert_expires_at="2026-08-02T09:00:00+00:00", cert_days_left=2), "02.08.2026 (2 дн.)"),
    (row(ok=False, cert_expires_at="2026-07-25T09:00:00+00:00", cert_days_left=-6), "истёк 25.07.2026 (6 дн. назад)"),
    (row(ok=True), "—"),
]
for r, expect in fmt:
    got = format_cert(r)
    print(f"  {got}")
    assert got == expect, f"{got!r} != {expect!r}"

print("-- экранирование формул для CSV --")
for raw, expect in [("=1+1", "'=1+1"), ("+X", "'+X"), ("-1", "'-1"), ("@SUM", "'@SUM"),
                    ("\tx", "'\tx"), ("https://ok", "https://ok"), ("", ""), (200, 200), (None, None)]:
    assert csv_safe(raw) == expect, f"{raw!r} -> {csv_safe(raw)!r}"
print("  опасные префиксы =+-@\\t\\r экранированы, обычные значения не тронуты")
print("ВСЁ ОК")
