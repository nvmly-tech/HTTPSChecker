"""Чистая логика уведомлений: таблица переходов, без сети и базы."""
import sys
from datetime import datetime, timedelta, timezone
from support import ROOT  # noqa: F401 — добавляет корень в sys.path
from httpschecker.models import CheckResult, NotifyState, Target
from httpschecker.notifications import DOWN, RECOVERED, STILL_DOWN, TelegramConfig, build_message, decide

T0 = datetime(2026, 7, 30, 12, 0, 0, tzinfo=timezone.utc)
CFG = TelegramConfig(token="t", chat_id="c", threshold=2, repeat_minutes=60)

def res(ok, **kw):
    return CheckResult(target_id=1, started_at=T0.isoformat(timespec="seconds"), ok=ok, **kw)

print("-- таблица переходов, порог 2 --")
rows = [
    ("ok, успех",                NotifyState(1, "ok", 0),                    True,  None,       "ok", 0),
    ("ok, первый сбой",          NotifyState(1, "ok", 0),                    False, None,       "ok", 1),
    ("ok, второй сбой подряд",   NotifyState(1, "ok", 1),                    False, DOWN,       DOWN, 2),
    ("down, ещё сбой (рано)",    NotifyState(1, DOWN, 2, last_notified=T0.isoformat()), False, None, DOWN, 3),
    ("down, успех",              NotifyState(1, DOWN, 5, since=T0.isoformat()), True, RECOVERED, "ok", 0),
]
for label, state, ok, expect_event, expect_state, expect_failures in rows:
    new, event = decide(state, res(ok), CFG, now=T0 + timedelta(seconds=30))
    print(f"  {label:<26} -> событие={str(event):<10} состояние={new.state:<5} неудач={new.failures}")
    assert event == expect_event, f"{label}: {event} != {expect_event}"
    assert new.state == expect_state and new.failures == expect_failures, f"{label}: {new}"

print("-- мигание не будит (сбой, успех, сбой при пороге 2) --")
state, events = NotifyState(1, "ok", 0), []
for ok in (False, True, False, True, False):
    state, event = decide(state, res(ok), CFG, now=T0)
    events.append(event)
print("  события:", events)
assert events == [None] * 5, events

print("-- напоминания по времени --")
state = NotifyState(1, DOWN, 2, since=T0.isoformat(), last_notified=T0.isoformat())
for minutes, expect in ((30, None), (59, None), (60, STILL_DOWN), (61, STILL_DOWN)):
    _, event = decide(state, res(False), CFG, now=T0 + timedelta(minutes=minutes))
    print(f"  через {minutes:>3} мин -> {event}")
    assert event == expect, f"{minutes}: {event} != {expect}"

_, event = decide(state, res(False), TelegramConfig(token="t", chat_id="c", repeat_minutes=0),
                  now=T0 + timedelta(days=7))
print("  repeat_minutes=0 -> напоминаний нет:", event)
assert event is None

print("-- порог 1: сообщение с первой же неудачи --")
_, event = decide(NotifyState(1, "ok", 0), res(False),
                  TelegramConfig(token="t", chat_id="c", threshold=1), now=T0)
assert event == DOWN
print("  событие:", event)

print("-- после перезапуска повторного уведомления нет --")
# состояние прочитано из базы: цель уже помечена упавшей и уведомление отправлено
restored = NotifyState(1, DOWN, 7, since=T0.isoformat(), last_notified=(T0 + timedelta(minutes=5)).isoformat())
_, event = decide(restored, res(False), CFG, now=T0 + timedelta(minutes=10))
print("  событие после перезапуска:", event)
assert event is None, "повторное уведомление о том же сбое"

print("-- текст сообщений --")
target = Target(url="https://user:FAKE-PASSWORD@example.com/", id=1)
down_state = NotifyState(1, DOWN, 2, since=T0.isoformat(), last_notified=T0.isoformat())
msgs = {
    DOWN: build_message(DOWN, target, res(False, status_code=500, response_ms=434, error="Неуспешный код ответа: HTTP 500"), down_state, now=T0),
    STILL_DOWN: build_message(STILL_DOWN, target, res(False, error="Таймаут ответа", response_ms=2000), down_state, now=T0 + timedelta(hours=3)),
    RECOVERED: build_message(RECOVERED, target, res(True, status_code=200, response_ms=120), down_state, now=T0 + timedelta(minutes=25)),
}
for name, text in msgs.items():
    print(f"  --- {name} ---")
    for line in text.splitlines():
        print("   ", line)
    assert "FAKE-PASSWORD" not in text, "пароль в сообщении"
    assert "user:***@" in text
for marker, text in (("🔴", msgs[DOWN]), ("3 ч", msgs[STILL_DOWN]), ("🟢", msgs[RECOVERED]), ("25 мин", msgs[RECOVERED])):
    assert marker in text, f"{marker!r} нет в сообщении"

print("-- длинный текст обрезается --")
long_target = Target(url="https://x.example/", id=1)
text = build_message(DOWN, long_target, res(False, error="Э" * 9000), NotifyState(1, DOWN, 2), now=T0)
print(f"  длина: {len(text)} символов (лимит Telegram 4096)")
assert len(text) <= 3500
print("ВСЁ ОК")
