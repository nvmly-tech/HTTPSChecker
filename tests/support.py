"""Общее для тестов: путь к проекту, свободный порт, пропуск при отсутствии условий.

Тесты — обычные скрипты на стандартной библиотеке, как и само приложение:
ничего ставить не нужно, запускается `python tests/run.py`. Импорт этого
модуля добавляет корень проекта в sys.path, поэтому в каждом тесте достаточно
одной строки `from support import ...`.

Три теста требуют большего, чем стандартная библиотека, и при отсутствии
условий помечаются пропущенными, а не падают: разбор сертификата сверяется
с cryptography, политика безопасности — с настоящим браузером, а часть
проверок обращается к example.com.

О «секретах» в тестах. Настоящих в репозитории нет: .env и secrets/ лежат
в игнор-списках, а сами проверки в подлинность значений не упираются —
им важно лишь, что значение не появляется там, где не должно. Каждое
вымышленное значение содержит пометку FAKE и потому не читается как
случайно забытый секрет. Токены бота вдобавок нарочно короткие: настоящий
шаблон Telegram — 8–10 цифр, двоеточие и 35 символов, и фикстура вида
000:FAKE-BOT-TOKEN под него не подпадает, так что сканеры секретов на неё
не сработают.

Из-за этого проверки «секрета нет в выгрузке» надо писать по той же
константе, которой он задан: строка, которой в тесте вообще не бывает,
не находится всегда и не доказывает ничего.
"""

from __future__ import annotations

import os
import pathlib
import shutil
import socket
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Код возврата, который run.py понимает как «пропущен», а не «упал».
SKIP_CODE = 77


def skip(reason: str) -> None:
    """Завершает тест как пропущенный."""
    print(f"ПРОПУЩЕН: {reason}")
    raise SystemExit(SKIP_CODE)


def free_port() -> int:
    """Свободный порт на петле. Тесты не занимают фиксированных портов,
    чтобы их можно было гонять параллельно с работающей службой."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def clean_env(**overrides: str) -> dict[str, str]:
    """Окружение без настроек приложения: результат не должен зависеть
    от того, что задано на машине разработчика."""
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("TELEGRAM_", "HTTPSCHECKER_"))
    }
    env.update(overrides)
    return env


def require_module(name: str):
    try:
        return __import__(name)
    except ImportError:
        skip(f"нужен модуль {name} (pip install {name})")


def require_browser() -> str:
    for name in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable"):
        found = shutil.which(name)
        if found:
            return found
    skip("нужен Chromium или Google Chrome")
    raise AssertionError("недостижимо")


def require_internet(host: str = "example.com", port: int = 443, timeout: float = 5.0) -> None:
    try:
        socket.create_connection((host, port), timeout=timeout).close()
    except OSError as exc:
        skip(f"нет доступа к {host}:{port} ({exc})")


def wait_until(check, attempts: int = 100, delay: float = 0.1) -> bool:
    """Ждёт выполнения условия, гася исключения по пути."""
    import time

    for _ in range(attempts):
        try:
            if check():
                return True
        except Exception:  # noqa: BLE001 — служба ещё поднимается
            pass
        time.sleep(delay)
    return False
