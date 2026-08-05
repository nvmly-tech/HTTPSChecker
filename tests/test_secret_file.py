"""№7: токен из файла — в окружении остаётся только путь."""
import os, sys, tempfile, time
from support import ROOT  # noqa: F401 — добавляет корень в sys.path
tmp = tempfile.mkdtemp()
os.environ["HTTPSCHECKER_DB"] = os.path.join(tmp, "s.db")
for k in list(os.environ):
    if k.startswith("TELEGRAM_"):
        del os.environ[k]

from httpschecker import config
from httpschecker.config import db_path, log_path, read_secret_file  # noqa: F401
from httpschecker.db import Database
from httpschecker.notifications import TelegramConfig

db = Database(db_path())
secret = os.path.join(tmp, "telegram_token")
with open(secret, "w") as fh:
    fh.write("000:FAKE-TOKEN-FROM-FILE\n")          # перевод строки должен отрезаться
os.environ["TELEGRAM_BOT_TOKEN_FILE"] = secret
os.environ["TELEGRAM_CHAT_ID"] = "42"

print("=== токен читается из файла ===")
cfg = TelegramConfig.load(db)
print(f"  токен={cfg.token!r} источник={cfg.token_source!r}")
print(f"  chat_id={cfg.chat_id!r} источник={cfg.chat_source!r}")
assert cfg.token == "000:FAKE-TOKEN-FROM-FILE" and cfg.token_source == "файл"
assert cfg.chat_id == "42" and cfg.chat_source == "env" and cfg.configured

print("\n=== в окружении процесса только путь ===")
env_dump = "\n".join(f"{k}={v}" for k, v in os.environ.items())
print("  TELEGRAM_BOT_TOKEN_FILE =", os.environ["TELEGRAM_BOT_TOKEN_FILE"])
assert "FAKE-TOKEN-FROM-FILE" not in env_dump, "секрет всё-таки в окружении"
assert "TELEGRAM_BOT_TOKEN" not in os.environ

print("\n=== повторные чтения идут из кэша, подмена файла подхватывается ===")
reads = []
real_open = open
import builtins
def counting_open(*a, **k):
    if a and a[0] == secret: reads.append(1)
    return real_open(*a, **k)
builtins.open = counting_open
try:
    for _ in range(20):
        TelegramConfig.load(db)
    print(f"  20 обращений -> чтений файла: {len(reads)}")
    assert len(reads) == 0, "кэш не работает"

    time.sleep(0.01)
    with real_open(secret, "w") as fh:
        fh.write("000:FAKE-TOKEN-ROTATED")
    cfg = TelegramConfig.load(db)
    print(f"  после замены файла: {cfg.token!r}, чтений: {len(reads)}")
    assert cfg.token == "000:FAKE-TOKEN-ROTATED" and len(reads) == 1
finally:
    builtins.open = real_open

print("\n=== настройки из интерфейса перекрывают файл ===")
db.set_setting("telegram_token", "000:FAKE-TOKEN-FROM-UI")
cfg = TelegramConfig.load(db)
print(f"  токен={cfg.token!r} источник={cfg.token_source!r}")
assert cfg.token == "000:FAKE-TOKEN-FROM-UI" and cfg.token_source == "настройки"
db.set_setting("telegram_token", "")

print("\n=== запасной путь: если файла нет, берётся переменная ===")
os.environ["TELEGRAM_BOT_TOKEN_FILE"] = os.path.join(tmp, "нет-такого")
os.environ["TELEGRAM_BOT_TOKEN"] = "000:FAKE-TOKEN-FROM-ENV"
config._file_complaints.clear()
before = log_path().read_text(encoding="utf-8") if log_path().exists() else ""
cfg = TelegramConfig.load(db)
print(f"  токен={cfg.token!r} источник={cfg.token_source!r}")
assert cfg.token == "000:FAKE-TOKEN-FROM-ENV" and cfg.token_source == "env"

print("\n=== о недоступном файле жалуемся один раз, а не на каждую проверку ===")
for _ in range(50):
    TelegramConfig.load(db)
after = log_path().read_text(encoding="utf-8") if log_path().exists() else ""
complaints = after.count("Не удалось прочитать секрет")
print(f"  51 обращение -> записей в журнале: {complaints}")
assert complaints == 1, f"записей {complaints}"

print("\n=== без файла и без переменной — не настроено, но не падает ===")
del os.environ["TELEGRAM_BOT_TOKEN"]
cfg = TelegramConfig.load(db)
print(f"  configured={cfg.configured} active={cfg.active}")
assert not cfg.configured

print("\n=== пустой файл не считается заданным токеном ===")
empty = os.path.join(tmp, "empty")
open(empty, "w").close()
os.environ["TELEGRAM_BOT_TOKEN_FILE"] = empty
cfg = TelegramConfig.load(db)
assert not cfg.token and not cfg.configured
print("  configured =", cfg.configured)

db.close()
print("\nВСЁ ОК")
