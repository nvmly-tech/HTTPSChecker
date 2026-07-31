"""Прогон всех проверок.

    python tests/run.py              все
    python tests/run.py csp limits   только совпадающие по имени
    python tests/run.py -v           с полным выводом каждой

Каждый тест — самостоятельный скрипт: запускается и отдельно, и отсюда.
Ненулевой код возврата означает провал, 77 — что условия для проверки
на этой машине не выполнены (нет браузера, cryptography или интернета).
"""

from __future__ import annotations

import subprocess
import sys
import time

from support import ROOT, SKIP_CODE

TESTS_DIR = ROOT / "tests"


def main(argv: list[str]) -> int:
    verbose = "-v" in argv or "--verbose" in argv
    names = [a for a in argv if not a.startswith("-")]

    files = sorted(TESTS_DIR.glob("test_*.py"))
    if names:
        files = [f for f in files if any(n in f.stem for n in names)]
    if not files:
        print("Ничего не найдено по заданным именам")
        return 1

    passed, skipped, failed = [], [], []
    started = time.monotonic()

    for path in files:
        label = path.stem.removeprefix("test_")
        print(f"{label:<22} ", end="", flush=True)
        begin = time.monotonic()
        result = subprocess.run(
            [sys.executable, str(path)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=600,
        )
        took = time.monotonic() - begin
        output = (result.stdout or "") + (result.stderr or "")

        if result.returncode == 0:
            passed.append(label)
            print(f"ОК       {took:5.1f} с")
        elif result.returncode == SKIP_CODE:
            skipped.append(label)
            reason = next(
                (l for l in output.splitlines() if l.startswith("ПРОПУЩЕН")),
                "ПРОПУЩЕН",
            )
            print(f"пропуск  {took:5.1f} с  · {reason.removeprefix('ПРОПУЩЕН: ')}")
        else:
            failed.append(label)
            print(f"УПАЛ     {took:5.1f} с")
            tail = output.strip().splitlines()[-15:]
            print("\n".join(f"    {line}" for line in tail))

        if verbose and result.returncode == 0:
            print("\n".join(f"    {line}" for line in output.strip().splitlines()))

    total = time.monotonic() - started
    print(
        f"\nПройдено {len(passed)}, пропущено {len(skipped)}, "
        f"провалено {len(failed)} за {total:.0f} с"
    )
    if failed:
        print("Провалились: " + ", ".join(failed))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
