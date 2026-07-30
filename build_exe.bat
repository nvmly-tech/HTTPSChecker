@echo off
REM Сборка одиночного .exe для Windows 10/11.
REM Требуется: python -m pip install pyinstaller

pyinstaller --noconfirm --clean ^
  --name HTTPSChecker ^
  --onefile ^
  --windowed ^
  --collect-submodules httpschecker ^
  main.py

echo.
echo Готово: dist\HTTPSChecker.exe
pause
