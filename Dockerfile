# Приложение живёт на стандартной библиотеке, поэтому образ — просто Python.
# tkinter (python3-tk) намеренно не ставим: в контейнере работает веб-версия.
FROM python:3.12-slim

# PYTHONUNBUFFERED — чтобы вывод сразу попадал в журнал контейнера,
# PYTHONDONTWRITEBYTECODE — не засорять образ .pyc.
# HTTPSCHECKER_BIND=0.0.0.0 — это адрес ВНУТРИ контейнера, иначе проброс порта
# не дойдёт до службы. Доступ снаружи ограничивается публикацией порта на петлю
# хоста: -p 127.0.0.1:55667:55667 (см. docker-compose.yml).
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    HTTPSCHECKER_DB=/data/history.db \
    HTTPSCHECKER_BIND=0.0.0.0 \
    HTTPSCHECKER_PORT=55667

# Непривилегированный пользователь: служба ходит в сеть по адресам,
# которые задаёт пользователь, и делать это от root незачем.
RUN useradd --system --create-home --uid 10001 checker \
    && mkdir -p /data && chown checker:checker /data

WORKDIR /app
COPY httpschecker/ ./httpschecker/
COPY server.py README.md ./

USER checker
VOLUME ["/data"]
EXPOSE 55667

# Проверяем не «процесс жив», а что служба отвечает на своём порту.
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD python -c "import os,urllib.request,sys; \
url='http://127.0.0.1:'+os.environ.get('HTTPSCHECKER_PORT','55667')+'/healthz'; \
sys.exit(0 if urllib.request.urlopen(url, timeout=4).status == 200 else 1)"

CMD ["python", "server.py"]
