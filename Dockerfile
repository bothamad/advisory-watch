# Advisory Watch: Python 3.12 on Debian (trixie), non-root, state in /data, your watchlist in /config.
FROM python:3.12.15-slim-trixie

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DATA_DIR=/data WATCHLIST_FILE=/config/watchlist.yaml
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && useradd -m -u 1000 app \
    && mkdir -p /data /config && chown app:app /data /config
COPY advisories /app/advisories

USER app
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://localhost:8080/healthz', timeout=4)"]
# One worker: the collector runs inside it (a file lock keeps it to one even if you add more).
CMD ["gunicorn", "advisories.web:create_app()", "--bind", "0.0.0.0:8080", "--workers", "1", "--threads", "4", "--timeout", "30", "--access-logfile", "-"]
