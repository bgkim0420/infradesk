FROM python:3.12-slim
LABEL org.opencontainers.image.title="InfraDesk" org.opencontainers.image.version="0.1.0"
ENV PYTHONUNBUFFERED=1 HOST=0.0.0.0 PORT=8080 INFRADESK_DB=/data/infradesk.db
WORKDIR /app
COPY app/ /app/app/
COPY scripts/backup.py /app/scripts/backup.py
RUN useradd -r -u 10001 infradesk && mkdir -p /data && chown -R infradesk /data
USER infradesk
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD python3 -c "import os,urllib.request;urllib.request.urlopen('http://127.0.0.1:%s/api/health'%os.environ.get('PORT','8080'))" || exit 1
CMD ["sh", "-c", "exec python3 /app/app/server.py --host \"$HOST\" --port \"$PORT\" --db \"$INFRADESK_DB\""]
