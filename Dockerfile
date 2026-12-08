# paho-mqtt is pure Python, so no build stage or compiler is needed.
FROM python:3.12-alpine

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY http2mqtt.py energy-export.js ./

# Drop root privileges for security
RUN addgroup -S http2mqtt && adduser -S http2mqtt -G http2mqtt
USER http2mqtt

EXPOSE 8080
ENV PYTHONUNBUFFERED=1

# Unhealthy while the broker is not connected (/v1/health answers 503 then).
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD wget -q -O /dev/null "http://127.0.0.1:${HTTP_PORT:-8080}/v1/health" || exit 1

CMD ["python", "http2mqtt.py"]
