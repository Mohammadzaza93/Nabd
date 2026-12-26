# نبض — صورة التطبيق بدون أسرار داخل الصورة
FROM python:3.11-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends postgresql-client iputils-ping traceroute \
 && rm -rf /var/lib/apt/lists/*

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    NABD_HOME=/data

WORKDIR /app

COPY requirements.lock ./
RUN python -m pip install --no-cache-dir --require-hashes -r requirements.lock

COPY nabd.py db.py snmp.py snmpv3.py discover.py docker_entrypoint.py license.py ./
COPY collector ./collector
COPY backend ./backend
COPY frontend ./frontend
COPY web ./web
COPY static ./static
COPY config.example.yaml devices.example.csv ./

RUN groupadd --system nabd \
 && useradd --system --gid nabd --home-dir /app --no-create-home nabd \
 && mkdir -p /data \
 && chown -R nabd:nabd /app /data

VOLUME ["/data"]

EXPOSE 8080

USER nabd

CMD ["python", "/app/docker_entrypoint.py"]
