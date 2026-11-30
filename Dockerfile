FROM python:3.14.9-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

WORKDIR /app

# 容器可以通过 TZ 选择日志使用的系统时区。
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends tzdata \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt ./
RUN python -m pip install --no-cache-dir -r requirements.txt

COPY main.py ./
COPY teocertmanager/ ./teocertmanager/

USER 10001:10001
ENTRYPOINT ["python", "main.py"]
