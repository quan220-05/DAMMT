# ==============================================================================
# DOCKERFILE CHO MODULE 4: DETECTION ENGINE & SECURITY DASHBOARD
# ==============================================================================
FROM python:3.11.11-slim-bookworm

ARG APP_UID=1000
ARG APP_GID=1000
ARG APP_VERSION=v1.0.0

LABEL org.opencontainers.image.title="m4_ids_engine" \
      org.opencontainers.image.version="${APP_VERSION}"

WORKDIR /app

# Cài đặt curl để kiểm tra healthcheck và tạo user non-root tương thích host
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid "${APP_GID}" idsgroup \
    && useradd --uid "${APP_UID}" --gid "${APP_GID}" --create-home --shell /usr/sbin/nologin idsuser

# Copy và cài đặt thư viện phụ thuộc đã khóa phiên bản
COPY detection_engine/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --disable-pip-version-check -r /app/requirements.txt

# Copy source code của Engine và Dashboard
COPY detection_engine /app/detection_engine
COPY dashboard /app/dashboard

# Chuẩn bị mount points thuộc quyền non-root user
RUN mkdir -p /app/config /app/data /app/logs \
    && chown -R "${APP_UID}:${APP_GID}" /app/data /app/logs

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/app \
    IDS_CONFIG_PATH=/app/config/ids_config.json \
    IDS_DATA_DIR=/app/data \
    IDS_LOG_DIR=/app/logs

EXPOSE 8400
USER ${APP_UID}:${APP_GID}

# Khởi chạy Detection Engine microservice
CMD ["uvicorn", "detection_engine.main:app", "--host", "0.0.0.0", "--port", "8400"]
