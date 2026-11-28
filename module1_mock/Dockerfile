# ==============================================================================
# DOCKERFILE CHO MODULE 1 MOCK PROXY API SERVER
# ==============================================================================
FROM python:3.11.11-slim-bookworm

ARG APP_UID=1000
ARG APP_GID=1000
ARG APP_VERSION=v1.0.0

LABEL org.opencontainers.image.title="m1_proxy_mock" \
      org.opencontainers.image.version="${APP_VERSION}"

WORKDIR /app

RUN groupadd --gid "${APP_GID}" mockgroup \
    && useradd --uid "${APP_UID}" --gid "${APP_GID}" --create-home --shell /usr/sbin/nologin mockuser

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --disable-pip-version-check -r /app/requirements.txt

COPY app.py /app/app.py

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

EXPOSE 8001
USER ${APP_UID}:${APP_GID}

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8001"]
