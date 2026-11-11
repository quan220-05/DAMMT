FROM python:3.11-slim

WORKDIR /app

RUN pip install --no-cache-dir fastapi uvicorn requests pydantic

COPY module1_core_proxy /app/module1_core_proxy

ENV PYTHONUNBUFFERED=1
ENV PYTHONPATH=/app

EXPOSE 8001

CMD ["uvicorn", "module1_core_proxy.app:app", "--host", "0.0.0.0", "--port", "8001"]
