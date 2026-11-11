FROM python:3.11-slim

WORKDIR /app

RUN pip install --no-cache-dir fastapi uvicorn requests pydantic

COPY module5_traffic_shaping /app/module5_traffic_shaping

ENV PYTHONUNBUFFERED=1
ENV PYTHONPATH=/app

EXPOSE 8005

CMD ["uvicorn", "module5_traffic_shaping.app:app", "--host", "0.0.0.0", "--port", "8005"]
