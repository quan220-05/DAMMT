# ==============================================================================
# DOCKERFILE CHO MODULE 4: DETECTION ENGINE & SECURITY DASHBOARD
# ==============================================================================
FROM python:3.11-slim

WORKDIR /app

# Cài đặt curl để kiểm tra healthcheck
RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*

# Copy và cài đặt thư viện phụ thuộc
COPY module4_ids/detection_engine/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

# Copy source code của Engine và Dashboard
COPY module4_ids/detection_engine /app/detection_engine
COPY module4_ids/dashboard /app/dashboard
COPY module4_ids/logstash/pipeline_runner.py /app/pipeline_runner.py

ENV PYTHONUNBUFFERED=1
ENV PYTHONPATH=/app

EXPOSE 8085

# Khởi chạy Detection Engine microservice
CMD ["uvicorn", "detection_engine.main:app", "--host", "0.0.0.0", "--port", "8085"]
