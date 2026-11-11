# ==============================================================================
# DOCKERFILE CHO MODULE 1 MOCK PROXY API SERVER
# ==============================================================================
FROM python:3.11-slim

WORKDIR /app

RUN pip install --no-cache-dir fastapi uvicorn requests pydantic

COPY module1_mock/app.py /app/app.py

ENV PYTHONUNBUFFERED=1

EXPOSE 8001

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8001"]
