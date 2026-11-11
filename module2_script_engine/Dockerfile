FROM python:3.11-slim

WORKDIR /app

RUN pip install --no-cache-dir fastapi uvicorn requests pydantic

COPY module2_script_engine /app/module2_script_engine

ENV PYTHONUNBUFFERED=1
ENV PYTHONPATH=/app

EXPOSE 8002

CMD ["uvicorn", "module2_script_engine.app:app", "--host", "0.0.0.0", "--port", "8002"]
