FROM python:3.11-slim

WORKDIR /app

RUN pip install --no-cache-dir fastapi uvicorn requests pydantic websockets

COPY module3_central_iam /app/module3_central_iam

ENV PYTHONUNBUFFERED=1
ENV PYTHONPATH=/app

EXPOSE 8003

CMD ["uvicorn", "module3_central_iam.app:app", "--host", "0.0.0.0", "--port", "8003"]
