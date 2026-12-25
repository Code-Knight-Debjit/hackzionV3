# gateway/Dockerfile
FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy gateway package
COPY gateway/ ./gateway/

EXPOSE 8000

# Risk scores live in process memory, so run one worker: with more, an escalation
# reaches only the worker that received it.
CMD ["uvicorn", "gateway.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
