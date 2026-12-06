FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app/src \
    VOICEGUARD_MODE=production

WORKDIR /app

COPY requirements.txt ./
RUN python -m pip install --no-cache-dir --require-hashes -r requirements.txt

COPY src ./src
COPY config ./config
COPY data ./data
COPY run.py ./
COPY dashboard.py ./
COPY app.py ./
COPY reports ./reports

EXPOSE 8000/tcp

CMD ["uvicorn", "voiceguard_ai.main:app", "--host", "0.0.0.0", "--port", "8000"]
