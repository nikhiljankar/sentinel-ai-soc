FROM python:3.12.16-slim-trixie@sha256:4a68d3169325c47e1bafbb86425220f03fbdff6f079a419e8d39407183288217
WORKDIR /app
COPY backend/requirements.txt backend/requirements-dev.txt backend/requirements-postgres.txt backend/requirements-infra.txt /app/backend/
RUN pip install --no-cache-dir -r backend/requirements-infra.txt confluent-kafka==2.16.2 opensearch-py==3.2.0 && pip check
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app
USER 10001:10001
