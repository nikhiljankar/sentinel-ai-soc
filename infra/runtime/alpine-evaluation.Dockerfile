# Evaluation only. The protected release workflow builds the repository Dockerfile.
FROM docker.io/library/python:3.12.16-alpine3.25@sha256:fbf2c61c22a913e496b04e7cba07834d2b927f92970b5d2b68fdb1f648773474
RUN apk upgrade --no-cache
COPY infra/runtime/alpine-evaluation-requirements.txt /tmp/requirements.lock
RUN pip install --no-cache-dir --only-binary=:all: -r /tmp/requirements.lock \
    && pip check \
    && pip uninstall --yes pip
WORKDIR /app
COPY backend ./backend
RUN addgroup -g 10001 sentinel && adduser -D -u 10001 -G sentinel sentinel
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
EXPOSE 8000
CMD ["python", "-m", "uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000"]
