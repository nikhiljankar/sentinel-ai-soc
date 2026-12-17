# Evaluation targets based on the locally retained and verified API candidate.
ARG API_IMAGE=localhost/sentinel-ai:v22-alpine325-compat-eval
FROM docker.io/library/python:3.12.16-alpine3.25@sha256:fbf2c61c22a913e496b04e7cba07834d2b927f92970b5d2b68fdb1f648773474 AS kafka-wheels
RUN apk add --no-cache build-base librdkafka-dev=2.16.0-r0 \
    && python -m pip wheel --no-deps --no-binary=confluent-kafka --wheel-dir /wheels confluent-kafka==2.16.2

FROM docker.io/library/python:3.12.16-alpine3.25@sha256:fbf2c61c22a913e496b04e7cba07834d2b927f92970b5d2b68fdb1f648773474 AS search-wheels
COPY infra/runtime/alpine-evaluation-requirements.txt /constraints.txt
RUN python -m pip download --only-binary=:all: --dest /wheels \
    --constraint /constraints.txt opensearch-py==3.2.0

FROM ${API_IMAGE} AS kafka-worker
USER root
RUN apk add --no-cache librdkafka=2.16.0-r0
RUN --mount=type=bind,from=kafka-wheels,source=/wheels,target=/wheels,ro \
    --mount=type=bind,from=kafka-wheels,source=/usr/local/lib/python3.12/site-packages/pip,target=/build-tools/pip,ro \
    PYTHONPATH=/build-tools python -m pip install --no-index --no-cache-dir --no-deps /wheels/*.whl \
    && PYTHONPATH=/build-tools python -m pip check
USER 10001:10001

FROM ${API_IMAGE} AS search-worker
USER root
RUN --mount=type=bind,from=search-wheels,source=/wheels,target=/wheels,ro \
    --mount=type=bind,from=search-wheels,source=/usr/local/lib/python3.12/site-packages/pip,target=/build-tools/pip,ro \
    PYTHONPATH=/build-tools python -m pip install --no-index --no-cache-dir --find-links=/wheels opensearch-py==3.2.0 \
    && PYTHONPATH=/build-tools python -m pip check
USER 10001:10001
