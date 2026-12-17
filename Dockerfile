FROM python:3.12.16-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS prepared

ARG DEBIAN_SECURITY_REPOSITORY=https://deb.debian.org/debian-security
RUN printf 'deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] %s trixie-security main\n' "$DEBIAN_SECURITY_REPOSITORY" > /tmp/trixie-security.list \
    && set -- -o Dir::Etc::sourcelist=/tmp/trixie-security.list -o Dir::Etc::sourceparts=- -o Acquire::Retries=1 -o Acquire::https::Timeout=20 \
    && apt-get "$@" -o APT::Update::Error-Mode=any update \
    && apt-get "$@" upgrade --with-new-pkgs --no-install-recommends -y \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/* /tmp/trixie-security.list

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY backend/requirements.txt backend/requirements.txt
COPY backend/requirements-postgres.txt backend/requirements-postgres.txt
RUN pip install --no-cache-dir -r backend/requirements-postgres.txt \
    && pip check \
    && pip uninstall --yes pip

COPY backend ./backend
COPY pytest.ini ./
COPY tests ./tests

RUN useradd --create-home --uid 10001 sentinel \
    && chown -R sentinel:sentinel /app
USER sentinel

EXPOSE 8000
CMD ["uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000"]


FROM prepared AS runtime-files
USER root
COPY infra/runtime/assemble.py /tmp/assemble.py
RUN python /tmp/assemble.py

FROM scratch AS minimal-runtime
COPY --from=runtime-files /runtime/ /
ENV PATH=/usr/local/bin \
    LD_LIBRARY_PATH=/usr/local/lib \
    HOME=/home/sentinel \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    SSL_CERT_DIR=/etc/ssl/certs \
    LANG=C.UTF-8 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /app
USER 10001:10001
EXPOSE 8000
CMD ["python", "-m", "uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000"]

FROM prepared AS runtime
