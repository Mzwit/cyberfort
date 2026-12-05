# syntax=docker/dockerfile:1
FROM python:3.13-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /srv

FROM base AS deps
COPY pyproject.toml .
# Install only the runtime dependencies declared in pyproject.toml (the app itself is copied below).
RUN python -c "import tomllib; print('\\n'.join(tomllib.load(open('pyproject.toml','rb'))['project']['dependencies']))" > requirements.txt \
 && pip install -r requirements.txt

FROM base AS runtime
RUN useradd --system --uid 10001 --home /srv cyberfort
COPY --from=deps /usr/local /usr/local
COPY --chown=cyberfort:cyberfort app ./app
COPY --chown=cyberfort:cyberfort alembic ./alembic
COPY --chown=cyberfort:cyberfort alembic.ini ./
USER cyberfort
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz').status==200 else 1)"
# Migrations run as a separate one-shot service (see deploy/docker-compose.yml), not on every replica start.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--workers", "4"]
