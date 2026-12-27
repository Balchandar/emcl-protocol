# syntax=docker/dockerfile:1
#
# EMCL v0.1 reference gateway. DEMO ONLY: keys.py holds hardcoded keys
# (gap analysis V1); do not deploy this image anywhere real.
#
# Base images are pinned by digest; Python dependencies are installed with
# --require-hashes from requirements/runtime.txt. Dependabot bumps both.

FROM python:3.15-slim-trixie@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a AS build
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
COPY requirements/runtime.txt /tmp/runtime.txt
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --require-hashes --no-deps --only-binary=:all: -r /tmp/runtime.txt \
 && /opt/venv/bin/pip uninstall -y pip

FROM python:3.15-slim-trixie@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
LABEL org.opencontainers.image.title="emcl-gateway" \
      org.opencontainers.image.description="EMCL v0.1 reference gateway (demo only, hardcoded keys)" \
      org.opencontainers.image.source="https://github.com/Balchandar/emcl-protocol" \
      org.opencontainers.image.licenses="MIT"
# Pull Debian security fixes released after the pinned base digest (CI's image scan fails
# on fixable high/critical CVEs), and drop pip from the runtime image: nothing installs at runtime.
RUN apt-get update \
 && apt-get -y upgrade --no-install-recommends \
 && rm -rf /var/lib/apt/lists/* \
 && python -m pip uninstall -y pip
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin emcl
COPY --from=build /opt/venv /opt/venv
WORKDIR /app
COPY keys.py ./
COPY gateway/ ./gateway/
ENV PATH=/opt/venv/bin:$PATH PYTHONPATH=/app PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    EMCL_TOOL_URL=http://tool:5001/tool/run
USER 10001:10001
EXPOSE 8000
HEALTHCHECK NONE
ENTRYPOINT ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "2", "--access-logfile", "-", "--no-control-socket", "gateway.server:app"]
