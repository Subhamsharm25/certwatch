# Multi-stage: build the wheel and its one dependency (cryptography) into a venv, ship only the venv.
# The runtime image has no pip/setuptools at all (nothing installs at runtime; smaller CVE surface).
FROM python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b AS build
WORKDIR /src
RUN python -m venv /venv
COPY pyproject.toml README.md ./
COPY src ./src
RUN /venv/bin/pip install --no-cache-dir --upgrade pip && /venv/bin/pip install --no-cache-dir . \
 && /venv/bin/python -m pip uninstall -y pip setuptools wheel 2>/dev/null; test ! -e /venv/bin/pip

FROM python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b
LABEL org.opencontainers.image.title="certwatch" \
      org.opencontainers.image.description="TLS certificate expiry and hygiene monitor with a Prometheus exporter" \
      org.opencontainers.image.source="https://github.com/Subhamsharm25/certwatch" \
      org.opencontainers.image.licenses="MIT"
RUN apt-get update && apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/* \
 && (python -m pip uninstall -y pip setuptools wheel || true) \
 && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin certwatch
COPY --from=build /venv /venv
ENV PATH=/venv/bin:$PATH PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001
WORKDIR /work
EXPOSE 9115
ENTRYPOINT ["certwatch"]
CMD ["--help"]
