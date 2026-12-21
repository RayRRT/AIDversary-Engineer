# AIDversary — one image, two roles (see docs/deployment.md).
#
#   Cloud control plane:   docker run ... aidversary console serve --host 0.0.0.0 --port 8008
#   Client runner:         docker run ... aidversary run --scope <signed> --real
#                          docker run ... aidversary sync push --exercise E --url <cloud> --token <t>
#
# Secrets (WinRM creds, SIEM token, signing key, console users, runner tokens)
# are passed as environment variables / an --env-file, never baked into the image.
FROM python:3.12-slim

WORKDIR /app

# Runtime deps only (no build toolchain needed). Pinned to pyproject's ranges.
RUN pip install --no-cache-dir \
    "PyYAML>=6.0" \
    "requests>=2.31" \
    "pywinrm>=0.4.3" \
    "requests-credssp>=2.0.0"

# Source + catalog (run from source; no packaging step required).
COPY aidversary ./aidversary
COPY catalog ./catalog
COPY scopes ./scopes

# Store + trace live on a volume so results survive container restarts.
ENV PYTHONPATH=/app \
    PYTHONUNBUFFERED=1 \
    AIDVERSARY_DB_PATH=/data/aidversary.sqlite \
    AIDVERSARY_TRACE_PATH=/data/traces/audit.trace.jsonl
VOLUME ["/data"]

EXPOSE 8008
ENTRYPOINT ["python", "-m", "aidversary.cli"]
CMD ["--help"]
