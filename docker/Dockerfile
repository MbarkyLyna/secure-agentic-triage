# Worker image for `--sandbox container`. Build from the repo root:
#   docker build -f docker/Dockerfile -t secure-triage-worker:latest .
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
# the worker for the `thin` backend is stdlib-only, so no dependencies are installed (no `cryptography`);
# tests/test_broker.py::test_worker_imports_without_cryptography guards this. Framework backends (crewai/autogen)
# need their extras and are NOT supported by this image.
RUN pip install --no-cache-dir --no-deps .
# No master key, no database, no host mounts. With `--broker stdio` the worker gets no API key and runs with `--network none`.
USER 65534:65534
ENTRYPOINT []
CMD ["python", "-m", "secure_triage.agents.worker", "--role", "triage", "--backend", "mock"]
