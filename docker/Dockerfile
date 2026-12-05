# Worker image for `--sandbox container`. Build from the repo root:
#   docker build -f docker/Dockerfile -t secure-triage-worker:latest .
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir .
# No master key, no database, no host mounts: the worker only needs the LLM endpoint + key (passed with -e at run time).
USER 65534:65534
ENTRYPOINT []
CMD ["python", "-m", "secure_triage.agents.worker", "--role", "triage", "--backend", "mock"]
