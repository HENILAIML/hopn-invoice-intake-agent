FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Create non-root user and runtime directories
RUN useradd --create-home --shell /bin/bash appuser \
    && mkdir -p /app/data /app/outbox /app/hold_list /app/evaluation/recordings \
    && chown -R appuser:appuser /app

COPY requirements.txt ./
RUN pip install --upgrade pip \
    && pip install -r requirements.txt

COPY --chown=appuser:appuser . .

USER appuser

# Safe default: print CLI help (never triggers live API calls or writes unapproved actions)
CMD ["python", "cli.py", "--help"]
