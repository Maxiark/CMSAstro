FROM mirror.gcr.io/library/python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY pyproject.toml ./
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir .

COPY src ./src
COPY contracts ./contracts
COPY scripts ./scripts
COPY db ./db
COPY examples ./examples

RUN useradd --create-home --shell /usr/sbin/nologin appuser && \
    mkdir -p /var/log/olympiad /var/lib/olympiad_vault && \
    chown -R appuser:appuser /app /var/log/olympiad /var/lib/olympiad_vault
USER appuser

EXPOSE 8000 9100

CMD ["uvicorn", "src.core.app:app", "--host", "0.0.0.0", "--port", "8000"]
