FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Install minimal runtime dependencies for OpenCV headless image decoding
RUN apt-get update && apt-get install -y --no-install-recommends \
    libglib2.0-0 \
    libgl1 \
    && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml ./
COPY services ./services
COPY benchmarks ./benchmarks
COPY policies ./policies

RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir . && \
    python -m spacy download en_core_web_sm && \
    python -m spacy download de_core_news_sm

# Enforce non-root execution for TISAX / OpenShift restricted SCC compatibility
RUN useradd --create-home --uid 10001 sovereign && chown -R sovereign:sovereign /app
USER 10001

EXPOSE 8000
CMD ["uvicorn", "services.gateway.main:app", "--host", "0.0.0.0", "--port", "8000"]
