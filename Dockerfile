FROM python:3.12-slim-bookworm

ARG SOLANA_VERIFY_VERSION=0.6.1
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080 \
    PATH=/root/.cargo/bin:/root/.local/share/solana/install/active_release/bin:$PATH

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       ca-certificates curl git build-essential pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*

RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
    | sh -s -- -y --profile minimal
RUN sh -c "$(curl -fsSL https://release.anza.xyz/stable/install)"
RUN pip install --no-cache-dir --upgrade pip \
    && cargo install solana-verify --version "${SOLANA_VERIFY_VERSION}"

WORKDIR /app
COPY requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
COPY . .

RUN useradd --create-home --shell /bin/bash app \
    && chown -R app:app /app
USER app

EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/health', timeout=3)"

CMD ["python", "-m", "defi_recon.cli", "serve", "--host", "0.0.0.0", "--port", "8080"]
