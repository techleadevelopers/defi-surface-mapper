FROM python:3.12-slim-trixie

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080 \
    HOME=/home/app \
    XDG_CACHE_HOME=/home/app/.cache \
    SOLANA_ROOT=/opt/solana \
    RUSTUP_HOME=/home/app/.rustup \
    CARGO_HOME=/home/app/.cargo \
    SOLANA_PLATFORM_TOOLS_DIR=/opt/solana-platform-tools/v1.52/platform-tools \
    CARGO=/opt/rust/cargo/bin/cargo \
    RUSTC=/opt/rust/cargo/bin/rustc \
    CARGO_BUILD_SBF_BIN=/opt/solana/active_release/bin/cargo-build-sbf \
    SOLANA_VERIFY_BIN=/usr/local/bin/solana-verify \
    SOLANA_VERIFY_TIMEOUT=900 \
    LOG_LEVEL=INFO \
    IA=true \
    DRY_RUN=false \
    DEFI_RECON_STORAGE=jsonl \
    FORK_URL=https://api.mainnet-beta.solana.com \
    FORK_CLONE_ACCOUNTS=true \
    FORK_SCRIPT_TIMEOUT_S=60 \
    FORK_SCRIPT_MEMORY_MB=512 \
    RPC_MAX_RETRIES=2 \
    DOCKER_CHECK_TIMEOUT_S=15 \
    PATH=/opt/rust/cargo/bin:/opt/solana-platform-tools/v1.52/platform-tools/rust/bin:/opt/solana/active_release/bin:$PATH

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       ca-certificates curl git \
       unzip bzip2 tar \
       build-essential pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# Rust/Cargo (o cargo-build-sbf é um wrapper do cargo — sem cargo, falha com PermissionError)
RUN mkdir -p /opt/rust \
    && curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
       | RUSTUP_HOME=/opt/rust/rustup CARGO_HOME=/opt/rust/cargo sh -s -- -y \
    && chmod -R a+rX /opt/rust

# Solana CLI (Agave) — instala cargo-build-sbf, solana, solana-test-validator, etc.
ARG SOLANA_RELEASE=v3.1.5
ARG PLATFORM_TOOLS_VERSION=v1.52
RUN HOME=/root sh -c "$(curl -fsSL https://release.anza.xyz/${SOLANA_RELEASE}/install)" \
    && mkdir -p /opt/solana \
    && cp -aL /root/.local/share/solana/install/. /opt/solana/ \
    && chmod -R a+rX /opt/solana

RUN mkdir -p /opt/solana-platform-tools/${PLATFORM_TOOLS_VERSION}/platform-tools \
    && curl -fL --retry 5 --retry-delay 3 --retry-all-errors \
       "https://github.com/anza-xyz/platform-tools/releases/download/${PLATFORM_TOOLS_VERSION}/platform-tools-linux-x86_64.tar.bz2" \
       -o /tmp/platform-tools.tar.bz2 \
    && test -s /tmp/platform-tools.tar.bz2 \
    && tar -xjf /tmp/platform-tools.tar.bz2 -C /opt/solana-platform-tools/${PLATFORM_TOOLS_VERSION}/platform-tools \
    && rm -f /tmp/platform-tools.tar.bz2 \
    && test -d /opt/solana-platform-tools/${PLATFORM_TOOLS_VERSION}/platform-tools/rust \
    && test -d /opt/solana-platform-tools/${PLATFORM_TOOLS_VERSION}/platform-tools/llvm \
    && mkdir -p /opt/solana-platform-tools/${PLATFORM_TOOLS_VERSION}/platform-tools/platform-tools-sdk \
    && ln -s /opt/solana/active_release/bin/platform-tools-sdk/sbf /opt/solana-platform-tools/${PLATFORM_TOOLS_VERSION}/platform-tools/platform-tools-sdk/sbf \
    && chmod -R a+rwX /opt/solana-platform-tools \
    && chmod -R a+rwX /opt/solana/active_release/bin/platform-tools-sdk

# Install/validate the Agave platform-tools layout at image-build time.  The
# runtime verifier must never need to download or repair this toolchain.
COPY docker/sbf_probe /tmp/sbf-probe
RUN mkdir -p /tmp/verifier-home/.cargo /tmp/verifier-home/.rustup /tmp/verifier-home/.cache \
    && HOME=/tmp/verifier-home \
       CARGO_HOME=/tmp/verifier-home/.cargo \
       RUSTUP_HOME=/tmp/verifier-home/.rustup \
       XDG_CACHE_HOME=/tmp/verifier-home/.cache \
       SOLANA_PLATFORM_TOOLS_DIR=/opt/solana-platform-tools/${PLATFORM_TOOLS_VERSION}/platform-tools \
       SBF_SDK_PATH=/opt/solana/active_release/bin/platform-tools-sdk/sbf \
       CARGO=/opt/rust/cargo/bin/cargo \
       RUSTC=/opt/rust/cargo/bin/rustc \
       PATH=/opt/rust/cargo/bin:/opt/solana-platform-tools/${PLATFORM_TOOLS_VERSION}/platform-tools/rust/bin:/opt/solana/active_release/bin:$PATH \
       RUST_LOG=debug \
       /opt/rust/cargo/bin/rustup toolchain link bootstrap /opt/rust/rustup/toolchains/stable-x86_64-unknown-linux-gnu \
    && HOME=/tmp/verifier-home \
       CARGO_HOME=/tmp/verifier-home/.cargo \
       RUSTUP_HOME=/tmp/verifier-home/.rustup \
       /opt/rust/cargo/bin/rustup default bootstrap \
    && HOME=/tmp/verifier-home \
       CARGO_HOME=/tmp/verifier-home/.cargo \
       RUSTUP_HOME=/tmp/verifier-home/.rustup \
       XDG_CACHE_HOME=/tmp/verifier-home/.cache \
       SOLANA_PLATFORM_TOOLS_DIR=/opt/solana-platform-tools/${PLATFORM_TOOLS_VERSION}/platform-tools \
       SBF_SDK_PATH=/opt/solana/active_release/bin/platform-tools-sdk/sbf \
       CARGO=/opt/rust/cargo/bin/cargo \
       PATH=/opt/rust/cargo/bin:/opt/solana-platform-tools/${PLATFORM_TOOLS_VERSION}/platform-tools/rust/bin:/opt/solana/active_release/bin:$PATH \
       RUST_LOG=debug \
       /opt/solana/active_release/bin/cargo-build-sbf \
         --force-tools-install \
         --sbf-sdk /opt/solana/active_release/bin/platform-tools-sdk/sbf \
         --manifest-path /tmp/sbf-probe/Cargo.toml \
    && chmod -R a+rwX /tmp/verifier-home \
    && rm -rf /tmp/sbf-probe

# Provision platform-tools while the image builder is root.  cargo-build-sbf
# otherwise tries to download them on the first Fly request as user app.
# solana-verify (binário pré-compilado do raw do repo — sem cargo install)
COPY bin/solana-verify-linux-x86_64.zip /tmp/solana-verify.zip
RUN unzip -q /tmp/solana-verify.zip solana-verify -d /usr/local/bin/ \
    && chmod +x /usr/local/bin/solana-verify \
    && rm -f /tmp/solana-verify.zip \
    && /usr/local/bin/solana-verify --version

WORKDIR /app
COPY requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
COPY . .

RUN useradd --create-home --shell /bin/bash app \
    && mkdir -p /home/app/.cargo /home/app/.rustup \
    && mkdir -p /home/app/.cache /home/app/.local/share/solana \
    && chown -R app:app /app /home/app
RUN mkdir -p /tmp/verifier-home /tmp/verifier-home/.cargo /tmp/verifier-home/.rustup /tmp/verifier-home/.cache \
    && chown -R app:app /tmp/verifier-home
USER root

EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/health', timeout=3)"

CMD ["sh", "-c", "mkdir -p /data && chown -R app:app /data && exec su -s /bin/sh app -c 'exec python -m defi_recon.cli serve --host 0.0.0.0 --port ${PORT:-8080}'"]
