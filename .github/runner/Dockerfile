# Self-hosted GitHub Actions runner for the Linux jobs (see README.md here).
#
# The runner binaries are NOT in the image: they live on the host and are
# mounted at the same path inside the container. Jobs that run in their own
# container (`container:`) are started by the host's Docker daemon, which
# mounts the workspace and the runner's externals by their host paths — so
# those paths must be identical on both sides.
FROM ubuntu:24.04

ARG RUNNER_UID=1000
ARG DOCKER_GID=1001

ENV DEBIAN_FRONTEND=noninteractive

# What the workflows expect to find on ubuntu-latest and do not install
# themselves, plus the runner's own dependencies (installdependencies.sh).
RUN apt-get update && apt-get install -y --no-install-recommends \
      sudo ca-certificates curl wget git git-lfs jq unzip zip xz-utils zstd openssl sqlite3 gettext-base \
      gnupg lsb-release software-properties-common \
      build-essential cmake pkg-config python3 python3-pip python3-venv \
      docker.io docker-buildx docker-compose-v2 \
      libicu74 libkrb5-3 liblttng-ust1t64 libssl3t64 zlib1g \
    && rm -rf /var/lib/apt/lists/*

# GitHub CLI from GitHub's own apt repository: Ubuntu's gh (2.45) has no
# `gh attestation`, which jdx/packslip needs to sign the agent release (#281).
RUN install -d -m 0755 /etc/apt/keyrings \
    && curl -fsSL https://cli.github.com/packages/githubcli-archive-keyring.gpg \
       -o /etc/apt/keyrings/githubcli-archive-keyring.gpg \
    && chmod go+r /etc/apt/keyrings/githubcli-archive-keyring.gpg \
    && echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/githubcli-archive-keyring.gpg] https://cli.github.com/packages stable main" \
       > /etc/apt/sources.list.d/github-cli.list \
    && apt-get update && apt-get install -y --no-install-recommends gh \
    && gh attestation --help >/dev/null \
    && rm -rf /var/lib/apt/lists/*

# Same uid as the host user, so files written in the workspace stay theirs;
# passwordless sudo, as on GitHub-hosted runners (jobs run `sudo apt-get`).
RUN userdel -r ubuntu 2>/dev/null || true \
    && groupmod -g ${DOCKER_GID} docker 2>/dev/null || groupadd -g ${DOCKER_GID} docker \
    && useradd -m -u ${RUNNER_UID} -G docker,sudo -s /bin/bash runner \
    && echo 'runner ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/runner \
    && chmod 0440 /etc/sudoers.d/runner \
    && mkdir -p /opt/hostedtoolcache && chown runner:runner /opt/hostedtoolcache

# ruby/setup-ruby and friends only use their prebuilt binaries from here.
ENV RUNNER_TOOL_CACHE=/opt/hostedtoolcache \
    AGENT_TOOLSDIRECTORY=/opt/hostedtoolcache \
    ImageOS=ubuntu24

# Rust, for the mise tools built with `cargo install` (dockerfile-roast).
# Outside HOME, which is the mounted runner directory; owned by the runner so
# `cargo install` can write its registry cache.
# rustup-init is pinned by version and SHA-256 (from static.rust-lang.org).
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ARG RUSTUP_VERSION=1.29.3
ARG RUSTUP_SHA256=b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55
ENV RUSTUP_HOME=/opt/rust/rustup \
    CARGO_HOME=/opt/rust/cargo \
    PATH=/opt/rust/cargo/bin:$PATH
RUN curl -fsSL -o /tmp/rustup-init \
      "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/x86_64-unknown-linux-gnu/rustup-init" \
    && echo "${RUSTUP_SHA256}  /tmp/rustup-init" | sha256sum -c - \
    && chmod +x /tmp/rustup-init \
    && /tmp/rustup-init -y --profile minimal --no-modify-path \
    && rm /tmp/rustup-init \
    && chown -R runner:runner /opt/rust

USER runner
