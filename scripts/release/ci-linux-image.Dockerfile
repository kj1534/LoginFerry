# Dedicated offline LoginFerry CI container. Build with the reviewed project
# context (official Rust toolchains, Cargo.lock-vendored dependency sources,
# and the verified public NSIS archive only). Never copy a user home or keys.
FROM node@sha256:94e2ee3f505eff24c7ce2b866a6df9285f9652c42c9beefd1070ec3effc13e1f
RUN set -eux; \
    dpkg --add-architecture arm64; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
      build-essential curl ca-certificates pkg-config binutils tini musl-tools \
      gcc-aarch64-linux-gnu binutils-aarch64-linux-gnu musl-dev:arm64 qemu-user; \
    apt-get clean; \
    rm -rf /var/lib/apt/lists/*
COPY toolchains/1.100.1-x86_64-unknown-linux-gnu /opt/loginferry/toolchains/1.100.1-x86_64-unknown-linux-gnu
COPY toolchains/1.95.0-x86_64-unknown-linux-gnu /opt/loginferry/toolchains/1.95.0-x86_64-unknown-linux-gnu
COPY vendor /opt/loginferry/vendor
COPY cargo-config.toml Cargo.lock.sha256 nsis-3.13.zip /opt/loginferry/
RUN set -eux; \
    node --version | grep -Eq '^v24\.'; \
    /opt/loginferry/toolchains/1.100.1-x86_64-unknown-linux-gnu/bin/rustc --version | grep -Eq '^rustc 1\.100\.1 '; \
    /opt/loginferry/toolchains/1.100.1-x86_64-unknown-linux-gnu/bin/cargo --version | grep -Eq '^cargo 1\.100\.1 '; \
    /opt/loginferry/toolchains/1.100.1-x86_64-unknown-linux-gnu/bin/rustfmt --version; \
    /opt/loginferry/toolchains/1.100.1-x86_64-unknown-linux-gnu/bin/clippy-driver --version; \
    /opt/loginferry/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustc --version | grep -Eq '^rustc 1\.95\.0 '; \
    /opt/loginferry/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/cargo --version | grep -Eq '^cargo 1\.95\.0 '; \
    for triple in x86_64-unknown-linux-musl aarch64-unknown-linux-musl; do \
      libdir="$(/opt/loginferry/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustc --print target-libdir --target "$triple")"; \
      test -d "$libdir"; test -n "$(find "$libdir" -maxdepth 1 -name 'libstd-*.rlib' -print -quit)"; \
    done; \
    command -v musl-gcc; command -v aarch64-linux-musl-gcc; command -v aarch64-linux-gnu-ar; command -v qemu-aarch64; command -v tini; \
    printf '%s  %s\n' 'ba63dffc4410ee89193e1cb5a41989991bd77c61068da17e3156d136b7b0b3d8' /opt/loginferry/nsis-3.13.zip | sha256sum -c -; \
    test "$(wc -l </opt/loginferry/Cargo.lock.sha256)" = 1; \
    grep -Eq '^[0-9a-f]{64}  Cargo\.lock$' /opt/loginferry/Cargo.lock.sha256; \
    test -n "$(find /opt/loginferry/vendor -mindepth 2 -maxdepth 2 -name .cargo-checksum.json -print -quit)"
LABEL org.opencontainers.image.title="LoginFerry isolated Linux CI" \
      org.opencontainers.image.description="Offline project-specific Rust 1.100.1 validation and 1.95.0 dual-musl CLI build inputs" \
      org.opencontainers.image.source="https://github.com/kj1534/LoginFerry"
