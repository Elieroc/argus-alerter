# syntax=docker/dockerfile:1

# ---- build ----
FROM rust:1-bookworm AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends cmake \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src

# Dependencies first, so source changes don't rebuild them.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs \
 && cargo build --release --locked \
 && rm -rf src target/release/argus target/release/deps/argus* target/release/.fingerprint/argus*

COPY src ./src
COPY mappings ./mappings
COPY attack ./attack
# COPY keeps the files' old timestamps: touch them, or cargo may keep the empty placeholder binary.
RUN find src -type f -exec touch {} + \
 && cargo build --release --locked \
 && strip target/release/argus target/release/argus-test-rule

# ---- runtime ----
# debian-slim rather than distroless: the `command` alerter may run `sh -c`.
FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /opt/argus --shell /usr/sbin/nologin argus \
 && mkdir -p /opt/argus/rules \
 && chown -R argus /opt/argus

COPY --from=build /src/target/release/argus /src/target/release/argus-test-rule /usr/local/bin/
COPY NOTICE /usr/share/doc/argus/NOTICE
COPY omega /usr/share/argus/omega

USER argus
WORKDIR /opt/argus
# config.yaml and rules/ are mounted here; rules_folder is relative to the working directory.
# ES_HOST, ES_PORT, ES_USERNAME, ES_PASSWORD, ES_API_KEY, ES_BEARER, ES_USE_SSL, ES_URL_PREFIX override the config.
ENTRYPOINT ["argus"]
CMD ["--config", "/opt/argus/config.yaml"]
