# syntax=docker/dockerfile:1
# The REST API of elastalert3. Build from the repository root (it uses the daemon's code):
#   docker build -f api/Dockerfile -t elastalert3-api .

# ---- build ----
FROM rust:1-bookworm AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends cmake \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY mappings ./mappings
COPY attack ./attack
COPY api/Cargo.toml api/Cargo.lock ./api/
COPY api/src ./api/src
RUN cd api && cargo build --release --locked && strip target/release/elastalert-api

# ---- runtime ----
# debian-slim: a test alert of a `command` rule runs `sh -c` here.
FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /opt/elastalert --shell /usr/sbin/nologin elastalert \
 && mkdir -p /opt/elastalert/rules \
 && chown -R elastalert /opt/elastalert
COPY --from=build /src/api/target/release/elastalert-api /usr/local/bin/
USER elastalert
WORKDIR /opt/elastalert
ENV API_LISTEN=0.0.0.0:3030 \
    ELASTALERT_CONFIG=/opt/elastalert/config.yaml
EXPOSE 3030
ENTRYPOINT ["elastalert-api"]
