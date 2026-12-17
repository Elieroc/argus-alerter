# Argus Alerter web UI: the Leptos front end (WASM, built by Trunk) and the axum server that serves it and
# proxies /api to the daemon. It also carries the documentation (docs/, exported by docs/export_webui.py), so build
# from the repository root: docker build -f web-ui/Dockerfile -t argus-web-ui .

# ---- documentation: Sphinx JSON -> docs-data ----
FROM python:3.13-slim AS docs
WORKDIR /src
COPY docs/requirements.txt docs/requirements.txt
RUN pip install --no-cache-dir -r docs/requirements.txt
# conf.py reads the version from Cargo.toml.
COPY Cargo.toml ./
COPY docs docs
RUN python docs/export_webui.py /out

# ---- front end and server ----
FROM rust:1-bookworm AS build
RUN rustup target add wasm32-unknown-unknown \
 && cargo install --locked trunk@0.22.2
WORKDIR /src
COPY web-ui/Cargo.toml web-ui/Cargo.lock ./
COPY web-ui/server server
COPY web-ui/app app
COPY --from=docs /out app/docs-data
RUN cd app && trunk build --release \
 && cd .. && cargo build --release --locked -p ea3-web

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --no-create-home ea3 \
 && mkdir -p /var/lib/ea3 && chown ea3 /var/lib/ea3
COPY --from=build /src/target/release/ea3-web /usr/local/bin/ea3-web
COPY --from=build /src/app/dist /srv/ea3/dist
# users.json (accounts) lives in ARGUS_DATA: keep it on a volume.
ENV ARGUS_LISTEN=0.0.0.0:8080 \
    ARGUS_STATIC=/srv/ea3/dist \
    ARGUS_DATA=/var/lib/ea3 \
    ARGUS_API_URL=http://elastalert:3030
VOLUME /var/lib/ea3
USER ea3
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/ea3-web"]
