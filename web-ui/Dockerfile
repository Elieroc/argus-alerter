# elastalert3 web UI: the Leptos front end (WASM, built by Trunk) and the axum server that serves it and
# proxies /api to the daemon. Build from this folder: docker build -t elastalert3-web-ui .
FROM rust:1-bookworm AS build
RUN rustup target add wasm32-unknown-unknown \
 && cargo install --locked trunk@0.22.2
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY server server
COPY app app
RUN cd app && trunk build --release \
 && cd .. && cargo build --release --locked -p ea3-web

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --no-create-home ea3 \
 && mkdir -p /var/lib/ea3 && chown ea3 /var/lib/ea3
COPY --from=build /src/target/release/ea3-web /usr/local/bin/ea3-web
COPY --from=build /src/app/dist /srv/ea3/dist
# users.json (accounts) lives in EA3_DATA: keep it on a volume.
ENV EA3_LISTEN=0.0.0.0:8080 \
    EA3_STATIC=/srv/ea3/dist \
    EA3_DATA=/var/lib/ea3 \
    EA3_API_URL=http://elastalert-api:3030
VOLUME /var/lib/ea3
USER ea3
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/ea3-web"]
