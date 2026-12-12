# elastalert3 web UI

Web interface for the elastalert3 daemon, all in Rust:

- `app/`: the front end, [Leptos](https://leptos.dev) compiled to WebAssembly by [Trunk](https://trunkrs.dev),
  styled with the [Astryx](https://astryx.design) design tokens (`app/style/tokens.css`, MIT).
- `server/`: a small axum server that serves `app/dist`, signs users in (accounts with an `admin` or read-only
  `viewer` role, Argon2id hashes in `users.json`, sessions behind an `HttpOnly` cookie) and forwards `/api` to the
  daemon with the API token, which never reaches the browser.

It talks to the elastalert3 API ([`../api/`](../api/README.md)), which runs next to the daemon. `EA3_API_TOKEN` is its
`API_WRITE_TOKEN`.
Documentation: https://elastalert3.neopipe.fr/web_ui.html

```sh
docker build -t elastalert3-web-ui .
docker run -d -p 127.0.0.1:8080:8080 -v ea3-web-data:/var/lib/ea3 \
  -e EA3_API_URL=http://elastalert-api:3030 -e EA3_API_TOKEN=... elastalert3-web-ui
docker logs <container>     # first start: the temporary password of the account `admin`
```

Accounts from the command line: `ea3-web user list | add NAME admin|viewer | passwd NAME | role NAME admin|viewer | del NAME`
(password from `EA3_PASSWORD` or standard input; restart the server afterwards).

Without Docker (needs `rustup target add wasm32-unknown-unknown` and `cargo install trunk`):

```sh
cd app && trunk build --release && cd ..
cargo run --release -p ea3-web            # EA3_API_URL defaults to http://127.0.0.1:3030
```

`compose.example.yaml` runs the daemon and the interface together.
