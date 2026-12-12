# elastalert3 API

REST API with Swagger for an elastalert3 daemon: its own program and container, built on the daemon's code. The web
interface (`web-ui/`) uses it. Endpoints and settings: [documentation](https://elastalert3.neopipe.fr/api.html).

```sh
export API_WRITE_TOKEN=$(openssl rand -hex 32)
mkdir -p data/rules          # put config.yaml in data/, writable by uid 10001
docker compose up --build    # Swagger: http://127.0.0.1:3030/swagger-ui/
```

Without Docker:

```sh
API_WRITE_TOKEN=... ELASTALERT_CONFIG=/path/config.yaml ELASTALERT_METRICS_URL=http://127.0.0.1:9100/metrics cargo run --release
```
