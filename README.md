# zirafa-hub-api

Public MVEP API specification, generated Go & JavaScript bindings, and pure-Go Ed25519 verifier for **Zirafa Hub** (`https://hub.zirafa.ai/v1/`).

## Layout

- `spec/hub-public-spec.json` — MVEP source of truth for public Hub index, model catalogue, and collection records.
- `hub/go/` — Generated Go bindings (`go get github.com/mainvec/zirafa-hub-api/hub/go/api`).
- `hub/js/` — Generated JavaScript bindings (used by `zirafa.ai` and browser tooling).
- `hubindex/` — Pure-Go, zero-I/O Ed25519 signature verifier, SHA-256 content verifier, and rollback guard (`go get github.com/mainvec/zirafa-hub-api/hubindex`).

## Regenerating bindings

Never hand-edit generated files under `hub/`. Update `spec/hub-public-spec.json` and run:

```bash
bash generate_api.sh
```

## License

MIT — see [LICENSE](LICENSE).
