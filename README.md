# zirafa-hub-api

Public MVEP API specification, generated Go & JavaScript bindings, and pure-Go Ed25519 verifier for **Zirafa Hub** (`https://hub.zirafa.ai/v1/`).

## Layout

- `spec/hub-public-spec.json` — MVEP source of truth for the public Hub index (`HubIndex`), multi-modal curated model catalogue (`ModelCatalogue`, `ModelFamily`, `ModelVariant`), portable runtime collection (`Collection`, `CollectionEntry` with `publisher` and `revision`), and hardware-tested recipes (`Recipe`, `RecipeHardware`, `RecipeBenchmark`).
- `hub/go/` — Generated Go bindings (`go get github.com/mainvec/zirafa-hub-api/hub/go/api`).
- `hub/js/` — Generated JavaScript/TypeScript bindings (used by `zirafa.ai`, `hub.zirafa.ai`, and browser tooling).
- `hubindex/` — Pure-Go, zero-I/O Ed25519 signature verifier, SHA-256 content verifier, monotonic rollback guard, and document verifiers (`VerifyIndex`, `VerifyCollection`, `VerifyRuntimeDocument`, `VerifyRecipeDocument`) (`go get github.com/mainvec/zirafa-hub-api/hubindex`).

## Regenerating bindings

Never hand-edit generated files under `hub/`. Update `spec/hub-public-spec.json` and run:

```bash
bash generate_api.sh
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).
