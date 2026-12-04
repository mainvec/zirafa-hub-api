#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SPEC_FILE="$SCRIPT_DIR/spec/hub-public-spec.json"
GO_OUT_DIR="$SCRIPT_DIR/hub/go"
JS_OUT_DIR="$SCRIPT_DIR/hub/js"

echo "Validating spec..."
mvep validate --in "$SPEC_FILE"

echo "Generating Go code (format=plain)..."
mvep generate --in "$SPEC_FILE" --lang go --format plain --outdir "$GO_OUT_DIR"

echo "Generating JavaScript code (format=plain)..."
mvep generate --in "$SPEC_FILE" --lang js --format plain --outdir "$JS_OUT_DIR"

echo "Done. Generated code in: $GO_OUT_DIR and $JS_OUT_DIR"
