#!/usr/bin/env bash
# Regenerates src/suite_schemas/models from ../json. Run on every schema change.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
uvx --python 3.13 --from 'datamodel-code-generator[ruff]==0.111.0' datamodel-codegen \
  --input "$here/../json" --input-file-type jsonschema \
  --output "$here/src/suite_schemas/models" \
  --output-model-type pydantic_v2.BaseModel --use-annotated --field-constraints \
  --target-python-version 3.13 --use-schema-description --allow-extra-fields \
  --disable-timestamp --formatters ruff-format ruff-check
rm -rf "$here/src/suite_schemas/json" && cp -r "$here/../json" "$here/src/suite_schemas/json"  # cp -r into an existing folder nests it
