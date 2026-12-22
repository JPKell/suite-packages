# suite-packages

The Python packages shared by the apps of a personal self-hosted suite, published so that public
projects (openWeightGym) can install them. Each release is one snapshot commit of the private
source, tagged with the package's release:

| Package | Folder | Tags |
|---|---|---|
| `suite-backend-common`: FastAPI foundation (settings, JSON logs, errors, health, middleware; `[db]` and `[events]` extras) | `packages/backend-common/python` | `backend-common-vX.Y.Z` |
| `suite-auth`: OIDC sign-in, sessions, CSRF and token forwarding for those apps | `packages/auth-client/python` | `auth-vX.Y.Z` |
| `suite-schemas`: shared object schemas and the event envelope | `packages/schemas/python` | `schemas-vX.Y.Z` |

Install with uv from a tag, for example:

```toml
[project]
dependencies = ["suite-backend-common"]

[tool.uv.sources]
suite-backend-common = { git = "https://github.com/JPKell/suite-packages", tag = "backend-common-v0.2.0", subdirectory = "packages/backend-common/python" }
```

Changes are made upstream and arrive here only as releases; this repository takes no pull requests.
MIT licensed (see `LICENSE`).
