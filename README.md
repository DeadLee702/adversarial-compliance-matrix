# Adversarial Compliance Matrix (ACM)
> Z3's compliance and threat-determination room.
## Role in Z3
- Evaluates integrity-verified findings.
- Returns a structured determination (PURA / VIGLA / POLUITA) through Esperanto.
---
## Current interface
- CLI mode: `acm verify <path> [--json]` maps the first two bytes of a file to a verdict.
- Esperanto structure check: `acm validate-message <path>` validates the v1 envelope shape only.
- No HTTP server or importable library API is implemented in this repository yet.
---
## Current implementation status
- The current CLI reads a two-byte status code and maps it to a verdict. It does not yet verify `.evkp` manifests or Ed25519 signatures.
- `protocol/esperanto-v1.schema.json` defines the shared message shape. `acm validate-message` checks structure only; it does not verify the evidence digest or authenticate a signature.
- A verdict is not authorization to terminate a process. Kill Vector remains a separately approved enforcement path.
---
## Running locally (development)
```bash
cargo build --release
cargo test --release
# (when integrated with the Z3 demo)
# point orchestrator to local ACM binary or run the demo via docker-compose
```
---
## Rule management
- Rules are deterministic and should be versioned.
- Example structure:
  - gauntletized/rooms/room_name.json — rule definitions
- Support hot-reload of rules (optional) and provide administrative endpoints to list/add/remove rules.
---
## Deployment and CI
- Container and HTTP service packaging are future work.
- CI currently:
  - run cargo fmt/clippy/tests
  - run integration demo that verifies a fixture (Gemini-Box) -> EVK -> ACM evaluate (no destructive actions)
---
## Observability & outputs
- API responses should include evidence_id and decision metadata; signed report artifacts remain a production requirement.
- Ensure logging includes request-id, evidence-id, rule-version, and verdict for traceability.
---
## Release & packaging
- Tagged releases should produce signed binaries and Docker images (GHCR).
- Provide versioned rule bundles for customers.
---
## Honesty notes
- ACM currently provides deterministic status-code mapping. Production readiness requires signature verification, versioned threat rules, deployment controls, and end-to-end integration tests.
MIT Licensed (see LICENSE).
