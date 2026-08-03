# Adversarial Compliance Matrix (ACM)
> Rule-based compliance and verdict engine for Z-12. Evaluates signed evidence and returns a verdict used for enforcement.
## Role in Z-12
- Accepts `.evkp` evidence bundles (signed by Gemini-Box).
- Verifies integrity (EVK compatible) and signatures.
- Runs deterministic gauntlet rule sets and returns a structured verdict (PURA / VIGLA / POLUITA).
---
## Modes of operation
- Library mode: import ACM as a library into an orchestrator (z12) and call evaluate(evidence) synchronously.
- HTTP service mode (recommended for distributed demos): ACM exposes a small HTTP API to accept bundles and return verdicts.
Suggested request/response (HTTP)
- POST /api/v1/evaluate
  - body: multipart/form-data or JSON with signed bundle and metadata
  - response: JSON { verdict: "PURA"|"VIGLA"|"POLUITA", code: "0x...", details: {...} }
---
## Security & verification
- ACM MUST verify:
  - EVK manifest integrity (SHA-256)
  - Gemini-Box ed25519 signature on the bundle (reject if signature invalid or chain_of_custody fails)
- Provide clear error codes for verification failures and rule evaluation results.
---
## Running locally (development)
```bash
cargo build --release
cargo test --release
# (when integrated with z12 demo)
# point orchestrator to local ACM binary or run the demo via docker-compose
```
---
## Rule management
- Rules are deterministic and should be versioned.
- Example structure:
  - gauntletized/rooms/room_name.json — rule definitions
- Support hot-reload of rules (optional) and provide administrative endpoints to list/add/remove rules.
---
## Container & CI
- Provide Dockerfile and docker-compose entry for demos; default to safe, deterministic rule evaluation.
- CI should:
  - run cargo fmt/clippy/tests
  - run integration demo that verifies a signed fixture (Gemini-Box) -> EVK -> ACM evaluate (no destructive actions)
---
## Observability & outputs
- API responses include evidence_id, decision metadata, and a signed report artifact that may be archived for audits (z12_demo_report.json).
- Ensure logging includes request-id, evidence-id, rule-version, and verdict for traceability.
---
## Release & packaging
- Tagged releases should produce signed binaries and Docker images (GHCR).
- Provide versioned rule bundles for customers.
---
## Honesty notes
- ACM contains rule engine scaffolds and example rules. For production, provide hardened verification of signatures and tested rule sets that map to your threat model.
MIT Licensed (see LICENSE).
