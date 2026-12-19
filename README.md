# Adversarial Compliance Matrix (ACM)
> Z3's compliance and threat-determination room.
## Role in Z3
- Evaluates integrity-verified findings.
- Returns a structured determination (PURA / VIGLA / POLUITA) through Esperanto.
---
## Current interface
- CLI mode: `acm verify <path> [--json]` maps the first two bytes of a file to a verdict.
- Esperanto structure check: `acm validate-message <path>` validates the v1 envelope shape only.
- Esperanto authenticity check: `acm verify-message <message> <evidence> <origin> <key-id> <public-key-hex>` verifies the evidence digest and signature using a caller-supplied trusted key.
- No HTTP server or importable library API is implemented in this repository yet.
---
## Current implementation status
- The current compliance CLI reads a two-byte status code and maps it to a verdict; it does not yet evaluate verified Esperanto evidence.
- `acm verify-message` checks the evidence digest and Ed25519 signature plus the expected origin and key ID. Trust-key distribution, rotation, and revocation remain external.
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
- ACM currently provides deterministic status-code mapping and Esperanto message verification, but does not yet make compliance determinations from verified message payloads. Production readiness requires trusted-key lifecycle, versioned threat rules, deployment controls, and end-to-end integration tests.
MIT Licensed (see LICENSE).
