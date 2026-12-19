# Esperanto v1

`esperanto-v1.schema.json` defines messages exchanged by EVK, Gemini-Box, and ACM. Each repository carries identical schema and signed example fixtures; the integration runner checks their parity.

Every message must contain an Ed25519 signature. `integrity.digest` is SHA-256 of the exact evidence bytes. The signature covers the complete envelope encoded with RFC 8785 JSON Canonicalization Scheme, with `integrity.signature.value` replaced by 128 ASCII zeroes, prefixed by `Z3-Esperanto\0v1\0`. This binds the origin, context, status, payload, evidence digest, and key ID without a circular signature field.

`validate_message` checks message structure and signature encoding only. `verify_message` additionally checks the evidence digest, Ed25519 signature, and the caller-supplied expected origin and key ID. The caller must obtain the public key from a trusted mapping for that origin and key ID; this code does not provide key distribution, rotation, revocation, or private-key storage.

Each CLI exposes `verify-message` with the message, evidence file, expected origin, key ID, and trusted public key hex. `validate-message` is only a structural check and must not be used to authorize decisions. The included fixture key is for tests only. No Kill Vector action is enabled by message verification.
