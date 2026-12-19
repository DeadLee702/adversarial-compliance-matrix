use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fmt;

const COMPONENTS: &[&str] = &["EVK", "Gemini-Box", "ACM"];
const STATUSES: &[&str] = &["OBSERVED", "VERIFIED", "ANALYZED", "DETERMINED"];
const SIGNING_DOMAIN: &[u8] = b"Z3-Esperanto\x00v1\x00";

pub fn parse_message_json(input: &[u8]) -> Result<Value, String> {
    let mut deserializer = serde_json::Deserializer::from_slice(input);
    let message = UniqueValue::deserialize(&mut deserializer)
        .map_err(|error| format!("invalid Esperanto JSON: {error}"))?;
    deserializer
        .end()
        .map_err(|error| format!("invalid Esperanto JSON: {error}"))?;
    Ok(message.0)
}

struct UniqueValue(Value);

impl<'de> Deserialize<'de> for UniqueValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(UniqueValueVisitor)
    }
}

struct UniqueValueVisitor;

impl<'de> Visitor<'de> for UniqueValueVisitor {
    type Value = UniqueValue;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value without duplicate object members")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(UniqueValue(Value::Bool(value)))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
        Ok(UniqueValue(Value::Number(value.into())))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(UniqueValue(Value::Number(value.into())))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        let number = serde_json::Number::from_f64(value)
            .ok_or_else(|| E::custom("non-finite JSON number"))?;
        Ok(UniqueValue(Value::Number(number)))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        Ok(UniqueValue(Value::String(value.to_string())))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(UniqueValue(Value::String(value)))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(UniqueValue(Value::Null))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(UniqueValue(Value::Null))
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        UniqueValue::deserialize(deserializer)
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element::<UniqueValue>()? {
            values.push(value.0);
        }
        Ok(UniqueValue(Value::Array(values)))
    }

    fn visit_map<A>(self, mut object: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut values = serde_json::Map::new();
        while let Some(key) = object.next_key::<String>()? {
            if values.contains_key(&key) {
                return Err(de::Error::custom("duplicate JSON object member"));
            }
            values.insert(key, object.next_value::<UniqueValue>()?.0);
        }
        Ok(UniqueValue(Value::Object(values)))
    }
}

pub fn sign_message(
    message: &mut Value,
    evidence: &[u8],
    key_id: &str,
    signing_key: &SigningKey,
) -> Result<(), String> {
    if key_id.is_empty() || key_id.chars().count() > 128 {
        return Err("Esperanto signing key_id must be 1 to 128 bytes".to_string());
    }

    let mut candidate = message.clone();
    let integrity = candidate
        .get_mut("integrity")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| "Esperanto integrity must be an object".to_string())?;
    integrity.insert("algorithm".to_string(), json!("SHA-256"));
    integrity.insert(
        "digest".to_string(),
        json!(format!("sha256:{:x}", Sha256::digest(evidence))),
    );
    integrity.insert(
        "signature".to_string(),
        json!({
            "algorithm": "Ed25519",
            "key_id": key_id,
            "value": "0".repeat(128)
        }),
    );
    validate_message(&candidate)?;

    let signature = signing_key.sign(&signature_payload(&candidate)?);
    candidate["integrity"]["signature"]["value"] = json!(encode_hex(&signature.to_bytes()));
    validate_message(&candidate)?;
    *message = candidate;
    Ok(())
}

pub fn verify_message(
    message: &Value,
    evidence: &[u8],
    expected_origin: &str,
    expected_key_id: &str,
    verifying_key: &VerifyingKey,
) -> Result<(), String> {
    validate_message(message)?;
    if message.get("origin").and_then(Value::as_str) != Some(expected_origin) {
        return Err("Esperanto origin does not match the trusted component".to_string());
    }

    let signature = message
        .get("integrity")
        .and_then(Value::as_object)
        .and_then(|integrity| integrity.get("signature"))
        .and_then(Value::as_object)
        .ok_or_else(|| "Esperanto signature is required".to_string())?;
    if signature.get("key_id").and_then(Value::as_str) != Some(expected_key_id) {
        return Err("Esperanto key_id does not match the trusted key".to_string());
    }

    let expected_digest = format!("sha256:{:x}", Sha256::digest(evidence));
    if message.pointer("/integrity/digest").and_then(Value::as_str)
        != Some(expected_digest.as_str())
    {
        return Err("Esperanto evidence digest does not match the supplied evidence".to_string());
    }

    let signature_bytes = decode_hex::<64>(
        signature
            .get("value")
            .and_then(Value::as_str)
            .ok_or_else(|| "Esperanto signature value is missing".to_string())?,
    )?;
    let signature = Signature::from_bytes(&signature_bytes);
    verifying_key
        .verify_strict(&signature_payload(message)?, &signature)
        .map_err(|_| "Esperanto Ed25519 signature verification failed".to_string())
}

pub fn verifying_key_from_hex(encoded: &str) -> Result<VerifyingKey, String> {
    let bytes = decode_hex::<32>(encoded)?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| "invalid Esperanto Ed25519 public key".to_string())
}

fn signature_payload(message: &Value) -> Result<Vec<u8>, String> {
    let mut unsigned = message.clone();
    let signature = unsigned
        .get_mut("integrity")
        .and_then(Value::as_object_mut)
        .and_then(|integrity| integrity.get_mut("signature"))
        .and_then(Value::as_object_mut)
        .ok_or_else(|| "Esperanto signature is required".to_string())?;
    signature.insert("value".to_string(), Value::String("0".repeat(128)));
    let canonical = serde_jcs::to_vec(&unsigned)
        .map_err(|error| format!("failed to canonicalize Esperanto message: {error}"))?;
    let mut payload = SIGNING_DOMAIN.to_vec();
    payload.extend_from_slice(&canonical);
    Ok(payload)
}

fn decode_hex<const N: usize>(encoded: &str) -> Result<[u8; N], String> {
    if encoded.len() != N * 2 {
        return Err(format!("hex value must encode exactly {N} bytes"));
    }
    let mut bytes = [0; N];
    for (index, byte) in bytes.iter_mut().enumerate() {
        let high = decode_hex_nibble(encoded.as_bytes()[index * 2])?;
        let low = decode_hex_nibble(encoded.as_bytes()[index * 2 + 1])?;
        *byte = (high << 4) | low;
    }
    Ok(bytes)
}

fn decode_hex_nibble(value: u8) -> Result<u8, String> {
    match value {
        b'0'..=b'9' => Ok(value - b'0'),
        b'a'..=b'f' => Ok(value - b'a' + 10),
        b'A'..=b'F' => Ok(value - b'A' + 10),
        _ => Err("invalid hex value".to_string()),
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn validate_message(message: &Value) -> Result<(), String> {
    let object = message
        .as_object()
        .ok_or_else(|| "Esperanto message must be a JSON object".to_string())?;
    reject_unknown_fields(
        object,
        &[
            "protocol",
            "version",
            "message_id",
            "event_id",
            "origin",
            "occurred_at",
            "context",
            "integrity",
            "status",
            "payload",
        ],
        "message",
    )?;
    if object.get("protocol").and_then(Value::as_str) != Some("Z3-Esperanto") {
        return Err("unsupported Esperanto protocol".to_string());
    }
    if object.get("version").and_then(Value::as_u64) != Some(1) {
        return Err("unsupported Esperanto version".to_string());
    }
    for field in ["message_id", "event_id", "occurred_at"] {
        let value = object.get(field).and_then(Value::as_str);
        if !value.is_some_and(|value| !value.is_empty() && value.len() <= 128) {
            return Err(format!("Esperanto {field} must be a non-empty string"));
        }
    }
    if !valid_timestamp(object.get("occurred_at").and_then(Value::as_str)) {
        return Err("Esperanto occurred_at must be an RFC 3339 timestamp".to_string());
    }
    if !object
        .get("origin")
        .and_then(Value::as_str)
        .is_some_and(|origin| COMPONENTS.contains(&origin))
    {
        return Err("Esperanto origin is not a supported component".to_string());
    }
    if !object
        .get("status")
        .and_then(Value::as_str)
        .is_some_and(|status| STATUSES.contains(&status))
    {
        return Err("Esperanto status is not supported".to_string());
    }
    let context = object
        .get("context")
        .and_then(Value::as_object)
        .ok_or_else(|| "Esperanto context must be an object".to_string())?;
    reject_unknown_fields(context, &["evidence_id", "workload_id"], "context")?;
    if !nonempty_string(context.get("evidence_id")) {
        return Err("Esperanto evidence_id must be a non-empty string".to_string());
    }
    if context
        .get("workload_id")
        .is_some_and(|value| !value.is_null() && !value.is_string())
    {
        return Err("Esperanto workload_id must be a string or null".to_string());
    }
    let integrity = object
        .get("integrity")
        .and_then(Value::as_object)
        .ok_or_else(|| "Esperanto integrity must be an object".to_string())?;
    reject_unknown_fields(
        integrity,
        &["algorithm", "digest", "signature"],
        "integrity",
    )?;
    if integrity.get("algorithm").and_then(Value::as_str) != Some("SHA-256") {
        return Err("Esperanto integrity algorithm must be SHA-256".to_string());
    }
    let digest = integrity
        .get("digest")
        .and_then(Value::as_str)
        .ok_or_else(|| "Esperanto digest must be a string".to_string())?;
    if !valid_digest(digest) {
        return Err(
            "Esperanto digest must be sha256 followed by 64 lowercase hex characters".to_string(),
        );
    }
    let signature = integrity
        .get("signature")
        .and_then(Value::as_object)
        .ok_or_else(|| "Esperanto Ed25519 signature is required".to_string())?;
    reject_unknown_fields(signature, &["algorithm", "key_id", "value"], "signature")?;
    if signature.get("algorithm").and_then(Value::as_str) != Some("Ed25519")
        || !signature
            .get("key_id")
            .and_then(Value::as_str)
            .is_some_and(|key_id| !key_id.is_empty() && key_id.chars().count() <= 128)
        || !signature
            .get("value")
            .and_then(Value::as_str)
            .is_some_and(valid_signature)
    {
        return Err("Esperanto signature metadata is malformed".to_string());
    }
    if !object.get("payload").is_some_and(Value::is_object) {
        return Err("Esperanto payload must be an object".to_string());
    }
    Ok(())
}

fn nonempty_string(value: Option<&Value>) -> bool {
    matches!(value, Some(Value::String(value)) if !value.is_empty())
}

fn valid_timestamp(value: Option<&str>) -> bool {
    let Some(value) = value else {
        return false;
    };
    let bytes = value.as_bytes();
    if bytes.len() < 20
        || bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || bytes.get(10) != Some(&b'T')
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
    {
        return false;
    }
    let number = |start: usize, end: usize| {
        bytes
            .get(start..end)
            .and_then(|part| std::str::from_utf8(part).ok())
            .filter(|part| part.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|part| part.parse::<u32>().ok())
    };
    if number(0, 4).is_none()
        || !matches!(number(5, 7), Some(1..=12))
        || !matches!(number(8, 10), Some(1..=31))
        || !matches!(number(11, 13), Some(0..=23))
        || !matches!(number(14, 16), Some(0..=59))
        || !matches!(number(17, 19), Some(0..=60))
    {
        return false;
    }
    let mut timezone = 19;
    if bytes.get(timezone) == Some(&b'.') {
        timezone += 1;
        let fraction_start = timezone;
        while bytes.get(timezone).is_some_and(u8::is_ascii_digit) {
            timezone += 1;
        }
        if timezone == fraction_start {
            return false;
        }
    }
    match bytes.get(timezone) {
        Some(&b'Z') => timezone + 1 == bytes.len(),
        Some(&b'+') | Some(&b'-') => {
            timezone + 6 == bytes.len()
                && bytes.get(timezone + 3) == Some(&b':')
                && matches!(number(timezone + 1, timezone + 3), Some(0..=23))
                && matches!(number(timezone + 4, timezone + 6), Some(0..=59))
        }
        _ => false,
    }
}

fn reject_unknown_fields(
    object: &serde_json::Map<String, Value>,
    allowed: &[&str],
    scope: &str,
) -> Result<(), String> {
    if let Some(field) = object
        .keys()
        .find(|field| !allowed.contains(&field.as_str()))
    {
        return Err(format!("unknown Esperanto {scope} field: {field}"));
    }
    Ok(())
}

fn valid_digest(digest: &str) -> bool {
    let Some(hex) = digest.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64
        && hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_signature(signature: &str) -> bool {
    signature.len() == 128
        && signature
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const TEST_ONLY_SEED: [u8; 32] = [7; 32];

    fn valid_message() -> Value {
        json!({
            "protocol": "Z3-Esperanto",
            "version": 1,
            "message_id": "msg-1",
            "event_id": "evt-1",
            "origin": "EVK",
            "occurred_at": "2026-12-19T16:00:00Z",
            "context": { "evidence_id": "sample-1" },
            "integrity": {
                "algorithm": "SHA-256",
                "digest": format!("sha256:{}", "a".repeat(64)),
                "signature": {
                    "algorithm": "Ed25519",
                    "key_id": "test-key",
                    "value": "0".repeat(128)
                }
            },
            "status": "VERIFIED",
            "payload": {}
        })
    }

    #[test]
    fn accepts_valid_version_one_message() {
        assert!(validate_message(&valid_message()).is_ok());
    }

    #[test]
    fn accepts_shared_example() {
        let message: Value =
            serde_json::from_str(include_str!("../protocol/examples/analysis.json")).unwrap();
        assert!(validate_message(&message).is_ok());
    }

    #[test]
    fn rejects_duplicate_json_members() {
        assert!(parse_message_json(br#"{"version":1,"version":1}"#).is_err());
        assert!(
            parse_message_json(br#"{"context":{"evidence_id":"a","evidence_id":"b"}}"#).is_err()
        );
    }

    #[test]
    fn rejects_unknown_origin() {
        let mut message = valid_message();
        message["origin"] = json!("unknown");
        assert!(validate_message(&message).is_err());
    }

    #[test]
    fn rejects_malformed_digest() {
        let mut message = valid_message();
        message["integrity"]["digest"] = json!("sha256:bad");
        assert!(validate_message(&message).is_err());
    }

    #[test]
    fn rejects_malformed_signature_metadata() {
        let mut message = valid_message();
        message["integrity"]["signature"] = json!({
            "algorithm": "Ed25519",
            "key_id": "test-key",
            "value": "short"
        });
        assert!(validate_message(&message).is_err());
    }

    #[test]
    fn signs_and_verifies_message_and_evidence() {
        let key = SigningKey::from_bytes(&TEST_ONLY_SEED);
        let evidence = b"sample evidence";
        let mut message = valid_message();

        sign_message(&mut message, evidence, "test-key", &key).unwrap();
        assert!(
            verify_message(&message, evidence, "EVK", "test-key", &key.verifying_key()).is_ok()
        );
    }

    #[test]
    fn verifies_shared_signed_example() {
        let message: Value =
            serde_json::from_str(include_str!("../protocol/examples/analysis.json")).unwrap();
        let evidence = include_bytes!("../protocol/examples/analysis.evidence");
        let key =
            verifying_key_from_hex(include_str!("../protocol/examples/analysis.pubkey.hex").trim())
                .unwrap();

        assert!(verify_message(
            &message,
            evidence,
            "Gemini-Box",
            "example-gemini-box-key",
            &key
        )
        .is_ok());
    }

    #[test]
    fn rejects_tampered_message() {
        let key = SigningKey::from_bytes(&TEST_ONLY_SEED);
        let evidence = b"sample evidence";
        let mut message = valid_message();
        sign_message(&mut message, evidence, "test-key", &key).unwrap();
        message["payload"]["action"] = json!("deny");

        assert!(
            verify_message(&message, evidence, "EVK", "test-key", &key.verifying_key()).is_err()
        );
    }

    #[test]
    fn rejects_changed_evidence_and_untrusted_identity() {
        let key = SigningKey::from_bytes(&TEST_ONLY_SEED);
        let wrong_key = SigningKey::from_bytes(&[8; 32]);
        let evidence = b"sample evidence";
        let mut message = valid_message();
        sign_message(&mut message, evidence, "test-key", &key).unwrap();

        assert!(verify_message(
            &message,
            b"changed",
            "EVK",
            "test-key",
            &key.verifying_key()
        )
        .is_err());
        assert!(
            verify_message(&message, evidence, "ACM", "test-key", &key.verifying_key()).is_err()
        );
        assert!(
            verify_message(&message, evidence, "EVK", "other-key", &key.verifying_key()).is_err()
        );
        assert!(verify_message(
            &message,
            evidence,
            "EVK",
            "test-key",
            &wrong_key.verifying_key()
        )
        .is_err());
    }

    #[test]
    fn rejects_missing_signature() {
        let mut message = valid_message();
        message["integrity"]
            .as_object_mut()
            .unwrap()
            .remove("signature");
        assert!(validate_message(&message).is_err());
    }

    #[test]
    fn rejects_unknown_top_level_fields() {
        let mut message = valid_message();
        message["decision"] = json!({"verdict": "POLUITA"});
        assert!(validate_message(&message).is_err());
    }

    #[test]
    fn rejects_invalid_timestamp() {
        let mut message = valid_message();
        message["occurred_at"] = json!("yesterday");
        assert!(validate_message(&message).is_err());
    }
}
