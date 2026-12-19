use serde_json::Value;

const COMPONENTS: &[&str] = &["EVK", "Gemini-Box", "ACM"];
const STATUSES: &[&str] = &["OBSERVED", "VERIFIED", "ANALYZED", "DETERMINED"];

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
    if let Some(signature) = integrity.get("signature").filter(|value| !value.is_null()) {
        let signature = signature
            .as_object()
            .ok_or_else(|| "Esperanto signature must be an object or null".to_string())?;
        reject_unknown_fields(signature, &["algorithm", "key_id", "value"], "signature")?;
        if signature.get("algorithm").and_then(Value::as_str) != Some("Ed25519")
            || !nonempty_string(signature.get("key_id"))
            || !signature
                .get("value")
                .and_then(Value::as_str)
                .is_some_and(valid_signature)
        {
            return Err("Esperanto signature metadata is malformed".to_string());
        }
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
                "signature": null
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
