// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! First-party PII inspection backed by the in-process `openshell-pii` engine.
//!
//! The middleware runs only the regex detection tier. Entity types that need
//! the NER tier are rejected during validation, because no NER service runs
//! in-process. Matched text never appears in findings, reasons, or metadata.

use std::collections::{BTreeMap, HashMap};

use miette::{Result, miette};
use openshell_core::proto::{
    Decision, Finding, HttpHeader, HttpRequestResult, MiddlewareBinding,
    SupervisorMiddlewareOperation, SupervisorMiddlewarePhase, WebSocketMessageResult,
    web_socket_message_result,
};
use openshell_pii::{EntityType, PiiAction, PiiApplyResult, PiiEngine, PiiPolicy};
use serde::Deserialize;

pub const NAME: &str = "openshell/pii";

const MAX_PAYLOAD_BYTES: u64 = 256 * 1024;
/// Maximum number of findings the middleware protocol accepts per stage.
const MAX_FINDINGS: usize = 32;
/// Entity types with no regex pattern, or produced only by custom patterns.
const UNSUPPORTED_ENTITIES: [EntityType; 8] = [
    EntityType::Person,
    EntityType::Organization,
    EntityType::Address,
    EntityType::DateOfBirth,
    EntityType::MedicalTerm,
    EntityType::Location,
    EntityType::NationalId,
    EntityType::Custom,
];

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Enforcement {
    #[default]
    Audit,
    Redact,
    Block,
}

impl Enforcement {
    fn policy_name(self) -> &'static str {
        match self {
            Self::Audit => "audit",
            Self::Redact => "redact",
            Self::Block => "block",
        }
    }
}

/// Strict wire form of the PII configuration. Unknown fields are rejected.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct PiiConfig {
    enforcement: Enforcement,
    entities: HashMap<EntityType, PiiAction>,
}

impl PiiConfig {
    fn from_struct(config: &prost_types::Struct) -> Result<Self> {
        let parsed: Self =
            serde_json::from_value(openshell_core::proto_struct::struct_to_json_value(config))
                .map_err(|error| miette!("invalid {NAME} config: {error}"))?;
        if let Some(entity) = parsed
            .entities
            .keys()
            .find(|entity| UNSUPPORTED_ENTITIES.contains(*entity))
        {
            return Err(miette!(
                "invalid {NAME} config: entity '{entity}' is not supported in-process"
            ));
        }
        Ok(parsed)
    }
}

/// Describe the HTTP request and WebSocket message bindings for PII inspection.
pub fn describe() -> Vec<MiddlewareBinding> {
    vec![
        MiddlewareBinding {
            operation: SupervisorMiddlewareOperation::HttpRequest as i32,
            phase: SupervisorMiddlewarePhase::PreCredentials as i32,
            max_payload_bytes: MAX_PAYLOAD_BYTES,
            request_timeout: None,
        },
        MiddlewareBinding {
            operation: SupervisorMiddlewareOperation::WebsocketMessage as i32,
            phase: SupervisorMiddlewarePhase::PreCredentials as i32,
            max_payload_bytes: MAX_PAYLOAD_BYTES,
            request_timeout: None,
        },
    ]
}

/// Validate one PII middleware configuration.
pub fn validate_config(config: &prost_types::Struct) -> Result<()> {
    engine_for(config).map(|_| ())
}

/// Evaluate a borrowed HTTP request body under the configured PII policy.
///
/// A body with a content coding other than `identity` fails closed, because
/// the engine inspects only the plain UTF-8 bytes.
pub fn evaluate_http_request(
    config: &prost_types::Struct,
    headers: &[HttpHeader],
    body: &[u8],
) -> Result<HttpRequestResult> {
    ensure_identity_encoding(headers)?;
    let outcome = inspect(config, body)?;
    Ok(HttpRequestResult {
        decision: outcome.decision,
        reason: outcome.reason,
        has_body: outcome.body.is_some(),
        body: outcome.body.unwrap_or_default(),
        header_mutations: Vec::new(),
        findings: outcome.findings,
        metadata: outcome.metadata,
        reason_code: outcome.reason_code,
    })
}

/// Evaluate one WebSocket text message under the configured PII policy.
pub fn evaluate_websocket_text(
    sequence: u64,
    payload: &str,
    config: &prost_types::Struct,
) -> Result<WebSocketMessageResult> {
    let outcome = inspect(config, payload.as_bytes())?;
    let replacement = outcome
        .body
        .map(|bytes| {
            String::from_utf8(bytes).map_err(|_| miette!("{NAME} produced a non-UTF-8 message"))
        })
        .transpose()?
        .map(web_socket_message_result::Replacement::Text);
    Ok(WebSocketMessageResult {
        sequence,
        decision: outcome.decision,
        replacement,
        reason: outcome.reason,
        findings: outcome.findings,
        metadata: outcome.metadata,
        reason_code: outcome.reason_code,
    })
}

struct Outcome {
    decision: i32,
    reason: String,
    reason_code: String,
    /// Replacement bytes, present only when the body was redacted.
    body: Option<Vec<u8>>,
    findings: Vec<Finding>,
    metadata: HashMap<String, String>,
}

fn engine_for(config: &prost_types::Struct) -> Result<PiiEngine> {
    let config = PiiConfig::from_struct(config)?;
    let policy = PiiPolicy {
        enforcement: config.enforcement.policy_name().into(),
        // The in-process limit is the binding size. Bodies never reach the
        // engine's silent skip path, so no body is passed unscanned.
        max_body_bytes: usize::try_from(MAX_PAYLOAD_BYTES).unwrap_or(usize::MAX),
        entities: config.entities,
        ..PiiPolicy::default()
    };
    Ok(PiiEngine::new(&policy))
}

fn ensure_identity_encoding(headers: &[HttpHeader]) -> Result<()> {
    for header in headers {
        if !header.name.eq_ignore_ascii_case("content-encoding") {
            continue;
        }
        let value = header.value.trim();
        if !value.is_empty() && !value.eq_ignore_ascii_case("identity") {
            return Err(miette!(
                "{NAME} cannot inspect a request body with content-encoding '{value}'"
            ));
        }
    }
    Ok(())
}

fn ensure_within_limit(len: usize) -> Result<()> {
    let len = u64::try_from(len).map_err(|_| miette!("{NAME} body length is not representable"))?;
    if len > MAX_PAYLOAD_BYTES {
        return Err(miette!("{NAME} body exceeds {MAX_PAYLOAD_BYTES} bytes"));
    }
    Ok(())
}

fn inspect(config: &prost_types::Struct, body: &[u8]) -> Result<Outcome> {
    let engine = engine_for(config)?;
    ensure_within_limit(body.len())?;
    std::str::from_utf8(body).map_err(|_| miette!("{NAME} requires UTF-8 bodies"))?;

    let detections = engine.detect(body);
    let mut working = body.to_vec();
    let (decision, reason, reason_code, replacement, found) =
        match engine.apply(&mut working, &detections) {
            PiiApplyResult::Clean => (
                Decision::Allow,
                String::new(),
                String::new(),
                None,
                Vec::new(),
            ),
            PiiApplyResult::Audited(found) => {
                (Decision::Allow, String::new(), String::new(), None, found)
            }
            PiiApplyResult::Redacted { detections, .. } => (
                Decision::Allow,
                String::new(),
                String::new(),
                Some(working),
                detections,
            ),
            PiiApplyResult::Blocked { detections } => {
                let summary = summarize(&detections);
                let reason = format!(
                    "{NAME} blocked the message: detected {}",
                    entity_names(&summary)
                );
                (
                    Decision::Deny,
                    reason,
                    "pii_blocked".to_string(),
                    None,
                    detections,
                )
            }
        };

    let (findings, metadata) = findings_and_metadata(&engine, &found);
    Ok(Outcome {
        decision: decision as i32,
        reason,
        reason_code,
        body: replacement,
        findings,
        metadata,
    })
}

/// Count detections per entity type. A `BTreeMap` keeps the output order stable.
fn summarize(detections: &[openshell_pii::PiiDetection]) -> BTreeMap<String, (EntityType, u32)> {
    let mut summary: BTreeMap<String, (EntityType, u32)> = BTreeMap::new();
    for detection in detections {
        let entry = summary
            .entry(detection.entity_type.to_string())
            .or_insert((detection.entity_type, 0));
        entry.1 = entry.1.saturating_add(1);
    }
    summary
}

fn entity_names(summary: &BTreeMap<String, (EntityType, u32)>) -> String {
    summary.keys().cloned().collect::<Vec<_>>().join(", ")
}

fn findings_and_metadata(
    engine: &PiiEngine,
    detections: &[openshell_pii::PiiDetection],
) -> (Vec<Finding>, HashMap<String, String>) {
    let mut metadata = HashMap::new();
    if detections.is_empty() {
        return (Vec::new(), metadata);
    }
    let summary = summarize(detections);
    let total = u32::try_from(detections.len()).unwrap_or(u32::MAX);
    metadata.insert("pii_detections".into(), total.to_string());
    if summary.len() > MAX_FINDINGS {
        metadata.insert("pii_findings_truncated".into(), "true".into());
    }
    let findings = summary
        .iter()
        .take(MAX_FINDINGS)
        .map(|(name, (entity, count))| {
            let (confidence, severity) = match engine.policy().action_for(*entity) {
                PiiAction::Block => ("high", "high"),
                PiiAction::Redact => ("high", "medium"),
                PiiAction::Audit | PiiAction::Warn => ("medium", "low"),
            };
            Finding {
                r#type: format!("pii.{name}"),
                label: format!("{name} detected"),
                count: *count,
                confidence: confidence.into(),
                severity: severity.into(),
            }
        })
        .collect();
    (findings, metadata)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn config(value: serde_json::Value) -> prost_types::Struct {
        openshell_core::proto_struct::json_object_to_struct(
            value.as_object().expect("config object").clone(),
        )
        .expect("config converts to protobuf")
    }

    fn evaluate(config: &prost_types::Struct, body: &[u8]) -> Result<HttpRequestResult> {
        evaluate_http_request(config, &[], body)
    }

    fn header(name: &str, value: &str) -> HttpHeader {
        HttpHeader {
            name: name.into(),
            value: value.into(),
        }
    }

    fn email_body() -> &'static [u8] {
        b"contact alice@example.com today"
    }

    #[test]
    fn describes_http_and_websocket_bindings_with_size_limit() {
        let bindings = describe();
        assert_eq!(bindings.len(), 2);
        assert_eq!(
            bindings[0].operation,
            SupervisorMiddlewareOperation::HttpRequest as i32
        );
        assert_eq!(
            bindings[1].operation,
            SupervisorMiddlewareOperation::WebsocketMessage as i32
        );
        for binding in &bindings {
            assert_eq!(
                binding.phase,
                SupervisorMiddlewarePhase::PreCredentials as i32
            );
            assert_eq!(binding.max_payload_bytes, 256 * 1024);
        }
    }

    #[test]
    fn clean_body_is_allowed_without_replacement() {
        let result = evaluate(&config(json!({})), b"hello world").expect("evaluate");
        assert_eq!(result.decision, Decision::Allow as i32);
        assert!(!result.has_body);
        assert!(result.body.is_empty());
        assert!(result.findings.is_empty());
        assert!(result.metadata.is_empty());
    }

    #[test]
    fn audit_allows_and_reports_findings_without_replacement() {
        let result =
            evaluate(&config(json!({"enforcement": "audit"})), email_body()).expect("evaluate");
        assert_eq!(result.decision, Decision::Allow as i32);
        assert!(!result.has_body);
        assert_eq!(result.findings.len(), 1);
        assert_eq!(result.findings[0].r#type, "pii.email");
        assert_eq!(result.findings[0].count, 1);
        assert_eq!(
            result.metadata.get("pii_detections"),
            Some(&"1".to_string())
        );
    }

    #[test]
    fn default_enforcement_is_audit() {
        let result = evaluate(&config(json!({})), email_body()).expect("evaluate");
        assert_eq!(result.decision, Decision::Allow as i32);
        assert!(!result.has_body);
        assert_eq!(result.findings.len(), 1);
    }

    #[test]
    fn redact_replaces_matches_and_allows() {
        let result =
            evaluate(&config(json!({"enforcement": "redact"})), email_body()).expect("evaluate");
        assert_eq!(result.decision, Decision::Allow as i32);
        assert!(result.has_body);
        let body = String::from_utf8(result.body).expect("UTF-8 body");
        assert!(!body.contains("alice@example.com"));
        assert!(body.starts_with("contact "));
        assert!(body.ends_with(" today"));
        assert_eq!(result.findings.len(), 1);
        assert_eq!(result.findings[0].severity, "medium");
    }

    #[test]
    fn block_denies_with_reason_and_findings_without_matched_text() {
        let result =
            evaluate(&config(json!({"enforcement": "block"})), email_body()).expect("evaluate");
        assert_eq!(result.decision, Decision::Deny as i32);
        assert!(!result.reason.is_empty());
        assert!(result.reason.contains("email"));
        assert!(!result.reason.contains("alice@example.com"));
        assert_eq!(result.reason_code, "pii_blocked");
        assert!(!result.has_body);
        assert_eq!(result.findings.len(), 1);
        assert_eq!(result.findings[0].severity, "high");
    }

    #[test]
    fn entity_override_limits_detection_to_listed_types() {
        let block_ssn_only = config(json!({"enforcement": "block", "entities": {"ssn": "block"}}));
        let result = evaluate(&block_ssn_only, email_body()).expect("evaluate");
        assert_eq!(result.decision, Decision::Allow as i32);
        assert!(result.findings.is_empty());

        let ssn_body = b"ssn 123-45-6789 on file";
        let result = evaluate(&block_ssn_only, ssn_body).expect("evaluate");
        assert_eq!(result.decision, Decision::Deny as i32);
        assert_eq!(result.findings[0].r#type, "pii.ssn");
    }

    #[test]
    fn oversize_body_fails_closed() {
        let body = vec![b'a'; 256 * 1024 + 1];
        let error = evaluate(&config(json!({})), &body).expect_err("oversize body");
        assert!(error.to_string().contains("exceeds"));
    }

    #[test]
    fn body_at_limit_is_inspected() {
        let email = b" alice@example.com";
        let mut body = vec![b'a'; 256 * 1024 - email.len()];
        body.extend_from_slice(email);
        assert_eq!(body.len(), 256 * 1024);

        let redacted =
            evaluate(&config(json!({"enforcement": "redact"})), &body).expect("redact at limit");
        assert_eq!(redacted.decision, Decision::Allow as i32);
        assert!(redacted.has_body);
        let text = String::from_utf8(redacted.body).expect("UTF-8 body");
        assert!(!text.contains("alice@example.com"));
        assert_eq!(redacted.findings.len(), 1);
        assert_eq!(redacted.findings[0].r#type, "pii.email");

        let blocked =
            evaluate(&config(json!({"enforcement": "block"})), &body).expect("block at limit");
        assert_eq!(blocked.decision, Decision::Deny as i32);
        assert_eq!(blocked.reason_code, "pii_blocked");
    }

    #[test]
    fn encoded_body_fails_closed() {
        let block = config(json!({"enforcement": "block"}));
        for value in ["gzip", "GZIP", " br ", "identity, gzip", "deflate"] {
            for name in ["content-encoding", "Content-Encoding"] {
                let error = evaluate_http_request(&block, &[header(name, value)], b"H4sI")
                    .expect_err("encoded body must fail closed");
                assert!(error.to_string().contains("content-encoding"), "{error}");
            }
        }
        let error = evaluate_http_request(
            &block,
            &[
                header("content-encoding", "identity"),
                header("content-encoding", "gzip"),
            ],
            b"H4sI",
        )
        .expect_err("a later encoding header must fail closed");
        assert!(error.to_string().contains("gzip"));
    }

    #[test]
    fn identity_or_absent_encoding_is_inspected() {
        let block = config(json!({"enforcement": "block"}));
        for headers in [
            vec![header("Content-Encoding", "identity")],
            vec![header("content-encoding", " IDENTITY ")],
            vec![header("content-encoding", "")],
            vec![header("content-type", "application/json")],
            Vec::new(),
        ] {
            let result =
                evaluate_http_request(&block, &headers, email_body()).expect("identity body");
            assert_eq!(result.decision, Decision::Deny as i32);
            assert_eq!(result.reason_code, "pii_blocked");
        }
    }

    #[test]
    fn non_utf8_body_fails_closed() {
        let error = evaluate(&config(json!({})), &[0xff, 0xfe]).expect_err("non-UTF-8 body");
        assert!(error.to_string().contains("requires UTF-8"));
    }

    #[test]
    fn invalid_configs_are_rejected() {
        let invalid = [
            json!({"enforcement": "allow"}),
            json!({"enforcement": 42}),
            json!({"unknown_field": true}),
            json!({"max_body_bytes": 1024}),
            json!({"custom_patterns": []}),
            json!({"ner_endpoint": "http://ner.internal:8080"}),
            json!({"entities": {"ssn": "nope"}}),
            json!({"entities": {"not_an_entity": "block"}}),
            json!({"entities": {"person": "block"}}),
            json!({"entities": {"custom": "block"}}),
        ];
        for value in invalid {
            let error = validate_config(&config(value.clone()));
            assert!(error.is_err(), "config should be rejected: {value}");
            let message = error.expect_err("rejected").to_string();
            assert!(
                message.contains("invalid openshell/pii config"),
                "{message}"
            );
        }
    }

    #[test]
    fn valid_config_passes_validation() {
        validate_config(&config(json!({"enforcement": "redact"}))).expect("valid config");
        validate_config(&config(json!({
            "enforcement": "block",
            "entities": {"email": "redact", "ssn": "block", "credit_card": "audit"}
        })))
        .expect("valid entity config");
    }

    #[test]
    fn invalid_config_fails_evaluation_closed() {
        let error = evaluate(&config(json!({"enforcement": "bogus"})), email_body())
            .expect_err("invalid config");
        assert!(error.to_string().contains("invalid openshell/pii config"));
    }

    #[test]
    fn websocket_redacts_text_and_echoes_sequence() {
        let result = evaluate_websocket_text(
            7,
            "send alice@example.com now",
            &config(json!({"enforcement": "redact"})),
        )
        .expect("evaluate websocket text");
        assert_eq!(result.sequence, 7);
        assert_eq!(result.decision, Decision::Allow as i32);
        let Some(web_socket_message_result::Replacement::Text(text)) = result.replacement else {
            panic!("expected text replacement");
        };
        assert!(!text.contains("alice@example.com"));
        assert_eq!(result.findings.len(), 1);
    }

    #[test]
    fn websocket_clean_and_audit_have_no_replacement() {
        let clean =
            evaluate_websocket_text(1, "public text", &config(json!({"enforcement": "redact"})))
                .expect("clean");
        assert!(clean.replacement.is_none());
        assert!(clean.findings.is_empty());

        let audited = evaluate_websocket_text(2, "send alice@example.com", &config(json!({})))
            .expect("audit");
        assert_eq!(audited.decision, Decision::Allow as i32);
        assert!(audited.replacement.is_none());
        assert_eq!(audited.findings.len(), 1);
    }

    #[test]
    fn websocket_block_denies_with_reason() {
        let result = evaluate_websocket_text(
            3,
            "send alice@example.com",
            &config(json!({"enforcement": "block"})),
        )
        .expect("block");
        assert_eq!(result.decision, Decision::Deny as i32);
        assert!(!result.reason.is_empty());
        assert!(result.replacement.is_none());
    }

    #[test]
    fn websocket_rejects_oversize_message() {
        let payload = "a".repeat(256 * 1024 + 1);
        assert!(evaluate_websocket_text(1, &payload, &config(json!({}))).is_err());
    }
}
