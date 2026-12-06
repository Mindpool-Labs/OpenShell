// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! First-party in-process supervisor middleware implementations.

mod pii;
mod regex;
mod supply_chain;

use std::sync::Arc;

use miette::{Result, miette};
use openshell_core::middleware::{HttpRequestView, InProcessMiddleware, WebSocketResponseStream};
use openshell_core::proto::{
    HttpRequestResult, MiddlewareBinding, MiddlewareManifest, SupervisorMiddlewarePhase,
    WebSocketMessageResult, WebSocketPreflightAction, WebSocketPreflightDecision,
    WebSocketSessionEvent, WebSocketSessionEventResult, web_socket_message,
    web_socket_session_event, web_socket_session_event_result,
};
use tokio_stream::{Stream, StreamExt};
use tonic::Status;

pub use pii::NAME as BUILTIN_PII;
pub use regex::{NAME as BUILTIN_REGEX, RegexConfig, RegexMode};
pub use supply_chain::NAME as BUILTIN_SUPPLY_CHAIN;

/// Return the first-party services that the gateway and supervisor install.
///
/// Each service owns one manifest name, which the registry uses for routing.
pub fn services() -> Vec<Arc<dyn InProcessMiddleware>> {
    vec![
        Arc::new(BuiltinMiddlewareService),
        Arc::new(PiiMiddlewareService),
        Arc::new(SupplyChainMiddlewareService),
    ]
}

/// Resolve and validate a first-party config before the supervisor has selected
/// its service endpoint.
pub fn validate_config(implementation: &str, config: &prost_types::Struct) -> Result<()> {
    match implementation {
        BUILTIN_REGEX => regex::validate_config(config),
        BUILTIN_PII => pii::validate_config(config),
        BUILTIN_SUPPLY_CHAIN => supply_chain::validate_config(config),
        other => Err(miette!(
            "middleware implementation '{other}' is not a registered OpenShell built-in"
        )),
    }
}

const BUILTIN_NAMES: [&str; 3] = [BUILTIN_REGEX, BUILTIN_PII, BUILTIN_SUPPLY_CHAIN];

/// Reject a request that names a different built-in than the serving service.
///
/// An empty or operator-assigned name is accepted; the service still runs only
/// its own engine.
fn ensure_own_builtin(own: &str, requested: &str) -> Result<()> {
    if !requested.is_empty() && requested != own && BUILTIN_NAMES.contains(&requested) {
        return Err(miette!(
            "middleware implementation '{requested}' cannot be served by the '{own}' service"
        ));
    }
    Ok(())
}

/// Selects the implementation that evaluates one WebSocket session.
///
/// The owning service picks this kind, so the registration name on the
/// preflight never changes which engine runs.
#[derive(Clone, Copy, Debug)]
enum WebSocketKind {
    Regex,
    Pii,
}

impl WebSocketKind {
    fn name(self) -> &'static str {
        match self {
            Self::Regex => BUILTIN_REGEX,
            Self::Pii => BUILTIN_PII,
        }
    }

    fn validate(self, config: &prost_types::Struct) -> Result<()> {
        match self {
            Self::Regex => regex::validate_config(config),
            Self::Pii => pii::validate_config(config),
        }
    }

    fn evaluate_text(
        self,
        sequence: u64,
        payload: &str,
        config: &prost_types::Struct,
    ) -> Result<WebSocketMessageResult> {
        match self {
            Self::Regex => regex::evaluate_websocket_text(sequence, payload, config),
            Self::Pii => pii::evaluate_websocket_text(sequence, payload, config),
        }
    }
}

fn manifest(name: &str, bindings: Vec<MiddlewareBinding>) -> MiddlewareManifest {
    MiddlewareManifest {
        name: name.into(),
        service_version: env!("CARGO_PKG_VERSION").into(),
        bindings,
        expected_audience: String::new(),
        extension: Some(openshell_core::extension_protocol::extension_metadata(
            openshell_core::extension_protocol::ExtensionFamily::SupervisorMiddleware,
            name,
            openshell_core::VERSION,
            [],
        )),
    }
}

/// Aggregate service exposing first-party middleware through the borrowed in-process contract.
#[derive(Debug, Default)]
pub struct BuiltinMiddlewareService;

/// First-party PII inspection service, registered under [`BUILTIN_PII`].
#[derive(Debug, Default)]
struct PiiMiddlewareService;

/// First-party package supply-chain service, registered under [`BUILTIN_SUPPLY_CHAIN`].
#[derive(Debug, Default)]
struct SupplyChainMiddlewareService;

impl BuiltinMiddlewareService {
    fn websocket_stream<S>(kind: WebSocketKind, mut requests: S) -> WebSocketResponseStream
    where
        S: Stream<Item = std::result::Result<WebSocketSessionEvent, Status>>
            + Send
            + Unpin
            + 'static,
    {
        let (responses_tx, responses_rx) = tokio::sync::mpsc::channel(4);
        tokio::spawn(async move {
            let mut config = None;
            let mut started = false;
            let mut sequence_lower_bound = Some(1u64);

            while let Some(request) = requests.next().await {
                let request = match request {
                    Ok(request) => request,
                    Err(error) => {
                        let _ = responses_tx.send(Err(error)).await;
                        break;
                    }
                };
                let response = match request.event {
                    Some(web_socket_session_event::Event::Preflight(preflight))
                        if config.is_none() && !started =>
                    {
                        if preflight.phase == SupervisorMiddlewarePhase::PreCredentials as i32 {
                            let selected_config = preflight.config.unwrap_or_default();
                            match kind.validate(&selected_config) {
                                Ok(()) => {
                                    config = Some(selected_config);
                                    Ok(Some(WebSocketSessionEventResult {
                                        result: Some(
                                            web_socket_session_event_result::Result::PreflightDecision(
                                                WebSocketPreflightDecision {
                                                    action: WebSocketPreflightAction::Inspect
                                                        as i32,
                                                    ..Default::default()
                                                },
                                            ),
                                        ),
                                    }))
                                }
                                Err(error) => Err(Status::invalid_argument(error.to_string())),
                            }
                        } else {
                            Err(Status::invalid_argument(
                                "unsupported built-in WebSocket binding",
                            ))
                        }
                    }
                    Some(web_socket_session_event::Event::SessionStart(_))
                        if config.is_some() && !started =>
                    {
                        started = true;
                        Ok(None)
                    }
                    Some(web_socket_session_event::Event::Message(message)) if started => {
                        if let Err(error) = advance_sequence_lower_bound(
                            &mut sequence_lower_bound,
                            message.sequence,
                        ) {
                            Err(error)
                        } else {
                            match message.payload {
                                Some(web_socket_message::Payload::Text(payload)) => {
                                    let selected_config =
                                        config.as_ref().expect("started stream has config");
                                    match kind.evaluate_text(
                                        message.sequence,
                                        &payload,
                                        selected_config,
                                    ) {
                                        Ok(result) => Ok(Some(WebSocketSessionEventResult {
                                            result: Some(
                                                web_socket_session_event_result::Result::MessageResult(
                                                    result,
                                                ),
                                            ),
                                        })),
                                        Err(error) => {
                                            Err(Status::invalid_argument(error.to_string()))
                                        }
                                    }
                                }
                                Some(web_socket_message::Payload::Binary(_)) | None => {
                                    Err(Status::invalid_argument(format!(
                                        "{} supports only client-to-upstream WebSocket text messages",
                                        kind.name()
                                    )))
                                }
                            }
                        }
                    }
                    Some(web_socket_session_event::Event::SessionEnd(_)) if config.is_some() => {
                        break;
                    }
                    _ => Err(Status::failed_precondition(
                        "invalid built-in WebSocket session lifecycle",
                    )),
                };

                match response {
                    Ok(Some(response)) => {
                        if responses_tx.send(Ok(response)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => {}
                    Err(error) => {
                        let _ = responses_tx.send(Err(error)).await;
                        break;
                    }
                }
            }
        });
        Box::pin(tokio_stream::wrappers::ReceiverStream::new(responses_rx))
    }
}

fn advance_sequence_lower_bound(
    lower_bound: &mut Option<u64>,
    sequence: u64,
) -> std::result::Result<(), Status> {
    let Some(current_lower_bound) = *lower_bound else {
        return Err(Status::invalid_argument(
            "WebSocket message sequence must be strictly increasing",
        ));
    };
    if sequence < current_lower_bound {
        return Err(Status::invalid_argument(
            "WebSocket message sequence must be strictly increasing",
        ));
    }
    *lower_bound = sequence.checked_add(1);
    Ok(())
}

#[tonic::async_trait]
impl InProcessMiddleware for BuiltinMiddlewareService {
    async fn describe(&self) -> MiddlewareManifest {
        manifest(BUILTIN_REGEX, regex::describe())
    }

    async fn validate_config(
        &self,
        middleware_name: &str,
        config: &prost_types::Struct,
    ) -> Result<()> {
        ensure_own_builtin(BUILTIN_REGEX, middleware_name)?;
        regex::validate_config(config)
    }

    async fn evaluate_http_request(
        &self,
        request: HttpRequestView<'_>,
    ) -> Result<HttpRequestResult> {
        ensure_own_builtin(BUILTIN_REGEX, request.middleware_name())?;
        regex::evaluate_http_request(request.config(), request.body())
    }

    async fn open_websocket_session(
        &self,
        receiver: tokio::sync::mpsc::Receiver<WebSocketSessionEvent>,
    ) -> std::result::Result<WebSocketResponseStream, Status> {
        Ok(Self::websocket_stream(
            WebSocketKind::Regex,
            tokio_stream::wrappers::ReceiverStream::new(receiver).map(Ok),
        ))
    }
}

#[tonic::async_trait]
impl InProcessMiddleware for PiiMiddlewareService {
    async fn describe(&self) -> MiddlewareManifest {
        manifest(BUILTIN_PII, pii::describe())
    }

    async fn validate_config(
        &self,
        middleware_name: &str,
        config: &prost_types::Struct,
    ) -> Result<()> {
        ensure_own_builtin(BUILTIN_PII, middleware_name)?;
        pii::validate_config(config)
    }

    async fn evaluate_http_request(
        &self,
        request: HttpRequestView<'_>,
    ) -> Result<HttpRequestResult> {
        ensure_own_builtin(BUILTIN_PII, request.middleware_name())?;
        pii::evaluate_http_request(request.config(), request.headers(), request.body())
    }

    async fn open_websocket_session(
        &self,
        receiver: tokio::sync::mpsc::Receiver<WebSocketSessionEvent>,
    ) -> std::result::Result<WebSocketResponseStream, Status> {
        Ok(BuiltinMiddlewareService::websocket_stream(
            WebSocketKind::Pii,
            tokio_stream::wrappers::ReceiverStream::new(receiver).map(Ok),
        ))
    }
}

#[tonic::async_trait]
impl InProcessMiddleware for SupplyChainMiddlewareService {
    async fn describe(&self) -> MiddlewareManifest {
        manifest(BUILTIN_SUPPLY_CHAIN, supply_chain::describe())
    }

    async fn validate_config(
        &self,
        middleware_name: &str,
        config: &prost_types::Struct,
    ) -> Result<()> {
        ensure_own_builtin(BUILTIN_SUPPLY_CHAIN, middleware_name)?;
        supply_chain::validate_config(config)
    }

    async fn evaluate_http_request(
        &self,
        request: HttpRequestView<'_>,
    ) -> Result<HttpRequestResult> {
        ensure_own_builtin(BUILTIN_SUPPLY_CHAIN, request.middleware_name())?;
        supply_chain::evaluate_http_request(request.config(), request.target())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openshell_core::proto::{
        Decision, HttpRequestTarget, RequestContext, SupervisorMiddlewareOperation,
        SupervisorMiddlewarePhase, WebSocketPreflight,
    };

    fn string_config(key: &str, value: &str) -> prost_types::Struct {
        prost_types::Struct {
            fields: std::iter::once((
                key.to_string(),
                prost_types::Value {
                    kind: Some(prost_types::value::Kind::StringValue(value.into())),
                },
            ))
            .collect(),
        }
    }

    fn evaluate_body(body: &[u8], config: &prost_types::Struct) -> Result<HttpRequestResult> {
        regex::evaluate_http_request(config, body)
    }

    #[tokio::test]
    async fn service_describes_regex_binding() {
        let manifest = InProcessMiddleware::describe(&BuiltinMiddlewareService).await;
        assert_eq!(manifest.bindings.len(), 2);
        assert_eq!(
            manifest.bindings[0].operation,
            SupervisorMiddlewareOperation::HttpRequest as i32
        );
        assert_eq!(
            manifest.bindings[0].phase,
            SupervisorMiddlewarePhase::PreCredentials as i32
        );
        assert_eq!(manifest.bindings[0].max_payload_bytes, 256 * 1024);
        assert_eq!(
            manifest.bindings[1].operation,
            SupervisorMiddlewareOperation::WebsocketMessage as i32
        );
        assert_eq!(
            manifest.bindings[1].phase,
            SupervisorMiddlewarePhase::PreCredentials as i32
        );
        assert_eq!(manifest.bindings[1].max_payload_bytes, 256 * 1024);
    }

    #[test]
    fn regex_config_defaults_to_redact() {
        let config = RegexConfig::from_struct(&prost_types::Struct::default()).unwrap();
        assert_eq!(config.mode, RegexMode::Redact);
    }

    #[test]
    fn regex_config_accepts_explicit_redact() {
        let config = RegexConfig::from_struct(&string_config("mode", "redact")).unwrap();
        assert_eq!(config.mode, RegexMode::Redact);
    }

    #[test]
    fn regex_config_rejects_unsupported_or_malformed_values() {
        for config in [
            string_config("mode", "allow"),
            string_config("patterns", "password"),
            prost_types::Struct {
                fields: std::iter::once((
                    "mode".into(),
                    prost_types::Value {
                        kind: Some(prost_types::value::Kind::NumberValue(42.0)),
                    },
                ))
                .collect(),
            },
        ] {
            assert!(validate_config(BUILTIN_REGEX, &config).is_err());
        }
    }

    #[test]
    fn registry_rejects_unknown_builtin_name() {
        let error = validate_config("openshell/unknown", &prost_types::Struct::default())
            .expect_err("unknown built-in");
        assert!(
            error
                .to_string()
                .contains("is not a registered OpenShell built-in")
        );
    }

    #[test]
    fn regex_replacement_evaluates_through_binding() {
        let result = evaluate_body(
            br#"{"password":"top-secret","token":"sk-ABCDEFGHIJKLMNOP"}"#,
            &prost_types::Struct::default(),
        )
        .expect("evaluate regex binding");

        assert_eq!(result.decision, Decision::Allow as i32);
        assert!(result.has_body);
        let body = String::from_utf8(result.body).unwrap();
        assert!(body.contains("top-secret"));
        assert!(!body.contains("sk-ABCDEFGHIJKLMNOP"));
        assert!(
            result
                .findings
                .iter()
                .all(|finding| finding.r#type != "regex.keyword")
        );
    }

    #[tokio::test]
    async fn service_validates_builtin_config() {
        InProcessMiddleware::validate_config(
            &BuiltinMiddlewareService,
            BUILTIN_REGEX,
            &prost_types::Struct::default(),
        )
        .await
        .expect("validate config");
    }

    #[tokio::test]
    async fn websocket_preflight_does_not_dispatch_on_registration_name() {
        let requests = tokio_stream::iter([Ok::<_, Status>(WebSocketSessionEvent {
            event: Some(web_socket_session_event::Event::Preflight(
                WebSocketPreflight {
                    phase: SupervisorMiddlewarePhase::PreCredentials as i32,
                    middleware_name: "operator-assigned-name".into(),
                    config: Some(prost_types::Struct::default()),
                    ..Default::default()
                },
            )),
        })]);
        let mut responses =
            BuiltinMiddlewareService::websocket_stream(WebSocketKind::Regex, requests);
        let response = responses
            .next()
            .await
            .expect("preflight response")
            .expect("valid preflight");

        assert!(matches!(
            response.result,
            Some(web_socket_session_event_result::Result::PreflightDecision(
                WebSocketPreflightDecision { action, .. }
            )) if action == WebSocketPreflightAction::Inspect as i32
        ));
    }

    #[test]
    fn regex_replacement_does_not_parse_keyword_assignments() {
        let body = concat!(
            r#"{"password":"alpha beta","secret":"alpha,beta","api_key":"alpha\"beta"}"#,
            "\npassword=alpha\nnotpassword=omega"
        );
        let result = evaluate_body(body.as_bytes(), &prost_types::Struct::default())
            .expect("evaluate regex binding");

        assert_eq!(result.decision, Decision::Allow as i32);
        assert!(!result.has_body);
        assert!(result.body.is_empty());
        assert!(result.findings.is_empty());
    }

    #[test]
    fn regex_websocket_text_reuses_findings_and_metadata_semantics() {
        let payload =
            r#"{"type":"response.create","input":"sk-ABCDEFGHIJKLMNOP sk-QRSTUVWXYZabcdef"}"#;
        let result = regex::evaluate_websocket_text(7, payload, &prost_types::Struct::default())
            .expect("evaluate WebSocket text");

        assert_eq!(result.sequence, 7);
        assert_eq!(result.decision, Decision::Allow as i32);
        assert_eq!(
            result.replacement,
            Some(
                openshell_core::proto::web_socket_message_result::Replacement::Text(
                    r#"{"type":"response.create","input":"[REDACTED] [REDACTED]"}"#.into()
                )
            )
        );
        assert_eq!(result.findings.len(), 1);
        assert_eq!(result.findings[0].r#type, "regex.openai");
        assert_eq!(result.findings[0].count, 2);
        assert_eq!(
            result.metadata.get("regex_matches_replaced"),
            Some(&"2".to_string())
        );
    }

    #[test]
    fn regex_websocket_no_match_returns_no_replacement_or_findings() {
        let result = regex::evaluate_websocket_text(
            1,
            r#"{"type":"response.create","input":"public"}"#,
            &prost_types::Struct::default(),
        )
        .expect("evaluate WebSocket text");

        assert!(result.replacement.is_none());
        assert!(result.findings.is_empty());
        assert!(result.metadata.is_empty());
    }

    #[test]
    fn regex_websocket_rejects_oversize_messages() {
        assert!(
            regex::evaluate_websocket_text(
                1,
                &"a".repeat(256 * 1024 + 1),
                &prost_types::Struct::default(),
            )
            .is_err()
        );
    }

    #[test]
    fn websocket_sequence_lower_bound_accepts_gaps_and_rejects_reuse() {
        let mut lower_bound = Some(1);
        advance_sequence_lower_bound(&mut lower_bound, 2).expect("first delivered sequence");
        assert_eq!(lower_bound, Some(3));
        assert!(advance_sequence_lower_bound(&mut lower_bound, 2).is_err());
        assert!(advance_sequence_lower_bound(&mut lower_bound, 1).is_err());

        advance_sequence_lower_bound(&mut lower_bound, 7).expect("forward gap");
        assert_eq!(lower_bound, Some(8));

        advance_sequence_lower_bound(&mut lower_bound, u64::MAX).expect("last sequence");
        assert_eq!(lower_bound, None);
        assert!(advance_sequence_lower_bound(&mut lower_bound, u64::MAX).is_err());
    }

    #[test]
    fn regex_rejects_non_utf8_borrowed_body() {
        let error =
            evaluate_body(&[0xff], &prost_types::Struct::default()).expect_err("non-UTF-8 body");
        assert!(error.to_string().contains("requires UTF-8 request bodies"));
    }

    fn json_struct(value: serde_json::Value) -> prost_types::Struct {
        openshell_core::proto_struct::json_object_to_struct(
            value.as_object().expect("config object").clone(),
        )
        .expect("config converts to protobuf")
    }

    fn view_for<'a>(
        name: &'a str,
        context: &'a RequestContext,
        config: &'a prost_types::Struct,
        target: &'a HttpRequestTarget,
        body: &'a [u8],
    ) -> HttpRequestView<'a> {
        HttpRequestView::new(
            SupervisorMiddlewarePhase::PreCredentials,
            context,
            config,
            target,
            &[],
            body,
            name,
        )
    }

    #[tokio::test]
    async fn services_register_one_manifest_per_builtin() {
        let mut names = Vec::new();
        for service in services() {
            names.push(service.describe().await.name);
        }
        assert_eq!(names, [BUILTIN_REGEX, BUILTIN_PII, BUILTIN_SUPPLY_CHAIN]);
    }

    #[test]
    fn validate_config_dispatches_pii_and_supply_chain_names() {
        validate_config(
            BUILTIN_PII,
            &json_struct(serde_json::json!({"enforcement": "block"})),
        )
        .expect("valid PII config");
        validate_config(
            BUILTIN_SUPPLY_CHAIN,
            &json_struct(serde_json::json!({"enforcement": "enforce"})),
        )
        .expect("valid supply-chain config");
        assert!(
            validate_config(
                BUILTIN_PII,
                &json_struct(serde_json::json!({"enforcement": "x"}))
            )
            .is_err()
        );
        assert!(
            validate_config(
                BUILTIN_SUPPLY_CHAIN,
                &json_struct(serde_json::json!({"enforcement": "enforce", "license_policy": {}})),
            )
            .is_err()
        );
    }

    fn npm_lodash_target() -> HttpRequestTarget {
        HttpRequestTarget {
            host: "registry.npmjs.org".into(),
            method: "GET".into(),
            path: "/lodash/-/lodash-4.17.21.tgz".into(),
            ..Default::default()
        }
    }

    fn lodash_denylist() -> prost_types::Struct {
        json_struct(serde_json::json!({
            "enforcement": "enforce",
            "denylist": [{"package": "lodash", "ecosystem": "npm"}]
        }))
    }

    #[tokio::test]
    async fn each_service_evaluates_its_own_engine() {
        let context = RequestContext::default();
        let target = npm_lodash_target();

        let denylist = lodash_denylist();
        let denied = InProcessMiddleware::evaluate_http_request(
            &SupplyChainMiddlewareService,
            view_for(BUILTIN_SUPPLY_CHAIN, &context, &denylist, &target, &[]),
        )
        .await
        .expect("supply-chain evaluation");
        assert_eq!(denied.decision, Decision::Deny as i32);
        assert_eq!(denied.reason_code, "supply_chain_denied");

        let block = json_struct(serde_json::json!({"enforcement": "block"}));
        let pii = InProcessMiddleware::evaluate_http_request(
            &PiiMiddlewareService,
            view_for(BUILTIN_PII, &context, &block, &target, b"alice@example.com"),
        )
        .await
        .expect("PII evaluation");
        assert_eq!(pii.decision, Decision::Deny as i32);
        assert_eq!(pii.reason_code, "pii_blocked");
    }

    #[tokio::test]
    async fn services_reject_other_builtin_names() {
        let context = RequestContext::default();
        let target = npm_lodash_target();
        let block = json_struct(serde_json::json!({"enforcement": "block"}));
        let denylist = lodash_denylist();

        let services: [(&dyn InProcessMiddleware, &str); 3] = [
            (&BuiltinMiddlewareService, BUILTIN_REGEX),
            (&PiiMiddlewareService, BUILTIN_PII),
            (&SupplyChainMiddlewareService, BUILTIN_SUPPLY_CHAIN),
        ];
        for (service, own) in services {
            for other in BUILTIN_NAMES.into_iter().filter(|name| *name != own) {
                for config in [&block, &denylist] {
                    let error = service
                        .evaluate_http_request(view_for(
                            other,
                            &context,
                            config,
                            &target,
                            b"alice@example.com",
                        ))
                        .await
                        .expect_err("cross-service evaluation must fail");
                    assert!(
                        error.to_string().contains("cannot be served by"),
                        "{own} served {other}: {error}"
                    );
                    let error = service
                        .validate_config(other, config)
                        .await
                        .expect_err("cross-service validation must fail");
                    assert!(error.to_string().contains("cannot be served by"));
                }
            }
        }
    }

    #[tokio::test]
    async fn custom_name_never_selects_another_engine() {
        let context = RequestContext::default();
        let target = npm_lodash_target();
        let block = json_struct(serde_json::json!({"enforcement": "block"}));
        let denylist = lodash_denylist();

        // The PII service runs PII under a custom name and never the supply-chain
        // denylist, even when the target is a denylisted package.
        let pii = InProcessMiddleware::evaluate_http_request(
            &PiiMiddlewareService,
            view_for(
                "operator-assigned-name",
                &context,
                &block,
                &target,
                b"public",
            ),
        )
        .await
        .expect("PII evaluation");
        assert_eq!(pii.decision, Decision::Allow as i32);
        assert!(pii.findings.is_empty());
        assert!(
            InProcessMiddleware::evaluate_http_request(
                &PiiMiddlewareService,
                view_for("", &context, &denylist, &target, b"public"),
            )
            .await
            .is_err(),
            "a supply-chain config is not a valid PII config"
        );

        // The supply-chain service ignores the body, so PII in it never decides.
        let supply = InProcessMiddleware::evaluate_http_request(
            &SupplyChainMiddlewareService,
            view_for(
                "operator-assigned-name",
                &context,
                &json_struct(serde_json::json!({"enforcement": "enforce"})),
                &target,
                b"alice@example.com",
            ),
        )
        .await
        .expect("supply-chain evaluation");
        assert_eq!(supply.decision, Decision::Allow as i32);
        assert!(supply.findings.is_empty());
        assert!(
            InProcessMiddleware::evaluate_http_request(
                &SupplyChainMiddlewareService,
                view_for("", &context, &block, &target, b"alice@example.com"),
            )
            .await
            .is_err(),
            "a PII config is not a valid supply-chain config"
        );
    }

    #[tokio::test]
    async fn pii_service_rejects_encoded_body_headers() {
        let context = RequestContext::default();
        let target = npm_lodash_target();
        let block = json_struct(serde_json::json!({"enforcement": "block"}));
        let headers = [openshell_core::proto::HttpHeader {
            name: "content-encoding".into(),
            value: "gzip".into(),
        }];
        let request = HttpRequestView::new(
            SupervisorMiddlewarePhase::PreCredentials,
            &context,
            &block,
            &target,
            &headers,
            b"alice@example.com",
            BUILTIN_PII,
        );
        let error = InProcessMiddleware::evaluate_http_request(&PiiMiddlewareService, request)
            .await
            .expect_err("encoded body must fail closed");
        assert!(error.to_string().contains("content-encoding"));
    }

    #[tokio::test]
    async fn websocket_binary_error_names_the_owning_builtin() {
        for (kind, name) in [
            (WebSocketKind::Regex, BUILTIN_REGEX),
            (WebSocketKind::Pii, BUILTIN_PII),
        ] {
            let config = if matches!(kind, WebSocketKind::Pii) {
                json_struct(serde_json::json!({"enforcement": "redact"}))
            } else {
                prost_types::Struct::default()
            };
            let requests = tokio_stream::iter([
                Ok::<_, Status>(WebSocketSessionEvent {
                    event: Some(web_socket_session_event::Event::Preflight(
                        WebSocketPreflight {
                            phase: SupervisorMiddlewarePhase::PreCredentials as i32,
                            config: Some(config),
                            ..Default::default()
                        },
                    )),
                }),
                Ok(WebSocketSessionEvent {
                    event: Some(web_socket_session_event::Event::SessionStart(
                        openshell_core::proto::WebSocketSessionStart::default(),
                    )),
                }),
                Ok(WebSocketSessionEvent {
                    event: Some(web_socket_session_event::Event::Message(
                        openshell_core::proto::WebSocketMessage {
                            sequence: 1,
                            payload: Some(web_socket_message::Payload::Binary(vec![0, 1])),
                        },
                    )),
                }),
            ]);
            let mut responses = BuiltinMiddlewareService::websocket_stream(kind, requests);
            responses
                .next()
                .await
                .expect("preflight")
                .expect("valid preflight");
            let error = responses
                .next()
                .await
                .expect("binary response")
                .expect_err("binary payload must be rejected");
            assert_eq!(error.code(), tonic::Code::InvalidArgument);
            assert!(error.message().starts_with(name), "{}", error.message());
        }
    }

    #[tokio::test]
    async fn pii_websocket_session_redacts_message_text() {
        let config = json_struct(serde_json::json!({"enforcement": "redact"}));
        let requests = tokio_stream::iter([
            Ok::<_, Status>(WebSocketSessionEvent {
                event: Some(web_socket_session_event::Event::Preflight(
                    WebSocketPreflight {
                        phase: SupervisorMiddlewarePhase::PreCredentials as i32,
                        middleware_name: "operator-assigned-name".into(),
                        config: Some(config),
                        ..Default::default()
                    },
                )),
            }),
            Ok(WebSocketSessionEvent {
                event: Some(web_socket_session_event::Event::SessionStart(
                    openshell_core::proto::WebSocketSessionStart::default(),
                )),
            }),
            Ok(WebSocketSessionEvent {
                event: Some(web_socket_session_event::Event::Message(
                    openshell_core::proto::WebSocketMessage {
                        sequence: 1,
                        payload: Some(web_socket_message::Payload::Text(
                            "send alice@example.com".into(),
                        )),
                    },
                )),
            }),
        ]);
        let mut responses =
            BuiltinMiddlewareService::websocket_stream(WebSocketKind::Pii, requests);
        let preflight = responses
            .next()
            .await
            .expect("preflight")
            .expect("valid preflight");
        assert!(matches!(
            preflight.result,
            Some(web_socket_session_event_result::Result::PreflightDecision(
                WebSocketPreflightDecision { action, .. }
            )) if action == WebSocketPreflightAction::Inspect as i32
        ));
        let message = responses
            .next()
            .await
            .expect("message")
            .expect("valid message");
        let Some(web_socket_session_event_result::Result::MessageResult(result)) = message.result
        else {
            panic!("expected message result");
        };
        assert_eq!(result.sequence, 1);
        assert_eq!(result.decision, Decision::Allow as i32);
        assert!(matches!(
            result.replacement,
            Some(openshell_core::proto::web_socket_message_result::Replacement::Text(ref text))
                if !text.contains("alice@example.com")
        ));
    }

    #[tokio::test]
    async fn pii_websocket_rejects_invalid_config_at_preflight() {
        let requests = tokio_stream::iter([Ok::<_, Status>(WebSocketSessionEvent {
            event: Some(web_socket_session_event::Event::Preflight(
                WebSocketPreflight {
                    phase: SupervisorMiddlewarePhase::PreCredentials as i32,
                    config: Some(json_struct(serde_json::json!({"enforcement": "maybe"}))),
                    ..Default::default()
                },
            )),
        })]);
        let mut responses =
            BuiltinMiddlewareService::websocket_stream(WebSocketKind::Pii, requests);
        let error = responses
            .next()
            .await
            .expect("preflight response")
            .expect_err("invalid PII config");
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn pii_and_supply_chain_describe_their_own_names() {
        let pii = InProcessMiddleware::describe(&PiiMiddlewareService).await;
        assert_eq!(pii.name, BUILTIN_PII);
        assert_eq!(pii.bindings.len(), 2);
        let supply = InProcessMiddleware::describe(&SupplyChainMiddlewareService).await;
        assert_eq!(supply.name, BUILTIN_SUPPLY_CHAIN);
        assert_eq!(supply.bindings.len(), 1);
        assert_eq!(supply.bindings[0].max_payload_bytes, 0);
    }
}
