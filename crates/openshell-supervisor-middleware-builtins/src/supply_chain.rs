// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! First-party package supply-chain inspection backed by `openshell-supply-chain`.
//!
//! The middleware evaluates the denylist and version pins in-process, with no
//! network lookup, so a decision never depends on a remote service. OSV
//! vulnerability thresholds and license policy need data this middleware does
//! not fetch, so configuration that sets them is rejected.

use std::collections::HashMap;

use miette::{Result, miette};
use openshell_core::proto::{
    Decision, Finding, HttpRequestResult, HttpRequestTarget, MiddlewareBinding,
    SupervisorMiddlewareOperation, SupervisorMiddlewarePhase,
};
use openshell_supply_chain::{
    Decision as ChainDecision, DenylistEntry, Ecosystem, LicensePolicy, SupplyChainPolicy,
    VersionPin, VulnThresholds, detect_registry_pattern,
};
use semver::VersionReq;
use serde::Deserialize;

pub const NAME: &str = "openshell/supply_chain";

const SUPPORTED_ECOSYSTEMS: [Ecosystem; 6] = [
    Ecosystem::Npm,
    Ecosystem::PyPI,
    Ecosystem::Cargo,
    Ecosystem::Go,
    Ecosystem::Maven,
    Ecosystem::NuGet,
];

/// Package registry hosts where an unparsed request target fails closed.
const KNOWN_REGISTRY_HOSTS: [&str; 10] = [
    "pypi.org",
    "files.pythonhosted.org",
    "registry.npmjs.org",
    "crates.io",
    "static.crates.io",
    "index.crates.io",
    "proxy.golang.org",
    "repo1.maven.org",
    "repo.maven.apache.org",
    "api.nuget.org",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Enforcement {
    Audit,
    Enforce,
}

/// Strict wire form of the supply-chain configuration. Unknown fields are rejected.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SupplyChainConfig {
    enforcement: Enforcement,
    #[serde(default)]
    denylist: Vec<DenylistWire>,
    #[serde(default)]
    version_pinning: Vec<VersionPinWire>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DenylistWire {
    package: String,
    #[serde(default)]
    ecosystem: String,
    #[serde(default)]
    reason: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct VersionPinWire {
    package: String,
    ecosystem: String,
    range: String,
}

/// Describe the HTTP request binding for supply-chain inspection.
///
/// The binding carries no body, so the supervisor buffers nothing for this middleware.
pub fn describe() -> Vec<MiddlewareBinding> {
    vec![MiddlewareBinding {
        operation: SupervisorMiddlewareOperation::HttpRequest as i32,
        phase: SupervisorMiddlewarePhase::PreCredentials as i32,
        max_payload_bytes: 0,
        request_timeout: None,
    }]
}

/// Validate one supply-chain middleware configuration.
pub fn validate_config(config: &prost_types::Struct) -> Result<()> {
    policy_from_struct(config).map(|_| ())
}

/// Evaluate the HTTP request target against the configured package policy.
pub fn evaluate_http_request(
    config: &prost_types::Struct,
    target: &HttpRequestTarget,
) -> Result<HttpRequestResult> {
    let (enforcement, policy) = policy_from_struct(config)?;
    if !is_read_method(&target.method) {
        return Ok(allow_result(Vec::new(), HashMap::new()));
    }
    let host = canonical_host(&target.host);
    let known_registry = KNOWN_REGISTRY_HOSTS.contains(&host.as_str());
    if known_registry && has_ambiguous_path(&target.path) {
        return Ok(unresolved_result(enforcement, &host));
    }
    let Some(registry_match) = detect_registry_pattern(&host, &target.path) else {
        if known_registry && !is_root_path(&target.path) {
            return Ok(unresolved_result(enforcement, &host));
        }
        return Ok(allow_result(Vec::new(), HashMap::new()));
    };
    let metadata = HashMap::from([(
        "supply_chain_ecosystem".to_string(),
        registry_match.ecosystem.to_string(),
    )]);
    let Some(result) = policy.evaluate_local(&registry_match) else {
        return Ok(allow_result(Vec::new(), metadata));
    };
    Ok(match result.decision {
        ChainDecision::Deny => HttpRequestResult {
            decision: Decision::Deny as i32,
            reason: result
                .denial_reason
                .unwrap_or_else(|| format!("{NAME} denied the package request")),
            body: Vec::new(),
            has_body: false,
            header_mutations: Vec::new(),
            findings: vec![violation_finding("high")],
            metadata,
            reason_code: "supply_chain_denied".into(),
        },
        ChainDecision::Audit => allow_result(vec![violation_finding("medium")], metadata),
        ChainDecision::Allow => allow_result(Vec::new(), metadata),
    })
}

/// Parse the supply-chain configuration into the engine policy.
fn policy_from_struct(config: &prost_types::Struct) -> Result<(Enforcement, SupplyChainPolicy)> {
    let parsed: SupplyChainConfig =
        serde_json::from_value(openshell_core::proto_struct::struct_to_json_value(config))
            .map_err(|error| miette!("invalid {NAME} config: {error}"))?;

    let denylist = parsed
        .denylist
        .into_iter()
        .map(|entry| {
            if entry.package.trim().is_empty() {
                return Err(miette!("invalid {NAME} config: denylist package is empty"));
            }
            ensure_trimmed("denylist package", &entry.package)?;
            ensure_trimmed("denylist ecosystem", &entry.ecosystem)?;
            if !entry.ecosystem.is_empty() {
                ensure_supported_ecosystem(&entry.ecosystem)?;
            }
            Ok(DenylistEntry {
                package: entry.package,
                ecosystem: entry.ecosystem,
                reason: entry.reason,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    let version_pinning = parsed
        .version_pinning
        .into_iter()
        .map(|pin| {
            if pin.package.trim().is_empty() {
                return Err(miette!(
                    "invalid {NAME} config: version pin package is empty"
                ));
            }
            ensure_trimmed("version pin package", &pin.package)?;
            ensure_trimmed("version pin ecosystem", &pin.ecosystem)?;
            ensure_trimmed("version pin range", &pin.range)?;
            ensure_supported_ecosystem(&pin.ecosystem)?;
            VersionReq::parse(&pin.range).map_err(|error| {
                miette!("invalid {NAME} config: version pin range is not valid semver: {error}")
            })?;
            Ok(VersionPin {
                package: pin.package,
                ecosystem: pin.ecosystem,
                range: pin.range,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    let policy = SupplyChainPolicy {
        enforcement: match parsed.enforcement {
            Enforcement::Audit => "audit",
            Enforcement::Enforce => "enforce",
        }
        .into(),
        vulnerability_thresholds: VulnThresholds::default(),
        license_policy: LicensePolicy::default(),
        denylist,
        version_pinning,
        // Unused: this middleware performs no OSV lookups.
        osv_cache_ttl_hours: 0,
    };
    Ok((parsed.enforcement, policy))
}

fn ensure_trimmed(field: &str, value: &str) -> Result<()> {
    if value == value.trim() {
        Ok(())
    } else {
        Err(miette!(
            "invalid {NAME} config: {field} has surrounding whitespace"
        ))
    }
}

fn ensure_supported_ecosystem(name: &str) -> Result<()> {
    if SUPPORTED_ECOSYSTEMS
        .iter()
        .any(|ecosystem| ecosystem.to_string() == name)
    {
        Ok(())
    } else {
        Err(miette!(
            "invalid {NAME} config: unsupported ecosystem '{name}'"
        ))
    }
}

fn is_read_method(method: &str) -> bool {
    method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD")
}

/// Lowercase the host and strip an optional `:port` and a trailing root dot.
fn canonical_host(host: &str) -> String {
    let host = match host.rsplit_once(':') {
        Some((name, port))
            if !name.contains(':')
                && !port.is_empty()
                && port.bytes().all(|byte| byte.is_ascii_digit()) =>
        {
            name
        }
        _ => host,
    };
    host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase()
}

/// Return whether the path holds a traversal, encoded-dot, or empty segment
/// that the registry parser could resolve to a different package.
fn has_ambiguous_path(path: &str) -> bool {
    path.contains("..") || path.contains("//") || path.to_ascii_lowercase().contains("%2e")
}

fn is_root_path(path: &str) -> bool {
    path.is_empty() || path == "/"
}

/// Build the result for a known-registry request whose package target is unresolved.
fn unresolved_result(enforcement: Enforcement, host: &str) -> HttpRequestResult {
    let metadata = HashMap::from([("supply_chain_registry_host".to_string(), host.to_string())]);
    match enforcement {
        Enforcement::Enforce => HttpRequestResult {
            decision: Decision::Deny as i32,
            reason: format!(
                "{NAME} denied a request to registry '{host}': the package target could not be resolved"
            ),
            body: Vec::new(),
            has_body: false,
            header_mutations: Vec::new(),
            findings: vec![unresolved_finding("high")],
            metadata,
            reason_code: "supply_chain_unresolved_registry_target".into(),
        },
        Enforcement::Audit => allow_result(vec![unresolved_finding("medium")], metadata),
    }
}

fn allow_result(findings: Vec<Finding>, metadata: HashMap<String, String>) -> HttpRequestResult {
    HttpRequestResult {
        decision: Decision::Allow as i32,
        reason: String::new(),
        body: Vec::new(),
        has_body: false,
        header_mutations: Vec::new(),
        findings,
        metadata,
        reason_code: String::new(),
    }
}

fn unresolved_finding(severity: &str) -> Finding {
    Finding {
        r#type: "supply_chain.unresolved_registry_target".into(),
        label: "registry request target could not be resolved to a package".into(),
        count: 1,
        confidence: "high".into(),
        severity: severity.into(),
    }
}

fn violation_finding(severity: &str) -> Finding {
    Finding {
        r#type: "supply_chain.policy_violation".into(),
        label: "package violates supply chain policy".into(),
        count: 1,
        confidence: "high".into(),
        severity: severity.into(),
    }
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

    fn target(method: &str, host: &str, path: &str) -> HttpRequestTarget {
        HttpRequestTarget {
            scheme: "https".into(),
            host: host.into(),
            port: 443,
            method: method.into(),
            path: path.into(),
            query: String::new(),
        }
    }

    fn npm_download(version: &str) -> HttpRequestTarget {
        target(
            "GET",
            "registry.npmjs.org",
            &format!("/lodash/-/lodash-{version}.tgz"),
        )
    }

    #[test]
    fn describes_http_request_binding_without_body() {
        let bindings = describe();
        assert_eq!(bindings.len(), 1);
        assert_eq!(
            bindings[0].operation,
            SupervisorMiddlewareOperation::HttpRequest as i32
        );
        assert_eq!(
            bindings[0].phase,
            SupervisorMiddlewarePhase::PreCredentials as i32
        );
        assert_eq!(bindings[0].max_payload_bytes, 0);
    }

    #[test]
    fn non_registry_request_passes_through() {
        let result = evaluate_http_request(
            &config(json!({"enforcement": "enforce"})),
            &target("GET", "api.example.com", "/v1/items"),
        )
        .expect("evaluate");
        assert_eq!(result.decision, Decision::Allow as i32);
        assert!(!result.has_body);
        assert!(result.findings.is_empty());
    }

    #[test]
    fn non_get_registry_request_passes_through() {
        let result = evaluate_http_request(
            &config(json!({
                "enforcement": "enforce",
                "denylist": [{"package": "lodash", "ecosystem": "npm"}]
            })),
            &target("POST", "registry.npmjs.org", "/lodash/-/lodash-4.17.21.tgz"),
        )
        .expect("evaluate");
        assert_eq!(result.decision, Decision::Allow as i32);
        assert!(result.findings.is_empty());
    }

    #[test]
    fn clean_registry_request_is_allowed_with_ecosystem_metadata() {
        let result = evaluate_http_request(
            &config(json!({"enforcement": "enforce"})),
            &npm_download("4.17.21"),
        )
        .expect("evaluate");
        assert_eq!(result.decision, Decision::Allow as i32);
        assert!(result.findings.is_empty());
        assert_eq!(
            result.metadata.get("supply_chain_ecosystem"),
            Some(&"npm".to_string())
        );
    }

    #[test]
    fn denylisted_package_is_audited_without_blocking() {
        let result = evaluate_http_request(
            &config(json!({
                "enforcement": "audit",
                "denylist": [{"package": "lodash", "ecosystem": "npm", "reason": "incident"}]
            })),
            &npm_download("4.17.21"),
        )
        .expect("evaluate");
        assert_eq!(result.decision, Decision::Allow as i32);
        assert!(!result.has_body);
        assert_eq!(result.findings.len(), 1);
        assert_eq!(result.findings[0].severity, "medium");
        assert_eq!(result.findings[0].r#type, "supply_chain.policy_violation");
    }

    #[test]
    fn denylisted_package_is_blocked_in_enforce_mode() {
        let result = evaluate_http_request(
            &config(json!({
                "enforcement": "enforce",
                "denylist": [{"package": "lodash", "ecosystem": "npm", "reason": "incident"}]
            })),
            &npm_download("4.17.21"),
        )
        .expect("evaluate");
        assert_eq!(result.decision, Decision::Deny as i32);
        assert!(result.reason.contains("denylisted"));
        assert_eq!(result.reason_code, "supply_chain_denied");
        assert_eq!(result.findings.len(), 1);
        assert_eq!(result.findings[0].severity, "high");
    }

    #[test]
    fn wildcard_denylist_entry_matches_any_ecosystem() {
        let result = evaluate_http_request(
            &config(json!({
                "enforcement": "enforce",
                "denylist": [{"package": "lodash"}]
            })),
            &npm_download("4.17.21"),
        )
        .expect("evaluate");
        assert_eq!(result.decision, Decision::Deny as i32);
    }

    #[test]
    fn metadata_request_is_checked_against_denylist() {
        let result = evaluate_http_request(
            &config(json!({
                "enforcement": "enforce",
                "denylist": [{"package": "lodash", "ecosystem": "npm"}]
            })),
            &target("GET", "registry.npmjs.org", "/lodash"),
        )
        .expect("evaluate");
        assert_eq!(result.decision, Decision::Deny as i32);
    }

    #[test]
    fn version_outside_pin_is_blocked() {
        let result = evaluate_http_request(
            &config(json!({
                "enforcement": "enforce",
                "version_pinning": [{
                    "package": "lodash",
                    "ecosystem": "npm",
                    "range": ">=4.0.0, <5.0.0"
                }]
            })),
            &npm_download("5.0.0"),
        )
        .expect("evaluate");
        assert_eq!(result.decision, Decision::Deny as i32);
        assert!(result.reason.contains("does not satisfy"));
    }

    #[test]
    fn version_inside_pin_is_allowed() {
        let result = evaluate_http_request(
            &config(json!({
                "enforcement": "enforce",
                "version_pinning": [{
                    "package": "lodash",
                    "ecosystem": "npm",
                    "range": ">=4.0.0, <5.0.0"
                }]
            })),
            &npm_download("4.17.21"),
        )
        .expect("evaluate");
        assert_eq!(result.decision, Decision::Allow as i32);
        assert!(result.findings.is_empty());
    }

    #[test]
    fn evaluation_is_deterministic_across_calls() {
        let value = json!({
            "enforcement": "enforce",
            "denylist": [{"package": "lodash", "ecosystem": "npm"}]
        });
        let first =
            evaluate_http_request(&config(value.clone()), &npm_download("4.17.21")).expect("first");
        let second =
            evaluate_http_request(&config(value), &npm_download("4.17.21")).expect("second");
        assert_eq!(first.decision, second.decision);
        assert_eq!(first.reason, second.reason);
    }

    #[test]
    fn invalid_configs_are_rejected() {
        let invalid = [
            json!({}),
            json!({"enforcement": "block"}),
            json!({"enforcement": 1}),
            json!({"enforcement": "enforce", "unknown": true}),
            json!({"enforcement": "enforce", "osv_cache_ttl_hours": 4}),
            json!({"enforcement": "enforce", "vulnerability_thresholds": {"max_high": 0}}),
            json!({"enforcement": "enforce", "license_policy": {"denied": ["GPL-3.0"]}}),
            json!({"enforcement": "enforce", "denylist": [{"package": ""}]}),
            json!({"enforcement": "enforce", "denylist": [{"package": "x", "ecosystem": "Rubygems"}]}),
            json!({"enforcement": "enforce", "denylist": [{"package": "x", "extra": 1}]}),
            json!({"enforcement": "enforce", "version_pinning": [{"package": "x", "ecosystem": "npm", "range": "not-a-range"}]}),
            json!({"enforcement": "enforce", "version_pinning": [{"package": "x", "range": ">=1.0.0"}]}),
            json!({"enforcement": "enforce", "version_pinning": [{"package": "x", "ecosystem": "npm"}]}),
        ];
        for value in invalid {
            let error = validate_config(&config(value.clone()));
            assert!(error.is_err(), "config should be rejected: {value}");
            let message = error.expect_err("rejected").to_string();
            assert!(
                message.contains("invalid openshell/supply_chain config"),
                "{message}"
            );
        }
    }

    #[test]
    fn invalid_config_fails_evaluation_closed() {
        let error = evaluate_http_request(
            &config(json!({"enforcement": "audit", "license_policy": {}})),
            &npm_download("4.17.21"),
        )
        .expect_err("invalid config");
        assert!(
            error
                .to_string()
                .contains("invalid openshell/supply_chain config")
        );
    }

    #[test]
    fn config_entries_with_surrounding_whitespace_are_rejected() {
        let invalid = [
            json!({"enforcement": "enforce", "denylist": [{"package": " lodash"}]}),
            json!({"enforcement": "enforce", "denylist": [{"package": "lodash\t"}]}),
            json!({"enforcement": "enforce", "denylist": [{"package": "lodash", "ecosystem": "npm "}]}),
            json!({"enforcement": "enforce", "version_pinning": [{"package": " lodash", "ecosystem": "npm", "range": ">=4.0.0"}]}),
            json!({"enforcement": "enforce", "version_pinning": [{"package": "lodash", "ecosystem": " npm", "range": ">=4.0.0"}]}),
            json!({"enforcement": "enforce", "version_pinning": [{"package": "lodash", "ecosystem": "npm", "range": " >=4.0.0 "}]}),
        ];
        for value in invalid {
            let message = validate_config(&config(value.clone()))
                .expect_err("whitespace entry must be rejected")
                .to_string();
            assert!(
                message.contains("surrounding whitespace"),
                "{value}: {message}"
            );
        }
    }

    fn registry_config(enforcement: &str) -> prost_types::Struct {
        config(json!({"enforcement": enforcement}))
    }

    fn unresolved_registry_targets() -> Vec<HttpRequestTarget> {
        vec![
            target(
                "GET",
                "registry.npmjs.org",
                "/lodash/../left-pad/-/left-pad-1.0.0.tgz",
            ),
            target("GET", "registry.npmjs.org", "/%2e%2e/left-pad"),
            target("GET", "registry.npmjs.org", "/%2E%2E/left-pad"),
            target("GET", "registry.npmjs.org", "//lodash"),
            target("get", "REGISTRY.NPMJS.ORG:443", "/lodash/..%2f/x"),
            target("HEAD", "registry.npmjs.org.", "/a//b"),
            target("GET", "pypi.org", "/simple/requests/"),
            target("GET", "files.pythonhosted.org", "/packages/ab/cd/README"),
            target("GET", "index.crates.io", "/se/rd/serde"),
            target(
                "GET",
                "repo.maven.apache.org:8443",
                "/maven2/org/example/lib",
            ),
        ]
    }

    #[test]
    fn unresolved_known_registry_target_is_denied_in_enforce_mode() {
        for request in unresolved_registry_targets() {
            let result =
                evaluate_http_request(&registry_config("enforce"), &request).expect("evaluate");
            assert_eq!(
                result.decision,
                Decision::Deny as i32,
                "{} {}",
                request.host,
                request.path
            );
            assert_eq!(
                result.reason_code,
                "supply_chain_unresolved_registry_target"
            );
            assert!(result.reason.contains("could not be resolved"));
            assert!(!result.reason.contains(&request.path));
            assert_eq!(result.findings.len(), 1);
            assert_eq!(
                result.findings[0].r#type,
                "supply_chain.unresolved_registry_target"
            );
            assert_eq!(result.findings[0].severity, "high");
        }
    }

    #[test]
    fn unresolved_known_registry_target_is_audited_in_audit_mode() {
        for request in unresolved_registry_targets() {
            let result =
                evaluate_http_request(&registry_config("audit"), &request).expect("evaluate");
            assert_eq!(
                result.decision,
                Decision::Allow as i32,
                "{} {}",
                request.host,
                request.path
            );
            assert!(result.reason_code.is_empty());
            assert_eq!(result.findings.len(), 1);
            assert_eq!(
                result.findings[0].r#type,
                "supply_chain.unresolved_registry_target"
            );
            assert_eq!(result.findings[0].severity, "medium");
        }
    }

    #[test]
    fn known_registry_root_and_unknown_hosts_pass_through() {
        for request in [
            target("GET", "registry.npmjs.org", "/"),
            target("GET", "pypi.org", ""),
            target("GET", "api.example.com", "/a/../b"),
            target("GET", "api.example.com", "//x"),
            target("PUT", "registry.npmjs.org", "/lodash/../x"),
        ] {
            let result =
                evaluate_http_request(&registry_config("enforce"), &request).expect("evaluate");
            assert_eq!(result.decision, Decision::Allow as i32, "{}", request.path);
            assert!(result.findings.is_empty(), "{}", request.path);
        }
    }

    #[test]
    fn method_and_host_matching_is_case_insensitive_and_ignores_port() {
        let denylist = config(json!({
            "enforcement": "enforce",
            "denylist": [{"package": "lodash", "ecosystem": "npm"}]
        }));
        for request in [
            target("get", "registry.npmjs.org", "/lodash/-/lodash-4.17.21.tgz"),
            target(
                "Head",
                "Registry.NPMJS.org:443",
                "/lodash/-/lodash-4.17.21.tgz",
            ),
        ] {
            let result = evaluate_http_request(&denylist, &request).expect("evaluate");
            assert_eq!(result.decision, Decision::Deny as i32, "{}", request.host);
            assert_eq!(result.reason_code, "supply_chain_denied");
        }
    }

    #[test]
    fn canonical_host_strips_port_and_trailing_dot() {
        assert_eq!(
            canonical_host("Registry.NPMJS.org:443"),
            "registry.npmjs.org"
        );
        assert_eq!(canonical_host("pypi.org."), "pypi.org");
        assert_eq!(canonical_host("pypi.org"), "pypi.org");
        assert_eq!(canonical_host("pypi.org:"), "pypi.org:");
        assert_eq!(canonical_host("pypi.org:x1"), "pypi.org:x1");
        assert_eq!(canonical_host("::1"), "::1");
    }

    #[test]
    fn valid_config_passes_validation() {
        validate_config(&config(json!({
            "enforcement": "audit",
            "denylist": [{"package": "left-pad", "ecosystem": "npm", "reason": "incident"}],
            "version_pinning": [{"package": "lodash", "ecosystem": "npm", "range": ">=4.0.0"}]
        })))
        .expect("valid config");
    }
}
