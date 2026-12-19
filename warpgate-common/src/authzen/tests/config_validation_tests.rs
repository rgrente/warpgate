use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::json;

use crate::Secret;
use crate::authzen::{AuthorizationConfigError, AuthzenListingEndpoints, AuthzenSettings};
use crate::config::{
    AuthorizationConfig, AuthorizationMode, AuthzenAuthScheme, AuthzenForwardClaim,
    AuthzenYamlConfig, WarpgateConfig, WarpgateConfigStore, warnings,
};

fn valid_external_yaml() -> AuthzenYamlConfig {
    AuthzenYamlConfig {
        evaluation_endpoint: "https://pdp.example/access/v1/evaluation".to_owned(),
        resource_search_endpoint: Some("https://pdp.example/access/v1/search/resource".to_owned()),
        evaluations_endpoint: None,
        auth_scheme: AuthzenAuthScheme::Bearer,
        bearer_token: Some(Secret::new("secret-token".to_owned())),
        allow_insecure_http: false,
        action: "connect".to_owned(),
        resource_type: "target".to_owned(),
        native_approval_ttl_seconds: 600,
        headers: BTreeMap::new(),
        forward_claims: Vec::new(),
    }
}

#[test]
fn authorization_mode_rejects_removed_hybrid_variant() {
    let parsed: Result<AuthorizationConfig, _> = serde_json::from_value(json!({
        "mode": "hybrid"
    }));
    assert!(parsed.is_err(), "hybrid mode must fail deserialization");
}

#[test]
fn local_mode_returns_none_and_warns_when_authzen_block_is_present() {
    let local_default = AuthorizationConfig::default();
    assert_eq!(local_default.mode, AuthorizationMode::Local);
    assert!(
        AuthzenSettings::from_authorization_config(&local_default)
            .unwrap()
            .is_none()
    );

    let local_with_authzen = AuthorizationConfig {
        mode: AuthorizationMode::Local,
        authzen: Some(valid_external_yaml()),
    };
    assert!(
        AuthzenSettings::from_authorization_config(&local_with_authzen)
            .unwrap()
            .is_none()
    );

    let cfg = WarpgateConfig {
        store: WarpgateConfigStore {
            authorization: Some(local_with_authzen),
            ..Default::default()
        },
    };
    cfg.validate();
    assert!(
        warnings()
            .iter()
            .any(|w| w.contains("authorization.authzen") && w.contains("local")),
        "expected config warning when mode=local has authzen block"
    );
}

#[test]
fn external_mode_requires_authzen_block_bearer_token_and_listing_endpoint() {
    // Missing authzen block
    assert!(matches!(
        AuthzenSettings::from_authorization_config(&AuthorizationConfig {
            mode: AuthorizationMode::External,
            authzen: None,
        }),
        Err(AuthorizationConfigError::MissingAuthzenConfig)
    ));

    // Missing or empty bearer_token (D1 Option A)
    for bad_token in [None, Some(Secret::new(String::new()))] {
        let mut cfg = valid_external_yaml();
        cfg.bearer_token = bad_token;
        assert!(matches!(
            AuthzenSettings::try_from(&cfg),
            Err(AuthorizationConfigError::MissingBearerToken)
        ));
    }

    // Whitespace bearer token
    let mut cfg = valid_external_yaml();
    cfg.bearer_token = Some(Secret::new("bad token".to_owned()));
    assert!(matches!(
        AuthzenSettings::try_from(&cfg),
        Err(AuthorizationConfigError::InvalidBearerToken)
    ));

    // Missing BOTH resource_search_endpoint and evaluations_endpoint (D6 Option A)
    let mut cfg = valid_external_yaml();
    cfg.resource_search_endpoint = None;
    cfg.evaluations_endpoint = None;
    assert!(matches!(
        AuthzenSettings::try_from(&cfg),
        Err(AuthorizationConfigError::MissingListingEndpoint)
    ));
}

#[test]
fn external_mode_accepts_search_or_batch_listing_endpoints_and_headers() {
    // ResourceSearch only
    let mut cfg = valid_external_yaml();
    cfg.headers.insert(
        "Openfga-Authorization-Model-Id".to_owned(),
        Secret::new("01HVMODEL".to_owned()),
    );
    cfg.forward_claims = vec![
        AuthzenForwardClaim::Name("department".to_owned()),
        AuthzenForwardClaim::WithDefault {
            name: "role".to_owned(),
            default: Some(json!("")),
        },
    ];
    let settings = AuthzenSettings::try_from(&cfg).unwrap();
    assert_eq!(settings.vocabulary.action().as_str(), "connect");
    assert_eq!(settings.vocabulary.resource_type().as_str(), "target");
    assert_eq!(settings.native_approval_ttl, Duration::from_secs(600));
    assert!(matches!(
        settings.listing,
        AuthzenListingEndpoints::ResourceSearch {
            evaluations: None,
            ..
        }
    ));

    // BatchEvaluations only + Basic auth
    let batch_cfg: AuthorizationConfig = serde_json::from_value(json!({
        "mode": "external",
        "authzen": {
            "evaluation_endpoint": "https://pdp.example/access/v1/evaluation",
            "evaluations_endpoint": "https://pdp.example/access/v1/evaluations",
            "auth_scheme": "basic",
            "bearer_token": "dXNlcjpwYXNz"
        }
    }))
    .unwrap();
    let parsed_batch = AuthzenSettings::from_authorization_config(&batch_cfg)
        .unwrap()
        .unwrap();
    assert_eq!(parsed_batch.auth_scheme, AuthzenAuthScheme::Basic);
    assert!(matches!(
        parsed_batch.listing,
        AuthzenListingEndpoints::BatchEvaluations { .. }
    ));
}

#[test]
fn external_mode_rejects_bad_endpoints_ttl_headers_and_forward_claims() {
    // Insecure HTTP without opt-in
    let mut cfg = valid_external_yaml();
    cfg.evaluation_endpoint = "http://pdp.example/access/v1/evaluation".to_owned();
    cfg.resource_search_endpoint = Some("http://pdp.example/access/v1/search/resource".to_owned());
    assert!(matches!(
        AuthzenSettings::try_from(&cfg),
        Err(AuthorizationConfigError::InvalidEvaluationEndpoint(_))
    ));

    // Cross-origin search endpoint
    let mut cfg = valid_external_yaml();
    cfg.resource_search_endpoint =
        Some("https://other.example/access/v1/search/resource".to_owned());
    assert!(matches!(
        AuthzenSettings::try_from(&cfg),
        Err(AuthorizationConfigError::InvalidListingEndpoint { .. })
    ));

    // Out-of-range TTL
    for bad_ttl in [0, 59, 3601] {
        let mut cfg = valid_external_yaml();
        cfg.native_approval_ttl_seconds = bad_ttl;
        assert!(matches!(
            AuthzenSettings::try_from(&cfg),
            Err(AuthorizationConfigError::InvalidNativeApprovalTtl(_))
        ));
    }

    // Reserved HTTP header
    let mut cfg = valid_external_yaml();
    cfg.headers.insert(
        "Proxy-Authorization".to_owned(),
        Secret::new("Basic xyz".to_owned()),
    );
    assert!(matches!(
        AuthzenSettings::try_from(&cfg),
        Err(AuthorizationConfigError::InvalidCustomHeader(_))
    ));

    // Case-insensitive duplicate HTTP headers
    let mut cfg = valid_external_yaml();
    cfg.headers
        .insert("X-Tenant".to_owned(), Secret::new("a".to_owned()));
    cfg.headers
        .insert("x-tenant".to_owned(), Secret::new("b".to_owned()));
    assert!(matches!(
        AuthzenSettings::try_from(&cfg),
        Err(AuthorizationConfigError::InvalidCustomHeader(_))
    ));

    // Reserved forward_claim
    let mut cfg = valid_external_yaml();
    cfg.forward_claims = vec![AuthzenForwardClaim::Name("groups".to_owned())];
    assert!(matches!(
        AuthzenSettings::try_from(&cfg),
        Err(AuthorizationConfigError::InvalidForwardClaim(_))
    ));
}
