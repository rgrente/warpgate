use std::collections::BTreeMap;

use serde_json::json;
use uuid::Uuid;

use crate::Protocol;
use crate::authzen::client::EvaluationRequest;
use crate::authzen::{
    AuthorizationConfigError, AuthzenClientError, AuthzenDecisionRequest, AuthzenSubject,
    AuthzenTargetVocabulary, MAX_FORWARDED_CLAIMS, RESERVED_AUTHZEN_SUBJECT_CLAIMS,
    filter_forwarded_claims, validate_forward_claims,
};
use crate::config::AuthzenForwardClaim;

#[test]
fn filter_forwarded_claims_respects_allowlist_and_blocks_reserved_keys() {
    let mut raw = BTreeMap::new();
    raw.insert("roles".into(), json!(["admin", "dba"]));
    raw.insert("department".into(), json!("infra"));
    raw.insert("acr".into(), json!("mfa"));
    raw.insert("secret_unlisted".into(), json!("nope"));
    raw.insert("groups".into(), json!(["spoofed"]));
    raw.insert("issuer".into(), json!("https://evil.example"));
    raw.insert("nonce".into(), json!("n-1"));

    let allowlist = vec![
        AuthzenForwardClaim::WithDefault {
            name: "roles".into(),
            default: Some(json!([])),
        },
        AuthzenForwardClaim::Name("department".into()),
        AuthzenForwardClaim::Name("acr".into()),
        AuthzenForwardClaim::WithDefault {
            name: "role".into(),
            default: Some(json!("")),
        },
        AuthzenForwardClaim::Name("groups".into()),
        AuthzenForwardClaim::Name("issuer".into()),
        AuthzenForwardClaim::Name("nonce".into()),
        AuthzenForwardClaim::Name("missing_without_default".into()),
    ];
    let filtered = filter_forwarded_claims(&raw, &allowlist);
    assert_eq!(filtered.len(), 4);
    assert_eq!(filtered.get("roles"), Some(&json!(["admin", "dba"])));
    assert_eq!(filtered.get("department"), Some(&json!("infra")));
    assert_eq!(filtered.get("acr"), Some(&json!("mfa")));
    assert_eq!(filtered.get("role"), Some(&json!("")));
    assert!(!filtered.contains_key("groups"));
    assert!(!filtered.contains_key("issuer"));
    assert!(!filtered.contains_key("nonce"));
    assert!(!filtered.contains_key("secret_unlisted"));
    assert!(!filtered.contains_key("missing_without_default"));
}

#[test]
fn extra_claims_are_flattened_into_subject_properties_in_wire_requests() {
    let mut extra_claims = BTreeMap::new();
    extra_claims.insert("roles".into(), json!(["admin"]));
    extra_claims.insert("department".into(), json!("infra"));
    let subject = AuthzenSubject {
        issuer: "https://issuer.example".into(),
        sub: "user-42".into(),
        groups: vec!["ops".into()],
        extra_claims,
    };
    let target_id = Uuid::new_v4();
    let eval = AuthzenDecisionRequest::target(subject, target_id, Protocol::Ssh);
    let wire = serde_json::to_value(EvaluationRequest::from(&eval)).unwrap();
    assert_eq!(
        wire["subject"]["properties"]["issuer"],
        "https://issuer.example"
    );
    assert_eq!(wire["subject"]["properties"]["groups"], json!(["ops"]));
    assert_eq!(wire["subject"]["properties"]["roles"], json!(["admin"]));
    assert_eq!(wire["subject"]["properties"]["department"], "infra");
}

#[test]
fn malformed_target_vocabulary_is_rejected() {
    for action in ["", " connect", "connect ", "con\nnect"] {
        assert!(matches!(
            AuthzenTargetVocabulary::new(action, "target"),
            Err(AuthzenClientError::InvalidVocabularyConfiguration("action"))
        ));
    }
    for resource_type in ["", " target", "target ", "tar\tget"] {
        assert!(matches!(
            AuthzenTargetVocabulary::new("access", resource_type),
            Err(AuthzenClientError::InvalidVocabularyConfiguration(
                "resource type"
            ))
        ));
    }
}

#[test]
fn forward_claims_startup_validation_rejects_reserved_duplicates_empty_and_overflow() {
    assert!(
        validate_forward_claims(&[
            AuthzenForwardClaim::Name("department".into()),
            AuthzenForwardClaim::WithDefault {
                name: "role".into(),
                default: Some(json!("")),
            },
        ])
        .is_ok()
    );

    for bad_name in ["", "   ", " role", "role ", "my\nclaim", "my claim"] {
        assert!(
            matches!(
                validate_forward_claims(&[AuthzenForwardClaim::Name(bad_name.into())]),
                Err(AuthorizationConfigError::InvalidForwardClaim(_))
            ),
            "expected invalid claim name {bad_name:?} to fail"
        );
    }

    for reserved in RESERVED_AUTHZEN_SUBJECT_CLAIMS {
        assert!(
            matches!(
                validate_forward_claims(&[AuthzenForwardClaim::Name((*reserved).to_owned())]),
                Err(AuthorizationConfigError::InvalidForwardClaim(_))
            ),
            "expected reserved claim {reserved:?} to fail"
        );
    }

    assert!(matches!(
        validate_forward_claims(&[
            AuthzenForwardClaim::Name("department".into()),
            AuthzenForwardClaim::WithDefault {
                name: "department".into(),
                default: Some(json!("ops")),
            },
        ]),
        Err(AuthorizationConfigError::InvalidForwardClaim(_))
    ));

    let too_many: Vec<AuthzenForwardClaim> = (0..=MAX_FORWARDED_CLAIMS)
        .map(|i| AuthzenForwardClaim::Name(format!("claim_{i}")))
        .collect();
    assert!(matches!(
        validate_forward_claims(&too_many),
        Err(AuthorizationConfigError::InvalidForwardClaim(_))
    ));
}
