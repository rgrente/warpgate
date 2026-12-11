use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use url::Url;
use uuid::Uuid;

use super::*;
use crate::config::{
    AuthorizationConfig, AuthorizationMode, AuthzenAuthScheme, AuthzenForwardClaim,
    AuthzenYamlConfig,
};
use crate::{Protocol, Secret};

fn timeouts() -> AuthzenTimeouts {
    AuthzenTimeouts {
        connect: Duration::from_millis(500),
        request: Duration::from_millis(500),
    }
}

fn sample_subject() -> AuthzenSubject {
    AuthzenSubject {
        issuer: "https://idp.example".to_owned(),
        sub: "alice-sub".to_owned(),
        groups: vec!["ops".to_owned()],
        extra_claims: BTreeMap::new(),
    }
}

async fn mock_http_server(raw_response: &'static str) -> (Url, oneshot::Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 8192];
        let n = socket.read(&mut buf).await.unwrap();
        let _ = tx.send(String::from_utf8_lossy(&buf[..n]).into_owned());
        let _ = socket.write_all(raw_response.as_bytes()).await;
        let _ = socket.shutdown().await;
    });
    let url = Url::parse(&format!("http://{addr}/access/v1/evaluation")).unwrap();
    (url, rx)
}

#[tokio::test]
async fn evaluate_sends_unified_target_shape_and_bearer_header() {
    let (endpoint, captured) = mock_http_server(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"decision\":true}",
    )
    .await;
    let target_id = Uuid::new_v4();
    let mut subject = sample_subject();
    subject.extra_claims.insert("role".into(), json!("admin"));
    let client = AuthzenClient::new(endpoint, "secret-token", timeouts()).unwrap();
    let req = AuthzenDecisionRequest::target(subject, target_id, Protocol::Ssh);

    assert!(client.evaluate(&req).await.unwrap());

    let raw = captured.await.unwrap();
    assert!(
        raw.lines()
            .any(|l| l.to_ascii_lowercase().starts_with("authorization:")
                && l.ends_with("Bearer secret-token")),
        "expected Bearer header, got:\n{raw}"
    );
    let body = raw.split("\r\n\r\n").nth(1).unwrap();
    let parsed: Value = serde_json::from_str(body).unwrap();
    assert_eq!(parsed["subject"]["type"], "user");
    assert_eq!(parsed["subject"]["id"], "alice-sub");
    assert_eq!(
        parsed["subject"]["properties"]["issuer"],
        "https://idp.example"
    );
    assert_eq!(parsed["subject"]["properties"]["groups"], json!(["ops"]));
    assert_eq!(parsed["subject"]["properties"]["role"], "admin");
    assert_eq!(parsed["resource"]["type"], "target");
    assert_eq!(parsed["resource"]["id"], target_id.to_string());
    assert_eq!(parsed["resource"]["properties"]["protocol"], "ssh");
    assert_eq!(parsed["action"]["name"], "connect");
}

#[tokio::test]
async fn basic_and_none_auth_schemes_emit_expected_headers() {
    let (endpoint, captured) = mock_http_server(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"decision\":true}",
    )
    .await;
    let client = AuthzenClient::new_with_scheme(
        endpoint,
        "topaz-api-key",
        AuthzenAuthScheme::Basic,
        timeouts(),
    )
    .unwrap();
    assert!(
        client
            .evaluate(&AuthzenDecisionRequest::target(
                sample_subject(),
                Uuid::new_v4(),
                Protocol::Http,
            ))
            .await
            .unwrap()
    );
    let raw = captured.await.unwrap();
    assert!(
        raw.lines()
            .any(|l| l.to_ascii_lowercase().starts_with("authorization:")
                && l.ends_with("Basic topaz-api-key")),
        "expected RFC 7617 Basic header, got:\n{raw}"
    );

    let (endpoint2, captured2) = mock_http_server(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"decision\":false}",
    )
    .await;
    let client2 =
        AuthzenClient::new_with_optional_auth(endpoint2, None, AuthzenAuthScheme::None, timeouts())
            .unwrap();
    assert!(
        !client2
            .evaluate(&AuthzenDecisionRequest::target(
                sample_subject(),
                Uuid::new_v4(),
                Protocol::Http,
            ))
            .await
            .unwrap()
    );
    let raw2 = captured2.await.unwrap();
    assert!(
        !raw2
            .lines()
            .any(|l| l.to_ascii_lowercase().starts_with("authorization:")),
        "expected no Authorization header for auth_scheme: none, got:\n{raw2}"
    );
}

#[tokio::test]
async fn evaluate_rejects_non_200_non_json_and_oversized_body() {
    let (ep1, _) = mock_http_server(
        "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n\r\n{\"decision\":true}",
    )
    .await;
    let client1 = AuthzenClient::new(ep1, "tok", timeouts()).unwrap();
    assert!(matches!(
        client1
            .evaluate(&AuthzenDecisionRequest::target(
                sample_subject(),
                Uuid::new_v4(),
                Protocol::Http,
            ))
            .await,
        Err(AuthzenClientError::UnexpectedStatus(
            reqwest::StatusCode::FORBIDDEN
        ))
    ));

    let (ep2, _) =
        mock_http_server("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n{\"decision\":true}")
            .await;
    let client2 = AuthzenClient::new(ep2, "tok", timeouts()).unwrap();
    assert!(matches!(
        client2
            .evaluate(&AuthzenDecisionRequest::target(
                sample_subject(),
                Uuid::new_v4(),
                Protocol::Http,
            ))
            .await,
        Err(AuthzenClientError::UnexpectedContentType)
    ));
}

#[tokio::test]
async fn evaluate_batch_filters_targets_and_rejects_oversized_list() {
    let t1 = Uuid::new_v4();
    let t2 = Uuid::new_v4();
    let (endpoint, _) = mock_http_server(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"evaluations\":[{\"decision\":true},{\"decision\":false}]}",
    )
    .await;
    let client = AuthzenClient::new(endpoint.clone(), "tok", timeouts()).unwrap();
    let req = AuthzenBatchEvaluationsRequest {
        endpoint: endpoint.clone(),
        subject: sample_subject(),
        vocabulary: AuthzenTargetVocabulary::default(),
        resources: vec![
            AuthzenTargetResource {
                target_id: t1,
                protocol: Protocol::Http,
            },
            AuthzenTargetResource {
                target_id: t2,
                protocol: Protocol::Ssh,
            },
        ],
    };
    assert_eq!(client.evaluate_batch(&req).await.unwrap(), vec![t1]);

    let oversized = AuthzenBatchEvaluationsRequest {
        endpoint,
        subject: sample_subject(),
        vocabulary: AuthzenTargetVocabulary::default(),
        resources: (0..=MAX_BATCH_RESOURCES)
            .map(|_| AuthzenTargetResource {
                target_id: Uuid::new_v4(),
                protocol: Protocol::Http,
            })
            .collect(),
    };
    assert!(matches!(
        client.evaluate_batch(&oversized).await,
        Err(AuthzenClientError::ResultLimitExceeded(MAX_BATCH_RESOURCES))
    ));
}

#[test]
fn filter_forwarded_claims_applies_defaults_and_blocks_reserved_keys() {
    let mut raw = BTreeMap::new();
    raw.insert("roles".into(), json!(["admin"]));
    raw.insert("department".into(), json!("infra"));
    raw.insert("groups".into(), json!(["spoofed"]));
    raw.insert("issuer".into(), json!("https://evil.example"));
    raw.insert("secret_unlisted".into(), json!("nope"));

    let allowlist = vec![
        AuthzenForwardClaim::WithDefault {
            name: "roles".into(),
            default: Some(json!([])),
        },
        AuthzenForwardClaim::Name("department".into()),
        AuthzenForwardClaim::WithDefault {
            name: "role".into(),
            default: Some(json!("")),
        },
        AuthzenForwardClaim::Name("groups".into()),
        AuthzenForwardClaim::Name("issuer".into()),
        AuthzenForwardClaim::Name("missing_no_default".into()),
    ];

    let filtered = filter_forwarded_claims(&raw, &allowlist);
    assert_eq!(filtered.len(), 3);
    assert_eq!(filtered.get("roles"), Some(&json!(["admin"])));
    assert_eq!(filtered.get("department"), Some(&json!("infra")));
    assert_eq!(filtered.get("role"), Some(&json!("")));
    assert!(!filtered.contains_key("groups"));
    assert!(!filtered.contains_key("issuer"));
    assert!(!filtered.contains_key("secret_unlisted"));
    assert!(!filtered.contains_key("missing_no_default"));
}

#[test]
fn service_from_config_validates_fail_fast() {
    let local = AuthorizationConfig::default();
    let svc = AuthzenService::from_config(&local).unwrap();
    assert!(!svc.is_active());
    assert!(!svc.is_external());

    let missing = AuthorizationConfig {
        mode: AuthorizationMode::External,
        authzen: None,
    };
    assert!(matches!(
        AuthzenService::from_config(&missing),
        Err(AuthzenServiceError::MissingAuthzenConfig)
    ));

    let insecure_http = AuthorizationConfig {
        mode: AuthorizationMode::Hybrid,
        authzen: Some(AuthzenYamlConfig {
            evaluation_endpoint: "http://127.0.0.1:8080/access/v1/evaluation".into(),
            resource_search_endpoint: None,
            evaluations_endpoint: None,
            auth_scheme: AuthzenAuthScheme::None,
            bearer_token_env: None,
            bearer_token: None,
            allow_insecure_http: false,
            action: "connect".into(),
            resource_type: "target".into(),
            native_approval_ttl_seconds: 600,
            model_id_header: None,
            model_id: None,
            forward_claims: vec![],
        }),
    };
    assert!(matches!(
        AuthzenService::from_config(&insecure_http),
        Err(AuthzenServiceError::InsecureHttpNotAllowed)
    ));

    let valid_none = AuthorizationConfig {
        mode: AuthorizationMode::External,
        authzen: Some(AuthzenYamlConfig {
            evaluation_endpoint: "http://127.0.0.1:8080/access/v1/evaluation".into(),
            resource_search_endpoint: Some(
                "http://127.0.0.1:8080/access/v1/search/resource".into(),
            ),
            evaluations_endpoint: None,
            auth_scheme: AuthzenAuthScheme::None,
            bearer_token_env: None,
            bearer_token: None,
            allow_insecure_http: true,
            action: "connect".into(),
            resource_type: "target".into(),
            native_approval_ttl_seconds: 600,
            model_id_header: None,
            model_id: None,
            forward_claims: vec![AuthzenForwardClaim::WithDefault {
                name: "role".into(),
                default: Some(json!("")),
            }],
        }),
    };
    let svc = AuthzenService::from_config(&valid_none).unwrap();
    assert!(svc.is_active());
    assert!(svc.is_external());
    assert!(svc.has_target_filtering());

    let valid_env = AuthorizationConfig {
        mode: AuthorizationMode::Hybrid,
        authzen: Some(AuthzenYamlConfig {
            evaluation_endpoint: "https://pdp.example/access/v1/evaluation".into(),
            resource_search_endpoint: None,
            evaluations_endpoint: Some("https://pdp.example/access/v1/evaluations".into()),
            auth_scheme: AuthzenAuthScheme::Bearer,
            bearer_token_env: Some("TEST_PDP_TOKEN".into()),
            bearer_token: None,
            allow_insecure_http: false,
            action: "connect".into(),
            resource_type: "target".into(),
            native_approval_ttl_seconds: 300,
            model_id_header: Some("X-Model-Id".into()),
            model_id: Some("model-1".into()),
            forward_claims: vec![],
        }),
    };
    assert!(matches!(
        AuthzenService::from_config_with_env(&valid_env, |_| None),
        Err(AuthzenServiceError::MissingTokenEnv(_))
    ));
    let svc_env =
        AuthzenService::from_config_with_env(&valid_env, |_| Some("secret".into())).unwrap();
    assert!(svc_env.is_active());
    assert_eq!(svc_env.native_approval_ttl(), Duration::from_secs(300));

    let valid_inline = AuthorizationConfig {
        mode: AuthorizationMode::Hybrid,
        authzen: Some(AuthzenYamlConfig {
            evaluation_endpoint: "https://pdp.example/access/v1/evaluation".into(),
            resource_search_endpoint: None,
            evaluations_endpoint: None,
            auth_scheme: AuthzenAuthScheme::Bearer,
            bearer_token_env: None,
            bearer_token: Some(Secret::new("inline-secret".into())),
            allow_insecure_http: false,
            action: "connect".into(),
            resource_type: "target".into(),
            native_approval_ttl_seconds: 600,
            model_id_header: None,
            model_id: None,
            forward_claims: vec![],
        }),
    };
    assert!(AuthzenService::from_config(&valid_inline).is_ok());
}

async fn mock_multi_response_server(responses: Vec<String>) -> Url {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        for raw_response in responses {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 8192];
            let _ = socket.read(&mut buf).await;
            let _ = socket.write_all(raw_response.as_bytes()).await;
            let _ = socket.shutdown().await;
        }
    });
    Url::parse(&format!("http://{addr}/access/v1/search/resource")).unwrap()
}

#[tokio::test]
async fn search_resources_paginates_and_rejects_loops_and_count_mismatch() {
    let t1 = Uuid::new_v4();
    let t2 = Uuid::new_v4();

    // 1. Two-page pagination succeeds and filters by resource_type.
    let ep = mock_multi_response_server(vec![
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{{\"results\":[{{\"type\":\"target\",\"id\":\"{t1}\"}}],\"page\":{{\"next_token\":\"p2\",\"count\":1}}}}"
        ),
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{{\"results\":[{{\"type\":\"target\",\"id\":\"{t2}\"}},{{\"type\":\"other\",\"id\":\"{t1}\"}}],\"page\":{{\"count\":2}}}}"
        ),
    ])
    .await;
    let client = AuthzenClient::new(ep.clone(), "tok", timeouts()).unwrap();
    let req = AuthzenResourceSearchRequest::targets(
        ep,
        sample_subject(),
        AuthzenTargetVocabulary::default(),
    );
    assert_eq!(client.search_resources(&req).await.unwrap(), vec![t1, t2]);

    // 2. Repeated next_token is rejected as PaginationLoop.
    let ep_loop = mock_multi_response_server(vec![
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{{\"results\":[{{\"type\":\"target\",\"id\":\"{t1}\"}}],\"page\":{{\"next_token\":\"same\"}}}}"
        ),
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{{\"results\":[{{\"type\":\"target\",\"id\":\"{t2}\"}}],\"page\":{{\"next_token\":\"same\"}}}}"
        ),
    ])
    .await;
    let client_loop = AuthzenClient::new(ep_loop.clone(), "tok", timeouts()).unwrap();
    let req_loop = AuthzenResourceSearchRequest::targets(
        ep_loop,
        sample_subject(),
        AuthzenTargetVocabulary::default(),
    );
    assert!(matches!(
        client_loop.search_resources(&req_loop).await,
        Err(AuthzenClientError::PaginationLoop)
    ));

    // 3. Declared page.count mismatch is rejected fail-closed.
    let ep_mismatch = mock_multi_response_server(vec![format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{{\"results\":[{{\"type\":\"target\",\"id\":\"{t1}\"}}],\"page\":{{\"count\":5}}}}"
    )])
    .await;
    let client_mismatch = AuthzenClient::new(ep_mismatch.clone(), "tok", timeouts()).unwrap();
    let req_mismatch = AuthzenResourceSearchRequest::targets(
        ep_mismatch,
        sample_subject(),
        AuthzenTargetVocabulary::default(),
    );
    assert!(matches!(
        client_mismatch.search_resources(&req_mismatch).await,
        Err(AuthzenClientError::SearchCountMismatch {
            declared: 5,
            actual: 1
        })
    ));
}
