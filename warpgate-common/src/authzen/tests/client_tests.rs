use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;
use uuid::Uuid;

use crate::authzen::client::{EvaluationRequest, MAX_RESPONSE_BODY_BYTES};
use crate::authzen::types::validate_search;
use crate::authzen::{
    AuthzenBatchEvaluationsRequest, AuthzenClient, AuthzenClientError, AuthzenDecisionRequest,
    AuthzenResourceSearchRequest, AuthzenSettings, AuthzenSubject, AuthzenTargetResource,
    AuthzenTargetVocabulary, AuthzenTimeouts, MAX_AUTHZEN_CUSTOM_HEADERS,
    RESERVED_AUTHZEN_HTTP_HEADERS,
};
use crate::config::{
    AuthorizationConfig, AuthorizationMode, AuthzenAuthScheme, AuthzenYamlConfig,
};
use crate::{Protocol, Secret};

const TOKEN: &str = "test-bearer-secret";

fn timeouts() -> AuthzenTimeouts {
    AuthzenTimeouts {
        request: Duration::from_secs(2),
        connect: Duration::from_secs(1),
    }
}

fn subject() -> AuthzenSubject {
    AuthzenSubject {
        issuer: "https://issuer.example".to_string(),
        sub: "verified-user-42".to_string(),
        groups: vec!["ops".to_string(), "ssh-users".to_string()],
        extra_claims: BTreeMap::new(),
    }
}

fn decision(target_id: Uuid, protocol: Protocol) -> AuthzenDecisionRequest {
    AuthzenDecisionRequest::target(subject(), target_id, protocol)
}

fn response(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn search(endpoint: Url) -> AuthzenResourceSearchRequest {
    AuthzenResourceSearchRequest {
        endpoint,
        subject: subject(),
        vocabulary: AuthzenTargetVocabulary::new("access", "asset").unwrap(),
        page_limit: 2,
        max_pages: 3,
        max_results: 5,
    }
}

async fn server(response: &'static str) -> (Url, tokio::task::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        loop {
            let mut chunk = [0; 1024];
            let read = stream.read(&mut chunk).await.unwrap();
            request.extend_from_slice(&chunk[..read]);
            let Some(header_end) = request.windows(4).position(|part| part == b"\r\n\r\n") else {
                continue;
            };
            let headers = String::from_utf8_lossy(&request[..header_end]);
            let content_length = headers
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length: ")
                        .and_then(|value| value.parse::<usize>().ok())
                })
                .unwrap_or(0);
            if request.len() >= header_end + 4 + content_length {
                break;
            }
        }
        stream.write_all(response.as_bytes()).await.unwrap();
        String::from_utf8(request).unwrap()
    });
    (
        Url::parse(&format!("http://{address}/access/v1/evaluation")).unwrap(),
        task,
    )
}

async fn search_server(responses: Vec<String>) -> (Url, tokio::task::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut requests = Vec::new();
        for response in responses {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            loop {
                let mut chunk = [0; 1024];
                let read = stream.read(&mut chunk).await.unwrap();
                request.extend_from_slice(&chunk[..read]);
                let Some(header_end) = request.windows(4).position(|part| part == b"\r\n\r\n")
                else {
                    continue;
                };
                let headers = String::from_utf8_lossy(&request[..header_end]);
                let content_length = headers
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length: ")
                            .and_then(|value| value.parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                if request.len() >= header_end + 4 + content_length {
                    break;
                }
            }
            stream.write_all(response.as_bytes()).await.unwrap();
            requests.push(String::from_utf8(request).unwrap());
        }
        requests
    });
    (
        Url::parse(&format!("http://{address}/access/v1/search/resource")).unwrap(),
        task,
    )
}

async fn evaluation_and_search_server() -> (Url, Url, tokio::task::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut requests = Vec::new();
        for body in [r#"{"decision":true}"#, r#"{"results":[]}"#] {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            loop {
                let mut chunk = [0; 1024];
                let read = stream.read(&mut chunk).await.unwrap();
                request.extend_from_slice(&chunk[..read]);
                let Some(header_end) = request.windows(4).position(|part| part == b"\r\n\r\n")
                else {
                    continue;
                };
                let headers = String::from_utf8_lossy(&request[..header_end]);
                let content_length = headers
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length: ")
                            .and_then(|value| value.parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                if request.len() >= header_end + 4 + content_length {
                    break;
                }
            }
            let response = response(body);
            stream.write_all(response.as_bytes()).await.unwrap();
            requests.push(String::from_utf8(request).unwrap());
        }
        requests
    });
    (
        Url::parse(&format!("http://{address}/access/v1/evaluation")).unwrap(),
        Url::parse(&format!("http://{address}/access/v1/search/resource")).unwrap(),
        task,
    )
}

#[tokio::test]
async fn alternate_vocabulary_is_identical_for_evaluation_and_search() {
    let (evaluation_endpoint, search_endpoint, requests) = evaluation_and_search_server().await;
    let client = AuthzenClient::new(evaluation_endpoint, TOKEN, timeouts()).unwrap();
    let vocabulary = AuthzenTargetVocabulary::new("enter", "managed_asset").unwrap();
    let target_id = Uuid::parse_str("8d6e5de4-305f-4ade-b76b-2aa92645bdaa").unwrap();

    let decision = AuthzenDecisionRequest::target_with_vocabulary(
        subject(),
        target_id,
        Protocol::Ssh,
        vocabulary.clone(),
    );
    assert!(client.evaluate(&decision).await.unwrap());
    let search = AuthzenResourceSearchRequest {
        endpoint: search_endpoint,
        subject: subject(),
        vocabulary,
        page_limit: 2,
        max_pages: 3,
        max_results: 5,
    };
    assert!(client.search_resources(&search).await.unwrap().is_empty());

    let bodies: Vec<Value> = requests
        .await
        .unwrap()
        .iter()
        .map(|request| serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap())
        .collect();
    for body in bodies {
        assert_eq!(body["action"], json!({ "name": "enter" }));
        assert_eq!(body["resource"]["type"], "managed_asset");
    }
}

#[tokio::test]
async fn sends_only_the_fixed_evaluation_shape_and_bearer() {
    let response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{\"decision\":true}";
    let (endpoint, request) = server(response).await;
    let client = AuthzenClient::new(endpoint, TOKEN, timeouts()).unwrap();
    let target = Uuid::parse_str("8d6e5de4-305f-4ade-b76b-2aa92645bdaa").unwrap();

    assert!(
        client
            .evaluate(&decision(target, Protocol::Ssh))
            .await
            .unwrap()
    );

    let request = request.await.unwrap();
    assert!(request.starts_with("POST /access/v1/evaluation HTTP/1.1\r\n"));
    assert!(request.to_ascii_lowercase().contains(&format!(
        "authorization: bearer {}",
        TOKEN.to_ascii_lowercase()
    )));
    let body: Value = serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(
        body,
        json!({
            "subject": {
                "type": "user",
                "id": "verified-user-42",
                "properties": {
                    "issuer": "https://issuer.example",
                    "groups": ["ops", "ssh-users"]
                }
            },
            "action": { "name": "connect" },
            "resource": {
                "type": "target",
                "id": "8d6e5de4-305f-4ade-b76b-2aa92645bdaa",
                "properties": {
                    "protocol": "ssh"
                }
            }
        })
    );
    assert!(body.get("context").is_none());
}

#[tokio::test]
async fn resource_search_sends_verified_subject_vocabulary_and_standard_pages() {
    let (endpoint, requests) = search_server(vec![
        response(
            r#"{"results":[{"type":"asset","id":"a"},{"type":"asset","id":"b"}],"page":{"next_token":"next"}}"#,
        ),
        response(
            r#"{"results":[{"type":"asset","id":"b"},{"type":"asset","id":"c"}],"page":{"next_token":""}}"#,
        ),
    ])
    .await;
    let client = AuthzenClient::new(endpoint.clone(), TOKEN, timeouts()).unwrap();

    assert_eq!(
        client.search_resources(&search(endpoint)).await.unwrap(),
        vec!["a", "b", "c"]
    );
    let requests = requests.await.unwrap();
    assert_eq!(requests.len(), 2);
    for request in &requests {
        assert!(request.starts_with("POST /access/v1/search/resource HTTP/1.1\r\n"));
        assert!(request.to_ascii_lowercase().contains(&format!(
            "authorization: bearer {}",
            TOKEN.to_ascii_lowercase()
        )));
    }
    let bodies: Vec<Value> = requests
        .iter()
        .map(|request| serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap())
        .collect();
    assert_eq!(
        bodies[0],
        json!({
            "subject": {
                "type": "user",
                "id": "verified-user-42",
                "properties": {
                    "issuer": "https://issuer.example",
                    "groups": ["ops", "ssh-users"]
                }
            },
            "action": { "name": "access" },
            "resource": { "type": "asset" },
            "page": { "limit": 2 }
        })
    );
    assert_eq!(bodies[1]["page"], json!({ "limit": 2, "token": "next" }));
    assert!(bodies[0].get("context").is_none());
    assert!(bodies[0]["resource"].get("id").is_none());
}

#[tokio::test]
async fn resource_search_rejects_malformed_error_and_mismatched_pages() {
    let cases = [
        (r#"{}"#, "malformed"),
        (r#"{"results":{},"page":{"next_token":""}}"#, "malformed"),
        (r#"{"results":[],"page":null}"#, "malformed"),
        (r#"{"results":[],"page":{}}"#, "malformed"),
        (r#"{"results":[],"context":"invalid"}"#, "malformed"),
        (
            r#"{"results":[],"page":{"next_token":"","count":"0"}}"#,
            "malformed",
        ),
        (r#"{"results":[{"type":"other","id":"a"}]}"#, "mismatch"),
    ];
    for (body, expected) in cases {
        let (endpoint, _) = search_server(vec![response(body)]).await;
        let client = AuthzenClient::new(endpoint.clone(), TOKEN, timeouts()).unwrap();
        let result = client.search_resources(&search(endpoint)).await;
        match expected {
            "mismatch" => assert!(matches!(
                result,
                Err(AuthzenClientError::MismatchedResourceType { .. })
            )),
            _ => assert!(matches!(
                result,
                Err(AuthzenClientError::InvalidSearchPage(_))
            )),
        }
    }

    let error = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let (endpoint, _) = search_server(vec![error.to_string()]).await;
    let client = AuthzenClient::new(endpoint.clone(), TOKEN, timeouts()).unwrap();
    assert!(matches!(
        client.search_resources(&search(endpoint)).await,
        Err(AuthzenClientError::HttpStatus(
            reqwest::StatusCode::SERVICE_UNAVAILABLE
        ))
    ));
}

#[tokio::test]
async fn resource_search_accepts_absent_page_and_validates_declared_count() {
    let (endpoint, _) = search_server(vec![response(r#"{"results":[]}"#)]).await;
    let client = AuthzenClient::new(endpoint.clone(), TOKEN, timeouts()).unwrap();
    assert!(
        client
            .search_resources(&search(endpoint))
            .await
            .unwrap()
            .is_empty()
    );

    let body = r#"{"results":[{"type":"asset","id":"a"}],"page":{"next_token":"","count":1}}"#;
    let (endpoint, _) = search_server(vec![response(body)]).await;
    let client = AuthzenClient::new(endpoint.clone(), TOKEN, timeouts()).unwrap();
    assert_eq!(
        client.search_resources(&search(endpoint)).await.unwrap(),
        ["a"]
    );

    let body = r#"{"results":[{"type":"asset","id":"a"}],"page":{"next_token":"","count":0}}"#;
    let (endpoint, _) = search_server(vec![response(body)]).await;
    let client = AuthzenClient::new(endpoint.clone(), TOKEN, timeouts()).unwrap();
    assert!(matches!(
        client.search_resources(&search(endpoint)).await,
        Err(AuthzenClientError::SearchCountMismatch {
            declared: 0,
            actual: 1
        })
    ));
}

#[tokio::test]
async fn resource_search_rejects_unsafe_endpoints_before_network_access() {
    for case in [
        "cross-origin",
        "downgrade",
        "userinfo",
        "fragment",
        "non-http",
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let evaluation_endpoint = match case {
            "cross-origin" => Url::parse("http://127.0.0.1:1/access/v1/evaluation").unwrap(),
            "downgrade" => {
                Url::parse(&format!("https://{address}/access/v1/evaluation")).unwrap()
            }
            _ => Url::parse(&format!("http://{address}/access/v1/evaluation")).unwrap(),
        };
        let search_endpoint = match case {
            "userinfo" => Url::parse(&format!(
                "http://user:password@{address}/access/v1/search/resource"
            ))
            .unwrap(),
            "fragment" => Url::parse(&format!(
                "http://{address}/access/v1/search/resource#fragment"
            ))
            .unwrap(),
            "non-http" => {
                Url::parse(&format!("ftp://{address}/access/v1/search/resource")).unwrap()
            }
            _ => Url::parse(&format!("http://{address}/access/v1/search/resource")).unwrap(),
        };
        let client = AuthzenClient::new(evaluation_endpoint, TOKEN, timeouts()).unwrap();

        assert!(matches!(
            client.search_resources(&search(search_endpoint)).await,
            Err(AuthzenClientError::InvalidSearchConfiguration(_))
        ));
        assert!(
            tokio::time::timeout(Duration::from_millis(25), listener.accept())
                .await
                .is_err(),
            "{case} rejection unexpectedly made a network connection"
        );
    }
}

#[test]
fn resource_search_origin_uses_effective_ports() {
    let evaluation_endpoint = Url::parse("https://pdp.example/access/v1/evaluation").unwrap();
    let search_endpoint =
        Url::parse("https://pdp.example:443/access/v1/search/resource").unwrap();

    assert!(validate_search(&evaluation_endpoint, &search(search_endpoint)).is_ok());
}

#[tokio::test]
async fn resource_search_rejects_pagination_loops_and_bounds() {
    let loop_page = response(r#"{"results":[],"page":{"next_token":"same"}}"#);
    let (endpoint, _) = search_server(vec![loop_page.clone(), loop_page]).await;
    let client = AuthzenClient::new(endpoint.clone(), TOKEN, timeouts()).unwrap();
    assert!(matches!(
        client.search_resources(&search(endpoint)).await,
        Err(AuthzenClientError::PaginationLoop)
    ));

    let page = response(r#"{"results":[],"page":{"next_token":"more"}}"#);
    let (endpoint, _) = search_server(vec![page]).await;
    let client = AuthzenClient::new(endpoint.clone(), TOKEN, timeouts()).unwrap();
    let mut bounded = search(endpoint);
    bounded.max_pages = 1;
    assert!(matches!(
        client.search_resources(&bounded).await,
        Err(AuthzenClientError::PageLimitExceeded(1))
    ));

    let body =
        r#"{"results":[{"type":"asset","id":"a"},{"type":"asset","id":"a"},{"type":"asset","id":"b"}]}"#;
    let (endpoint, _) = search_server(vec![response(body)]).await;
    let client = AuthzenClient::new(endpoint.clone(), TOKEN, timeouts()).unwrap();
    let mut bounded = search(endpoint);
    bounded.max_results = 2;
    bounded.page_limit = 3;
    assert!(matches!(
        client.search_resources(&bounded).await,
        Err(AuthzenClientError::ResultLimitExceeded(2))
    ));

    bounded.max_results = 0;
    assert!(matches!(
        client.search_resources(&bounded).await,
        Err(AuthzenClientError::InvalidSearchConfiguration(_))
    ));

    let body =
        r#"{"results":[{"type":"asset","id":"a"},{"type":"asset","id":"b"},{"type":"asset","id":"c"}]}"#;
    let (endpoint, requests) = search_server(vec![response(body)]).await;
    let client = AuthzenClient::new(endpoint.clone(), TOKEN, timeouts()).unwrap();
    let ids = client.search_resources(&search(endpoint)).await.unwrap();
    assert_eq!(ids, vec!["a", "b", "c"]);
    assert_eq!(requests.await.unwrap().len(), 1);

    let oversized = "x".repeat(MAX_RESPONSE_BODY_BYTES + 1);
    let (endpoint, _) = search_server(vec![response(&oversized)]).await;
    let client = AuthzenClient::new(endpoint.clone(), TOKEN, timeouts()).unwrap();
    assert!(matches!(
        client.search_resources(&search(endpoint)).await,
        Err(AuthzenClientError::ResponseTooLarge(
            MAX_RESPONSE_BODY_BYTES
        ))
    ));
}

#[tokio::test]
async fn resource_search_has_one_deadline_for_the_complete_pagination() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = Url::parse(&format!(
        "http://{}/access/v1/search/resource",
        listener.local_addr().unwrap()
    ))
    .unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0; 4096];
        let _ = stream.read(&mut request).await.unwrap();
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 58\r\n\r\n",
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
    });
    let client = AuthzenClient::new(
        endpoint.clone(),
        TOKEN,
        AuthzenTimeouts {
            request: Duration::from_millis(50),
            connect: Duration::from_millis(50),
        },
    )
    .unwrap();
    assert!(matches!(
        client.search_resources(&search(endpoint)).await,
        Err(AuthzenClientError::Timeout)
    ));
    server.abort();
}

#[tokio::test]
async fn returns_an_explicit_false_decision() {
    let response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 18\r\nConnection: close\r\n\r\n{\"decision\":false}";
    let (endpoint, _) = server(response).await;
    let client = AuthzenClient::new(endpoint, TOKEN, timeouts()).unwrap();
    assert!(
        !client
            .evaluate(&decision(Uuid::nil(), Protocol::Ssh))
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn rejects_missing_or_non_boolean_decisions() {
    for body in ["{}", "{\"decision\":\"true\"}", "not-json"] {
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let response: &'static str = Box::leak(response.into_boxed_str());
        let (endpoint, _) = server(response).await;
        let client = AuthzenClient::new(endpoint, TOKEN, timeouts()).unwrap();
        assert!(matches!(
            client.evaluate(&decision(Uuid::nil(), Protocol::Ssh)).await,
            Err(AuthzenClientError::InvalidDecision(_))
        ));
    }
}

#[tokio::test]
async fn accepts_only_http_200_and_never_redirects() {
    for status in ["201 Created", "204 No Content", "206 Partial Content"] {
        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{{\"decision\":true}}"
        );
        let response = Box::leak(response.into_boxed_str());
        let (endpoint, _) = server(response).await;
        let client = AuthzenClient::new(endpoint, TOKEN, timeouts()).unwrap();
        assert!(matches!(
            client.evaluate(&decision(Uuid::nil(), Protocol::Ssh)).await,
            Err(AuthzenClientError::HttpStatus(_))
        ));
    }

    let response = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/should-not-be-followed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let (endpoint, _) = server(response).await;
    let client = AuthzenClient::new(endpoint, TOKEN, timeouts()).unwrap();
    assert!(matches!(
        client.evaluate(&decision(Uuid::nil(), Protocol::Ssh)).await,
        Err(AuthzenClientError::HttpStatus(reqwest::StatusCode::FOUND))
    ));
}

#[tokio::test]
async fn requires_json_content_type_but_accepts_case_and_parameters() {
    for content_type in [
        "application/json",
        "Application/JSON",
        "application/json; charset=utf-8",
        "APPLICATION/JSON ; Charset=UTF-8",
    ] {
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{{\"decision\":true}}"
        );
        let response = Box::leak(response.into_boxed_str());
        let (endpoint, _) = server(response).await;
        let client = AuthzenClient::new(endpoint, TOKEN, timeouts()).unwrap();
        assert!(
            client
                .evaluate(&decision(Uuid::nil(), Protocol::Ssh))
                .await
                .unwrap()
        );
    }

    for content_type in [None, Some("text/json"), Some("application/problem+json")] {
        let header = content_type
            .map(|value| format!("Content-Type: {value}\r\n"))
            .unwrap_or_default();
        let response = format!(
            "HTTP/1.1 200 OK\r\n{header}Content-Length: 17\r\nConnection: close\r\n\r\n{{\"decision\":true}}"
        );
        let response = Box::leak(response.into_boxed_str());
        let (endpoint, _) = server(response).await;
        let client = AuthzenClient::new(endpoint, TOKEN, timeouts()).unwrap();
        assert!(matches!(
            client.evaluate(&decision(Uuid::nil(), Protocol::Ssh)).await,
            Err(AuthzenClientError::InvalidContentType)
        ));
    }
}

#[tokio::test]
async fn bounds_the_response_body() {
    let body = "x".repeat(MAX_RESPONSE_BODY_BYTES + 1);
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
        body.len(),
        body
    );
    let response = Box::leak(response.into_boxed_str());
    let (endpoint, _) = server(response).await;
    let client = AuthzenClient::new(endpoint, TOKEN, timeouts()).unwrap();
    assert!(matches!(
        client.evaluate(&decision(Uuid::nil(), Protocol::Ssh)).await,
        Err(AuthzenClientError::ResponseTooLarge(
            MAX_RESPONSE_BODY_BYTES
        ))
    ));
}

#[tokio::test]
async fn times_out_when_headers_arrive_but_the_body_stalls() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0; 4096];
        let _ = stream.read(&mut request).await.unwrap();
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 17\r\n\r\n",
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
    });
    let client = AuthzenClient::new(
        endpoint,
        TOKEN,
        AuthzenTimeouts {
            request: Duration::from_millis(50),
            connect: Duration::from_millis(50),
        },
    )
    .unwrap();
    assert!(matches!(
        client.evaluate(&decision(Uuid::nil(), Protocol::Ssh)).await,
        Err(AuthzenClientError::Timeout)
    ));
    server.abort();
}

#[tokio::test]
async fn custom_headers_are_transmitted_validated_and_redacted() {
    const MODEL_ID: &str = "01HZZZ-SENSITIVE-MODEL-ID";
    const TENANT_SECRET: &str = "tenant-secret-42";
    let response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{\"decision\":true}";
    let (endpoint, request) = server(response).await;
    let client = AuthzenClient::new(endpoint, TOKEN, timeouts())
        .unwrap()
        .with_headers([
            ("Openfga-Authorization-Model-Id", MODEL_ID),
            ("X-Tenant-Key", TENANT_SECRET),
        ])
        .unwrap();

    let debug = format!("{client:?}");
    assert!(!debug.contains(MODEL_ID));
    assert!(!debug.contains(TENANT_SECRET));
    assert!(!debug.contains(TOKEN));
    assert!(debug.contains("openfga-authorization-model-id"));
    assert!(debug.contains("x-tenant-key"));

    assert!(
        client
            .evaluate(&decision(Uuid::nil(), Protocol::Ssh))
            .await
            .unwrap()
    );
    let request = request.await.unwrap();
    assert!(request.contains(&format!("openfga-authorization-model-id: {MODEL_ID}")));
    assert!(request.contains(&format!("x-tenant-key: {TENANT_SECRET}")));

    let endpoint = Url::parse("https://pdp.example/access/v1/evaluation").unwrap();

    // Invalid name / empty value / whitespace value
    for (name, val) in [
        ("bad header", MODEL_ID),
        ("", MODEL_ID),
        (" x-padded", MODEL_ID),
        ("x-policy-model", ""),
        ("x-policy-model", "   "),
        ("x-policy-model", "bad\r\nvalue"),
    ] {
        assert!(
            matches!(
                AuthzenClient::new(endpoint.clone(), TOKEN, timeouts())
                    .unwrap()
                    .with_headers([(name, val)]),
                Err(AuthzenClientError::InvalidCustomHeader(_))
            ),
            "expected header ({name:?}, {val:?}) to be rejected"
        );
    }

    // All reserved headers rejected case-insensitively (m3)
    for &reserved in RESERVED_AUTHZEN_HTTP_HEADERS {
        for variant in [reserved.to_owned(), reserved.to_ascii_uppercase()] {
            assert!(
                matches!(
                    AuthzenClient::new(endpoint.clone(), TOKEN, timeouts())
                        .unwrap()
                        .with_headers([(variant.as_str(), MODEL_ID)]),
                    Err(AuthzenClientError::InvalidCustomHeader(_))
                ),
                "expected reserved header {variant:?} to be rejected"
            );
        }
    }

    // Case-insensitive duplicate rejection
    assert!(matches!(
        AuthzenClient::new(endpoint.clone(), TOKEN, timeouts())
            .unwrap()
            .with_headers([("X-Tenant", "a"), ("x-tenant", "b")]),
        Err(AuthzenClientError::InvalidCustomHeader(_))
    ));

    // Max header count exceeded
    let too_many: Vec<(String, String)> = (0..=MAX_AUTHZEN_CUSTOM_HEADERS)
        .map(|i| (format!("x-custom-{i}"), format!("val-{i}")))
        .collect();
    assert!(matches!(
        AuthzenClient::new(endpoint, TOKEN, timeouts())
            .unwrap()
            .with_headers(too_many),
        Err(AuthzenClientError::InvalidCustomHeader(_))
    ));
}

#[tokio::test]
async fn distinguishes_http_transport_and_timeout_failures() {
    let response =
        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let (endpoint, _) = server(response).await;
    let client = AuthzenClient::new(endpoint, TOKEN, timeouts()).unwrap();
    assert!(matches!(
        client.evaluate(&decision(Uuid::nil(), Protocol::Ssh)).await,
        Err(AuthzenClientError::HttpStatus(
            reqwest::StatusCode::SERVICE_UNAVAILABLE
        ))
    ));

    // Stalled listener (never reads or responds) -> Timeout
    let stalled_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = Url::parse(&format!(
        "http://{}/",
        stalled_listener.local_addr().unwrap()
    ))
    .unwrap();
    let client = AuthzenClient::new(
        endpoint,
        TOKEN,
        AuthzenTimeouts {
            request: Duration::from_millis(50),
            connect: Duration::from_millis(50),
        },
    )
    .unwrap();
    assert!(matches!(
        client.evaluate(&decision(Uuid::nil(), Protocol::Ssh)).await,
        Err(AuthzenClientError::Timeout)
    ));
    drop(stalled_listener);

    // Deterministic cross-OS transport failure (Windows-safe P3 fix):
    // Accept the TCP connection and drop immediately without writing any bytes,
    // avoiding Windows loopback SYN-retry timing exceeding connect timeout.
    let reset_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reset_addr = reset_listener.local_addr().unwrap();
    let reset_task = tokio::spawn(async move {
        if let Ok((stream, _)) = reset_listener.accept().await {
            drop(stream);
        }
    });
    let endpoint = Url::parse(&format!("http://{reset_addr}/")).unwrap();
    let client = AuthzenClient::new(endpoint, TOKEN, timeouts()).unwrap();
    assert!(matches!(
        client.evaluate(&decision(Uuid::nil(), Protocol::Ssh)).await,
        Err(AuthzenClientError::Transport(_))
    ));
    let _ = reset_task.await;
}

#[test]
fn bearer_token_is_validated_and_redacted() {
    let endpoint = Url::parse("https://pdp.example/access/v1/evaluation").unwrap();
    assert!(matches!(
        AuthzenClient::new(endpoint.clone(), "bad\ntoken", timeouts()),
        Err(AuthzenClientError::InvalidBearerToken)
    ));
    assert!(matches!(
        AuthzenClient::new(endpoint.clone(), "", timeouts()),
        Err(AuthzenClientError::InvalidBearerToken)
    ));
    for invalid_bearer in ["   ", "\t", "tok en", " token", "token ", "tok\ten"] {
        assert!(
            matches!(
                AuthzenClient::new(endpoint.clone(), invalid_bearer, timeouts()),
                Err(AuthzenClientError::InvalidBearerToken)
            ),
            "expected bearer token {invalid_bearer:?} to be rejected"
        );
    }
    for whitespace_only in ["", "   ", "\t"] {
        assert!(
            matches!(
                AuthzenClient::new_with_scheme(
                    endpoint.clone(),
                    whitespace_only,
                    AuthzenAuthScheme::Basic,
                    timeouts(),
                ),
                Err(AuthzenClientError::InvalidBearerToken)
            ),
            "expected Basic token {whitespace_only:?} to be rejected"
        );
    }

    let debug = format!(
        "{:?}",
        AuthzenClient::new(endpoint, TOKEN, timeouts()).unwrap()
    );
    assert!(debug.contains("[REDACTED]"));
    assert!(!debug.contains(TOKEN));
}

#[test]
fn debug_formatting_redacts_bearer_and_headers_across_all_types() {
    const SECRET_BEARER: &str = "super-secret-pdp-token-999";
    const SECRET_HEADER_VAL: &str = "01HZZZ-SENSITIVE-MODEL-VALUE-999";

    let mut headers = BTreeMap::new();
    headers.insert(
        "Openfga-Authorization-Model-Id".to_owned(),
        Secret::new(SECRET_HEADER_VAL.to_owned()),
    );

    let authz_config = AuthorizationConfig {
        mode: AuthorizationMode::External,
        authzen: Some(AuthzenYamlConfig {
            evaluation_endpoint: "https://pdp.example/access/v1/evaluation".to_owned(),
            resource_search_endpoint: Some(
                "https://pdp.example/access/v1/search/resource".to_owned(),
            ),
            evaluations_endpoint: None,
            auth_scheme: AuthzenAuthScheme::Bearer,
            bearer_token: Some(Secret::new(SECRET_BEARER.to_owned())),
            allow_insecure_http: false,
            action: "connect".to_owned(),
            resource_type: "target".to_owned(),
            native_approval_ttl_seconds: 600,
            headers,
            forward_claims: Vec::new(),
        }),
    };

    let cfg_debug = format!("{authz_config:?}");
    assert!(!cfg_debug.contains(SECRET_BEARER));
    assert!(!cfg_debug.contains(SECRET_HEADER_VAL));
    assert!(cfg_debug.contains("Openfga-Authorization-Model-Id"));

    let settings = AuthzenSettings::from_authorization_config(&authz_config)
        .unwrap()
        .unwrap();
    let settings_debug = format!("{settings:?}");
    assert!(!settings_debug.contains(SECRET_BEARER));
    assert!(!settings_debug.contains(SECRET_HEADER_VAL));
    assert!(settings_debug.contains("Openfga-Authorization-Model-Id"));
    assert!(settings_debug.contains("[REDACTED]"));

    let client = settings.build_client().unwrap();
    let client_debug = format!("{client:?}");
    assert!(!client_debug.contains(SECRET_BEARER));
    assert!(!client_debug.contains(SECRET_HEADER_VAL));
    assert!(client_debug.contains("openfga-authorization-model-id"));
    assert!(client_debug.contains("[REDACTED]"));
}

#[tokio::test]
async fn evaluate_batch_filters_targets_and_checks_length() {
    let allowed_id = Uuid::new_v4();
    let denied_id = Uuid::new_v4();
    let (endpoint, captured) = server(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"evaluations\":[{\"decision\":true},{\"decision\":false}]}",
    )
    .await;
    let client = AuthzenClient::new(endpoint.clone(), TOKEN, timeouts()).unwrap();
    let batch_req = AuthzenBatchEvaluationsRequest {
        endpoint: endpoint.clone(),
        subject: AuthzenSubject {
            issuer: "https://idp.example".to_owned(),
            sub: "alice-sub".to_owned(),
            groups: vec!["ops".to_owned()],
            extra_claims: BTreeMap::new(),
        },
        vocabulary: AuthzenTargetVocabulary::new("connect", "target").unwrap(),
        resources: vec![
            AuthzenTargetResource {
                target_id: allowed_id,
                protocol: Protocol::Http,
            },
            AuthzenTargetResource {
                target_id: denied_id,
                protocol: Protocol::Postgres,
            },
        ],
    };
    let ids = client.evaluate_batch(&batch_req).await.unwrap();
    assert_eq!(ids, vec![allowed_id]);

    let raw_req = captured.await.unwrap();
    let body = raw_req.split("\r\n\r\n").nth(1).unwrap();
    let sent: Value = serde_json::from_str(body).unwrap();
    assert_eq!(
        sent,
        json!({
            "subject": {
                "id": "alice-sub",
                "type": "user",
                "properties": { "issuer": "https://idp.example", "groups": ["ops"] }
            },
            "action": { "name": "connect" },
            "evaluations": [
                { "resource": { "id": allowed_id, "type": "target", "properties": { "protocol": "http" } } },
                { "resource": { "id": denied_id, "type": "target", "properties": { "protocol": "postgres" } } }
            ]
        })
    );

    let (mismatch_endpoint, _task) = server(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"evaluations\":[{\"decision\":true}]}",
    )
    .await;
    let mismatch_client =
        AuthzenClient::new(mismatch_endpoint.clone(), TOKEN, timeouts()).unwrap();
    let mut mismatch_req = batch_req;
    mismatch_req.endpoint = mismatch_endpoint;
    assert!(matches!(
        mismatch_client.evaluate_batch(&mismatch_req).await,
        Err(AuthzenClientError::BatchCountMismatch {
            expected: 2,
            actual: 1
        })
    ));
}

#[tokio::test]
async fn basic_auth_scheme_sends_basic_authorization_header() {
    let (endpoint, captured) =
        server("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"decision\":true}")
            .await;
    let client = AuthzenClient::new_with_scheme(
        endpoint,
        "topaz-api-key",
        AuthzenAuthScheme::Basic,
        timeouts(),
    )
    .unwrap();
    let req = AuthzenDecisionRequest::target(
        AuthzenSubject {
            issuer: "https://idp.example".to_owned(),
            sub: "alice-sub".to_owned(),
            groups: vec!["ops".to_owned()],
            extra_claims: BTreeMap::new(),
        },
        Uuid::new_v4(),
        Protocol::Http,
    );
    assert!(client.evaluate(&req).await.unwrap());
    let raw_req = captured.await.unwrap();
    assert!(
        raw_req
            .lines()
            .any(|line| line.to_ascii_lowercase().starts_with("authorization:")
                && line.ends_with("Basic topaz-api-key")),
        "expected RFC 7617 Basic auth header, got:\n{raw_req}"
    );
}

#[tokio::test]
async fn evaluate_batch_rejects_oversized_resource_list() {
    let endpoint = Url::parse("http://127.0.0.1:9999/access/v1/evaluation").unwrap();
    let batch_endpoint = Url::parse("http://127.0.0.1:9999/access/v1/evaluations").unwrap();
    let client = AuthzenClient::new(endpoint, "token", timeouts()).unwrap();
    let resources = (0..1_001)
        .map(|_| AuthzenTargetResource {
            target_id: Uuid::new_v4(),
            protocol: Protocol::Http,
        })
        .collect();
    let req = AuthzenBatchEvaluationsRequest {
        endpoint: batch_endpoint,
        subject: AuthzenSubject {
            issuer: "https://idp.example".to_owned(),
            sub: "alice-sub".to_owned(),
            groups: vec!["ops".to_owned()],
            extra_claims: BTreeMap::new(),
        },
        vocabulary: AuthzenTargetVocabulary::protocol_default(Protocol::Http),
        resources,
    };
    let err = client.evaluate_batch(&req).await;
    assert!(matches!(
        err,
        Err(AuthzenClientError::ResultLimitExceeded(1_000))
    ));
}

#[test]
fn generic_request_projects_the_typed_target_and_verified_subject() {
    let target_id = Uuid::parse_str("8d6e5de4-305f-4ade-b76b-2aa92645bdaa").unwrap();
    let request = decision(target_id, Protocol::Http);

    assert_eq!(request.resource.target_id, target_id);
    assert_eq!(request.resource.protocol, Protocol::Http);
    assert_eq!(request.subject, subject());
    assert_eq!(
        serde_json::to_value(EvaluationRequest::from(&request)).unwrap(),
        json!({
            "subject": {
                "type": "user",
                "id": "verified-user-42",
                "properties": {
                    "issuer": "https://issuer.example",
                    "groups": ["ops", "ssh-users"]
                }
            },
            "action": { "name": "connect" },
            "resource": {
                "type": "target",
                "id": "8d6e5de4-305f-4ade-b76b-2aa92645bdaa",
                "properties": {
                    "protocol": "http"
                }
            }
        })
    );
}

#[test]
fn every_protocol_mode_has_an_explicit_resource_namespace() {
    let modes = [
        (Protocol::Http, "http"),
        (Protocol::Ssh, "ssh"),
        (Protocol::MySql, "mysql"),
        (Protocol::Postgres, "postgres"),
        (Protocol::Kubernetes, "kubernetes"),
        (Protocol::Vnc, "vnc"),
        (Protocol::Rdp, "rdp"),
    ];

    for (protocol, expected_protocol) in modes {
        let request = decision(Uuid::nil(), protocol);
        let projection = serde_json::to_value(EvaluationRequest::from(&request)).unwrap();
        assert_eq!(projection["resource"]["type"], "target");
        assert_eq!(
            projection["resource"]["properties"]["protocol"],
            expected_protocol
        );
    }
}

#[test]
fn ssh_projection_preserves_the_existing_openfga_contract() {
    let request = decision(Uuid::nil(), Protocol::Ssh);
    let projection = serde_json::to_value(EvaluationRequest::from(&request)).unwrap();

    assert_eq!(projection["action"], json!({ "name": "connect" }));
    assert_eq!(projection["resource"]["type"], "target");
    assert_eq!(projection["resource"]["properties"]["protocol"], "ssh");
    assert!(projection.get("context").is_none());
}
