//! `pull_manifest_raw_capped` refuses a manifest past the caller's ceiling while it reads the
//! body, and reports a non-200 answer as the registry error it is, whatever its body size.
use std::net::SocketAddr;

use axum::body::Body;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{routing::get, Router};
use futures_util::stream;
use oci_client::client::{ClientConfig, ClientProtocol};
use oci_client::errors::OciDistributionError;
use oci_client::secrets::RegistryAuth;
use oci_client::{Client, Reference};
use tokio::{net::TcpListener, task::JoinHandle};

const CAP: u64 = 64 * 1024;
const ACCEPT: &[&str] = &["application/vnd.oci.image.manifest.v1+json"];

fn body_of(len: u64) -> Vec<u8> {
    vec![b' '; len as usize]
}

fn json(body: Vec<u8>) -> Response {
    ([("content-type", "application/json")], body).into_response()
}

async fn declared_over() -> Response {
    json(body_of(CAP + 1))
}

async fn chunked_over() -> Response {
    let chunks = stream::iter((0..65).map(|_| Ok::<_, std::io::Error>(vec![b' '; 1024])));
    Response::builder()
        .header("content-type", "application/json")
        .body(Body::from_stream(chunks))
        .unwrap()
}

async fn exactly_at() -> Response {
    json(body_of(CAP))
}

async fn one_under() -> Response {
    json(body_of(CAP - 1))
}

/// A 404 whose body is far past every cap a caller passes below.
async fn not_found_large() -> Response {
    (
        StatusCode::NOT_FOUND,
        [("content-type", "text/html")],
        body_of(2 * 1024 * 1024),
    )
        .into_response()
}

async fn not_found_envelope() -> Response {
    (
        StatusCode::NOT_FOUND,
        [("content-type", "application/json")],
        r#"{"errors":[{"code":"MANIFEST_UNKNOWN","message":"manifest unknown","detail":null}]}"#,
    )
        .into_response()
}

struct Registry {
    handle: JoinHandle<()>,
    server: String,
}

impl Drop for Registry {
    fn drop(&mut self) {
        self.handle.abort()
    }
}

impl Registry {
    async fn new() -> Self {
        let app = Router::new()
            .route("/v2/declared/manifests/{r}", get(declared_over))
            .route("/v2/chunked/manifests/{r}", get(chunked_over))
            .route("/v2/exact/manifests/{r}", get(exactly_at))
            .route("/v2/under/manifests/{r}", get(one_under))
            .route("/v2/large404/manifests/{r}", get(not_found_large))
            .route("/v2/envelope/manifests/{r}", get(not_found_envelope));
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let server = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self { handle, server }
    }

    async fn pull(&self, repository: &str, cap: u64) -> Result<bytes::Bytes, OciDistributionError> {
        let client = Client::new(ClientConfig {
            protocol: ClientProtocol::Http,
            ..Default::default()
        });
        let reference: Reference = format!("{}/{repository}:1.0.0", self.server)
            .parse()
            .unwrap();
        client
            .pull_manifest_raw_capped(&reference, &RegistryAuth::Anonymous, ACCEPT, cap)
            .await
            .map(|(body, _)| body)
    }
}

#[tokio::test]
async fn a_declared_length_over_the_cap_is_refused() {
    let error = Registry::new()
        .await
        .pull("declared", CAP)
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            OciDistributionError::ResponseTooLargeError { limit: CAP, .. }
        ),
        "{error}"
    );
}

#[tokio::test]
async fn a_chunked_body_over_the_cap_is_refused_while_it_is_read() {
    let error = Registry::new()
        .await
        .pull("chunked", CAP)
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            OciDistributionError::ResponseTooLargeError { limit: CAP, .. }
        ),
        "{error}"
    );
}

#[tokio::test]
async fn a_body_exactly_at_the_cap_is_accepted() {
    let body = Registry::new().await.pull("exact", CAP).await.unwrap();
    assert_eq!(body.len() as u64, CAP);
}

#[tokio::test]
async fn a_body_one_byte_under_the_cap_is_accepted() {
    let body = Registry::new().await.pull("under", CAP).await.unwrap();
    assert_eq!(body.len() as u64, CAP - 1);
}

#[tokio::test]
async fn a_large_not_found_body_is_the_registry_error_not_a_size_refusal() {
    let registry = Registry::new().await;
    for cap in [CAP, 8 * 1024 * 1024] {
        let error = registry.pull("large404", cap).await.unwrap_err();
        assert!(
            matches!(error, OciDistributionError::ServerError { code: 404, .. }),
            "cap {cap}: expected the 404 as a server error, got: {error}"
        );
    }
}

#[tokio::test]
async fn a_not_found_envelope_keeps_its_registry_error_under_a_small_cap() {
    let error = Registry::new()
        .await
        .pull("envelope", 16)
        .await
        .unwrap_err();
    assert!(
        matches!(error, OciDistributionError::ServerError { code: 404, .. }),
        "a truncated envelope still reports the status: {error}"
    );
}
