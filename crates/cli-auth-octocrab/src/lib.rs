//! Adapter turning [`cli_auth_traits::TransportSpec`] into an [`octocrab::Octocrab`] client.
//!
//! Supports direct TLS bearer authentication, anonymous direct HTTPS, and plain HTTP/1.1 over a
//! Unix domain socket via [`UdsConnector`] (preserving `Host: api.github.com` rather than using
//! `hyperlocal`'s hex-encoded URI authority).
#![forbid(unsafe_code)]

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use cli_auth_traits::TransportSpec;
use http::header::{AUTHORIZATION, HeaderValue, USER_AGENT};
use hyper::rt::{Read, ReadBufCursor, Write};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::{Connected, Connection};
use hyper_util::rt::{TokioExecutor, TokioIo};
use octocrab::service::middleware::base_uri::BaseUriLayer;
use octocrab::service::middleware::extra_headers::ExtraHeadersLayer;
use octocrab::service::middleware::retry::RetryConfig;
use octocrab::{AuthState, Octocrab, OctocrabBuilder};
use secrecy::ExposeSecret;
use thiserror::Error;
use tokio::net::UnixStream;

/// Errors returned while constructing an [`Octocrab`] client from a [`TransportSpec`].
#[derive(Debug, Error)]
pub enum AdapterError {
    /// Underlying `octocrab` builder error.
    #[error("failed to build octocrab client: {0}")]
    Octocrab(#[from] octocrab::Error),
    /// Invalid URI in `TransportSpec::api_base`.
    #[error("invalid API base URI: {0}")]
    InvalidUri(#[from] http::uri::InvalidUri),
    /// Invalid HTTP header value (for example `authorization` or `user_agent`).
    #[error("invalid HTTP header value: {0}")]
    InvalidHeader(#[from] http::header::InvalidHeaderValue),
}

/// Builds an [`Octocrab`] client from `spec` using the default `"cli-plugins"` User-Agent and
/// [`RetryConfig::None`].
///
/// # Errors
/// Returns [`AdapterError`] if the base URI, headers, or `octocrab` client fail to build.
pub fn octocrab_from(
    spec: &TransportSpec,
    rt: &tokio::runtime::Runtime,
) -> Result<Octocrab, AdapterError> {
    octocrab_from_with_user_agent(spec, "cli-plugins", rt)
}

/// Builds an [`Octocrab`] client from `spec` with a custom `User-Agent` header and
/// [`RetryConfig::None`] (avoiding `octocrab`'s `OctoBody` replay bug, tracked by the offline
/// retirement canary test `octocrab_retry_body_replay_retirement_canary`).
///
/// # Errors
/// Returns [`AdapterError`] if the base URI, headers, or `octocrab` client fail to build.
pub fn octocrab_from_with_user_agent(
    spec: &TransportSpec,
    user_agent: &str,
    rt: &tokio::runtime::Runtime,
) -> Result<Octocrab, AdapterError> {
    let _guard = rt.enter();
    match spec {
        TransportSpec::DirectBearer { api_base, token } => Octocrab::builder()
            .base_uri(api_base.as_str())?
            .personal_token(token.expose_secret().to_owned())
            .add_retry_config(RetryConfig::None)
            .build()
            .map_err(AdapterError::from),
        TransportSpec::Anonymous { api_base } => Octocrab::builder()
            .base_uri(api_base.as_str())?
            .add_retry_config(RetryConfig::None)
            .build()
            .map_err(AdapterError::from),
        TransportSpec::UnixSocketProxy {
            socket,
            api_base,
            authorization,
        } => {
            let client =
                Client::builder(TokioExecutor::new()).build(UdsConnector::new(socket.clone()));
            let headers = Arc::new(vec![
                (USER_AGENT, HeaderValue::from_str(user_agent)?),
                (AUTHORIZATION, HeaderValue::from_str(authorization)?),
            ]);
            let base_uri: http::Uri = api_base.as_str().parse()?;
            let Ok(octo) = OctocrabBuilder::new_empty()
                .with_service(client)
                .with_layer(&BaseUriLayer::new(base_uri))
                .with_layer(&ExtraHeadersLayer::new(headers))
                .with_auth(AuthState::None)
                .build();
            Ok(octo)
        }
    }
}

/// Dials a fixed Unix domain socket regardless of the request URI, preserving `Host: api.github.com`.
#[derive(Debug, Clone)]
pub struct UdsConnector {
    path: Arc<Path>,
}

impl UdsConnector {
    /// Creates a [`UdsConnector`] targeting `path`.
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self {
            path: Arc::from(path),
        }
    }

    /// Returns the Unix socket path dialed by this connector.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl tower::Service<http::Uri> for UdsConnector {
    type Response = UdsIo;
    type Error = std::io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<UdsIo, std::io::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _dst: http::Uri) -> Self::Future {
        let path = Arc::clone(&self.path);
        Box::pin(async move { UnixStream::connect(&*path).await.map(UdsIo::new) })
    }
}

/// Safe wrapper over [`TokioIo<UnixStream>`] implementing `hyper` I/O and `hyper-util` [`Connection`].
#[derive(Debug)]
pub struct UdsIo {
    inner: TokioIo<UnixStream>,
}

impl UdsIo {
    /// Wraps a connected [`UnixStream`].
    #[must_use]
    pub fn new(stream: UnixStream) -> Self {
        Self {
            inner: TokioIo::new(stream),
        }
    }
}

impl Connection for UdsIo {
    fn connected(&self) -> Connected {
        Connected::new()
    }
}

impl Read for UdsIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: ReadBufCursor<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl Write for UdsIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cli_auth_traits::ApiBase;
    use secrecy::SecretString;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UnixListener};
    use tokio::sync::oneshot;

    #[test]
    fn builds_direct_bearer_and_anonymous_clients() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let bearer = TransportSpec::DirectBearer {
            api_base: ApiBase::github_https(),
            token: SecretString::from("test-token"),
        };
        assert!(octocrab_from(&bearer, &rt).is_ok());

        let anon = TransportSpec::Anonymous {
            api_base: ApiBase::github_https(),
        };
        assert!(octocrab_from(&anon, &rt).is_ok());
    }

    #[test]
    fn uds_proxy_preserves_host_header_and_placeholder_authorization() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let sock_path = std::env::temp_dir().join(format!("oc-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock_path);

        let spec = TransportSpec::UnixSocketProxy {
            socket: sock_path.clone(),
            api_base: ApiBase::github_http(),
            authorization: "token credentinel-placeholder".to_owned(),
        };
        let octo = octocrab_from_with_user_agent(&spec, "git-marshal", &rt).unwrap();

        let received = rt.block_on(async {
            let listener = UnixListener::bind(&sock_path).unwrap();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let response = "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n{}";
                stream.write_all(response.as_bytes()).await.unwrap();
                req
            });

            let _val: serde_json::Value = octo.get("/zen", None::<&()>).await.unwrap();
            server.await.unwrap()
        });

        let _ = std::fs::remove_file(&sock_path);
        let lower = received.to_ascii_lowercase();
        assert!(
            lower.contains("host: api.github.com\r\n"),
            "raw req: {received}"
        );
        assert!(
            lower.contains("authorization: token credentinel-placeholder\r\n"),
            "raw req: {received}"
        );
        assert!(
            lower.contains("user-agent: git-marshal\r\n"),
            "raw req: {received}"
        );
    }

    #[derive(Debug, PartialEq, Eq)]
    enum CanaryOutcome {
        StillBroken(String),
        Fixed,
        Inconclusive(String),
    }

    fn parse_content_length(headers: &str) -> usize {
        headers
            .lines()
            .find_map(|line| {
                let (name, val) = line.split_once(':')?;
                if name.trim().eq_ignore_ascii_case("content-length") {
                    val.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0)
    }

    async fn read_http_request_body(stream: &mut TcpStream) -> Option<String> {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let header_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&chunk[..n]);
        };

        let header_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
        let content_len = parse_content_length(&header_str);
        while buf.len() < header_end + content_len {
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }

        let body_end = (header_end + content_len).min(buf.len());
        Some(String::from_utf8_lossy(&buf[header_end..body_end]).into_owned())
    }

    fn classify_retry_canary(
        expected_body: &str,
        received_bodies: &[String],
        request_succeeded: bool,
    ) -> CanaryOutcome {
        let Some(first_body) = received_bodies.first() else {
            return CanaryOutcome::Inconclusive(
                "loopback server never received attempt 1".to_owned(),
            );
        };
        if first_body != expected_body {
            return CanaryOutcome::Inconclusive(format!(
                "attempt 1 body {first_body:?} did not match expected {expected_body:?}"
            ));
        }

        match received_bodies.get(1) {
            Some(second_body) if second_body == expected_body && request_succeeded => {
                CanaryOutcome::Fixed
            }
            Some(second_body) => CanaryOutcome::StillBroken(format!(
                "attempt 2 replayed corrupted/empty body {second_body:?} instead of {expected_body:?}"
            )),
            None if !request_succeeded => CanaryOutcome::StillBroken(
                "retry aborted with client error after 503 instead of replaying body".to_owned(),
            ),
            None => CanaryOutcome::Inconclusive(
                "client reported success after 503 without issuing attempt 2".to_owned(),
            ),
        }
    }

    /// Upstream workaround retirement canary for `octocrab`'s `OctoBody` replay bug.
    ///
    /// Exercises `Octocrab::builder()` directly with `RetryConfig::Simple(2)` (bypassing this
    /// crate's `RetryConfig::None` workaround) against an offline loopback HTTP/1.1 server that
    /// answers `503 Service Unavailable` on attempt 1 and `200 OK` on attempt 2 for a JSON POST.
    ///
    /// Because `octocrab 0.44` implements `Clone for OctoBody` by cloning `Arc<RwLock<BoxBody>>`,
    /// attempt 1 drains the shared body so attempt 2 transmits an empty body. When an upstream
    /// `octocrab` upgrade fixes `OctoBody` replay, this test fails with retirement instructions.
    #[test]
    fn octocrab_retry_body_replay_retirement_canary() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let payload = serde_json::json!({ "canary": "octocrab-retry-body-replay" });
        let expected_body = serde_json::to_string(&payload).unwrap();

        let (received_bodies, request_succeeded) = rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

            let server = tokio::spawn(async move {
                let mut bodies = Vec::new();
                for attempt in 0..2usize {
                    let accepted = tokio::select! {
                        res = listener.accept() => res.ok(),
                        _ = &mut shutdown_rx => None,
                    };
                    let Some((mut stream, _)) = accepted else {
                        break;
                    };
                    let Some(body) = read_http_request_body(&mut stream).await else {
                        break;
                    };
                    bodies.push(body);

                    let response = if attempt == 0 {
                        "HTTP/1.1 503 Service Unavailable\r\ncontent-type: application/json\r\ncontent-length: 25\r\nconnection: close\r\n\r\n{\"message\":\"unavailable\"}"
                    } else {
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 11\r\nconnection: close\r\n\r\n{\"ok\":true}"
                    };
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.shutdown().await;
                }
                bodies
            });

            let octo = Octocrab::builder()
                .base_uri(format!("http://{addr}"))
                .unwrap()
                .add_retry_config(RetryConfig::Simple(2))
                .build()
                .unwrap();

            let result: Result<serde_json::Value, octocrab::Error> =
                octo.post("/canary", Some(&payload)).await;
            let _ = shutdown_tx.send(());
            let bodies = server.await.unwrap();
            (bodies, result.is_ok())
        });

        match classify_retry_canary(&expected_body, &received_bodies, request_succeeded) {
            CanaryOutcome::StillBroken(_reason) => {
                // Confirmed: upstream `octocrab` still drops/corrupts POST bodies on retry.
                // Keep `RetryConfig::None` in `octocrab_from_with_user_agent`.
            }
            CanaryOutcome::Fixed => {
                panic!(
                    "UPSTREAM WORKAROUND RETIREMENT CANARY [FIXED]: upstream `octocrab` now replays \
                     POST bodies cleanly across `RetryConfig::Simple` retries! Delete `.add_retry_config(RetryConfig::None)` \
                     in `crates/cli-auth-octocrab/src/lib.rs` (`octocrab_from_with_user_agent`) and retire \
                     `octocrab_retry_body_replay_retirement_canary`."
                );
            }
            CanaryOutcome::Inconclusive(reason) => {
                panic!(
                    "UPSTREAM WORKAROUND RETIREMENT CANARY [INCONCLUSIVE]: {reason} \
                     (received_bodies={received_bodies:?}, request_succeeded={request_succeeded})"
                );
            }
        }
    }
}
