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
/// [`RetryConfig::None`] (avoiding `octocrab`'s `OctoBody` replay bug).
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
    use tokio::net::UnixListener;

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
}
