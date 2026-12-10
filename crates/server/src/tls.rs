//! Direct TLS (`control_plane.tls.mode = "file"`) powered by `rustls` (F17: T-17.4).
//!
//! Zero OpenSSL dependency: uses `rustls` with the `ring` crypto provider and PEM loading
//! from `rustls-pki-types`. Each accepted TCP connection performs its TLS handshake in its
//! own spawned task with a bounded handshake timeout so slow peers cannot stall the listener.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls::ServerConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

use crate::logging::{Logger, field};

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Load a PEM certificate chain and private key from disk and build a `rustls` `TlsAcceptor`.
pub fn load_tls_acceptor(cert_path: &Path, key_path: &Path) -> Result<TlsAcceptor, String> {
    let cert_bytes = std::fs::read(cert_path).map_err(|e| {
        format!(
            "failed to read TLS cert_file '{}': {e}",
            cert_path.display()
        )
    })?;
    let key_bytes = std::fs::read(key_path)
        .map_err(|e| format!("failed to read TLS key_file '{}': {e}", key_path.display()))?;
    build_tls_acceptor_from_pem(&cert_bytes, &key_bytes)
}

/// Build a `TlsAcceptor` from PEM-encoded certificate chain and private key bytes.
pub fn build_tls_acceptor_from_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<TlsAcceptor, String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("failed to parse TLS certificate PEM: {e}"))?;
    if certs.is_empty() {
        return Err("TLS cert_file contains no certificates".to_string());
    }

    let key = PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|e| format!("failed to parse TLS private key PEM: {e}"))?;

    // `ring` is deliberately selected over `aws-lc-rs` to keep zero CMake/OpenSSL build dependencies;
    // `rustls` marks `ring::default_provider` deprecated solely due to lack of post-quantum key exchange.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("failed to configure TLS protocol versions: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("invalid TLS certificate/key pair: {e}"))?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

const TLS_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);

/// Serve an Axum `Router` over TLS (`rustls` + HTTP/1.1), injecting `ConnectInfo<SocketAddr>`.
pub async fn serve_tls(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    app: Router,
    logger: Arc<Logger>,
) -> std::io::Result<()> {
    serve_tls_with_shutdown(listener, acceptor, app, logger, std::future::pending()).await
}

/// Serve an Axum `Router` over TLS with graceful accept-loop shutdown on `shutdown` (AUD-T5-02).
pub async fn serve_tls_with_shutdown<F>(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    app: Router,
    logger: Arc<Logger>,
    shutdown: F,
) -> std::io::Result<()>
where
    F: std::future::Future<Output = ()> + Send,
{
    tokio::pin!(shutdown);
    loop {
        let (tcp, peer_addr) = tokio::select! {
            _ = &mut shutdown => {
                logger.info("control plane TLS listener shutting down", &[]);
                return Ok(());
            }
            accepted = listener.accept() => accepted?,
        };
        let acceptor = acceptor.clone();
        let app = app.clone();
        let logger = logger.clone();
        tokio::spawn(async move {
            let tls_stream =
                match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        logger.debug(
                            "control plane TLS handshake failed",
                            &[
                                field("peer", &peer_addr.to_string()),
                                field("error", &e.to_string()),
                            ],
                        );
                        return;
                    }
                    Err(_) => {
                        logger.debug(
                            "control plane TLS handshake timed out",
                            &[field("peer", &peer_addr.to_string())],
                        );
                        return;
                    }
                };

            let io = TokioIo::new(tls_stream);
            let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                let app = app.clone();
                async move {
                    let mut axum_req = req.map(Body::new);
                    axum_req.extensions_mut().insert(ConnectInfo(peer_addr));
                    app.oneshot(axum_req).await
                }
            });

            if let Err(e) = hyper::server::conn::http1::Builder::new()
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(TLS_HEADER_READ_TIMEOUT)
                .serve_connection(io, svc)
                .await
            {
                logger.debug(
                    "control plane TLS HTTP connection closed",
                    &[
                        field("peer", &peer_addr.to_string()),
                        field("error", &e.to_string()),
                    ],
                );
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, Level, TlsMode};
    use crate::control;
    use crate::http;
    use crate::tools::ToolRuntime;
    use rustls::RootCertStore;
    use rustls_pki_types::ServerName;
    use std::io::{Read, Write};

    // Test-only ECDSA P-256 CA + end-entity cert (SAN: localhost, 127.0.0.1, valid until 2126).
    const TEST_CA_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBoTCCAUegAwIBAgIUXbHsOPElwNf9b0yn/JGwCW/aaqMwCgYIKoZIzj0EAwIw\n\
HTEbMBkGA1UEAwwSTUNQIFN0dWRpbyBUZXN0IENBMCAXDTI2MTIwNjA5MDc1OFoY\n\
DzIxMjYxMTEyMDkwNzU4WjAdMRswGQYDVQQDDBJNQ1AgU3R1ZGlvIFRlc3QgQ0Ew\n\
WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQ7wfbqbbC+W5zox6wuj4I52Oromzy/\n\
0FOHMoG8NXgJHjEPwLimIphddlyb0NlSAPGIdKXFpv1Iml3WW5mUu2qno2MwYTAd\n\
BgNVHQ4EFgQUve0Ttie2q0KTHnbLdylkH8iwubQwHwYDVR0jBBgwFoAUve0Ttie2\n\
q0KTHnbLdylkH8iwubQwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYw\n\
CgYIKoZIzj0EAwIDSAAwRQIhAOqfKwOCwqf+37fPzJAXuC3UXWBtbOfaWYDLmSwC\n\
9AgZAiAZ5ePsJaT4Wn5bVskSduzy2aYouncxrkSRMbgT4guFHA==\n\
-----END CERTIFICATE-----\n";

    const TEST_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIByDCCAW6gAwIBAgIUc5+Dfv36IF9t1CEGcAleVMsw9KcwCgYIKoZIzj0EAwIw\n\
HTEbMBkGA1UEAwwSTUNQIFN0dWRpbyBUZXN0IENBMCAXDTI2MTIwNjA5MDc1OFoY\n\
DzIxMjYxMTEyMDkwNzU4WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjO\n\
PQIBBggqhkjOPQMBBwNCAARVGVsYhieRxGubejI1AayCiJoogMeKk8oDNBrBMaxm\n\
2KE0UBhJ9Uv5EB26LpR6mQpZMHeon+48cxbjrI5zWTdko4GSMIGPMAwGA1UdEwEB\n\
/wQCMAAwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMBoGA1Ud\n\
EQQTMBGCCWxvY2FsaG9zdIcEfwAAATAdBgNVHQ4EFgQUDJ7/Zkhh36nQVyhzlUFP\n\
SBak+iUwHwYDVR0jBBgwFoAUve0Ttie2q0KTHnbLdylkH8iwubQwCgYIKoZIzj0E\n\
AwIDSAAwRQIgOG72n8MCi14zOhCnibNjH0DmUBNWz1jHwOzO9Gszbb8CIQCDCqu/\n\
FFzgf0dayLpiSpTK/G1ZVrV9s4XkXBGdfMpm7w==\n\
-----END CERTIFICATE-----\n";

    const TEST_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg2DLvYDJuI7mDPp5q\n\
YROda72sFjiIEBZDGRnK0Hs0aBehRANCAARVGVsYhieRxGubejI1AayCiJoogMeK\n\
k8oDNBrBMaxm2KE0UBhJ9Uv5EB26LpR6mQpZMHeon+48cxbjrI5zWTdk\n\
-----END PRIVATE KEY-----\n";

    #[test]
    fn tls_acceptor_loads_valid_pem_and_rejects_corrupt() {
        assert!(
            build_tls_acceptor_from_pem(TEST_CERT_PEM.as_bytes(), TEST_KEY_PEM.as_bytes()).is_ok()
        );
        assert!(build_tls_acceptor_from_pem(b"not a cert", TEST_KEY_PEM.as_bytes()).is_err());
        assert!(build_tls_acceptor_from_pem(TEST_CERT_PEM.as_bytes(), b"not a key").is_err());
        assert!(
            load_tls_acceptor(
                Path::new("/nonexistent/cert.pem"),
                Path::new("/nonexistent/key.pem")
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn f17_tls_file_mode_handshake_sends_hsts_and_secure_cookie() {
        let dir = std::env::temp_dir().join(format!(
            "mcp-studio-f17-tls-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, TEST_CERT_PEM).unwrap();
        std::fs::write(&key_path, TEST_KEY_PEM).unwrap();

        let db_path = dir.join("t.db");
        let db = mcp_studio_storage::db::Db::open(&db_path).unwrap();
        mcp_studio_storage::db::migrate(&db, &db_path, &dir.join("b"), 1).unwrap();
        let rt = ToolRuntime::new(db, 60_000);

        let bind_addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
        let listener = TcpListener::bind(bind_addr).await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let cfg = Config {
            control_plane_port: port,
            control_plane_tls_mode: TlsMode::File,
            control_plane_tls_cert_file: Some(cert_path.clone()),
            control_plane_tls_key_file: Some(key_path.clone()),
            ..Default::default()
        };

        let logger = Arc::new(Logger::new(Level::Error));
        let state = http::build_state(
            &cfg,
            &dir.to_string_lossy(),
            rt,
            Some("setup-tls-tok"),
            logger.clone(),
        );
        let app = control::router(state);
        let acceptor = load_tls_acceptor(&cert_path, &key_path).unwrap();

        let server_task = tokio::spawn(async move {
            let _ = serve_tls(listener, acceptor, app, logger).await;
        });

        // Build rustls client trusting only our test CA cert
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(TEST_CA_PEM.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        #[allow(deprecated)]
        let client_provider = Arc::new(rustls::crypto::ring::default_provider());
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(client_provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );

        let host_hdr = format!("localhost:{port}");

        // 1. GET /healthz over TLS -> 200 OK + HSTS header
        let cfg1 = client_cfg.clone();
        let host1 = host_hdr.clone();
        let resp_str = tokio::task::spawn_blocking(move || {
            let conn =
                rustls::ClientConnection::new(cfg1, ServerName::try_from("localhost").unwrap())
                    .unwrap();
            let sock = std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, sock);
            let req =
                format!("GET /healthz HTTP/1.1\r\nHost: {host1}\r\nConnection: close\r\n\r\n");
            tls.write_all(req.as_bytes()).unwrap();
            tls.flush().unwrap();
            let mut resp = Vec::new();
            let _ = tls.read_to_end(&mut resp);
            String::from_utf8_lossy(&resp).into_owned()
        })
        .await
        .unwrap();
        assert!(resp_str.starts_with("HTTP/1.1 200"), "{resp_str}");
        assert!(
            resp_str
                .to_ascii_lowercase()
                .contains("strict-transport-security: max-age=31536000; includesubdomains"),
            "missing HSTS header: {resp_str}"
        );

        // 2. POST /api/v1/setup over TLS -> 201 Created + Set-Cookie with Secure attribute
        let cfg2 = client_cfg.clone();
        let host2 = host_hdr.clone();
        let resp2_str = tokio::task::spawn_blocking(move || {
            let conn = rustls::ClientConnection::new(
                cfg2,
                ServerName::try_from("localhost").unwrap(),
            )
            .unwrap();
            let sock = std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, sock);
            let body = serde_json::json!({
                "username": "admin",
                "display_name": "Admin",
                "password": "StrongPassword!2026"
            })
            .to_string();
            let setup_req = format!(
                "POST /api/v1/setup HTTP/1.1\r\nHost: {host2}\r\nOrigin: https://{host2}\r\nX-Setup-Token: setup-tls-tok\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            tls.write_all(setup_req.as_bytes()).unwrap();
            tls.flush().unwrap();
            let mut resp = Vec::new();
            let _ = tls.read_to_end(&mut resp);
            String::from_utf8_lossy(&resp).into_owned()
        })
        .await
        .unwrap();
        assert!(resp2_str.starts_with("HTTP/1.1 201"), "{resp2_str}");
        assert!(
            resp2_str
                .to_ascii_lowercase()
                .contains("set-cookie: mcp_studio_session=")
                && resp2_str.to_ascii_lowercase().contains("; secure"),
            "expected Secure session cookie over TLS: {resp2_str}"
        );

        server_task.abort();
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn aud_t5_02_serve_tls_with_shutdown_exits_cleanly() {
        let acceptor =
            build_tls_acceptor_from_pem(TEST_CERT_PEM.as_bytes(), TEST_KEY_PEM.as_bytes()).unwrap();
        let bind_addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
        let listener = TcpListener::bind(bind_addr).await.unwrap();
        let logger = Arc::new(Logger::new(Level::Error));
        let app = Router::new();

        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let handle = tokio::spawn(async move {
            serve_tls_with_shutdown(listener, acceptor, app, logger, async move {
                let _ = rx.await;
            })
            .await
        });

        let _ = tx.send(());
        let res = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("serve_tls_with_shutdown must stop promptly on shutdown signal")
            .expect("serve_tls_with_shutdown task must not panic");
        assert!(res.is_ok(), "expected Ok(()), got {res:?}");
    }
}
