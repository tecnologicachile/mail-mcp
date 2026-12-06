//! Trust anchors for outbound TLS (IMAP, SMTP and HTTPS).
//!
//! Every connection trusts the bundled Mozilla roots (`webpki-roots`). Two
//! opt-in settings add roots on top, never replace them, and never relax
//! certificate validation:
//!
//! - `MAIL_TLS_USE_NATIVE_CERTS=true`: the operating system's trust store
//!   (via `rustls-native-certs`, which reads `SSL_CERT_FILE` / `SSL_CERT_DIR`
//!   instead when they are set).
//! - `MAIL_TLS_CA_BUNDLE=/path/ca.pem`: one or more PEM certificates.
//!
//! With neither set nothing is read from disk and the trust set is the same
//! as before these settings existed.

use std::path::Path;
use std::sync::{Arc, OnceLock};

use lettre::transport::smtp::client::{Certificate, CertificateStore, TlsParameters};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;

use crate::config::TlsTrustConfig;
use crate::errors::{AppError, AppResult};

/// Roots added to the bundled Mozilla set, by source.
#[derive(Debug, Default)]
pub struct ExtraRoots {
    /// Usable certificates from the operating system store.
    pub native: Vec<CertificateDer<'static>>,
    /// Certificates from `MAIL_TLS_CA_BUNDLE`.
    pub bundle: Vec<CertificateDer<'static>>,
}

impl ExtraRoots {
    fn all(&self) -> impl Iterator<Item = &CertificateDer<'static>> {
        self.native.iter().chain(&self.bundle)
    }
}

/// Load the extra roots the settings ask for.
///
/// Native store problems are warnings: the bundled roots still apply. A CA
/// bundle that was asked for but cannot be used is an error.
///
/// # Errors
///
/// `InvalidInput` when the bundle cannot be read, holds no PEM certificate,
/// or holds a certificate that cannot be a trust anchor.
pub fn load_extra_roots(config: &TlsTrustConfig) -> AppResult<ExtraRoots> {
    let mut extra = ExtraRoots::default();
    if config.use_native_certs {
        let result = rustls_native_certs::load_native_certs();
        for error in &result.errors {
            tracing::warn!("MAIL_TLS_USE_NATIVE_CERTS: {error}");
        }
        let mut probe = RootCertStore::empty();
        for cert in result.certs {
            if probe.add(cert.clone()).is_ok() {
                extra.native.push(cert);
            }
        }
        if extra.native.is_empty() {
            tracing::warn!(
                "MAIL_TLS_USE_NATIVE_CERTS: no usable certificate in the operating system trust store"
            );
        }
    }
    if let Some(path) = &config.ca_bundle {
        extra.bundle = load_bundle(path)?;
    }
    Ok(extra)
}

fn load_bundle(path: &Path) -> AppResult<Vec<CertificateDer<'static>>> {
    let shown = path.display();
    let certs = CertificateDer::pem_file_iter(path)
        .and_then(|iter| iter.collect::<Result<Vec<_>, _>>())
        .map_err(|e| AppError::InvalidInput(format!("MAIL_TLS_CA_BUNDLE {shown}: {e}")))?;
    if certs.is_empty() {
        return Err(AppError::InvalidInput(format!(
            "MAIL_TLS_CA_BUNDLE {shown}: no PEM certificate found"
        )));
    }
    let mut probe = RootCertStore::empty();
    for (index, cert) in certs.iter().enumerate() {
        probe.add(cert.clone()).map_err(|e| {
            AppError::InvalidInput(format!(
                "MAIL_TLS_CA_BUNDLE {shown}: certificate {} is not usable as a root: {e}",
                index + 1
            ))
        })?;
    }
    Ok(certs)
}

/// Extra roots set by [`install`]; empty until then.
static EXTRA: OnceLock<Vec<CertificateDer<'static>>> = OnceLock::new();
static IMAP: OnceLock<Arc<ClientConfig>> = OnceLock::new();
static HTTP: OnceLock<reqwest::Client> = OnceLock::new();

fn extra() -> &'static [CertificateDer<'static>] {
    EXTRA.get_or_init(Vec::new)
}

fn build_http(extra: &[CertificateDer<'static>]) -> AppResult<reqwest::Client> {
    if extra.is_empty() {
        return Ok(reqwest::Client::new());
    }
    let mut builder = reqwest::Client::builder();
    for cert in extra {
        let cert = reqwest::Certificate::from_der(cert.as_ref())
            .map_err(|e| AppError::Internal(format!("cannot add a TLS root: {e}")))?;
        builder = builder.add_root_certificate(cert);
    }
    builder
        .build()
        .map_err(|e| AppError::Internal(format!("cannot build the HTTPS client: {e}")))
}

/// Load the configured extra roots and use them for every later connection.
/// A no-op when neither setting is set. Call once, before connecting.
///
/// # Errors
///
/// See [`load_extra_roots`].
pub fn install(config: &TlsTrustConfig) -> AppResult<()> {
    if !config.use_native_certs && config.ca_bundle.is_none() {
        return Ok(());
    }
    let extra = load_extra_roots(config)?;
    tracing::info!(
        native = extra.native.len(),
        bundle = extra.bundle.len(),
        "TLS: trusting extra root certificates on top of the bundled Mozilla roots"
    );
    let all: Vec<_> = extra.all().cloned().collect();
    let http = build_http(&all)?;
    if EXTRA.set(all).is_err() || HTTP.set(http).is_err() || IMAP.get().is_some() {
        tracing::warn!("TLS roots were already in use; extra roots not applied everywhere");
    }
    Ok(())
}

/// rustls client configuration for IMAP over TLS.
pub fn imap_client_config() -> Arc<ClientConfig> {
    Arc::clone(IMAP.get_or_init(|| {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let (added, _ignored) = roots.add_parsable_certificates(extra().iter().cloned());
        tracing::debug!(added, "IMAP TLS roots built");
        Arc::new(
            ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }))
}

/// HTTPS client for Graph, EWS, OAuth2 and the update check.
pub fn http_client() -> reqwest::Client {
    HTTP.get_or_init(|| match build_http(extra()) {
        Ok(client) => client,
        Err(err) => {
            tracing::error!("{err}; using the bundled roots only");
            reqwest::Client::new()
        }
    })
    .clone()
}

/// SMTP TLS parameters for `host`: the bundled Mozilla roots plus the extras.
///
/// # Errors
///
/// `Internal` if lettre rejects the parameters.
pub fn smtp_tls_parameters(host: &str) -> AppResult<TlsParameters> {
    let mut builder =
        TlsParameters::builder(host.to_owned()).certificate_store(CertificateStore::WebpkiRoots);
    for cert in extra() {
        let cert = Certificate::from_der(cert.as_ref().to_vec())
            .map_err(|e| AppError::Internal(format!("cannot add a TLS root: {e}")))?;
        builder = builder.add_root_certificate(cert);
    }
    builder
        .build_rustls()
        .map_err(|e| AppError::Internal(format!("SMTP TLS parameters: {e}")))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{TlsTrustConfig, load_extra_roots};

    fn bundle(dir: &tempfile::TempDir, name: &str, text: &str) -> PathBuf {
        let path = dir.path().join(name);
        std::fs::write(&path, text).expect("write bundle");
        path
    }

    fn ca_pem() -> String {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate().expect("key");
        params.self_signed(&key).expect("ca").pem()
    }

    /// One HTTPS request served with a leaf signed by a private CA; returns
    /// the port and the CA certificate.
    fn https_once() -> (u16, rustls_pki_types::CertificateDer<'static>) {
        use std::io::{Read, Write};
        let ca_key = rcgen::KeyPair::generate().expect("ca key");
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("ca");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).expect("ca cert");
        let issuer = rcgen::Issuer::new(ca_params, ca_key);
        let leaf_key = rcgen::KeyPair::generate().expect("leaf key");
        let leaf = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()])
            .expect("leaf params")
            .signed_by(&leaf_key, &issuer)
            .expect("leaf");
        let key = rustls_pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into());
        let config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(vec![leaf.der().clone()], key)
        .expect("server cert");
        let config = std::sync::Arc::new(config);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener");
        let port = listener.local_addr().expect("address").port();
        std::thread::spawn(move || {
            for tcp in listener.incoming().take(2).flatten() {
                let conn = rustls::ServerConnection::new(config.clone()).expect("session");
                let mut stream = rustls::StreamOwned::new(conn, tcp);
                let mut request = Vec::new();
                let mut byte = [0u8; 1];
                while !request.ends_with(b"\r\n\r\n") {
                    match stream.read(&mut byte) {
                        Ok(1) => request.push(byte[0]),
                        _ => break,
                    }
                }
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                );
                let _ = stream.flush();
            }
        });
        (port, ca.der().clone())
    }

    #[tokio::test]
    async fn https_client_trusts_the_extra_roots_only_when_given() {
        let (port, ca) = https_once();
        let url = format!("https://127.0.0.1:{port}/");
        let plain = super::build_http(&[]).expect("default client");
        let error = plain.get(&url).send().await.expect_err("unknown issuer");
        assert!(format!("{error:?}").contains("UnknownIssuer"), "{error:?}");
        let extended = super::build_http(&[ca]).expect("client with CA");
        let body = extended
            .get(&url)
            .send()
            .await
            .expect("trusted request")
            .text()
            .await
            .expect("body");
        assert_eq!(body, "ok");
    }

    #[test]
    fn unset_settings_load_nothing() {
        let extra = load_extra_roots(&TlsTrustConfig::default()).expect("no extras");
        assert!(extra.native.is_empty() && extra.bundle.is_empty());
    }

    #[test]
    fn ca_bundle_loads_every_certificate() {
        let dir = tempfile::TempDir::new().expect("dir");
        let text = format!("{}\n{}", ca_pem(), ca_pem());
        let config = TlsTrustConfig {
            use_native_certs: false,
            ca_bundle: Some(bundle(&dir, "ca.pem", &text)),
        };
        let extra = load_extra_roots(&config).expect("bundle");
        assert_eq!(extra.bundle.len(), 2);
        assert!(extra.native.is_empty());
    }

    #[test]
    fn unusable_ca_bundles_are_rejected() {
        let dir = tempfile::TempDir::new().expect("dir");
        let missing = dir.path().join("missing.pem");
        let empty = bundle(&dir, "empty.pem", "no certificates here\n");
        let garbage = bundle(
            &dir,
            "garbage.pem",
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        );
        for path in [missing, empty, garbage] {
            let config = TlsTrustConfig {
                use_native_certs: false,
                ca_bundle: Some(path.clone()),
            };
            let error = load_extra_roots(&config)
                .expect_err("must fail")
                .to_string();
            assert!(error.contains("MAIL_TLS_CA_BUNDLE"), "{error}");
            assert!(error.contains(&path.display().to_string()), "{error}");
        }
    }
}
