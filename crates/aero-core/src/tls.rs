//! TLS client (rustls + ring). SNI / ALPN / insecure from the outbound's
//! `tls` object. uTLS fingerprinting and Reality need the boring backend
//! (phase 2 batch 3); until then utls is ignored with a one-time warning
//! and reality fails loudly.
use crate::config::{BoxErr, Outbound};
use crate::stream::{boxed, BoxStream};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde_json::Value;
use std::sync::{Arc, Once};

pub struct TlsOptions {
    pub enabled: bool,
    pub server_name: Option<String>,
    pub insecure: bool,
    pub alpn: Vec<String>,
    pub reality: bool,
    pub utls: bool,
}

impl TlsOptions {
    pub fn from_outbound(o: &Outbound) -> TlsOptions {
        let tls = o.extra.get("tls");
        let get = |k: &str| tls.and_then(|t| t.get(k));
        TlsOptions {
            enabled: get("enabled").and_then(Value::as_bool).unwrap_or(false),
            server_name: get("server_name").and_then(Value::as_str).map(String::from),
            insecure: get("insecure").and_then(Value::as_bool).unwrap_or(false),
            alpn: get("alpn")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
                .unwrap_or_default(),
            reality: get("reality")
                .and_then(|r| r.get("enabled"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
            utls: get("utls")
                .and_then(|r| r.get("enabled"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
        }
    }
}

#[derive(Debug)]
struct NoVerify;

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn client_config(alpn: &[String], insecure: bool) -> Arc<rustls::ClientConfig> {
    let builder = rustls::ClientConfig::builder();
    let mut config = if insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify))
            .with_no_client_auth()
    } else {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    config.alpn_protocols = alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
    Arc::new(config)
}

/// Wrap `stream` in TLS if enabled. `default_alpn` applies when the config
/// does not specify alpn (transport-dependent). Returns negotiated ALPN.
pub async fn wrap(
    stream: BoxStream,
    opts: &TlsOptions,
    server_host: &str,
    default_alpn: &[&str],
) -> Result<(BoxStream, Option<String>), BoxErr> {
    if opts.reality {
        return Err("reality outbound not implemented yet (phase 2 batch 3)".into());
    }
    if !opts.enabled {
        return Ok((stream, None));
    }
    if opts.utls {
        static WARN: Once = Once::new();
        WARN.call_once(|| {
            eprintln!("[aero-core] warning: utls fingerprint ignored (rustls backend), reality nodes need boring backend");
        });
    }
    let alpn: Vec<String> = if opts.alpn.is_empty() {
        default_alpn.iter().map(|s| s.to_string()).collect()
    } else {
        opts.alpn.clone()
    };
    let sni = opts
        .server_name
        .clone()
        .unwrap_or_else(|| server_host.to_string());
    let config = client_config(&alpn, opts.insecure);
    let connector = tokio_rustls::TlsConnector::from(config);
    let server_name = ServerName::try_from(sni.clone())
        .map_err(|e| format!("bad tls server_name {sni}: {e}"))?;
    let tls = connector
        .connect(server_name, stream)
        .await
        .map_err(|e| format!("tls handshake with {sni}: {e}"))?;
    let negotiated = tls
        .get_ref()
        .1
        .alpn_protocol()
        .map(|p| String::from_utf8_lossy(p).into_owned());
    Ok((boxed(tls), negotiated))
}
