//! TLS client: plain nodes use rustls + ring; Reality and uTLS
//! fingerprint nodes use the hand-written TLS 1.3 client in
//! tls_reality (shared ClientHello constructor, batch B). SNI / ALPN /
//! insecure from the outbound's `tls` object.
use crate::config::{BoxErr, Outbound};
use crate::stream::{boxed, BoxStream};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde_json::Value;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

pub struct TlsOptions {
    pub enabled: bool,
    pub server_name: Option<String>,
    pub insecure: bool,
    pub alpn: Vec<String>,
    pub reality: bool,
    pub reality_public_key: Option<String>,
    pub reality_short_id: Option<String>,
    pub utls: bool,
    pub fingerprint: Option<String>,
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
            reality_public_key: get("reality")
                .and_then(|r| r.get("public_key"))
                .and_then(Value::as_str)
                .map(String::from),
            reality_short_id: get("reality")
                .and_then(|r| r.get("short_id"))
                .and_then(Value::as_str)
                .map(String::from),
            utls: get("utls")
                .and_then(|r| r.get("enabled"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
            fingerprint: get("utls")
                .and_then(|r| r.get("fingerprint"))
                .and_then(Value::as_str)
                .map(String::from),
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
) -> Result<(BoxStream, Option<String>, Option<Arc<AtomicBool>>), BoxErr> {
    if opts.reality {
        let alpn: Vec<String> = if opts.alpn.is_empty() {
            if default_alpn.is_empty() {
                vec!["h2".to_string(), "http/1.1".to_string()]
            } else {
                default_alpn.iter().map(|s| s.to_string()).collect()
            }
        } else {
            opts.alpn.clone()
        };
        let sni = opts
            .server_name
            .clone()
            .unwrap_or_else(|| server_host.to_string());
        let pk_b64 = opts
            .reality_public_key
            .clone()
            .ok_or("reality outbound missing public_key")?;
        let public_key = base64_decode(&pk_b64)
            .ok_or("reality public_key is not valid base64")?;
        let short_id = opts
            .reality_short_id
            .as_deref()
            .map(|h| hex_decode(h).unwrap_or_default())
            .unwrap_or_default();
        let fingerprint = match &opts.fingerprint {
            Some(name) => crate::tls_reality::Fingerprint::parse(name)?,
            None => crate::tls_reality::Fingerprint::Chrome,
        };
        let params = crate::tls_reality::HandTlsParams {
            fingerprint,
            reality: Some(crate::tls_reality::RealityParams { public_key, short_id }),
            insecure: opts.insecure,
        };
        let (s, a, flag) = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            crate::tls_reality::connect(stream, &sni, &alpn, &params),
        )
        .await
        .map_err(|_| "reality handshake timeout")??;
        return Ok((s, a, flag));
    }
    if !opts.enabled {
        return Ok((stream, None, None));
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
    if opts.utls {
        // Ordinary TLS node with a uTLS fingerprint: hand-written
        // TLS 1.3 client with the profile-shaped ClientHello.
        let fingerprint = match &opts.fingerprint {
            Some(name) => crate::tls_reality::Fingerprint::parse(name)?,
            None => crate::tls_reality::Fingerprint::Chrome,
        };
        let params = crate::tls_reality::HandTlsParams {
            fingerprint,
            reality: None,
            insecure: opts.insecure,
        };
        return tokio::time::timeout(
            std::time::Duration::from_secs(15),
            crate::tls_reality::connect(stream, &sni, &alpn, &params),
        )
        .await
        .map_err(|_| "utls handshake timeout".into())
        .and_then(|r| r);
    }
    let config = client_config(&alpn, opts.insecure);
    let connector = tokio_rustls::TlsConnector::from(config);
    let server_name = ServerName::try_from(sni.clone())
        .map_err(|e| format!("bad tls server_name {sni}: {e}"))?;
    let tls = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        connector.connect(server_name, stream),
    )
    .await
    .map_err(|_| format!("tls handshake with {sni}: timeout"))?
    .map_err(|e| format!("tls handshake with {sni}: {e}"))?;
    let negotiated = tls
        .get_ref()
        .1
        .alpn_protocol()
        .map(|p| String::from_utf8_lossy(p).into_owned());
    Ok((boxed(tls), negotiated, None))
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    if s.trim_end_matches('=').len() % 4 == 1 {
        return None;
    }
    let mut vals = Vec::new();
    for c in s.trim_end_matches('=').chars() {
        let v = match c {
            'A'..='Z' => c as u8 - b'A',
            'a'..='z' => c as u8 - b'a' + 26,
            '0'..='9' => c as u8 - b'0' + 52,
            '+' | '-' => 62,
            '/' | '_' => 63,
            _ => return None,
        };
        vals.push(v);
    }
    let mut out = Vec::new();
    for chunk in vals.chunks(4) {
        let mut n: u32 = 0;
        for (i, v) in chunk.iter().enumerate() {
            n |= (*v as u32) << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Some(out)
}
fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// `check`-time validation: unknown uTLS fingerprints fail loudly.
pub fn validate_tls_fingerprints(cfg: &crate::config::Config) -> Result<(), BoxErr> {
    for o in &cfg.outbounds {
        let opts = TlsOptions::from_outbound(o);
        if let Some(name) = &opts.fingerprint {
            crate::tls_reality::Fingerprint::parse(name)
                .map_err(|e| format!("outbound {}: {e}", o.tag()))?;
        }
    }
    Ok(())
}
