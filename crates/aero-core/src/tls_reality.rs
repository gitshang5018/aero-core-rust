//! Hand-written TLS 1.3 client (pure Rust, no C TLS backend) shared by
//! Reality and uTLS-fingerprint ordinary TLS nodes (batch B, v0.10.0).
//!
//! One ClientHello constructor, four fingerprint profiles shaped after
//! uTLS (HelloChrome / HelloFirefox / HelloSafari / HelloRandomized):
//! per-connection random GREASE values, Chrome-style extension shuffle,
//! ALPS (17613), certificate compression (27, brotli/zlib, decompressed
//! on receipt), ECH GREASE (65037), and key shares GREASE +
//! X25519MLKEM768 + an independent X25519 share where the profile has
//! them. HelloRetryRequest is handled (incl. secp256r1/384r1 via ring).
//! Cipher suites 0x1301/0x1302/0x1303 are all implemented (SHA-256 and
//! SHA-384 key schedules). Post-handshake KeyUpdate rotates record keys.
//!
//! Reality mode: session_id carries the auth payload
//!   session_id[0..16]  = version(1,8,2,0) || timestamp || short_id
//!   session_id[16..32] = AES-256-GCM tag over that plaintext,
//!   key = HKDF-SHA256(X25519(client_priv, reality_pub),
//!                     salt=random[..20], info="REALITY"),
//!   nonce = random[20..32], AAD = ClientHello with session_id zeroed.
//! The X25519 keypair inside the MLKEM hybrid share and the standalone
//! X25519 share are the SAME keypair in Reality mode, so whichever share
//! the server picks for auth/ECDHE derives the same auth key. Ordinary
//! uTLS mode uses an independent keypair for the standalone share, like
//! real Chrome. Server verification in Reality mode: leaf cert is
//! Ed25519; its signature must equal HMAC-SHA512(auth_key, leaf_pubkey).
//! Ordinary mode verifies the chain + CertificateVerify through the
//! rustls WebPKI verifier unless `insecure` is set.
use crate::config::BoxErr;
use crate::stream::{boxed, random_bytes, BoxStream};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Key as GcmKey, Nonce as GcmNonce};
use chacha20poly1305::{ChaCha20Poly1305, Key as ChaKey, Nonce as ChaNonce};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::collections::VecDeque;
use std::io::{self, Read as _};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context as TaskCtx, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

type HmacSha256 = Hmac<Sha256>;
type HmacSha384 = Hmac<Sha384>;
type HmacSha512 = Hmac<Sha512>;

// ---------------------------------------------------------------------------
// Fingerprints
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fingerprint {
    Chrome,
    Firefox,
    Safari,
    Randomized,
}

impl Fingerprint {
    /// sing-box `tls.utls.fingerprint` values. Aliases map to the closest
    /// profile we implement; unknown values are an error, never ignored.
    pub fn parse(name: &str) -> Result<Fingerprint, BoxErr> {
        match name.to_ascii_lowercase().as_str() {
            "chrome" | "edge" | "360" | "qq" | "android" => Ok(Fingerprint::Chrome),
            "firefox" => Ok(Fingerprint::Firefox),
            "safari" | "ios" => Ok(Fingerprint::Safari),
            "randomized" | "randomized_alpn" | "randomized_no_alpn" => {
                Ok(Fingerprint::Randomized)
            }
            other => Err(format!(
                "unsupported utls fingerprint {other:?} (supported: chrome, firefox, safari, randomized; aliases edge/360/qq/android/ios)"
            )
            .into()),
        }
    }
    fn grease(self) -> bool {
        matches!(self, Fingerprint::Chrome | Fingerprint::Safari | Fingerprint::Randomized)
    }
    fn shuffle_extensions(self) -> bool {
        matches!(self, Fingerprint::Chrome | Fingerprint::Randomized)
    }
}

// ---------------------------------------------------------------------------
// Hash / HKDF (SHA-256 for 0x1301/0x1303, SHA-384 for 0x1302)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Suite {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}
impl Suite {
    fn from_id(id: u16) -> Result<Suite, BoxErr> {
        match id {
            0x1301 => Ok(Suite::Aes128Gcm),
            0x1302 => Ok(Suite::Aes256Gcm),
            0x1303 => Ok(Suite::ChaCha20Poly1305),
            other => Err(format!("tls: unsupported cipher suite {other:#x}").into()),
        }
    }
    fn hash_len(self) -> usize {
        match self {
            Suite::Aes256Gcm => 48,
            _ => 32,
        }
    }
    fn key_len(self) -> usize {
        match self {
            Suite::Aes128Gcm => 16,
            _ => 32,
        }
    }
    fn encrypt(self, key: &[u8], nonce: &[u8; 12], plain: &[u8], aad: &[u8]) -> Vec<u8> {
        match self {
            Suite::Aes128Gcm => Aes128Gcm::new(GcmKey::<Aes128Gcm>::from_slice(key))
                .encrypt(GcmNonce::from_slice(nonce), Payload { msg: plain, aad })
                .unwrap(),
            Suite::Aes256Gcm => Aes256Gcm::new(GcmKey::<Aes256Gcm>::from_slice(key))
                .encrypt(GcmNonce::from_slice(nonce), Payload { msg: plain, aad })
                .unwrap(),
            Suite::ChaCha20Poly1305 => ChaCha20Poly1305::new(ChaKey::from_slice(key))
                .encrypt(ChaNonce::from_slice(nonce), Payload { msg: plain, aad })
                .unwrap(),
        }
    }
    fn decrypt(
        self,
        key: &[u8],
        nonce: &[u8; 12],
        cipher: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, BoxErr> {
        let r = match self {
            Suite::Aes128Gcm => Aes128Gcm::new(GcmKey::<Aes128Gcm>::from_slice(key))
                .decrypt(GcmNonce::from_slice(nonce), Payload { msg: cipher, aad }),
            Suite::Aes256Gcm => Aes256Gcm::new(GcmKey::<Aes256Gcm>::from_slice(key))
                .decrypt(GcmNonce::from_slice(nonce), Payload { msg: cipher, aad }),
            Suite::ChaCha20Poly1305 => ChaCha20Poly1305::new(ChaKey::from_slice(key))
                .decrypt(ChaNonce::from_slice(nonce), Payload { msg: cipher, aad }),
        };
        r.map_err(|_| "tls record decrypt failed".into())
    }
}

fn hmac_hash(suite: Suite, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    match suite {
        Suite::Aes256Gcm => {
            let mut mac = <HmacSha384 as Mac>::new_from_slice(key).unwrap();
            for p in parts {
                mac.update(p);
            }
            mac.finalize().into_bytes().to_vec()
        }
        _ => {
            let mut mac = <HmacSha256 as Mac>::new_from_slice(key).unwrap();
            for p in parts {
                mac.update(p);
            }
            mac.finalize().into_bytes().to_vec()
        }
    }
}
fn hkdf_extract(suite: Suite, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    let zeros = vec![0u8; suite.hash_len()];
    let salt = if salt.is_empty() { &zeros[..] } else { salt };
    hmac_hash(suite, salt, &[ikm])
}
fn hkdf_expand(suite: Suite, prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut t: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while out.len() < len {
        t = hmac_hash(suite, prk, &[&t, info, &[counter]]);
        out.extend_from_slice(&t);
        counter += 1;
    }
    out.truncate(len);
    out
}
fn expand_label(suite: Suite, secret: &[u8], label: &str, context: &[u8], len: usize) -> Vec<u8> {
    let mut info = Vec::new();
    info.extend_from_slice(&(len as u16).to_be_bytes());
    let full_label = format!("tls13 {label}");
    info.push(full_label.len() as u8);
    info.extend_from_slice(full_label.as_bytes());
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hkdf_expand(suite, secret, &info, len)
}
fn derive_secret(suite: Suite, secret: &[u8], label: &str, transcript_hash: &[u8]) -> Vec<u8> {
    expand_label(suite, secret, label, transcript_hash, suite.hash_len())
}

/// Reality auth key derivation is always HKDF-SHA256.
fn reality_auth_key(shared: &[u8], random: &[u8; 32]) -> Vec<u8> {
    let prk = hkdf_extract(Suite::Aes128Gcm, &random[..20], shared);
    hkdf_expand(Suite::Aes128Gcm, &prk, b"REALITY", 32)
}

#[derive(Clone)]
struct Transcript {
    h256: Sha256,
    h384: Sha384,
}
impl Transcript {
    fn new() -> Transcript {
        Transcript { h256: Sha256::new(), h384: Sha384::new() }
    }
    fn update(&mut self, data: &[u8]) {
        self.h256.update(data);
        self.h384.update(data);
    }
    fn hash(&self, suite: Suite) -> Vec<u8> {
        match suite {
            Suite::Aes256Gcm => self.h384.clone().finalize().to_vec(),
            _ => self.h256.clone().finalize().to_vec(),
        }
    }
    fn empty_hash(suite: Suite) -> Vec<u8> {
        match suite {
            Suite::Aes256Gcm => Sha384::digest(b"").to_vec(),
            _ => Sha256::digest(b"").to_vec(),
        }
    }
}

struct RecordKeys {
    suite: Suite,
    secret: Vec<u8>,
    key: Vec<u8>,
    iv: [u8; 12],
    seq: u64,
}
impl RecordKeys {
    fn from_secret(suite: Suite, secret: Vec<u8>) -> RecordKeys {
        let key = expand_label(suite, &secret, "key", &[], suite.key_len());
        let iv: [u8; 12] = expand_label(suite, &secret, "iv", &[], 12).try_into().unwrap();
        RecordKeys { suite, secret, key, iv, seq: 0 }
    }
    /// KeyUpdate: application_traffic_secret_N+1.
    fn rotate(&mut self) {
        let next = expand_label(self.suite, &self.secret, "traffic upd", &[], self.suite.hash_len());
        *self = RecordKeys::from_secret(self.suite, next);
    }
    fn nonce(&self) -> [u8; 12] {
        let mut n = self.iv;
        let seq = self.seq.to_be_bytes();
        for i in 0..8 {
            n[4 + i] ^= seq[i];
        }
        n
    }
    fn encrypt_record(&mut self, content_type: u8, plain: &[u8]) -> Vec<u8> {
        let mut inner = plain.to_vec();
        inner.push(content_type);
        let cipher_len = inner.len() + 16;
        let mut header = vec![23u8, 3, 3];
        header.extend_from_slice(&(cipher_len as u16).to_be_bytes());
        let nonce = self.nonce();
        self.seq += 1;
        let cipher = self.suite.encrypt(&self.key, &nonce, &inner, &header);
        header.extend_from_slice(&cipher);
        header
    }
    fn decrypt_record(&mut self, header: &[u8; 5], cipher: &[u8]) -> Result<(u8, Vec<u8>), BoxErr> {
        let nonce = self.nonce();
        self.seq += 1;
        let mut plain = self.suite.decrypt(&self.key, &nonce, cipher, header)?;
        while plain.last() == Some(&0) {
            plain.pop();
        }
        let ct = plain.pop().ok_or("tls empty inner plaintext")?;
        Ok((ct, plain))
    }
}

// ---------------------------------------------------------------------------
// ClientHello constructor (shared by Reality + uTLS)
// ---------------------------------------------------------------------------

fn ext(out: &mut Vec<u8>, ty: u16, data: &[u8]) {
    out.extend_from_slice(&ty.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

fn rand_u8() -> u8 {
    random_bytes(1)[0]
}
fn rand_bool() -> bool {
    rand_u8() & 1 == 1
}
fn shuffle<T>(v: &mut [T]) {
    if v.len() < 2 {
        return;
    }
    let bytes = random_bytes(v.len() * 2);
    for i in (1..v.len()).rev() {
        let j = (u16::from_be_bytes([bytes[2 * i], bytes[2 * i + 1]]) as usize) % (i + 1);
        v.swap(i, j);
    }
}

/// Distinct random GREASE values (0x0a0a, 0x1a1a, ..., 0xfafa).
struct Grease {
    pool: Vec<u16>,
}
impl Grease {
    fn new() -> Grease {
        let mut pool: Vec<u16> = (0..16).map(|k| 0x0a0a + 0x1010 * k).collect();
        shuffle(&mut pool);
        Grease { pool }
    }
    fn next(&mut self) -> u16 {
        self.pool.pop().unwrap_or(0x0a0a)
    }
}

pub struct HelloSpec<'a> {
    pub fingerprint: Fingerprint,
    pub sni: &'a str,
    pub alpn: &'a [String],
    pub random: &'a [u8; 32],
    pub session_id: &'a [u8; 32],
    /// supported_groups without GREASE, in profile order.
    pub groups: &'a [u16],
    /// key_share entries without GREASE: (group, public key bytes).
    pub shares: &'a [(u16, Vec<u8>)],
    /// HelloRetryRequest cookie, when building the second hello.
    pub cookie: Option<&'a [u8]>,
    /// ECH GREASE encapsulation key (X25519 public), when the profile
    /// sends ECH GREASE.
    pub ech_enc: Option<&'a [u8; 32]>,
}

fn cipher_suites(fp: Fingerprint, grease: &mut Grease) -> Vec<u16> {
    let mut suites: Vec<u16> = match fp {
        Fingerprint::Chrome | Fingerprint::Randomized => vec![
            0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
            0xc014, 0x009c, 0x009d, 0x002f,
        ],
        Fingerprint::Firefox => vec![
            0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc013,
            0xc014, 0x009c, 0x009d, 0x002f,
        ],
        Fingerprint::Safari => vec![
            0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
            0xc014, 0x009c, 0x009d, 0x002f, 0x000a,
        ],
    };
    if fp == Fingerprint::Randomized {
        shuffle(&mut suites);
    }
    if fp.grease() {
        suites.insert(0, grease.next());
    }
    suites
}

fn sig_algs(fp: Fingerprint) -> Vec<u16> {
    let mut v: Vec<u16> = match fp {
        Fingerprint::Firefox => vec![
            0x0403, 0x0503, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0201,
        ],
        _ => vec![0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201],
    };
    if fp == Fingerprint::Randomized {
        // Keep the two schemes every server can pick; shuffle the rest.
        let (head, tail) = v.split_at_mut(2);
        let _ = head;
        shuffle(tail);
    }
    v
}

fn u16_list(items: &[u16]) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&((items.len() * 2) as u16).to_be_bytes());
    for i in items {
        data.extend_from_slice(&i.to_be_bytes());
    }
    data
}

pub fn build_client_hello(spec: &HelloSpec) -> Vec<u8> {
    let fp = spec.fingerprint;
    let mut grease = Grease::new();
    let suites = cipher_suites(fp, &mut grease);

    let mut exts: Vec<(u16, Vec<u8>)> = Vec::new();
    let mut push = |ty: u16, data: Vec<u8>| exts.push((ty, data));

    // SNI (omitted for IP literals, like browsers)
    if spec.sni.parse::<std::net::IpAddr>().is_err() && !spec.sni.is_empty() {
        let mut data = Vec::new();
        data.extend_from_slice(&((3 + spec.sni.len()) as u16).to_be_bytes());
        data.push(0);
        data.extend_from_slice(&(spec.sni.len() as u16).to_be_bytes());
        data.extend_from_slice(spec.sni.as_bytes());
        push(0, data);
    }
    push(23, Vec::new()); // extended_master_secret
    push(65281, vec![0]); // renegotiation_info
    // supported_groups
    let mut groups: Vec<u16> = Vec::new();
    if fp.grease() {
        groups.push(grease.next());
    }
    groups.extend_from_slice(spec.groups);
    push(10, u16_list(&groups));
    // ec_point_formats
    push(11, if fp == Fingerprint::Firefox { vec![3, 0, 1, 2] } else { vec![1, 0] });
    if fp != Fingerprint::Safari {
        push(35, Vec::new()); // session_ticket
    }
    // ALPN
    if !spec.alpn.is_empty() {
        let mut data = Vec::new();
        let list_len: usize = spec.alpn.iter().map(|a| 1 + a.len()).sum();
        data.extend_from_slice(&(list_len as u16).to_be_bytes());
        for a in spec.alpn {
            data.push(a.len() as u8);
            data.extend_from_slice(a.as_bytes());
        }
        push(16, data);
    }
    push(5, vec![1, 0, 0, 0, 0]); // status_request
    push(13, u16_list(&sig_algs(fp))); // signature_algorithms
    if fp == Fingerprint::Firefox {
        // delegated_credentials: ecdsa_secp256r1_sha256, ecdsa_secp384r1_sha384,
        // ed25519 is not verifiable by our stack, keep to ECDSA.
        push(34, u16_list(&[0x0403, 0x0503]));
        push(28, vec![0x40, 0x01]); // record_size_limit 16385
    }
    if fp != Fingerprint::Firefox {
        push(18, Vec::new()); // signed_certificate_timestamp
    }
    // ALPS (application_settings, new codepoint 17613): Chrome + Safari.
    if matches!(fp, Fingerprint::Chrome | Fingerprint::Safari)
        || (fp == Fingerprint::Randomized && rand_bool())
    {
        if !spec.alpn.is_empty() {
            let mut data = Vec::new();
            let list_len: usize = spec.alpn.iter().map(|a| 1 + a.len()).sum();
            data.extend_from_slice(&(list_len as u16).to_be_bytes());
            for a in spec.alpn {
                data.push(a.len() as u8);
                data.extend_from_slice(a.as_bytes());
            }
            push(17613, data);
        }
    }
    // certificate compression: Chrome brotli, Firefox/Safari zlib.
    let cert_comp: &[u16] = match fp {
        Fingerprint::Chrome => &[2],
        Fingerprint::Firefox | Fingerprint::Safari => &[1],
        Fingerprint::Randomized => {
            if rand_bool() {
                &[2, 1]
            } else {
                &[1]
            }
        }
    };
    let mut cc = vec![(cert_comp.len() * 2) as u8];
    for a in cert_comp {
        cc.extend_from_slice(&a.to_be_bytes());
    }
    push(27, cc);
    // ECH GREASE (65037): outer type, kdf/aead ids, random config id,
    // X25519 enc, random payload sized like an inner hello.
    if let Some(enc) = spec.ech_enc {
        let payload_len = 128 + (rand_u8() % 96) as usize;
        let mut data = Vec::new();
        data.push(0); // outer
        data.extend_from_slice(&1u16.to_be_bytes()); // HKDF-SHA256
        data.extend_from_slice(&1u16.to_be_bytes()); // AES-128-GCM
        data.push(rand_u8()); // config_id
        data.extend_from_slice(&32u16.to_be_bytes());
        data.extend_from_slice(enc);
        data.extend_from_slice(&(payload_len as u16).to_be_bytes());
        data.extend_from_slice(&random_bytes(payload_len));
        push(65037, data);
    }
    // key_share
    let mut ks_body = Vec::new();
    if fp.grease() {
        ks_body.extend_from_slice(&grease.next().to_be_bytes());
        ks_body.extend_from_slice(&1u16.to_be_bytes());
        ks_body.push(0);
    }
    for (group, key) in spec.shares {
        ks_body.extend_from_slice(&group.to_be_bytes());
        ks_body.extend_from_slice(&(key.len() as u16).to_be_bytes());
        ks_body.extend_from_slice(key);
    }
    let mut ks = Vec::new();
    ks.extend_from_slice(&(ks_body.len() as u16).to_be_bytes());
    ks.extend_from_slice(&ks_body);
    push(51, ks);
    push(45, vec![1, 1]); // psk_key_exchange_modes: psk_dhe_ke
    // supported_versions
    let mut versions = Vec::new();
    if fp.grease() {
        versions.extend_from_slice(&grease.next().to_be_bytes());
    }
    versions.extend_from_slice(&[3, 4, 3, 3]);
    let mut sv = vec![versions.len() as u8];
    sv.extend_from_slice(&versions);
    push(43, sv);
    if let Some(cookie) = spec.cookie {
        let mut data = Vec::new();
        data.extend_from_slice(&(cookie.len() as u16).to_be_bytes());
        data.extend_from_slice(cookie);
        push(44, data);
    }

    // Extension order: Chrome/randomized shuffle (GREASE exts pinned at
    // both ends, as Chrome does); Firefox/Safari keep profile order.
    let mut ordered: Vec<(u16, Vec<u8>)> = Vec::new();
    if fp.grease() {
        ordered.push((grease.next(), Vec::new()));
    }
    if fp.shuffle_extensions() {
        shuffle(&mut exts);
    }
    ordered.extend(exts);
    if fp.grease() {
        ordered.push((grease.next(), vec![0]));
    }

    let mut ext_bytes = Vec::new();
    for (ty, data) in &ordered {
        ext(&mut ext_bytes, *ty, data);
    }
    // RFC 7685 padding: Chrome pads hellos in [256, 512) up to 512.
    let hello_len = 4 + 2 + 32 + 1 + 32 + 2 + suites.len() * 2 + 2 + 2 + ext_bytes.len();
    if (256..=508).contains(&hello_len) {
        let pad = 512 - hello_len - 4;
        ext(&mut ext_bytes, 21, &vec![0u8; pad]);
    }

    let mut body = Vec::new();
    body.extend_from_slice(&[3, 3]);
    body.extend_from_slice(spec.random);
    body.push(32);
    body.extend_from_slice(spec.session_id);
    body.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
    for s in &suites {
        body.extend_from_slice(&s.to_be_bytes());
    }
    body.extend_from_slice(&[1, 0]); // compression: null
    body.extend_from_slice(&(ext_bytes.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext_bytes);

    let mut hello = Vec::new();
    hello.push(1); // client_hello
    let len = body.len();
    hello.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
    hello.extend_from_slice(&body);
    hello
}

fn profile_groups(fp: Fingerprint, mlkem: bool) -> Vec<u16> {
    match fp {
        Fingerprint::Chrome => vec![0x11ec, 29, 23, 24],
        Fingerprint::Firefox => vec![29, 23, 24, 25, 0x0100, 0x0101],
        Fingerprint::Safari => vec![29, 23, 24, 25],
        Fingerprint::Randomized => {
            let mut g = vec![29, 23, 24];
            if mlkem {
                g.push(0x11ec);
            }
            shuffle(&mut g);
            g
        }
    }
}

// ---------------------------------------------------------------------------
// Handshake
// ---------------------------------------------------------------------------

pub struct RealityParams {
    pub public_key: Vec<u8>,
    pub short_id: Vec<u8>,
}

pub struct HandTlsParams {
    pub fingerprint: Fingerprint,
    pub reality: Option<RealityParams>,
    pub insecure: bool,
}

struct ClientKeys {
    /// X25519 inside the MLKEM hybrid share; also the Reality auth key.
    hybrid_secret: x25519_dalek::StaticSecret,
    /// Secret behind the standalone X25519 share (== hybrid in Reality).
    share29_secret: x25519_dalek::StaticSecret,
    mlkem_dk: Option<<ml_kem::MlKem768 as ml_kem::KemCore>::DecapsulationKey>,
    /// ring ECDH private key after an HRR to secp256r1/384r1.
    ec_secret: Option<ring::agreement::EphemeralPrivateKey>,
}

fn x25519_secret() -> x25519_dalek::StaticSecret {
    x25519_dalek::StaticSecret::from(<[u8; 32]>::try_from(random_bytes(32).as_slice()).unwrap())
}
fn x25519_pub(secret: &x25519_dalek::StaticSecret) -> [u8; 32] {
    *x25519_dalek::PublicKey::from(secret).as_bytes()
}

async fn read_record(stream: &mut BoxStream) -> Result<(u8, Vec<u8>), BoxErr> {
    let mut header = [0u8; 5];
    stream.read_exact(&mut header).await?;
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if len > 18432 {
        return Err("tls record too large".into());
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await?;
    Ok((header[0], payload))
}

const HRR_MAGIC: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

struct ServerHello {
    suite: Suite,
    is_hrr: bool,
    /// Normal: selected key_share (group, server public key).
    /// HRR: requested group only.
    share_group: u16,
    server_pub: Vec<u8>,
    cookie: Option<Vec<u8>>,
}

fn parse_server_hello(data: &[u8]) -> Result<ServerHello, BoxErr> {
    if data.len() < 4 + 2 + 32 + 1 || data[0] != 2 {
        return Err("tls: not a server_hello".into());
    }
    let random: [u8; 32] = data[6..38].try_into().unwrap();
    let is_hrr = random == HRR_MAGIC;
    let mut off = 4 + 2 + 32;
    let sid_len = data[off] as usize;
    off += 1 + sid_len;
    if data.len() < off + 3 {
        return Err("tls: truncated server_hello".into());
    }
    let suite = Suite::from_id(u16::from_be_bytes([data[off], data[off + 1]]))?;
    off += 3; // suite + compression
    let mut share_group = None;
    let mut server_pub = Vec::new();
    let mut cookie = None;
    let mut tls13 = false;
    if data.len() >= off + 2 {
        let ext_len = u16::from_be_bytes([data[off], data[off + 1]]) as usize;
        off += 2;
        if off + ext_len > data.len() {
            return Err("tls: server_hello extensions truncated".into());
        }
        let end = off + ext_len;
        while off + 4 <= end {
            let ty = u16::from_be_bytes([data[off], data[off + 1]]);
            let l = u16::from_be_bytes([data[off + 2], data[off + 3]]) as usize;
            off += 4;
            let body = data.get(off..off + l).ok_or("tls: truncated server_hello ext")?;
            match ty {
                43 => tls13 = body == [3, 4],
                51 => {
                    if is_hrr {
                        if l >= 2 {
                            share_group = Some(u16::from_be_bytes([body[0], body[1]]));
                        }
                    } else if l >= 4 {
                        share_group = Some(u16::from_be_bytes([body[0], body[1]]));
                        let kl = u16::from_be_bytes([body[2], body[3]]) as usize;
                        server_pub = body.get(4..4 + kl).ok_or("tls: bad key_share")?.to_vec();
                    }
                }
                44 => {
                    if l >= 2 {
                        let cl = u16::from_be_bytes([body[0], body[1]]) as usize;
                        cookie = body.get(2..2 + cl).map(|c| c.to_vec());
                    }
                }
                _ => {}
            }
            off += l;
        }
    }
    if !tls13 {
        return Err(
            "tls: server selected TLS 1.2; the uTLS/Reality client is TLS 1.3-only (remove utls fingerprint to use the rustls backend)"
                .into(),
        );
    }
    Ok(ServerHello {
        suite,
        is_hrr,
        share_group: share_group.ok_or("tls: server_hello missing key_share")?,
        server_pub,
        cookie,
    })
}

/// Parse a Certificate handshake message into (cert chain, OCSP response).
fn parse_certificate_chain(data: &[u8]) -> Result<(Vec<Vec<u8>>, Option<Vec<u8>>), BoxErr> {
    if data.len() < 8 || data[0] != 11 {
        return Err("tls: not a certificate message".into());
    }
    let mut off = 4;
    let ctx_len = data[off] as usize;
    off += 1 + ctx_len;
    if data.len() < off + 3 {
        return Err("tls: truncated certificate".into());
    }
    let list_len = ((data[off] as usize) << 16) | ((data[off + 1] as usize) << 8) | data[off + 2] as usize;
    off += 3;
    let end = (off + list_len).min(data.len());
    let mut certs = Vec::new();
    let mut ocsp = None;
    while off + 3 <= end {
        let cert_len =
            ((data[off] as usize) << 16) | ((data[off + 1] as usize) << 8) | data[off + 2] as usize;
        off += 3;
        let cert = data.get(off..off + cert_len).ok_or("tls: truncated cert entry")?;
        certs.push(cert.to_vec());
        off += cert_len;
        if off + 2 > end {
            break;
        }
        let ext_len = u16::from_be_bytes([data[off], data[off + 1]]) as usize;
        off += 2;
        let ext_end = (off + ext_len).min(end);
        while off + 4 <= ext_end {
            let ty = u16::from_be_bytes([data[off], data[off + 1]]);
            let l = u16::from_be_bytes([data[off + 2], data[off + 3]]) as usize;
            off += 4;
            // status_request (OCSP) on the leaf entry
            if ty == 5 && certs.len() == 1 && l >= 4 {
                if let Some(body) = data.get(off..off + l) {
                    if body[0] == 1 {
                        let ol = ((body[1] as usize) << 16)
                            | ((body[2] as usize) << 8)
                            | body[3] as usize;
                        ocsp = body.get(4..4 + ol).map(|o| o.to_vec());
                    }
                }
            }
            off += l;
        }
        off = ext_end;
    }
    if certs.is_empty() {
        return Err("tls: empty certificate chain".into());
    }
    Ok((certs, ocsp))
}

/// Decompress a CompressedCertificate message body into a Certificate
/// handshake message (for chain parsing; transcript keeps the original).
fn decompress_certificate(data: &[u8]) -> Result<Vec<u8>, BoxErr> {
    // handshake(4) + algorithm(2) + uncompressed_length(3) + compressed
    if data.len() < 9 || data[0] != 25 {
        return Err("tls: not a compressed_certificate".into());
    }
    let alg = u16::from_be_bytes([data[4], data[5]]);
    let want = ((data[6] as usize) << 16) | ((data[7] as usize) << 8) | data[8] as usize;
    // Server-controlled length: cap before allocating / expanding.
    if want > 1024 * 1024 {
        return Err("tls: compressed certificate too large".into());
    }
    let compressed = &data[9..];
    let mut plain = Vec::with_capacity(want);
    match alg {
        1 => {
            std::io::Read::by_ref(&mut flate2::read::ZlibDecoder::new(compressed))
                .take(want as u64 + 1)
                .read_to_end(&mut plain)
                .map_err(|e| format!("tls: zlib cert decompress: {e}"))?;
        }
        2 => {
            std::io::Read::by_ref(&mut brotli::Decompressor::new(compressed, 4096))
                .take(want as u64 + 1)
                .read_to_end(&mut plain)
                .map_err(|e| format!("tls: brotli cert decompress: {e}"))?;
        }
        other => return Err(format!("tls: unsupported cert compression algorithm {other}").into()),
    }
    if plain.len() != want {
        return Err("tls: compressed certificate length mismatch".into());
    }
    let mut msg = vec![11u8];
    msg.extend_from_slice(&[(want >> 16) as u8, (want >> 8) as u8, want as u8]);
    msg.extend_from_slice(&plain);
    Ok(msg)
}

/// Reality leaf check: Ed25519 cert whose signature is
/// HMAC-SHA512(auth_key, leaf_public_key).
fn reality_cert_ok(data: &[u8], auth_key: &[u8]) -> bool {
    let Ok((certs, _)) = parse_certificate_chain(data) else {
        return false;
    };
    let cert = &certs[0];
    let oid = [0x06, 0x03, 0x2b, 0x65, 0x70];
    let Some(pos) = cert.windows(5).position(|w| w == oid) else {
        return false;
    };
    let after = &cert[pos + 5..];
    let Some(pk_pos) = after.windows(3).position(|w| w == [0x03, 0x21, 0x00]) else {
        return false;
    };
    let Some(pubkey) = after.get(pk_pos + 3..pk_pos + 3 + 32) else {
        return false;
    };
    let Some(sig_pos) = cert.windows(3).rposition(|w| w == [0x03, 0x41, 0x00]) else {
        return false;
    };
    let Some(signature) = cert.get(sig_pos + 3..sig_pos + 3 + 64) else {
        return false;
    };
    let mut mac = <HmacSha512 as Mac>::new_from_slice(auth_key).unwrap();
    mac.update(pubkey);
    mac.finalize().into_bytes().as_slice() == signature
}

fn webpki_verifier() -> Arc<dyn rustls::client::danger::ServerCertVerifier> {
    let mut roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    // Extra roots from $SSL_CERT_FILE (system bundle / sandbox egress CA).
    if let Ok(path) = std::env::var("SSL_CERT_FILE") {
        if let Ok(pem) = std::fs::read_to_string(&path) {
            for der in pem_certificates(&pem) {
                let _ = roots.add(rustls::pki_types::CertificateDer::from(der));
            }
        }
    }
    rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::new(rustls::crypto::ring::default_provider()))
        .build()
        .expect("webpki verifier")
}

fn pem_certificates(pem: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for block in pem.split("-----BEGIN CERTIFICATE-----").skip(1) {
        let Some(end) = block.find("-----END CERTIFICATE-----") else { continue };
        let b64: String = block[..end].chars().filter(|c| !c.is_whitespace()).collect();
        let mut vals = Vec::new();
        let mut ok = true;
        for c in b64.trim_end_matches('=').chars() {
            let v = match c {
                'A'..='Z' => c as u8 - b'A',
                'a'..='z' => c as u8 - b'a' + 26,
                '0'..='9' => c as u8 - b'0' + 52,
                '+' => 62,
                '/' => 63,
                _ => {
                    ok = false;
                    break;
                }
            };
            vals.push(v);
        }
        if !ok {
            continue;
        }
        let mut der = Vec::new();
        for chunk in vals.chunks(4) {
            let mut n: u32 = 0;
            for (i, v) in chunk.iter().enumerate() {
                n |= (*v as u32) << (18 - 6 * i);
            }
            der.push((n >> 16) as u8);
            if chunk.len() > 2 {
                der.push((n >> 8) as u8);
            }
            if chunk.len() > 3 {
                der.push(n as u8);
            }
        }
        out.push(der);
    }
    out
}

fn verify_chain(certs: &[Vec<u8>], ocsp: Option<&[u8]>, sni: &str) -> Result<(), BoxErr> {
    let verifier = webpki_verifier();
    let end_entity = rustls::pki_types::CertificateDer::from(certs[0].clone());
    let intermediates: Vec<rustls::pki_types::CertificateDer> =
        certs[1..].iter().map(|c| rustls::pki_types::CertificateDer::from(c.clone())).collect();
    let server_name = rustls::pki_types::ServerName::try_from(sni.to_string())
        .map_err(|e| format!("tls: bad server_name {sni}: {e}"))?;
    verifier
        .verify_server_cert(
            &end_entity,
            &intermediates,
            &server_name,
            ocsp.unwrap_or(&[]),
            rustls::pki_types::UnixTime::now(),
        )
        .map_err(|e| format!("tls: certificate verify for {sni}: {e}"))?;
    Ok(())
}

/// Minimal DER TLV reader: returns (tag, header_len, content_len).
fn der_tlv(data: &[u8]) -> Option<(u8, usize, usize)> {
    if data.len() < 2 {
        return None;
    }
    let tag = data[0];
    let first = data[1];
    if first & 0x80 == 0 {
        Some((tag, 2, first as usize))
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || data.len() < 2 + n {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | data[2 + i] as usize;
        }
        Some((tag, 2 + n, len))
    }
}

/// Extract subjectPublicKeyInfo (full DER) and the raw public key bytes
/// from a leaf certificate.
fn leaf_spki(cert: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let (_, hdr, _) = der_tlv(cert)?;
    let tbs = &cert[hdr..];
    let (tag, hdr, len) = der_tlv(tbs)?;
    if tag != 0x30 {
        return None;
    }
    let mut rest = &tbs[hdr..hdr + len];
    // children: [0] version?, serial, alg, issuer, validity, subject, spki
    let mut index = 0;
    loop {
        let (tag, hdr, len) = der_tlv(rest)?;
        let total = hdr + len;
        let is_version = tag == 0xa0;
        if !is_version {
            index += 1;
            if index == 6 {
                // spki SEQUENCE { alg, BIT STRING }
                let spki = rest[..total].to_vec();
                let inner = &rest[hdr..total];
                let (_, h1, l1) = der_tlv(inner)?;
                let bit_string = &inner[h1 + l1..];
                let (btag, bhdr, blen) = der_tlv(bit_string)?;
                if btag != 0x03 || blen < 1 {
                    return None;
                }
                let raw = bit_string[bhdr + 1..bhdr + blen].to_vec();
                return Some((spki, raw));
            }
        }
        rest = &rest[total..];
        if rest.is_empty() {
            return None;
        }
    }
}

/// CertificateVerify check via ring (rustls does not let us construct
/// a DigitallySignedStruct for its verifier).
fn verify_cert_verify(
    leaf: &[u8],
    scheme_id: u16,
    signature: &[u8],
    transcript_hash: &[u8],
) -> Result<(), BoxErr> {
    use ring::signature::{
        EcdsaVerificationAlgorithm, RsaParameters, UnparsedPublicKey, ECDSA_P256_SHA256_ASN1,
        ECDSA_P384_SHA384_ASN1, ED25519, RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA384,
        RSA_PKCS1_2048_8192_SHA512, RSA_PSS_2048_8192_SHA256, RSA_PSS_2048_8192_SHA384,
        RSA_PSS_2048_8192_SHA512,
    };
    let (spki, raw_pub) = leaf_spki(leaf).ok_or("tls: cannot parse leaf SPKI")?;
    let mut message = vec![0x20u8; 64];
    message.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    message.push(0);
    message.extend_from_slice(transcript_hash);
    let rsa: Option<&'static RsaParameters> = match scheme_id {
        0x0804 => Some(&RSA_PSS_2048_8192_SHA256),
        0x0805 => Some(&RSA_PSS_2048_8192_SHA384),
        0x0806 => Some(&RSA_PSS_2048_8192_SHA512),
        0x0401 => Some(&RSA_PKCS1_2048_8192_SHA256),
        0x0501 => Some(&RSA_PKCS1_2048_8192_SHA384),
        0x0601 => Some(&RSA_PKCS1_2048_8192_SHA512),
        _ => None,
    };
    let result = if let Some(alg) = rsa {
        UnparsedPublicKey::new(alg, &spki).verify(&message, signature)
    } else {
        let alg: &'static EcdsaVerificationAlgorithm = match scheme_id {
            0x0403 => &ECDSA_P256_SHA256_ASN1,
            0x0503 => &ECDSA_P384_SHA384_ASN1,
            0x0807 => {
                return UnparsedPublicKey::new(&ED25519, &raw_pub)
                    .verify(&message, signature)
                    .map_err(|_| "tls: certificate_verify signature invalid".into());
            }
            other => {
                return Err(format!("tls: unsupported certificate_verify scheme {other:#x}").into())
            }
        };
        UnparsedPublicKey::new(alg, &raw_pub).verify(&message, signature)
    };
    result.map_err(|_| "tls: certificate_verify signature invalid".into())
}

/// Seal the Reality session_id plaintext into `hello` (in place) and
/// return the auth key. AAD is the hello with session_id zeroed.
fn reality_seal(
    hello: &mut [u8],
    session_plain: &[u8; 32],
    auth_secret: &x25519_dalek::StaticSecret,
    reality_pub: &[u8],
    random: &[u8; 32],
) -> Vec<u8> {
    let server_pub = x25519_dalek::PublicKey::from(<[u8; 32]>::try_from(reality_pub).unwrap());
    let shared = auth_secret.diffie_hellman(&server_pub);
    let auth_key = reality_auth_key(shared.as_bytes(), random);
    let mut aad_hello = hello.to_vec();
    aad_hello[39..71].fill(0);
    let sealed = Aes256Gcm::new(GcmKey::<Aes256Gcm>::from_slice(&auth_key))
        .encrypt(
            GcmNonce::from_slice(&random[20..32]),
            Payload { msg: &session_plain[..16], aad: &aad_hello },
        )
        .unwrap();
    debug_assert_eq!(sealed.len(), 32);
    hello[39..71].copy_from_slice(&sealed);
    auth_key
}

pub async fn connect(
    mut stream: BoxStream,
    sni: &str,
    alpn: &[String],
    params: &HandTlsParams,
) -> Result<(BoxStream, Option<String>, Option<Arc<AtomicBool>>), BoxErr> {
    let fp = params.fingerprint;
    let reality = params.reality.as_ref();
    if let Some(r) = reality {
        if r.public_key.len() != 32 {
            return Err("reality public_key must be 32 bytes".into());
        }
    }
    let random: [u8; 32] = random_bytes(32).try_into().unwrap();
    let session_plain: [u8; 32] = if let Some(r) = reality {
        let mut sid = [0u8; 32];
        sid[0] = 1;
        sid[1] = 8;
        sid[2] = 2;
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        sid[4..8].copy_from_slice(&ts.to_be_bytes());
        let short = &r.short_id;
        sid[8..8 + short.len().min(8)].copy_from_slice(&short[..short.len().min(8)]);
        sid
    } else {
        random_bytes(32).try_into().unwrap()
    };

    let hybrid_secret = x25519_secret();
    let share29_secret = if reality.is_some() {
        // Same keypair in both shares: server auth derives from either.
        x25519_dalek::StaticSecret::from(hybrid_secret.to_bytes())
    } else {
        x25519_secret()
    };
    let mut keys = ClientKeys { hybrid_secret, share29_secret, mlkem_dk: None, ec_secret: None };
    let want_mlkem = match fp {
        Fingerprint::Chrome => true,
        Fingerprint::Randomized => rand_bool(),
        _ => false,
    };
    let groups = profile_groups(fp, want_mlkem);
    let ech_enc = match fp {
        Fingerprint::Chrome | Fingerprint::Firefox => Some(x25519_pub(&x25519_secret())),
        Fingerprint::Randomized if rand_bool() => Some(x25519_pub(&x25519_secret())),
        _ => None,
    };

    let mut auth_key: Vec<u8> = Vec::new();
    let mut transcript = Transcript::new();
    let mut cookie: Option<Vec<u8>> = None;
    let mut hrr_group: Option<u16> = None;

    // One round normally, two after HelloRetryRequest.
    let (suite, share_group, server_pub) = loop {
        // Build key shares for this round.
        let shares: Vec<(u16, Vec<u8>)> = match hrr_group {
            None => {
                let mut shares = Vec::new();
                if want_mlkem {
                    use ml_kem::{EncodedSizeUser, KemCore};
                    let (dk, ek) = ml_kem::MlKem768::generate(&mut rand_core::OsRng);
                    keys.mlkem_dk = Some(dk);
                    let mut share = ek.as_bytes().to_vec();
                    share.extend_from_slice(&x25519_pub(&keys.hybrid_secret));
                    shares.push((0x11ec, share));
                }
                shares.push((29, x25519_pub(&keys.share29_secret).to_vec()));
                shares
            }
            Some(group) => match group {
                0x11ec => {
                    use ml_kem::{EncodedSizeUser, KemCore};
                    let (dk, ek) = ml_kem::MlKem768::generate(&mut rand_core::OsRng);
                    keys.mlkem_dk = Some(dk);
                    keys.hybrid_secret = x25519_secret();
                    if reality.is_some() {
                        keys.share29_secret =
                            x25519_dalek::StaticSecret::from(keys.hybrid_secret.to_bytes());
                    }
                    let mut share = ek.as_bytes().to_vec();
                    share.extend_from_slice(&x25519_pub(&keys.hybrid_secret));
                    vec![(0x11ec, share)]
                }
                29 => {
                    keys.share29_secret = x25519_secret();
                    if reality.is_some() {
                        keys.hybrid_secret =
                            x25519_dalek::StaticSecret::from(keys.share29_secret.to_bytes());
                    }
                    vec![(29, x25519_pub(&keys.share29_secret).to_vec())]
                }
                23 | 24 => {
                    if reality.is_some() {
                        return Err(
                            "tls: reality server requested a non-X25519 group in HRR".into()
                        );
                    }
                    let alg = if group == 23 {
                        &ring::agreement::ECDH_P256
                    } else {
                        &ring::agreement::ECDH_P384
                    };
                    let priv_key = ring::agreement::EphemeralPrivateKey::generate(
                        alg,
                        &ring::rand::SystemRandom::new(),
                    )
                    .map_err(|_| "tls: ec keygen failed")?;
                    let pub_key = priv_key.compute_public_key().map_err(|_| "tls: ec pubkey")?;
                    let share = pub_key.as_ref().to_vec();
                    keys.ec_secret = Some(priv_key);
                    vec![(group, share)]
                }
                other => {
                    return Err(format!("tls: HRR requested unsupported group {other}").into())
                }
            },
        };

        let spec = HelloSpec {
            fingerprint: fp,
            sni,
            alpn,
            random: &random,
            session_id: &session_plain,
            groups: &groups,
            shares: &shares,
            cookie: cookie.as_deref(),
            ech_enc: ech_enc.as_ref(),
        };
        let mut hello = build_client_hello(&spec);
        if let Some(r) = reality {
            auth_key = reality_seal(&mut hello, &session_plain, &keys.hybrid_secret, &r.public_key, &random);
        }
        transcript.update(&hello);
        let mut record = vec![22u8, 3, 1];
        record.extend_from_slice(&(hello.len() as u16).to_be_bytes());
        record.extend_from_slice(&hello);
        stream.write_all(&record).await?;
        stream.flush().await?;

        let server_hello = loop {
            let (ct, payload) = read_record(&mut stream).await?;
            match ct {
                22 => break payload,
                20 => continue,
                21 => return Err(format!("tls alert during handshake: {payload:?}").into()),
                other => return Err(format!("tls unexpected record type {other}").into()),
            }
        };
        let sh = parse_server_hello(&server_hello)?;
        if sh.is_hrr {
            if hrr_group.is_some() {
                return Err("tls: second HelloRetryRequest".into());
            }
            // Transcript: message_hash(CH1) || HRR || CH2 ...
            let ch1_hash = transcript.hash(sh.suite);
            let mut synthetic = vec![254u8, 0, 0, ch1_hash.len() as u8];
            synthetic.extend_from_slice(&ch1_hash);
            transcript = Transcript::new();
            transcript.update(&synthetic);
            transcript.update(&server_hello);
            cookie = sh.cookie;
            hrr_group = Some(sh.share_group);
            continue;
        }
        transcript.update(&server_hello);
        break (sh.suite, sh.share_group, sh.server_pub);
    };

    let th_ch_sh = transcript.hash(suite);
    let ecdhe: Vec<u8> = match share_group {
        0x11ec => {
            use kem::Decapsulate;
            if server_pub.len() != 1088 + 32 {
                return Err("tls: bad mlkem server share length".into());
            }
            let dk = keys.mlkem_dk.take().ok_or("tls: mlkem share not offered")?;
            let ct = ml_kem::array::Array::try_from(&server_pub[..1088]).unwrap();
            let mlkem_ss = dk.decapsulate(&ct).map_err(|_| "tls: mlkem decapsulate failed")?;
            let server_pub_key =
                x25519_dalek::PublicKey::from(<[u8; 32]>::try_from(&server_pub[1088..]).unwrap());
            let x_ss = keys.hybrid_secret.diffie_hellman(&server_pub_key);
            let mut combined = mlkem_ss.as_slice().to_vec();
            combined.extend_from_slice(x_ss.as_bytes());
            combined
        }
        29 => {
            let server_pub_key =
                x25519_dalek::PublicKey::from(<[u8; 32]>::try_from(server_pub.as_slice()).unwrap());
            keys.share29_secret.diffie_hellman(&server_pub_key).as_bytes().to_vec()
        }
        23 | 24 => {
            let alg = if share_group == 23 {
                &ring::agreement::ECDH_P256
            } else {
                &ring::agreement::ECDH_P384
            };
            let priv_key = keys.ec_secret.take().ok_or("tls: ec share not offered")?;
            let peer = ring::agreement::UnparsedPublicKey::new(alg, &server_pub);
            ring::agreement::agree_ephemeral(priv_key, &peer, |secret| secret.to_vec())
                .map_err(|_| "tls: ec agree failed")?
        }
        other => return Err(format!("tls: server picked unsupported group {other}").into()),
    };

    let empty_hash = Transcript::empty_hash(suite);
    let zeros = vec![0u8; suite.hash_len()];
    let early = hkdf_extract(suite, &zeros, &zeros);
    let derived = derive_secret(suite, &early, "derived", &empty_hash);
    let handshake_secret = hkdf_extract(suite, &derived, &ecdhe);
    let client_hs = derive_secret(suite, &handshake_secret, "c hs traffic", &th_ch_sh);
    let server_hs = derive_secret(suite, &handshake_secret, "s hs traffic", &th_ch_sh);
    let mut read_keys = RecordKeys::from_secret(suite, server_hs.clone());
    let mut write_keys = RecordKeys::from_secret(suite, client_hs.clone());

    // Encrypted handshake flight until Finished.
    let mut hs_buf: Vec<u8> = Vec::new();
    let mut negotiated_alpn: Option<String> = None;
    let mut verified = reality.is_none() && params.insecure;
    let mut leaf_cert: Option<Vec<u8>> = None;
    let mut cert_requested = false;
    loop {
        let mut header = [0u8; 5];
        stream.read_exact(&mut header).await?;
        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
        if len > 18432 {
            return Err("tls record too large in handshake flight".into());
        }
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).await?;
        if header[0] == 20 {
            continue; // CCS
        }
        if header[0] != 23 {
            return Err(format!("tls unexpected record {} in handshake flight", header[0]).into());
        }
        let (ct, plain) = read_keys.decrypt_record(&header, &payload)?;
        if ct != 22 {
            continue;
        }
        hs_buf.extend_from_slice(&plain);
        if hs_buf.len() > 1024 * 1024 {
            return Err("tls handshake flight too large".into());
        }
        loop {
            if hs_buf.len() < 4 {
                break;
            }
            let mlen =
                ((hs_buf[1] as usize) << 16) | ((hs_buf[2] as usize) << 8) | hs_buf[3] as usize;
            if hs_buf.len() < 4 + mlen {
                break;
            }
            let msg: Vec<u8> = hs_buf.drain(..4 + mlen).collect();
            match msg[0] {
                8 => {
                    // EncryptedExtensions: ALPN (16); ALPS/ECH retry ignored.
                    if msg.len() > 6 {
                        let mut off = 6;
                        while off + 4 <= msg.len() {
                            let ty = u16::from_be_bytes([msg[off], msg[off + 1]]);
                            let l = u16::from_be_bytes([msg[off + 2], msg[off + 3]]) as usize;
                            if ty == 16 && off + 4 + l <= msg.len() && l >= 3 {
                                let d = &msg[off + 4..off + 4 + l];
                                let alen = d[2] as usize;
                                if d.len() >= 3 + alen {
                                    negotiated_alpn =
                                        Some(String::from_utf8_lossy(&d[3..3 + alen]).into_owned());
                                }
                            }
                            off += 4 + l;
                        }
                    }
                    transcript.update(&msg);
                }
                13 => {
                    cert_requested = true;
                    transcript.update(&msg);
                }
                11 | 25 => {
                    let cert_msg = if msg[0] == 25 {
                        decompress_certificate(&msg)?
                    } else {
                        msg.clone()
                    };
                    if reality.is_some() {
                        if reality_cert_ok(&cert_msg, &auth_key) {
                            verified = true;
                        }
                    } else if !params.insecure {
                        let (certs, ocsp) = parse_certificate_chain(&cert_msg)?;
                        verify_chain(&certs, ocsp.as_deref(), sni)?;
                        leaf_cert = Some(certs[0].clone());
                    } else {
                        let (certs, _) = parse_certificate_chain(&cert_msg)?;
                        leaf_cert = Some(certs[0].clone());
                        verified = true;
                    }
                    transcript.update(&msg);
                }
                15 => {
                    // CertificateVerify over transcript before this message.
                    if reality.is_none() && !params.insecure {
                        let leaf = leaf_cert.as_ref().ok_or("tls: cert_verify before cert")?;
                        if msg.len() < 8 {
                            return Err("tls: truncated certificate_verify".into());
                        }
                        let scheme = u16::from_be_bytes([msg[4], msg[5]]);
                        let slen = u16::from_be_bytes([msg[6], msg[7]]) as usize;
                        let sig = msg.get(8..8 + slen).ok_or("tls: truncated cert_verify sig")?;
                        verify_cert_verify(leaf, scheme, sig, &transcript.hash(suite))?;
                        verified = true;
                    }
                    transcript.update(&msg);
                }
                20 => {
                    let th_before = transcript.hash(suite);
                    let finished_key = expand_label(suite, &server_hs, "finished", &[], suite.hash_len());
                    let expected = hmac_hash(suite, &finished_key, &[&th_before]);
                    if msg[4..] != expected[..] {
                        return Err("tls server finished verify failed".into());
                    }
                    transcript.update(&msg);
                    let th_full = transcript.hash(suite);
                    if !verified {
                        return Err(if reality.is_some() {
                            "reality verification failed (server cert not authenticated)".into()
                        } else {
                            "tls: server not verified (missing certificate/certificate_verify)".into()
                        });
                    }
                    // Client flight: CCS, optional empty Certificate,
                    // Finished. Transcript for client Finished includes
                    // the Certificate message when sent.
                    stream.write_all(&[20, 3, 3, 0, 1, 1]).await?;
                    if cert_requested {
                        let empty_cert = [11u8, 0, 0, 4, 0, 0, 0, 2];
                        let rec = write_keys.encrypt_record(22, &empty_cert);
                        stream.write_all(&rec).await?;
                        transcript.update(&empty_cert);
                    }
                    let th_client = transcript.hash(suite);
                    let c_finished_key =
                        expand_label(suite, &client_hs, "finished", &[], suite.hash_len());
                    let verify_data = hmac_hash(suite, &c_finished_key, &[&th_client]);
                    let mut fin = vec![20u8, 0, 0, suite.hash_len() as u8];
                    fin.extend_from_slice(&verify_data);
                    let rec = write_keys.encrypt_record(22, &fin);
                    stream.write_all(&rec).await?;
                    stream.flush().await?;
                    // Application keys: transcript through server Finished.
                    let derived2 = derive_secret(suite, &handshake_secret, "derived", &empty_hash);
                    let master = hkdf_extract(suite, &derived2, &zeros);
                    let client_ap = derive_secret(suite, &master, "c ap traffic", &th_full);
                    let server_ap = derive_secret(suite, &master, "s ap traffic", &th_full);
                    let direct_flag = Arc::new(AtomicBool::new(false));
                    let tls_stream = TlsStream {
                        direct_flag: direct_flag.clone(),
                        raw_pending: VecDeque::new(),
                        deferred_error: false,
                        inner: stream,
                        read_keys: RecordKeys::from_secret(suite, server_ap),
                        write_keys: RecordKeys::from_secret(suite, client_ap),
                        plain: VecDeque::new(),
                        hs_pending: VecDeque::new(),
                        write_buf: Vec::new(),
                        pending: Vec::new(),
                        pending_write: Vec::new(),
                        eof: false,
                    };
                    let flag = if reality.is_some() { Some(direct_flag) } else { None };
                    return Ok((boxed(tls_stream), negotiated_alpn, flag));
                }
                other => {
                    return Err(format!("tls unexpected handshake message {other}").into());
                }
            }
        }
    }
}

struct TlsStream {
    /// XTLS Vision direct splice: once set, reads return raw wire bytes
    /// (inner TLS records) instead of decrypting outer records.
    direct_flag: Arc<AtomicBool>,
    raw_pending: VecDeque<u8>,
    deferred_error: bool,
    inner: BoxStream,
    read_keys: RecordKeys,
    write_keys: RecordKeys,
    plain: VecDeque<u8>,
    /// Post-handshake handshake bytes (tickets / KeyUpdate) accumulator.
    hs_pending: VecDeque<u8>,
    write_buf: Vec<u8>,
    pending: Vec<u8>,
    pending_write: Vec<u8>,
    eof: bool,
}

impl TlsStream {
    /// Handle complete post-handshake messages; KeyUpdate rotates the
    /// read keys and, when requested, queues our own KeyUpdate under the
    /// old write keys before rotating them.
    fn process_post_handshake(&mut self) {
        loop {
            if self.hs_pending.len() < 4 {
                return;
            }
            let mlen = ((self.hs_pending[1] as usize) << 16)
                | ((self.hs_pending[2] as usize) << 8)
                | self.hs_pending[3] as usize;
            if self.hs_pending.len() < 4 + mlen {
                return;
            }
            let msg: Vec<u8> = self.hs_pending.drain(..4 + mlen).collect();
            if msg[0] == 24 {
                // KeyUpdate: update_not_requested(0) / update_requested(1)
                let requested = msg.get(4).copied().unwrap_or(0) == 1;
                self.read_keys.rotate();
                if requested {
                    let ku = [24u8, 0, 0, 1, 0];
                    let rec = self.write_keys.encrypt_record(22, &ku);
                    self.pending_write.extend_from_slice(&rec);
                    self.write_keys.rotate();
                }
            }
            // NewSessionTicket (4) and anything else: ignored.
        }
    }
}

impl AsyncRead for TlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.plain.is_empty() {
                let n = buf.remaining().min(self.plain.len());
                let data: Vec<u8> = self.plain.drain(..n).collect();
                buf.put_slice(&data);
                return Poll::Ready(Ok(()));
            }
            if self.direct_flag.load(Ordering::Relaxed) {
                if !self.pending.is_empty() {
                    { let rest = std::mem::take(&mut self.pending); self.raw_pending.extend(rest); }
                }
                if !self.raw_pending.is_empty() {
                    let n = buf.remaining().min(self.raw_pending.len());
                    let data: Vec<u8> = self.raw_pending.drain(..n).collect();
                    buf.put_slice(&data);
                    return Poll::Ready(Ok(()));
                }
                if self.eof {
                    return Poll::Ready(Ok(()));
                }
                return Pin::new(&mut self.inner).poll_read(cx, buf);
            }
            if self.deferred_error {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "tls record decrypt failed",
                )));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            let mut tmp = [0u8; 18432];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    if rb.filled().is_empty() {
                        self.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    self.pending.extend_from_slice(rb.filled());
                }
                other => return other,
            }
            while self.pending.len() >= 5 {
                let len =
                    u16::from_be_bytes([self.pending[3], self.pending[4]]) as usize;
                if len > 18432 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "tls record too large",
                    )));
                }
                if self.pending.len() < 5 + len {
                    break;
                }
                let header: [u8; 5] = self.pending[..5].try_into().unwrap();
                let payload: Vec<u8> = self.pending.drain(..5 + len).skip(5).collect();
                if header[0] == 20 {
                    continue;
                }
                if header[0] != 23 {
                    // Possibly raw inner-TLS bytes after a Vision direct
                    // block in the same TCP read: stash and let the
                    // upper layer switch modes; error only if it does not.
                    self.raw_pending.extend(header.iter().copied());
                    self.raw_pending.extend(payload.iter().copied());
                    { let rest = std::mem::take(&mut self.pending); self.raw_pending.extend(rest); }
                    self.deferred_error = true;
                    break;
                }
                match self.read_keys.decrypt_record(&header, &payload) {
                    Ok((23, plain)) => {
                        self.plain.extend(plain)
                    }
                    Ok((22, hs)) => {
                        self.hs_pending.extend(hs);
                        self.process_post_handshake();
                    }
                    Ok((21, _)) => {
                        self.eof = true;
                    }
                    Ok(_) => {}
                    Err(_e) => {
                        self.raw_pending.extend(header.iter().copied());
                        self.raw_pending.extend(payload.iter().copied());
                        { let rest = std::mem::take(&mut self.pending); self.raw_pending.extend(rest); }
                        self.deferred_error = true;
                        break;
                    }
                }
            }
        }
    }
}

impl AsyncWrite for TlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_buf.len() + self.pending_write.len() > 256 * 1024 {
            // Try to drain before applying backpressure.
            match self.as_mut().poll_flush(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.write_buf.extend_from_slice(buf);
        // Encrypt and push to the wire immediately: write_all without an
        // explicit flush must still deliver (rustls-stream semantics).
        let _ = self.as_mut().poll_flush(cx);
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        if !self.write_buf.is_empty() {
            let data = std::mem::take(&mut self.write_buf);
            let mut out = Vec::new();
            for chunk in data.chunks(16384) {
                out.extend_from_slice(&self.write_keys.encrypt_record(23, chunk));
            }
            self.pending_write.extend_from_slice(&out);
        }
        while !self.pending_write.is_empty() {
            let data = self.pending_write.clone();
            match Pin::new(&mut self.inner).poll_write(cx, &data) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::WriteZero, "tls write zero")));
                }
                Poll::Ready(Ok(n)) => {
                    self.pending_write.drain(..n);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct ParsedHello {
        suites: Vec<u16>,
        ext_types: Vec<u16>,
        exts: Vec<(u16, Vec<u8>)>,
    }
    fn parse_hello(hello: &[u8]) -> ParsedHello {
        assert_eq!(hello[0], 1);
        let mut off = 4 + 2 + 32;
        let sid_len = hello[off] as usize;
        off += 1 + sid_len;
        let suites_len = u16::from_be_bytes([hello[off], hello[off + 1]]) as usize;
        off += 2;
        let mut suites = Vec::new();
        for i in (0..suites_len).step_by(2) {
            suites.push(u16::from_be_bytes([hello[off + i], hello[off + i + 1]]));
        }
        off += suites_len + 2; // compression
        let ext_len = u16::from_be_bytes([hello[off], hello[off + 1]]) as usize;
        off += 2;
        let end = off + ext_len;
        assert_eq!(end, hello.len());
        let mut exts = Vec::new();
        while off + 4 <= end {
            let ty = u16::from_be_bytes([hello[off], hello[off + 1]]);
            let l = u16::from_be_bytes([hello[off + 2], hello[off + 3]]) as usize;
            off += 4;
            exts.push((ty, hello[off..off + l].to_vec()));
            off += l;
        }
        assert_eq!(off, end);
        ParsedHello { suites, ext_types: exts.iter().map(|(t, _)| *t).collect(), exts }
    }
    fn is_grease(v: u16) -> bool {
        v & 0x0f0f == 0x0a0a && (v >> 8) == (v & 0xff)
    }
    fn build(fp: Fingerprint, mlkem: bool, same_key: bool) -> (Vec<u8>, [u8; 32], [u8; 32]) {
        let hybrid = x25519_secret();
        let share29 = if same_key {
            x25519_dalek::StaticSecret::from(hybrid.to_bytes())
        } else {
            x25519_secret()
        };
        let mut shares = Vec::new();
        if mlkem {
            use ml_kem::{EncodedSizeUser, KemCore};
            let (_dk, ek) = ml_kem::MlKem768::generate(&mut rand_core::OsRng);
            let mut share = ek.as_bytes().to_vec();
            share.extend_from_slice(&x25519_pub(&hybrid));
            shares.push((0x11ec, share));
        }
        shares.push((29, x25519_pub(&share29).to_vec()));
        let random = [7u8; 32];
        let session = [9u8; 32];
        let alpn = vec!["h2".to_string(), "http/1.1".to_string()];
        let groups = profile_groups(fp, mlkem);
        let ech = x25519_pub(&x25519_secret());
        let spec = HelloSpec {
            fingerprint: fp,
            sni: "example.com",
            alpn: &alpn,
            random: &random,
            session_id: &session,
            groups: &groups,
            shares: &shares,
            cookie: None,
            ech_enc: if fp == Fingerprint::Safari { None } else { Some(&ech) },
        };
        (build_client_hello(&spec), x25519_pub(&hybrid), x25519_pub(&share29))
    }
    fn shares_of(p: &ParsedHello) -> Vec<(u16, Vec<u8>)> {
        let ks = &p.exts.iter().find(|(t, _)| *t == 51).unwrap().1;
        let mut off = 2;
        let mut out = Vec::new();
        while off + 4 <= ks.len() {
            let group = u16::from_be_bytes([ks[off], ks[off + 1]]);
            let l = u16::from_be_bytes([ks[off + 2], ks[off + 3]]) as usize;
            off += 4;
            out.push((group, ks[off..off + l].to_vec()));
            off += l;
        }
        out
    }

    #[test]
    fn chrome_profile_shape() {
        let (hello, hybrid_pub, share29_pub) = build(Fingerprint::Chrome, true, false);
        let p = parse_hello(&hello);
        assert!(is_grease(p.suites[0]), "GREASE suite first");
        assert!(p.suites.contains(&0x1301) && p.suites.contains(&0x1302));
        for ty in [0u16, 10, 13, 16, 18, 23, 27, 43, 45, 51, 17613, 65037] {
            assert!(p.ext_types.contains(&ty), "chrome ext {ty} missing");
        }
        assert!(is_grease(p.ext_types[0]) && is_grease(*p.ext_types.last().unwrap()));
        // cert compression = brotli only
        let cc = &p.exts.iter().find(|(t, _)| *t == 27).unwrap().1;
        assert_eq!(cc, &[2, 0, 2]);
        // shares: GREASE + MLKEM hybrid + independent X25519
        let shares = shares_of(&p);
        assert_eq!(shares.len(), 3);
        assert!(is_grease(shares[0].0));
        assert_eq!(shares[1].0, 0x11ec);
        assert_eq!(shares[1].1.len(), 1184 + 32);
        assert_eq!(&shares[1].1[1184..], &hybrid_pub);
        assert_eq!(shares[2].0, 29);
        assert_eq!(shares[2].1, share29_pub.to_vec());
        assert_ne!(hybrid_pub, share29_pub, "standalone share is independent");
        // supported_versions GREASE + 1.3 + 1.2
        let sv = &p.exts.iter().find(|(t, _)| *t == 43).unwrap().1;
        assert_eq!(sv.len(), 7);
        assert!(is_grease(u16::from_be_bytes([sv[1], sv[2]])));
        assert_eq!(&sv[3..], &[3, 4, 3, 3]);
    }

    #[test]
    fn chrome_extension_shuffle_and_grease_random() {
        let mut orders = std::collections::HashSet::new();
        let mut grease_values = std::collections::HashSet::new();
        for _ in 0..24 {
            let (hello, _, _) = build(Fingerprint::Chrome, true, false);
            let p = parse_hello(&hello);
            orders.insert(p.ext_types.clone());
            grease_values.insert(p.suites[0]);
            grease_values.insert(p.ext_types[0]);
        }
        assert!(orders.len() > 4, "extension order must shuffle, got {}", orders.len());
        assert!(grease_values.len() > 4, "GREASE values must randomize");
    }

    #[test]
    fn firefox_profile_shape() {
        let (hello, _, _) = build(Fingerprint::Firefox, false, false);
        let p = parse_hello(&hello);
        assert!(!p.suites.iter().any(|s| is_grease(*s)), "firefox has no GREASE");
        assert!(!p.ext_types.iter().any(|t| is_grease(*t)));
        for ty in [0u16, 10, 13, 16, 27, 28, 34, 43, 45, 51, 65037] {
            assert!(p.ext_types.contains(&ty), "firefox ext {ty} missing");
        }
        assert!(!p.ext_types.contains(&17613), "firefox has no ALPS");
        let cc = &p.exts.iter().find(|(t, _)| *t == 27).unwrap().1;
        assert_eq!(cc, &[2, 0, 1], "firefox cert compression = zlib");
        let shares = shares_of(&p);
        assert_eq!(shares.len(), 1);
        assert_eq!(shares[0].0, 29);
        // fixed extension order across builds (padding ext 21 may
        // appear depending on the random ECH GREASE payload length)
        let (hello2, _, _) = build(Fingerprint::Firefox, false, false);
        let strip = |v: &[u16]| v.iter().copied().filter(|t| *t != 21).collect::<Vec<_>>();
        assert_eq!(strip(&p.ext_types), strip(&parse_hello(&hello2).ext_types));
    }

    #[test]
    fn safari_profile_shape() {
        let (hello, _, _) = build(Fingerprint::Safari, false, false);
        let p = parse_hello(&hello);
        assert!(is_grease(p.suites[0]));
        assert!(p.ext_types.contains(&17613), "safari ALPS");
        assert!(!p.ext_types.contains(&65037), "safari no ECH GREASE in profile");
        assert!(!p.ext_types.contains(&35), "safari no session_ticket");
        let shares = shares_of(&p);
        assert_eq!(shares.len(), 2);
        assert!(is_grease(shares[0].0) && shares[1].0 == 29);
    }

    #[test]
    fn randomized_profile_valid() {
        for _ in 0..16 {
            let (hello, _, _) = build(Fingerprint::Randomized, rand_bool(), false);
            let p = parse_hello(&hello);
            assert!(is_grease(p.suites[0]));
            assert!(p.suites.contains(&0x1301));
            let shares = shares_of(&p);
            assert!(shares.iter().any(|(g, _)| *g == 29), "randomized always offers x25519");
            assert!(p.ext_types.contains(&51) && p.ext_types.contains(&43));
        }
    }

    #[test]
    fn fingerprint_parse_aliases_and_unknown() {
        assert_eq!(Fingerprint::parse("chrome").unwrap(), Fingerprint::Chrome);
        assert_eq!(Fingerprint::parse("edge").unwrap(), Fingerprint::Chrome);
        assert_eq!(Fingerprint::parse("ios").unwrap(), Fingerprint::Safari);
        assert_eq!(Fingerprint::parse("randomized_alpn").unwrap(), Fingerprint::Randomized);
        assert!(Fingerprint::parse("netscape").is_err());
    }

    /// Reality oracle: seal with the shared constructor, then open the
    /// session_id the way a Reality server does (auth key from the
    /// server private key + client share public key, AAD = hello with
    /// session_id zeroed) and check the plaintext payload.
    #[test]
    fn reality_seal_open_oracle() {
        let server_secret = x25519_secret();
        let server_pub = x25519_pub(&server_secret);
        let client_secret = x25519_secret();
        let client_pub = x25519_pub(&client_secret);
        let random: [u8; 32] = random_bytes(32).try_into().unwrap();
        let mut session_plain = [0u8; 32];
        session_plain[0] = 1;
        session_plain[1] = 8;
        session_plain[2] = 2;
        session_plain[4..8].copy_from_slice(&1234567890u32.to_be_bytes());
        session_plain[8..12].copy_from_slice(&[0xab, 0xcd, 0x01, 0x23]);
        // Reality shares: hybrid + standalone share carry the same key.
        let mut shares = Vec::new();
        {
            use ml_kem::{EncodedSizeUser, KemCore};
            let (_dk, ek) = ml_kem::MlKem768::generate(&mut rand_core::OsRng);
            let mut share = ek.as_bytes().to_vec();
            share.extend_from_slice(&client_pub);
            shares.push((0x11ec, share));
        }
        shares.push((29, client_pub.to_vec()));
        let alpn = vec!["h2".to_string()];
        let groups = profile_groups(Fingerprint::Chrome, true);
        let spec = HelloSpec {
            fingerprint: Fingerprint::Chrome,
            sni: "www.example.com",
            alpn: &alpn,
            random: &random,
            session_id: &session_plain,
            groups: &groups,
            shares: &shares,
            cookie: None,
            ech_enc: None,
        };
        let mut hello = build_client_hello(&spec);
        let auth_key = reality_seal(&mut hello, &session_plain, &client_secret, &server_pub, &random);
        // Server side: derive from server priv + client pub (either share).
        let shared = server_secret
            .diffie_hellman(&x25519_dalek::PublicKey::from(client_pub));
        let server_auth = reality_auth_key(shared.as_bytes(), &random);
        assert_eq!(auth_key, server_auth);
        let sealed = hello[39..71].to_vec();
        let mut aad = hello.clone();
        aad[39..71].fill(0);
        let opened = Aes256Gcm::new(GcmKey::<Aes256Gcm>::from_slice(&server_auth))
            .decrypt(
                GcmNonce::from_slice(&random[20..32]),
                Payload { msg: &sealed, aad: &aad },
            )
            .expect("reality session_id opens");
        assert_eq!(opened, session_plain[..16].to_vec());
        // Shape: shuffled chrome hello still parses, shares intact.
        let p = parse_hello(&hello);
        let parsed_shares = shares_of(&p);
        assert_eq!(&parsed_shares[1].1[1184..], &client_pub);
        assert_eq!(parsed_shares[2].1, client_pub.to_vec());
    }

    #[test]
    fn compressed_certificate_roundtrip() {
        // Certificate body: ctx len 0 + list with one fake cert entry.
        let cert = vec![0x30u8; 64];
        let mut body = vec![0u8];
        let entry_len = 3 + cert.len() + 2;
        body.extend_from_slice(&[
            (entry_len >> 16) as u8,
            (entry_len >> 8) as u8,
            entry_len as u8,
        ]);
        body.extend_from_slice(&[0, 0, cert.len() as u8]);
        body.extend_from_slice(&cert);
        body.extend_from_slice(&[0, 0]); // no extensions
        for alg in [1u16, 2] {
            let compressed = if alg == 1 {
                use std::io::Write as _;
                let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
                enc.write_all(&body).unwrap();
                enc.finish().unwrap()
            } else {
                let mut out = Vec::new();
                {
                    let mut w = brotli::CompressorWriter::new(&mut out, 4096, 5, 22);
                    use std::io::Write as _;
                    w.write_all(&body).unwrap();
                }
                out
            };
            let mut msg = vec![25u8];
            let mlen = 2 + 3 + compressed.len();
            msg.extend_from_slice(&[(mlen >> 16) as u8, (mlen >> 8) as u8, mlen as u8]);
            msg.extend_from_slice(&alg.to_be_bytes());
            msg.extend_from_slice(&[
                (body.len() >> 16) as u8,
                (body.len() >> 8) as u8,
                body.len() as u8,
            ]);
            msg.extend_from_slice(&compressed);
            let cert_msg = decompress_certificate(&msg).unwrap();
            let (certs, _) = parse_certificate_chain(&cert_msg).unwrap();
            assert_eq!(certs, vec![cert.clone()]);
        }
    }


    /// Direct TCP, or HTTP CONNECT through $https_proxy when set
    /// (sandbox egress). Credentials come from the env, never code.
    async fn connect_via_proxy(host: &str) -> tokio::net::TcpStream {
        if let Ok(proxy) = std::env::var("https_proxy") {
            let rest = proxy.split("://").nth(1).unwrap_or(&proxy);
            let (auth, addr) = match rest.rsplit_once('@') {
                Some((a, addr)) => (Some(a.to_string()), addr.to_string()),
                None => (None, rest.to_string()),
            };
            let mut tcp = tokio::net::TcpStream::connect(&addr).await.unwrap();
            let mut req = format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n");
            if let Some(auth) = auth {
                use std::fmt::Write as _;
                let mut b64 = Vec::new();
                // tiny base64 encoder for the proxy auth header
                const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
                for chunk in auth.as_bytes().chunks(3) {
                    let n = chunk.len();
                    let v = ((chunk[0] as u32) << 16)
                        | ((*chunk.get(1).unwrap_or(&0) as u32) << 8)
                        | (*chunk.get(2).unwrap_or(&0) as u32);
                    b64.push(T[(v >> 18) as usize & 63]);
                    b64.push(T[(v >> 12) as usize & 63]);
                    b64.push(if n > 1 { T[(v >> 6) as usize & 63] } else { b'=' });
                    b64.push(if n > 2 { T[v as usize & 63] } else { b'=' });
                }
                let _ = write!(req, "Proxy-Authorization: Basic {}\r\n", String::from_utf8(b64).unwrap());
            }
            req.push_str("\r\n");
            tcp.write_all(req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            let mut byte = [0u8; 1];
            while !resp.ends_with(b"\r\n\r\n") {
                tcp.read_exact(&mut byte).await.unwrap();
                resp.push(byte[0]);
            }
            assert!(String::from_utf8_lossy(&resp).contains("200"), "proxy CONNECT: {}", String::from_utf8_lossy(&resp));
            tcp
        } else {
            tokio::net::TcpStream::connect((host, 443)).await.unwrap()
        }
    }

    /// Real-server check (network): each fingerprint against a public
    /// TLS 1.3 site with full chain verification, plus Cloudflare for
    /// ALPS/ECH-GREASE/cert-compression acceptance.
    #[tokio::test]
    #[ignore = "network"]
    async fn real_server_fingerprints() {
        for (host, fp) in [
            ("example.com", Fingerprint::Chrome),
            ("example.com", Fingerprint::Firefox),
            ("example.com", Fingerprint::Safari),
            ("example.com", Fingerprint::Randomized),
            ("www.cloudflare.com", Fingerprint::Chrome),
            ("www.cloudflare.com", Fingerprint::Firefox),
        ] {
            let tcp = connect_via_proxy(host).await;
            let params = HandTlsParams { fingerprint: fp, reality: None, insecure: false };
            let alpn = vec!["http/1.1".to_string()];
            let (mut stream, negotiated, _) =
                connect(crate::stream::boxed(tcp), host, &alpn, &params)
                    .await
                    .unwrap_or_else(|e| panic!("{fp:?} -> {host}: {e}"));
            assert_eq!(negotiated.as_deref(), Some("http/1.1"));
            stream
                .write_all(format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let mut buf = vec![0u8; 1024];
            let n = stream.read(&mut buf).await.unwrap();
            assert!(String::from_utf8_lossy(&buf[..n]).contains("HTTP/1.1"), "{fp:?} {host}: {:?}", String::from_utf8_lossy(&buf[..n]));
        }
    }
}
