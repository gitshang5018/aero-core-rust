//! Reality client: hand-written TLS 1.3 (pure Rust, no C TLS backend).
//! We craft the ClientHello ourselves so we can preset the X25519
//! key_share and rewrite session_id with the Reality auth payload:
//!   session_id[0..16]  = version(1,8,2,0) || timestamp || short_id
//!   session_id[16..32] = AES-256-GCM tag over that plaintext,
//!   key = HKDF-SHA256(X25519(client_priv, reality_pub),
//!                     salt=random[..20], info="REALITY"),
//!   nonce = random[20..32], AAD = ClientHello with session_id zeroed
//!   in the first 16 bytes (plaintext place) — see sing-box behaviour:
//!   Seal(session_id[:0], random[20:], session_id[:16], hello_raw)
//!   where hello_raw already contains the plaintext in session_id.
//! Server verification: leaf cert is Ed25519; its signature must equal
//! HMAC-SHA512(auth_key, leaf_public_key).
use crate::config::BoxErr;
use crate::stream::{boxed, random_bytes, BoxStream};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Key as GcmKey, Nonce as GcmNonce};
use chacha20poly1305::{ChaCha20Poly1305, Key as ChaKey, Nonce as ChaNonce};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha512};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::io;
use std::pin::Pin;
use std::task::{Context as TaskCtx, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;

fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(salt).unwrap();
    mac.update(ikm);
    mac.finalize().into_bytes().into()
}
fn hkdf_expand(prk: &[u8; 32], info: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut t: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while out.len() < len {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(prk).unwrap();
        mac.update(&t);
        mac.update(info);
        mac.update(&[counter]);
        t = mac.finalize().into_bytes().to_vec();
        out.extend_from_slice(&t);
        counter += 1;
    }
    out.truncate(len);
    out
}
fn hkdf(ikm: &[u8], salt: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    hkdf_expand(&hkdf_extract(salt, ikm), info, len)
}
fn derive_secret(secret: &[u8; 32], label: &str, transcript_hash: &[u8; 32]) -> [u8; 32] {
    let mut info = Vec::new();
    info.extend_from_slice(&32u16.to_be_bytes());
    let full_label = format!("tls13 {label}");
    info.push(full_label.len() as u8);
    info.extend_from_slice(full_label.as_bytes());
    info.push(32);
    info.extend_from_slice(transcript_hash);
    hkdf_expand(secret, &info, 32).try_into().unwrap()
}
fn expand_label(secret: &[u8; 32], label: &str, context: &[u8], len: usize) -> Vec<u8> {
    let mut info = Vec::new();
    info.extend_from_slice(&(len as u16).to_be_bytes());
    let full_label = format!("tls13 {label}");
    info.push(full_label.len() as u8);
    info.extend_from_slice(full_label.as_bytes());
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hkdf_expand(secret, &info, len)
}

#[derive(Clone, Copy, PartialEq)]
enum Suite {
    Aes128Gcm,
    ChaCha20Poly1305,
}
impl Suite {
    fn key_len(self) -> usize {
        16
    }
    fn encrypt(self, key: &[u8], nonce: &[u8; 12], plain: &[u8], aad: &[u8]) -> Vec<u8> {
        match self {
            Suite::Aes128Gcm => Aes128Gcm::new(GcmKey::<Aes128Gcm>::from_slice(key))
                .encrypt(GcmNonce::from_slice(nonce), Payload { msg: plain, aad })
                .unwrap(),
            Suite::ChaCha20Poly1305 => ChaCha20Poly1305::new(ChaKey::from_slice(
                &expand_chacha_key(key),
            ))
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
        match self {
            Suite::Aes128Gcm => Aes128Gcm::new(GcmKey::<Aes128Gcm>::from_slice(key))
                .decrypt(GcmNonce::from_slice(nonce), Payload { msg: cipher, aad })
                .map_err(|_| "tls record decrypt failed".into()),
            Suite::ChaCha20Poly1305 => ChaCha20Poly1305::new(ChaKey::from_slice(
                &expand_chacha_key(key),
            ))
            .decrypt(ChaNonce::from_slice(nonce), Payload { msg: cipher, aad })
            .map_err(|_| "tls record decrypt failed".into()),
        }
    }
}
fn expand_chacha_key(key: &[u8]) -> [u8; 32] {
    // TLS ChaCha20-Poly1305 uses a 32-byte key; derive_secret gives 32
    // bytes via expand_label with key_len 32 for this suite (handled by
    // caller passing 32-byte key). This helper only pads defensively.
    let mut k = [0u8; 32];
    let n = key.len().min(32);
    k[..n].copy_from_slice(&key[..n]);
    k
}

struct RecordKeys {
    suite: Suite,
    key: Vec<u8>,
    iv: [u8; 12],
    seq: u64,
}
impl RecordKeys {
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

fn keys_from_secret(suite: Suite, secret: &[u8; 32]) -> RecordKeys {
    let key_len = match suite {
        Suite::Aes128Gcm => 16,
        Suite::ChaCha20Poly1305 => 32,
    };
    let key = expand_label(secret, "key", &[], key_len);
    let iv: [u8; 12] = expand_label(secret, "iv", &[], 12).try_into().unwrap();
    RecordKeys { suite, key, iv, seq: 0 }
}

pub struct RealityParams {
    pub public_key: Vec<u8>,
    pub short_id: Vec<u8>,
}

fn ext(out: &mut Vec<u8>, ty: u16, data: &[u8]) {
    out.extend_from_slice(&ty.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

fn build_client_hello(
    sni: &str,
    alpn: &[String],
    random: &[u8; 32],
    session_id: &[u8; 32],
    x25519_pub: &[u8; 32],
    mlkem_ek: &[u8],
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[3, 3]);
    body.extend_from_slice(random);
    body.push(32);
    body.extend_from_slice(session_id);
    // Chrome-shaped cipher suites (GREASE first). We only implement
    // 0x1301/0x1303; servers pick 0x1301 by preference.
    let suites: [u16; 15] = [
        0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8,
        0xc013, 0xc014, 0x009c, 0x009d, 0x002f,
    ];
    body.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
    for s in suites {
        body.extend_from_slice(&s.to_be_bytes());
    }
    body.extend_from_slice(&[1, 0]); // compression: null
    let mut exts = Vec::new();
    ext(&mut exts, 0x0a0a, &[]); // GREASE
    // SNI
    let mut sni_data = Vec::new();
    let entry_len = 3 + sni.len();
    sni_data.extend_from_slice(&(entry_len as u16).to_be_bytes());
    sni_data.push(0);
    sni_data.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    sni_data.extend_from_slice(sni.as_bytes());
    ext(&mut exts, 0, &sni_data);
    ext(&mut exts, 23, &[]); // extended_master_secret
    ext(&mut exts, 65281, &[0]); // renegotiation_info
    // supported_groups: GREASE, x25519, secp256r1, secp384r1
    ext(&mut exts, 10, &[0, 10, 0x0a, 0x0a, 0x11, 0xec, 0, 29, 0, 23, 0, 24]);
    ext(&mut exts, 11, &[1, 0]); // ec_point_formats
    ext(&mut exts, 35, &[]); // session_ticket
    // ALPN
    if !alpn.is_empty() {
        let mut data = Vec::new();
        let list_len: usize = alpn.iter().map(|a| 1 + a.len()).sum();
        data.extend_from_slice(&(list_len as u16).to_be_bytes());
        for a in alpn {
            data.push(a.len() as u8);
            data.extend_from_slice(a.as_bytes());
        }
        ext(&mut exts, 16, &data);
    }
    ext(&mut exts, 5, &[1, 0, 0, 0, 0]); // status_request
    // signature_algorithms
    ext(
        &mut exts,
        13,
        &[0, 18, 4, 3, 8, 4, 4, 1, 5, 3, 8, 5, 5, 1, 8, 6, 6, 1, 2, 1],
    );
    ext(&mut exts, 18, &[]); // signed_certificate_timestamp
    // key_share: GREASE + X25519MLKEM768 (ek || x25519 pub)
    let mut ks = Vec::new();
    let share_data_len = mlkem_ek.len() + 32;
    let shares_len = 5 + 4 + share_data_len;
    ks.extend_from_slice(&(shares_len as u16).to_be_bytes());
    ks.extend_from_slice(&0x0a0au16.to_be_bytes());
    ks.extend_from_slice(&1u16.to_be_bytes());
    ks.push(0);
    ks.extend_from_slice(&0x11ecu16.to_be_bytes());
    ks.extend_from_slice(&(share_data_len as u16).to_be_bytes());
    ks.extend_from_slice(mlkem_ek);
    ks.extend_from_slice(x25519_pub);
    ext(&mut exts, 51, &ks);
    ext(&mut exts, 45, &[1, 1]); // psk_key_exchange_modes: psk_dhe_ke
    // supported_versions: GREASE, TLS 1.3, TLS 1.2
    ext(&mut exts, 43, &[6, 0x0a, 0x0a, 3, 4, 3, 3]);
    // padding to a Chrome-like hello size
    let current = 4 + 2 + 32 + 1 + 32 + 2 + suites.len() * 2 + 2 + 2 + exts.len();
    if current < 1500 {
        let pad = 1500 - current - 4;
        ext(&mut exts, 21, &vec![0u8; pad]);
    }
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hello = Vec::new();
    hello.push(1); // client_hello
    let len = body.len();
    hello.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
    hello.extend_from_slice(&body);
    hello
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

fn parse_server_hello(data: &[u8]) -> Result<(Suite, [u8; 32], u16, Vec<u8>), BoxErr> {
    // handshake header 4 + version 2 + random 32 + session_id echo
    if data.len() < 4 + 2 + 32 + 1 || data[0] != 2 {
        return Err("tls: not a server_hello".into());
    }
    let mut off = 4 + 2 + 32;
    let sid_len = data[off] as usize;
    off += 1 + sid_len;
    if data.len() < off + 3 {
        return Err("tls: truncated server_hello".into());
    }
    let suite_id = u16::from_be_bytes([data[off], data[off + 1]]);
    let suite = match suite_id {
        0x1301 => Suite::Aes128Gcm,
        0x1303 => Suite::ChaCha20Poly1305,
        other => return Err(format!("tls: unsupported cipher suite {other:#x}").into()),
    };
    off += 3; // suite + compression
    let mut server_pub = None;
    if data.len() >= off + 2 {
        let ext_len = u16::from_be_bytes([data[off], data[off + 1]]) as usize;
        off += 2;
        let end = (off + ext_len).min(data.len());
        while off + 4 <= end {
            let ty = u16::from_be_bytes([data[off], data[off + 1]]);
            let l = u16::from_be_bytes([data[off + 2], data[off + 3]]) as usize;
            off += 4;
            if ty == 51 && l >= 4 {
                let group = u16::from_be_bytes([data[off], data[off + 1]]);
                let kl = u16::from_be_bytes([data[off + 2], data[off + 3]]) as usize;
                if (group == 29 || group == 0x11ec) && data.len() >= off + 4 + kl {
                    server_pub = Some((group, data[off + 4..off + 4 + kl].to_vec()));
                }
            }
            off += l;
        }
    }
    let (group, server_pub) =
        server_pub.ok_or("tls: server_hello missing key_share (HRR?)")?;
    let random: [u8; 32] = data[6..38].try_into().unwrap();
    Ok((suite, random, group, server_pub))
}

/// Extract (leaf public key bytes, signature bytes) from a Certificate
/// handshake message with an Ed25519 leaf (Reality temporary cert).
fn parse_certificate(data: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    // handshake(4) + context len(1)+ctx + cert list len(3) + cert len(3)+cert
    if data.len() < 8 || data[0] != 11 {
        return None;
    }
    let mut off = 4;
    let ctx_len = data[off] as usize;
    off += 1 + ctx_len + 3;
    if data.len() < off + 3 {
        return None;
    }
    let cert_len =
        ((data[off] as usize) << 16) | ((data[off + 1] as usize) << 8) | data[off + 2] as usize;
    off += 3;
    let cert = data.get(off..off + cert_len)?;
    // X.509: SEQUENCE { tbs SEQUENCE, alg SEQUENCE, BIT STRING signature }
    // Find Ed25519 OID 1.3.101.112 = 06 03 2b 65 70, public key follows in
    // BIT STRING: 03 21 00 <32 bytes>. Signature BIT STRING at end:
    // 03 41 00 <64 bytes>.
    let oid = [0x06, 0x03, 0x2b, 0x65, 0x70];
    let pos = cert.windows(5).position(|w| w == oid)?;
    // public key bit string after SPKI algorithm sequence
    let after = &cert[pos + 5..];
    let pk_pos = after.windows(3).position(|w| w == [0x03, 0x21, 0x00])?;
    let pubkey = after.get(pk_pos + 3..pk_pos + 3 + 32)?.to_vec();
    // signature: last BIT STRING 03 41 00
    let sig_pos = cert.windows(3).rposition(|w| w == [0x03, 0x41, 0x00])?;
    let signature = cert.get(sig_pos + 3..sig_pos + 3 + 64)?.to_vec();
    Some((pubkey, signature))
}

pub async fn connect(
    mut stream: BoxStream,
    sni: &str,
    alpn: &[String],
    params: &RealityParams,
) -> Result<(BoxStream, Option<String>, Arc<AtomicBool>), BoxErr> {
    if params.public_key.len() != 32 {
        return Err("reality public_key must be 32 bytes".into());
    }
    let secret = x25519_dalek::StaticSecret::from(
        <[u8; 32]>::try_from(random_bytes(32).as_slice()).unwrap(),
    );
    let pub_key = x25519_dalek::PublicKey::from(&secret);
    let random: [u8; 32] = random_bytes(32).try_into().unwrap();

    let mut session_id = [0u8; 32];
    session_id[0] = 1;
    session_id[1] = 8;
    session_id[2] = 2;
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    session_id[4..8].copy_from_slice(&ts.to_be_bytes());
    let sid = &params.short_id;
    session_id[8..8 + sid.len().min(8)].copy_from_slice(&sid[..sid.len().min(8)]);

    use kem::Decapsulate;
    use ml_kem::{EncodedSizeUser, KemCore};
    let (mlkem_dk, mlkem_ek) = ml_kem::MlKem768::generate(&mut rand_core::OsRng);
    let mlkem_ek_bytes = mlkem_ek.as_bytes();
    let mut hello = build_client_hello(
        sni,
        alpn,
        &random,
        &session_id,
        pub_key.as_bytes(),
        &mlkem_ek_bytes,
    );
    // auth key
    let reality_pub = x25519_dalek::PublicKey::from(
        <[u8; 32]>::try_from(params.public_key.as_slice()).unwrap(),
    );
    let shared = secret.diffie_hellman(&reality_pub);
    let auth_key = hkdf(shared.as_bytes(), &random[..20], b"REALITY", 32);
    // Seal session_id[:16] with AES-256-GCM, AAD = hello raw (plaintext
    // session_id in place), output = ciphertext(16) || tag(16) = 32.
    // AAD is the ClientHello with session_id zeroed (server reconstructs
    // it that way before Open).
    let mut aad_hello = hello.clone();
    aad_hello[39..71].fill(0);
    let sealed = Aes256Gcm::new(GcmKey::<Aes256Gcm>::from_slice(&auth_key))
        .encrypt(
            GcmNonce::from_slice(&random[20..32]),
            Payload { msg: &session_id[..16], aad: &aad_hello },
        )
        .unwrap();
    debug_assert_eq!(sealed.len(), 32);
    // session_id offset in hello: handshake hdr 4 + version 2 + random 32
    // + sid len 1 = 39
    hello[39..71].copy_from_slice(&sealed);

    let mut transcript = Sha256::new();
    transcript.update(&hello);
    let mut record = vec![22u8, 3, 1];
    record.extend_from_slice(&(hello.len() as u16).to_be_bytes());
    record.extend_from_slice(&hello);
    stream.write_all(&record).await?;
    stream.flush().await?;

    // ServerHello (skip CCS)
    let server_hello = loop {
        let (ct, payload) = read_record(&mut stream).await?;
        match ct {
            22 => break payload,
            20 => continue,
            21 => return Err(format!("tls alert during handshake: {payload:?}").into()),
            other => return Err(format!("tls unexpected record type {other}").into()),
        }
    };
    let (suite, _srv_random, share_group, server_pub) = parse_server_hello(&server_hello)?;
    transcript.update(&server_hello);
    let th_ch_sh: [u8; 32] = transcript.clone().finalize().into();

    let (ecdhe_bytes, _x25519_ss): (Vec<u8>, [u8; 32]) = if share_group == 0x11ec {
        if server_pub.len() != 1088 + 32 {
            return Err("tls: bad mlkem server share length".into());
        }
        let ct = ml_kem::array::Array::from_slice(&server_pub[..1088]).clone();
        let mlkem_ss = mlkem_dk.decapsulate(&ct).map_err(|_| "tls: mlkem decapsulate failed")?;
        let server_pub_key = x25519_dalek::PublicKey::from(
            <[u8; 32]>::try_from(&server_pub[1088..]).unwrap(),
        );
        let x_ss = secret.diffie_hellman(&server_pub_key);
        let mut combined = mlkem_ss.as_slice().to_vec();
        combined.extend_from_slice(x_ss.as_bytes());
        (combined, *x_ss.as_bytes())
    } else {
        let server_pub_key = x25519_dalek::PublicKey::from(
            <[u8; 32]>::try_from(server_pub.as_slice()).unwrap(),
        );
        let x_ss = secret.diffie_hellman(&server_pub_key);
        (x_ss.as_bytes().to_vec(), *x_ss.as_bytes())
    };
    let ecdhe = &ecdhe_bytes;
    let empty_hash: [u8; 32] = Sha256::digest(b"").into();
    let early = hkdf_extract(&[0u8; 32], &[0u8; 32]);
    let derived = derive_secret(&early, "derived", &empty_hash);
    let handshake_secret = hkdf_extract(&derived, ecdhe);
    let client_hs = derive_secret(&handshake_secret, "c hs traffic", &th_ch_sh);
    let server_hs = derive_secret(&handshake_secret, "s hs traffic", &th_ch_sh);
    let mut read_keys = keys_from_secret(suite, &server_hs);
    let mut write_keys = keys_from_secret(suite, &client_hs);

    // Read encrypted handshake flight until Finished
    let mut hs_buf: Vec<u8> = Vec::new();
    let mut negotiated_alpn: Option<String> = None;
    let mut verified = false;
    let th_before_finished;
    loop {
        let mut header = [0u8; 5];
        stream.read_exact(&mut header).await?;
        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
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
        // parse complete handshake messages
        loop {
            if hs_buf.len() < 4 {
                break;
            }
            let mlen = ((hs_buf[1] as usize) << 16)
                | ((hs_buf[2] as usize) << 8)
                | hs_buf[3] as usize;
            if hs_buf.len() < 4 + mlen {
                break;
            }
            let msg: Vec<u8> = hs_buf.drain(..4 + mlen).collect();
            match msg[0] {
                8 => {
                    // EncryptedExtensions: look for ALPN (16)
                    if msg.len() > 6 {
                        let mut off = 6;
                        while off + 4 <= msg.len() {
                            let ty = u16::from_be_bytes([msg[off], msg[off + 1]]);
                            let l =
                                u16::from_be_bytes([msg[off + 2], msg[off + 3]]) as usize;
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
                11 => {
                    if let Some((pubkey, signature)) = parse_certificate(&msg) {
                        let mut mac =
                            <HmacSha512 as Mac>::new_from_slice(&auth_key).unwrap();
                        mac.update(&pubkey);
                        if mac.finalize().into_bytes().as_slice() == signature.as_slice() {
                            verified = true;
                        }
                    }
                    transcript.update(&msg);
                }
                15 => {
                    transcript.update(&msg); // CertificateVerify (not checked; reality auth covers)
                }
                20 => {
                    // Finished: verify
                    th_before_finished = transcript.clone().finalize();
                    let finished_key = expand_label(&server_hs, "finished", &[], 32);
                    let mut mac =
                        <HmacSha256 as Mac>::new_from_slice(&finished_key).unwrap();
                    mac.update(&th_before_finished);
                    let expected = mac.finalize().into_bytes();
                    if msg[4..] != expected[..] {
                        return Err("tls server finished verify failed".into());
                    }
                    transcript.update(&msg);
                    // done with flight
                    let th_full: [u8; 32] = transcript.finalize().into();
                    if !verified {
                        return Err("reality verification failed (server cert not authenticated)".into());
                    }
                    // client Finished
                    let c_finished_key = expand_label(&client_hs, "finished", &[], 32);
                    let mut mac =
                        <HmacSha256 as Mac>::new_from_slice(&c_finished_key).unwrap();
                    mac.update(&th_full);
                    let verify_data = mac.finalize().into_bytes();
                    let mut fin = vec![20u8, 0, 0, 32];
                    fin.extend_from_slice(&verify_data);
                    let rec = write_keys.encrypt_record(22, &fin);
                    // CCS first (middlebox compat)
                    stream.write_all(&[20, 3, 3, 0, 1, 1]).await?;
                    stream.write_all(&rec).await?;
                    stream.flush().await?;
                    // application keys: transcript through server Finished
                    let derived2 = derive_secret(&handshake_secret, "derived", &empty_hash);
                    let master = hkdf_extract(&derived2, &[0u8; 32]);
                    let client_ap = derive_secret(&master, "c ap traffic", &th_full);
                    let server_ap = derive_secret(&master, "s ap traffic", &th_full);
                    let app_read = keys_from_secret(suite, &server_ap);
                    let app_write = keys_from_secret(suite, &client_ap);
                    let direct_flag = Arc::new(AtomicBool::new(false));
                    let tls_stream = TlsStream {
                        direct_flag: direct_flag.clone(),
                        raw_pending: VecDeque::new(),
                        deferred_error: false,
                        inner: stream,
                        read_keys: app_read,
                        write_keys: app_write,
                        plain: VecDeque::new(),
                        write_buf: Vec::new(),
                        pending: Vec::new(),
                        pending_write: Vec::new(),
                        eof: false,
                    };
                    return Ok((boxed(tls_stream), negotiated_alpn, direct_flag));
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
    write_buf: Vec<u8>,
    pending: Vec<u8>,
    pending_write: Vec<u8>,
    eof: bool,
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
            // read one record: header then payload (may need multiple polls;
            // use a blocking-style loop via poll on inner with temp buffer
            // stored in pending as raw accumulator)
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
                    Ok((21, _)) => {
                        self.eof = true;
                    }
                    Ok(_) => {} // handshake (tickets) ignored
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
        _cx: &mut TaskCtx<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_buf.len() > 256 * 1024 {
            return Poll::Pending;
        }
        self.write_buf.extend_from_slice(buf);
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
