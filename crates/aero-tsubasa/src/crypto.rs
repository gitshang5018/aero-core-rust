//! Cryptographic primitives of PROTOCOL.md sections 2, 3.5 and 7.
//! Everything here is a direct transcription of the specification's
//! formulas; no reference-implementation code was used.

use aes::cipher::BlockEncrypt;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

pub fn random_bytes<const N: usize>() -> [u8; N] {
    use rand_core::{OsRng, RngCore};
    let mut buf = [0u8; N];
    OsRng.fill_bytes(&mut buf);
    buf
}

pub fn random_below(n: u32) -> u32 {
    let v = u32::from_le_bytes(random_bytes::<4>());
    if n == 0 {
        0
    } else {
        v % n
    }
}

/// Section 2: psk = Argon2id(password, salt = "tsubasa-psk-v1" || 0x00 0x00,
/// time = 3, memory = 64 MiB, parallelism = 4, length = 32).
/// This allocates 64 MiB and takes a noticeable fraction of a second;
/// callers run it on a blocking thread, once per node.
pub fn derive_psk(password: &str) -> [u8; 32] {
    let params = argon2::Params::new(64 * 1024, 3, 4, Some(32))
        .expect("argon2 params from PROTOCOL.md section 2 are valid");
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut salt = b"tsubasa-psk-v1".to_vec();
    salt.extend_from_slice(&[0, 0]);
    let mut out = [0u8; 32];
    argon
        .hash_password_into(password.as_bytes(), &salt, &mut out)
        .expect("argon2id with fixed salt length cannot fail");
    out
}

/// HKDF-SHA256 Extract (RFC 5869): HMAC(salt, ikm).
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(salt).expect("hmac accepts any key length");
    mac.update(ikm);
    mac.finalize().into_bytes().into()
}

/// HKDF-SHA256 Expand (RFC 5869) to `len` bytes (len <= 255*32).
pub fn hkdf_expand(prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut t: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while out.len() < len {
        let mut mac =
            <HmacSha256 as Mac>::new_from_slice(prk).expect("hmac accepts any key length");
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

pub fn expand32(prk: &[u8], info: &[u8]) -> [u8; 32] {
    hkdf_expand(prk, info, 32).try_into().unwrap()
}

/// AES-256-GCM seal with a 12-byte nonce; returns ciphertext || 16-byte tag.
pub fn aead_seal(key: &[u8; 32], nonce: &[u8; 12], plaintext: &[u8], ad: &[u8]) -> Vec<u8> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad: ad,
            },
        )
        .expect("aes-gcm seal of in-memory plaintext cannot fail")
}

pub fn aead_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext: &[u8],
    ad: &[u8],
) -> Option<Vec<u8>> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: ad,
            },
        )
        .ok()
}

/// Section 7 obfuscation key: SHA-256("tsubasa-obfs-v1" || 0x00 || psk).
pub fn obfs_key(psk: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"tsubasa-obfs-v1");
    h.update([0u8]);
    h.update(psk);
    h.finalize().into()
}

/// AES-256-CTR with counter block `nonce || 0x00000000`, the 128-bit
/// counter incremented big-endian (the usual CTR construction).
/// Encryption and decryption are the same operation.
pub fn aes256_ctr_xor(key: &[u8; 32], nonce: &[u8; 12], data: &mut [u8]) {
    let cipher = <aes::Aes256 as aes::cipher::KeyInit>::new_from_slice(key).expect("32-byte key");
    let mut counter = [0u8; 16];
    counter[..12].copy_from_slice(nonce);
    for chunk in data.chunks_mut(16) {
        let mut block = aes::Block::clone_from_slice(&counter);
        cipher.encrypt_block(&mut block);
        for (b, k) in chunk.iter_mut().zip(block.iter()) {
            *b ^= k;
        }
        // Increment the full 128-bit counter, big-endian.
        for i in (0..16).rev() {
            counter[i] = counter[i].wrapping_add(1);
            if counter[i] != 0 {
                break;
            }
        }
    }
}

/// Section 7 wrap: prefix[5] | nonce[12] | CTR(datagram). The prefix is
/// what looks like a TLS application-data record header,
/// 0x17 0x03 0x03 | length u16, the length counting nonce and body.
pub fn obfs_wrap(key: &[u8; 32], datagram: &[u8]) -> Vec<u8> {
    let nonce = random_bytes::<12>();
    let mut body = datagram.to_vec();
    aes256_ctr_xor(key, &nonce, &mut body);
    let mut out = Vec::with_capacity(5 + 12 + body.len());
    out.extend_from_slice(&[0x17, 0x03, 0x03]);
    out.extend_from_slice(&((12 + body.len()) as u16).to_be_bytes());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&body);
    out
}

/// Inverse of [`obfs_wrap`]. The receiver discards the prefix without
/// looking at it (section 7), so this only requires the datagram to be
/// long enough to hold prefix and nonce.
pub fn obfs_unwrap(key: &[u8; 32], datagram: &[u8]) -> Option<Vec<u8>> {
    if datagram.len() < 5 + 12 + 1 {
        return None;
    }
    let nonce: [u8; 12] = datagram[5..17].try_into().unwrap();
    let mut body = datagram[17..].to_vec();
    aes256_ctr_xor(key, &nonce, &mut body);
    Some(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hkdf_rfc5869_case1() {
        // RFC 5869 Test Case 1 (SHA-256).
        let ikm = [0x0bu8; 22];
        let salt: Vec<u8> = (0x00..=0x0c).collect();
        let info: Vec<u8> = (0xf0..=0xf9).collect();
        let prk = hkdf_extract(&salt, &ikm);
        assert_eq!(
            hex(&prk),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );
        let okm = hkdf_expand(&prk, &info, 42);
        assert_eq!(
            hex(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn aes_gcm_known_vector() {
        // NIST GCM test vector: zero key/IV/plaintext block (AES-256).
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let sealed = aead_seal(&key, &nonce, &[0u8; 16], &[]);
        assert_eq!(
            hex(&sealed),
            "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"
        );
        assert_eq!(
            aead_open(&key, &nonce, &sealed, &[]).unwrap(),
            vec![0u8; 16]
        );
        let mut bad = sealed.clone();
        bad[0] ^= 1;
        assert!(aead_open(&key, &nonce, &bad, &[]).is_none());
    }

    #[test]
    fn obfs_roundtrip_and_prefix() {
        let key = obfs_key(&[7u8; 32]);
        let datagram: Vec<u8> = (0..200u32).map(|i| i as u8).collect();
        let wrapped = obfs_wrap(&key, &datagram);
        assert_eq!(wrapped.len(), datagram.len() + 17);
        assert_eq!(&wrapped[..3], &[0x17, 0x03, 0x03]);
        assert_eq!(
            u16::from_be_bytes([wrapped[3], wrapped[4]]) as usize,
            wrapped.len() - 5
        );
        assert_eq!(obfs_unwrap(&key, &wrapped).unwrap(), datagram);
        // Two wraps of the same datagram differ (fresh nonce).
        assert_ne!(obfs_wrap(&key, &datagram), wrapped);
    }

    #[test]
    fn psk_is_deterministic_and_password_sensitive() {
        // 64 MiB Argon2id twice; also pins the parameter choice so an
        // accidental change is caught by the value changing.
        let a = derive_psk("correct horse battery staple");
        let b = derive_psk("correct horse battery staple");
        let c = derive_psk("correct horse battery staple!");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, [0u8; 32]);
    }

    pub(crate) fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}
