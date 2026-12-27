//! `#PWD_BROWSER:5` password envelope + libsodium `crypto_box_seal`
//! equivalent, ported from decompiled 7.19 `Muse.Auth/PasswordEncryptor.cs`
//! (cycle 41). The original hand-rolls the sealed box on BouncyCastle
//! (ephemeral X25519, BLAKE2b-192 nonce, HSalsa20 + XSalsa20-Poly1305) and
//! wraps a one-time AES-256-GCM key with it; this module hand-rolls the
//! same primitives in pure Rust — no new dependencies, so the crate stays
//! buildable offline and the arithmetic is pinned by `cases/
//! hatch-auth-transport.jsonl` (independent Python/Node expectations).
//!
//! Envelope, exactly as `PasswordEncryptor.Envelope`:
//! `#PWD_BROWSER:5:{unix_seconds}:{base64}` where the base64 payload is
//! `[1, key_id, sealed_len_le16, sealed_box(aes_key), gcm_tag(16),
//! gcm_ciphertext]`, AES-256-GCM with a zero 12-byte nonce and the decimal
//! timestamp string as AAD. The server public key comes from
//! `POST /hatch/auth/start` (`password_encryption`), never pinned; no key,
//! a bad key, or a key id outside `0..=255` is `EncryptionUnavailable` —
//! there is no plaintext fallback, ever.
//!
//! Randomness and time are injected (the original takes
//! `Func<int, byte[]>` / `Func<DateTimeOffset>`; its defaults are
//! `RandomNumberGenerator` / UTC now). This crate has no CSPRNG
//! dependency, so the host must inject one — the default constructor
//! fails closed instead of inventing entropy. Password and key material
//! are zeroized best-effort after use and never appear in `Debug`.

use std::fmt;

/// Errors of the password layer. Every failure is the original's
/// `AuthException.EncryptionUnavailable()` — the caller cannot (and must
/// not) distinguish *why* encryption was unavailable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncryptionUnavailable;

impl fmt::Display for EncryptionUnavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Password encryption unavailable")
    }
}
impl std::error::Error for EncryptionUnavailable {}

type Result<T> = std::result::Result<T, EncryptionUnavailable>;

/// `AuthPasswordEncryptionKey(int KeyId, string PublicKey)` from the
/// `password_encryption` block of `/hatch/auth/start`. `public_key` is the
/// raw server string (64-char hex or base64); decoding follows
/// `PasswordEncryptor.DecodePublicKey`.
#[derive(Clone, PartialEq, Eq)]
pub struct PasswordEncryptionKey {
    pub key_id: i64,
    pub public_key: String,
}

impl fmt::Debug for PasswordEncryptionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The public key is not secret, but keep Debug terse like the
        // original's redacted ToString overrides around auth material.
        write!(f, "PasswordEncryptionKey {{ key_id: {} }}", self.key_id)
    }
}

pub const ENVELOPE_PREFIX: &str = "#PWD_BROWSER";
pub const PASSWORD_ENCRYPTION_VERSION: u32 = 5;
pub const ENVELOPE_VERSION: u8 = 1;
pub const AES_KEY_BYTES: usize = 32;
pub const AES_NONCE_BYTES: usize = 12;
pub const AES_TAG_BYTES: usize = 16;
pub const PUBLIC_KEY_BYTES: usize = 32;
pub const SECRET_KEY_BYTES: usize = 32;
/// `crypto_box_SEALBYTES`: ephemeral public key (32) + Poly1305 MAC (16).
pub const SEAL_OVERHEAD: usize = 48;

fn zeroize(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = 0;
    }
    std::hint::black_box(buf);
}

/// `PasswordEncryptor` with injected randomness/time, mirroring the
/// original's constructor shape. `random_bytes(n)` must return exactly
/// `n` fresh CSPRNG bytes; `ephemeral_secret` 32 fresh bytes.
pub struct PasswordEncryptor {
    random_bytes: Box<dyn FnMut(usize) -> Option<Vec<u8>> + Send>,
    ephemeral_secret: Box<dyn FnMut() -> Option<[u8; 32]> + Send>,
    now_unix_seconds: Box<dyn FnMut() -> i64 + Send>,
}

impl fmt::Debug for PasswordEncryptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PasswordEncryptor")
    }
}

impl PasswordEncryptor {
    /// Fail-closed default: no entropy source is wired in this crate, so
    /// every envelope attempt refuses. The host injects a real CSPRNG
    /// (BCryptGenRandom / /dev/urandom layer) via [`Self::with_sources`].
    pub fn unavailable() -> Self {
        PasswordEncryptor {
            random_bytes: Box::new(|_| None),
            ephemeral_secret: Box::new(|| None),
            now_unix_seconds: Box::new(|| 0),
        }
    }

    pub fn with_sources(
        random_bytes: Box<dyn FnMut(usize) -> Option<Vec<u8>> + Send>,
        ephemeral_secret: Box<dyn FnMut() -> Option<[u8; 32]> + Send>,
        now_unix_seconds: Box<dyn FnMut() -> i64 + Send>,
    ) -> Self {
        PasswordEncryptor {
            random_bytes,
            ephemeral_secret,
            now_unix_seconds,
        }
    }

    /// `Envelope(password, key, timestampSeconds?)`.
    pub fn envelope(
        &mut self,
        password: &str,
        key: Option<&PasswordEncryptionKey>,
        timestamp_seconds: Option<i64>,
    ) -> Result<String> {
        let key = key.ok_or(EncryptionUnavailable)?;
        if !(0..=255).contains(&key.key_id) {
            return Err(EncryptionUnavailable);
        }
        let server_pub = decode_public_key(&key.public_key)
            .filter(|k| k.len() == PUBLIC_KEY_BYTES)
            .ok_or(EncryptionUnavailable)?;
        let timestamp = timestamp_seconds.unwrap_or_else(|| (self.now_unix_seconds)());
        let mut aes_key = (self.random_bytes)(AES_KEY_BYTES)
            .filter(|k| k.len() == AES_KEY_BYTES)
            .ok_or(EncryptionUnavailable)?;
        let mut ephemeral = (self.ephemeral_secret)().ok_or(EncryptionUnavailable)?;
        let out = envelope_deterministic(
            password,
            key.key_id as u8,
            &server_pub,
            &aes_key,
            &ephemeral,
            timestamp,
        );
        zeroize(&mut aes_key);
        zeroize(&mut ephemeral);
        out
    }
}

/// Deterministic core of `Envelope` (all randomness explicit) — the
/// replay surface for cases.
pub fn envelope_deterministic(
    password: &str,
    key_id: u8,
    server_public_key: &[u8],
    aes_key: &[u8],
    ephemeral_secret: &[u8],
    timestamp_seconds: i64,
) -> Result<String> {
    if server_public_key.len() != PUBLIC_KEY_BYTES
        || aes_key.len() != AES_KEY_BYTES
        || ephemeral_secret.len() != SECRET_KEY_BYTES
    {
        return Err(EncryptionUnavailable);
    }
    let timestamp = timestamp_seconds.to_string();
    let mut password_bytes = password.as_bytes().to_vec();
    let (ciphertext, tag) = aes256_gcm_encrypt(
        aes_key,
        &[0u8; AES_NONCE_BYTES],
        &password_bytes,
        timestamp.as_bytes(),
    );
    zeroize(&mut password_bytes);
    let sealed = seal(aes_key, server_public_key, ephemeral_secret)?;
    if sealed.len() > u16::MAX as usize {
        return Err(EncryptionUnavailable);
    }
    let mut payload = Vec::with_capacity(4 + sealed.len() + tag.len() + ciphertext.len());
    payload.push(ENVELOPE_VERSION);
    payload.push(key_id);
    payload.extend_from_slice(&(sealed.len() as u16).to_le_bytes());
    payload.extend_from_slice(&sealed);
    payload.extend_from_slice(&tag);
    payload.extend_from_slice(&ciphertext);
    Ok(format!(
        "{}:{}:{}:{}",
        ENVELOPE_PREFIX,
        PASSWORD_ENCRYPTION_VERSION,
        timestamp,
        base64_encode(&payload)
    ))
}

/// `DecodePublicKey`: trim; 64 ASCII hex chars decode as hex; any inner
/// whitespace refuses; otherwise strict base64 (padding required, as
/// `Convert.TryFromBase64String`).
pub fn decode_public_key(raw: &str) -> Option<Vec<u8>> {
    let text = raw.trim();
    if text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = Vec::with_capacity(32);
        let bytes = text.as_bytes();
        for pair in bytes.chunks_exact(2) {
            let hi = hex_val(pair[0])?;
            let lo = hex_val(pair[1])?;
            out.push(hi << 4 | lo);
        }
        return Some(out);
    }
    if text.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    base64_decode(text)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        out.push(ALPHABET[(b[0] >> 2) as usize] as char);
        out.push(ALPHABET[((b[0] & 3) << 4 | b[1] >> 4) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[((b[1] & 15) << 2 | b[2] >> 6) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(b[2] & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 != 0 {
        return None;
    }
    let val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let padding = bytes.iter().rev().take_while(|&&b| b == b'=').count();
    if padding > 2 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (i, chunk) in bytes.chunks_exact(4).enumerate() {
        let last = (i + 1) * 4 == bytes.len();
        let mut v = [0u8; 4];
        for (j, &b) in chunk.iter().enumerate() {
            if b == b'=' {
                if !last || j < 4 - padding {
                    return None;
                }
                v[j] = 0;
            } else {
                v[j] = val(b)?;
            }
        }
        out.push(v[0] << 2 | v[1] >> 4);
        if !(last && padding == 2) {
            out.push(v[1] << 4 | v[2] >> 2);
        }
        if !(last && padding >= 1) {
            out.push(v[2] << 6 | v[3]);
        }
    }
    Some(out)
}

// ------------------------------------------------------------- sealed box

/// `Seal`: ephemeral public key || Poly1305 MAC || XSalsa20 ciphertext,
/// nonce = BLAKE2b-192(ephemeral_pub || recipient_pub), box key =
/// HSalsa20(X25519(ephemeral_secret, recipient_pub), 0^16).
pub fn seal(
    message: &[u8],
    recipient_public_key: &[u8],
    ephemeral_secret: &[u8],
) -> Result<Vec<u8>> {
    if recipient_public_key.len() != PUBLIC_KEY_BYTES
        || ephemeral_secret.len() != SECRET_KEY_BYTES
    {
        return Err(EncryptionUnavailable);
    }
    let ephemeral_pub = x25519_base(ephemeral_secret);
    let nonce = seal_nonce(&ephemeral_pub, recipient_public_key);
    let key = before_nm(recipient_public_key, ephemeral_secret)?;
    let (mac, ciphertext) = secretbox(message, &nonce, &key);
    let mut out = Vec::with_capacity(SEAL_OVERHEAD + message.len());
    out.extend_from_slice(&ephemeral_pub);
    out.extend_from_slice(&mac);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// `SealOpen` (internal in the original; here for verification/tests —
/// the client never opens its own envelope in production).
pub fn seal_open(
    sealed: &[u8],
    recipient_public_key: &[u8],
    recipient_secret: &[u8],
) -> Option<Vec<u8>> {
    if sealed.len() < SEAL_OVERHEAD
        || recipient_public_key.len() != PUBLIC_KEY_BYTES
        || recipient_secret.len() != SECRET_KEY_BYTES
    {
        return None;
    }
    let (ephemeral_pub, rest) = sealed.split_at(32);
    let (mac, ciphertext) = rest.split_at(16);
    let nonce = seal_nonce(ephemeral_pub, recipient_public_key);
    let key = before_nm(ephemeral_pub, recipient_secret).ok()?;
    let stream = xsalsa20_stream(&key, &nonce, 32 + ciphertext.len());
    let expected = poly1305(ciphertext, &stream[..32]);
    if !fixed_time_eq(&expected, mac) {
        return None;
    }
    Some(
        ciphertext
            .iter()
            .zip(&stream[32..])
            .map(|(c, s)| c ^ s)
            .collect(),
    )
}

/// `BoxKeyPair` from a supplied secret (original draws it from the CSPRNG).
pub fn box_public_key(secret: &[u8]) -> [u8; 32] {
    x25519_base(secret)
}

fn seal_nonce(ephemeral_pub: &[u8], recipient_pub: &[u8]) -> [u8; 24] {
    let mut data = Vec::with_capacity(64);
    data.extend_from_slice(ephemeral_pub);
    data.extend_from_slice(recipient_pub);
    let digest = blake2b(&data, 24);
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&digest);
    nonce
}

fn before_nm(public_key: &[u8], secret_key: &[u8]) -> Result<[u8; 32]> {
    let shared = x25519(secret_key, public_key).ok_or(EncryptionUnavailable)?;
    Ok(hsalsa20(&shared, &[0u8; 16]))
}

fn secretbox(message: &[u8], nonce: &[u8; 24], key: &[u8; 32]) -> ([u8; 16], Vec<u8>) {
    let stream = xsalsa20_stream(key, nonce, 32 + message.len());
    let ciphertext: Vec<u8> = message
        .iter()
        .zip(&stream[32..])
        .map(|(m, s)| m ^ s)
        .collect();
    (poly1305(&ciphertext, &stream[..32]), ciphertext)
}

fn fixed_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

// ---------------------------------------------------------------- X25519
// Radix-2^51 field arithmetic mod 2^255-19 (ref10 shape), Montgomery
// ladder per RFC 7748. All-zero output (low-order peer key) refuses,
// matching BouncyCastle `X25519.CalculateAgreement` returning false.

type Fe = [u64; 5];
const MASK51: u64 = (1 << 51) - 1;

fn fe_load(bytes: &[u8]) -> Fe {
    let mut buf = [0u8; 32];
    buf.copy_from_slice(&bytes[..32]);
    buf[31] &= 0x7f; // RFC 7748: mask the top bit of u
    let load64 = |i: usize| u64::from_le_bytes(buf[i..i + 8].try_into().unwrap());
    [
        load64(0) & MASK51,
        (load64(6) >> 3) & MASK51,
        (load64(12) >> 6) & MASK51,
        (load64(19) >> 1) & MASK51,
        (load64(24) >> 12) & MASK51,
    ]
}

fn fe_carry(mut h: Fe) -> Fe {
    for i in 0..5 {
        let c = h[i] >> 51;
        h[i] &= MASK51;
        if i == 4 {
            h[0] += c * 19;
        } else {
            h[i + 1] += c;
        }
    }
    h
}

fn fe_add(a: &Fe, b: &Fe) -> Fe {
    let mut h = [0u64; 5];
    for i in 0..5 {
        h[i] = a[i] + b[i];
    }
    h
}

fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    // Signed-limb subtraction with carry normalization. (Adding a
    // limbwise 2p is not enough: subtrahend limbs can exceed the 2p
    // limbs by the carry slack fe_mul leaves in limb 1.)
    let mut h = [0i128; 5];
    for i in 0..5 {
        h[i] = a[i] as i128 - b[i] as i128;
    }
    for _ in 0..2 {
        for i in 0..4 {
            let carry = h[i] >> 51;
            h[i] -= carry << 51;
            h[i + 1] += carry;
        }
        let carry = h[4] >> 51;
        h[4] -= carry << 51;
        h[0] += carry * 19;
    }
    let mut out = [0u64; 5];
    for i in 0..5 {
        debug_assert!(h[i] >= 0);
        out[i] = h[i] as u64;
    }
    out
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let b1_19 = b[1] * 19;
    let b2_19 = b[2] * 19;
    let b3_19 = b[3] * 19;
    let b4_19 = b[4] * 19;
    let mut s = [0u128; 5];
    s[0] = a[0] as u128 * b[0] as u128
        + a[1] as u128 * b4_19 as u128
        + a[2] as u128 * b3_19 as u128
        + a[3] as u128 * b2_19 as u128
        + a[4] as u128 * b1_19 as u128;
    s[1] = a[0] as u128 * b[1] as u128
        + a[1] as u128 * b[0] as u128
        + a[2] as u128 * b4_19 as u128
        + a[3] as u128 * b3_19 as u128
        + a[4] as u128 * b2_19 as u128;
    s[2] = a[0] as u128 * b[2] as u128
        + a[1] as u128 * b[1] as u128
        + a[2] as u128 * b[0] as u128
        + a[3] as u128 * b4_19 as u128
        + a[4] as u128 * b3_19 as u128;
    s[3] = a[0] as u128 * b[3] as u128
        + a[1] as u128 * b[2] as u128
        + a[2] as u128 * b[1] as u128
        + a[3] as u128 * b[0] as u128
        + a[4] as u128 * b4_19 as u128;
    s[4] = a[0] as u128 * b[4] as u128
        + a[1] as u128 * b[3] as u128
        + a[2] as u128 * b[2] as u128
        + a[3] as u128 * b[1] as u128
        + a[4] as u128 * b[0] as u128;
    let mut h = [0u64; 5];
    let mut carry: u128;
    carry = s[0] >> 51;
    h[0] = s[0] as u64 & MASK51;
    s[1] += carry;
    carry = s[1] >> 51;
    h[1] = s[1] as u64 & MASK51;
    s[2] += carry;
    carry = s[2] >> 51;
    h[2] = s[2] as u64 & MASK51;
    s[3] += carry;
    carry = s[3] >> 51;
    h[3] = s[3] as u64 & MASK51;
    s[4] += carry;
    carry = s[4] >> 51;
    h[4] = s[4] as u64 & MASK51;
    h[0] += (carry as u64) * 19;
    carry = (h[0] >> 51) as u128;
    h[0] &= MASK51;
    h[1] += carry as u64;
    h
}

fn fe_sq(a: &Fe) -> Fe {
    fe_mul(a, a)
}

fn fe_mul_small(a: &Fe, m: u64) -> Fe {
    // u128 intermediates: limbs can reach 2^52 after fe_sub, and
    // m = 121665 (a24) would overflow u64.
    let mut h = [0u64; 5];
    let mut carry: u128 = 0;
    for i in 0..5 {
        let v = a[i] as u128 * m as u128 + carry;
        h[i] = (v as u64) & MASK51;
        carry = v >> 51;
    }
    h[0] += (carry as u64) * 19;
    fe_carry(h)
}

fn fe_cswap(a: &mut Fe, b: &mut Fe, swap: u64) {
    let mask = 0u64.wrapping_sub(swap & 1);
    for i in 0..5 {
        let t = mask & (a[i] ^ b[i]);
        a[i] ^= t;
        b[i] ^= t;
    }
}

fn fe_inv(a: &Fe) -> Fe {
    // a^(p-2), p-2 = 2^255 - 21. Exponent is public; square-and-multiply
    // from the top bit is fine.
    let mut result: Fe = [1, 0, 0, 0, 0];
    // bits of p-2: 254..=5 set, then 1011 (i.e. ...11101011)
    for i in (0..=254).rev() {
        result = fe_sq(&result);
        let bit = if i >= 5 {
            1
        } else {
            (0b1011u64 >> i) & 1
        };
        if bit == 1 {
            result = fe_mul(&result, a);
        }
    }
    result
}

fn fe_encode(a: &Fe) -> [u8; 32] {
    // Normalize limbs to < 2^51 (folding any top overflow back via
    // 2^255 == 19), then conditionally subtract p via borrow.
    let mut h = *a;
    for _ in 0..2 {
        for i in 0..4 {
            let c = h[i] >> 51;
            h[i] &= MASK51;
            h[i + 1] += c;
        }
        let c = h[4] >> 51;
        h[4] &= MASK51;
        h[0] += c * 19;
    }
    const P_LIMBS: Fe = [
        0x7FFFFFFFFFFED,
        0x7FFFFFFFFFFFF,
        0x7FFFFFFFFFFFF,
        0x7FFFFFFFFFFFF,
        0x7FFFFFFFFFFFF,
    ];
    let mut reduced = [0u64; 5];
    let mut borrow: i64 = 0;
    for i in 0..5 {
        let v = h[i] as i64 - P_LIMBS[i] as i64 - borrow;
        if v < 0 {
            reduced[i] = (v + (1i64 << 51)) as u64;
            borrow = 1;
        } else {
            reduced[i] = v as u64;
            borrow = 0;
        }
    }
    let mask = 0u64.wrapping_sub((borrow == 0) as u64);
    for i in 0..5 {
        h[i] = (h[i] & !mask) | (reduced[i] & mask);
    }
    let mut out = [0u8; 32];
    let words = [
        h[0] | h[1] << 51,
        h[1] >> 13 | h[2] << 38,
        h[2] >> 26 | h[3] << 25,
        h[3] >> 39 | h[4] << 12,
    ];
    for (i, w) in words.iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// RFC 7748 X25519. `None` on all-zero output (low-order peer point).
pub fn x25519(secret: &[u8], peer_public: &[u8]) -> Option<[u8; 32]> {
    if secret.len() != 32 || peer_public.len() != 32 {
        return None;
    }
    let mut k = [0u8; 32];
    k.copy_from_slice(secret);
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    let x1 = fe_load(peer_public);
    let mut x2: Fe = [1, 0, 0, 0, 0];
    let mut z2: Fe = [0; 5];
    let mut x3 = x1;
    let mut z3: Fe = [1, 0, 0, 0, 0];
    let mut swap: u64 = 0;
    for t in (0..=254).rev() {
        let bit = ((k[t / 8] >> (t % 8)) & 1) as u64;
        swap ^= bit;
        fe_cswap(&mut x2, &mut x3, swap);
        fe_cswap(&mut z2, &mut z3, swap);
        swap = bit;
        let a = fe_add(&x2, &z2);
        let aa = fe_sq(&a);
        let b = fe_sub(&x2, &z2);
        let bb = fe_sq(&b);
        let e = fe_sub(&aa, &bb);
        let c = fe_add(&x3, &z3);
        let d = fe_sub(&x3, &z3);
        let da = fe_mul(&d, &a);
        let cb = fe_mul(&c, &b);
        let da_plus_cb = fe_add(&da, &cb);
        let da_minus_cb = fe_sub(&da, &cb);
        x3 = fe_sq(&da_plus_cb);
        z3 = fe_mul(&x1, &fe_sq(&da_minus_cb));
        x2 = fe_mul(&aa, &bb);
        z2 = fe_mul(&e, &fe_add(&aa, &fe_mul_small(&e, 121665)));
    }
    fe_cswap(&mut x2, &mut x3, swap);
    fe_cswap(&mut z2, &mut z3, swap);
    let result = fe_mul(&x2, &fe_inv(&z2));
    let encoded = fe_encode(&result);
    if encoded.iter().all(|&b| b == 0) {
        None
    } else {
        Some(encoded)
    }
}

pub fn x25519_base(secret: &[u8]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    // Base point multiplication never yields zero for a clamped scalar.
    x25519(secret, &base).unwrap_or([0u8; 32])
}

// --------------------------------------------------------------- BLAKE2b

const BLAKE2B_IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];
const BLAKE2B_SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

/// Unkeyed BLAKE2b with variable output length (24 for the seal nonce —
/// BouncyCastle `Blake2bDigest(192)`).
pub fn blake2b(data: &[u8], out_len: usize) -> Vec<u8> {
    assert!((1..=64).contains(&out_len));
    let mut h = BLAKE2B_IV;
    h[0] ^= 0x0101_0000 ^ out_len as u64;
    let mut offset = 0usize;
    loop {
        let remaining = data.len() - offset;
        let take = remaining.min(128);
        let last = offset + take == data.len();
        // Never feed a full final block as non-last: if exactly 128 bytes
        // remain and more data follows, this block is not last; the loop
        // shape above marks it last only at true end of input. Empty
        // input is one zero block.
        let mut block = [0u8; 128];
        block[..take].copy_from_slice(&data[offset..offset + take]);
        let count = (offset + take) as u64;
        blake2b_compress(&mut h, &block, count, last);
        offset += take;
        if last {
            break;
        }
    }
    let mut full = Vec::with_capacity(64);
    for word in h {
        full.extend_from_slice(&word.to_le_bytes());
    }
    full.truncate(out_len);
    full
}

fn blake2b_compress(h: &mut [u64; 8], block: &[u8; 128], count: u64, last: bool) {
    let mut m = [0u64; 16];
    for i in 0..16 {
        m[i] = u64::from_le_bytes(block[i * 8..i * 8 + 8].try_into().unwrap());
    }
    let mut v = [0u64; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&BLAKE2B_IV);
    v[12] ^= count;
    // count high word is zero for our input sizes (< 2^64 bytes always)
    if last {
        v[14] = !v[14];
    }
    fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
        v[d] = (v[d] ^ v[a]).rotate_right(32);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(24);
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(63);
    }
    for round in 0..12 {
        let s = &BLAKE2B_SIGMA[round];
        g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

// ------------------------------------------------- Salsa20 / HSalsa20

const SIGMA: &[u8; 16] = b"expand 32-byte k";

fn quarter_round(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    x[b] ^= (x[a].wrapping_add(x[d])).rotate_left(7);
    x[c] ^= (x[b].wrapping_add(x[a])).rotate_left(9);
    x[d] ^= (x[c].wrapping_add(x[b])).rotate_left(13);
    x[a] ^= (x[d].wrapping_add(x[c])).rotate_left(18);
}

fn salsa20_rounds(x: &mut [u32; 16]) {
    for _ in 0..10 {
        quarter_round(x, 0, 4, 8, 12);
        quarter_round(x, 5, 9, 13, 1);
        quarter_round(x, 10, 14, 2, 6);
        quarter_round(x, 15, 3, 7, 11);
        quarter_round(x, 0, 1, 2, 3);
        quarter_round(x, 5, 6, 7, 4);
        quarter_round(x, 10, 11, 8, 9);
        quarter_round(x, 15, 12, 13, 14);
    }
}

fn load32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes[..4].try_into().unwrap())
}

/// HSalsa20 as in `PasswordEncryptor.HSalsa20` (no feed-forward addition;
/// output words 0,5,10,15,6,7,8,9).
pub fn hsalsa20(key: &[u8; 32], input: &[u8; 16]) -> [u8; 32] {
    let mut x = [0u32; 16];
    x[0] = load32(&SIGMA[0..4]);
    x[5] = load32(&SIGMA[4..8]);
    x[10] = load32(&SIGMA[8..12]);
    x[15] = load32(&SIGMA[12..16]);
    for i in 0..4 {
        x[1 + i] = load32(&key[i * 4..]);
        x[11 + i] = load32(&key[16 + i * 4..]);
        x[6 + i] = load32(&input[i * 4..]);
    }
    salsa20_rounds(&mut x);
    let mut out = [0u8; 32];
    for (i, idx) in [0usize, 5, 10, 15, 6, 7, 8, 9].iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&x[*idx].to_le_bytes());
    }
    out
}

fn salsa20_block(key: &[u8; 32], nonce8: &[u8], counter: u64) -> [u8; 64] {
    let mut x = [0u32; 16];
    x[0] = load32(&SIGMA[0..4]);
    x[5] = load32(&SIGMA[4..8]);
    x[10] = load32(&SIGMA[8..12]);
    x[15] = load32(&SIGMA[12..16]);
    for i in 0..4 {
        x[1 + i] = load32(&key[i * 4..]);
        x[11 + i] = load32(&key[16 + i * 4..]);
    }
    x[6] = load32(&nonce8[0..4]);
    x[7] = load32(&nonce8[4..8]);
    x[8] = counter as u32;
    x[9] = (counter >> 32) as u32;
    let orig = x;
    salsa20_rounds(&mut x);
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[i * 4..i * 4 + 4]
            .copy_from_slice(&x[i].wrapping_add(orig[i]).to_le_bytes());
    }
    out
}

/// XSalsa20 keystream (BouncyCastle `XSalsa20Engine`).
pub fn xsalsa20_stream(key: &[u8; 32], nonce: &[u8; 24], length: usize) -> Vec<u8> {
    let mut first16 = [0u8; 16];
    first16.copy_from_slice(&nonce[..16]);
    let subkey = hsalsa20(key, &first16);
    let mut out = Vec::with_capacity(length);
    let mut counter: u64 = 0;
    while out.len() < length {
        let block = salsa20_block(&subkey, &nonce[16..24], counter);
        let take = (length - out.len()).min(64);
        out.extend_from_slice(&block[..take]);
        counter += 1;
    }
    out
}

// -------------------------------------------------------------- Poly1305
// Radix-2^32 schoolbook mod 2^130-5. Not constant-time; the original's
// BouncyCastle Poly1305 is not either in any way this port relies on,
// and the MAC key here is a one-time secretbox key.

pub fn poly1305(message: &[u8], key: &[u8]) -> [u8; 16] {
    debug_assert_eq!(key.len(), 32);
    let mut r_bytes = [0u8; 16];
    r_bytes.copy_from_slice(&key[..16]);
    for i in [3usize, 7, 11, 15] {
        r_bytes[i] &= 15;
    }
    for i in [4usize, 8, 12] {
        r_bytes[i] &= 252;
    }
    let r = limbs32(&r_bytes);
    let mut acc = [0u64; 5]; // 130-bit accumulator in 32-bit limbs (u64 cells)
    for chunk in message.chunks(16) {
        let mut block = [0u8; 17];
        block[..chunk.len()].copy_from_slice(chunk);
        block[chunk.len()] = 1;
        let n = limbs32(&block[..16]);
        for i in 0..4 {
            acc[i] += n[i] as u64;
        }
        acc[4] += (block[16] as u64) << 0; // 2^128 place when chunk is full
        if chunk.len() < 16 {
            // the appended 1 bit already sits inside the first 16 bytes
            acc[4] -= block[16] as u64;
        }
        acc = mul_mod_130(&acc, &r);
    }
    // tag = (acc + s) mod 2^128
    let s = limbs32(&key[16..32]);
    let mut out = [0u8; 16];
    let mut carry: u64 = 0;
    for i in 0..4 {
        let v = acc[i] + s[i] as u64 + carry;
        out[i * 4..i * 4 + 4].copy_from_slice(&(v as u32).to_le_bytes());
        carry = v >> 32;
    }
    out
}

fn limbs32(bytes: &[u8]) -> [u32; 4] {
    let mut out = [0u32; 4];
    for i in 0..4 {
        out[i] = u32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap());
    }
    out
}

/// (acc * r) mod (2^130 - 5); acc < 2^131, r < 2^124.
fn mul_mod_130(acc: &[u64; 5], r: &[u32; 4]) -> [u64; 5] {
    // full product in 32-bit limbs
    let mut prod = [0u128; 9];
    for i in 0..5 {
        for j in 0..4 {
            prod[i + j] += acc[i] as u128 * r[j] as u128;
        }
    }
    // normalize carries
    let mut limbs = [0u64; 9];
    let mut carry: u128 = 0;
    for i in 0..9 {
        let v = prod[i] + carry;
        limbs[i] = (v & 0xFFFF_FFFF) as u64;
        carry = v >> 32;
    }
    // fold bits >= 130: value = lo + hi * 2^130 == lo + hi * 5 (mod p)
    // hi = limbs[4] >> 2 plus limbs[5..] shifted; keep it simple with a
    // second pass in u128 cells.
    let mut hi = [0u128; 5];
    hi[0] = (limbs[4] >> 2) as u128 | ((limbs[5] & 3) as u128) << 30;
    hi[1] = (limbs[5] >> 2) as u128 | ((limbs[6] & 3) as u128) << 30;
    hi[2] = (limbs[6] >> 2) as u128 | ((limbs[7] & 3) as u128) << 30;
    hi[3] = (limbs[7] >> 2) as u128 | ((limbs[8] & 3) as u128) << 30;
    hi[4] = (limbs[8] >> 2) as u128;
    let mut out = [0u128; 5];
    out[0] = limbs[0] as u128;
    out[1] = limbs[1] as u128;
    out[2] = limbs[2] as u128;
    out[3] = limbs[3] as u128;
    out[4] = (limbs[4] & 3) as u128;
    for i in 0..5 {
        out[i] += hi[i] * 5;
    }
    // normalize again; result < 2^130 + small, one more fold of bit 130+
    let mut result = [0u64; 5];
    let mut carry: u128 = 0;
    for i in 0..5 {
        let v = out[i] + carry;
        result[i] = (v & 0xFFFF_FFFF) as u64;
        carry = v >> 32;
    }
    // carry holds bits >= 160 (zero in practice); fold top limb excess
    let excess = result[4] >> 2;
    result[4] &= 3;
    result[0] += excess * 5 + (carry as u64) * 5;
    let mut carry2 = result[0] >> 32;
    result[0] &= 0xFFFF_FFFF;
    let mut i = 1;
    while carry2 > 0 && i < 5 {
        result[i] += carry2;
        carry2 = result[i] >> 32;
        result[i] &= 0xFFFF_FFFF;
        i += 1;
    }
    result
}

// ------------------------------------------------------------ AES-256-GCM

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

fn aes_sbox() -> [u8; 256] {
    let mut sbox = [0u8; 256];
    for i in 0..256usize {
        let x = i as u8;
        // multiplicative inverse in GF(2^8) via x^254
        let inv = if x == 0 {
            0
        } else {
            let mut result = 1u8;
            let mut base = x;
            let mut exp = 254u16;
            while exp > 0 {
                if exp & 1 != 0 {
                    result = gf_mul(result, base);
                }
                base = gf_mul(base, base);
                exp >>= 1;
            }
            result
        };
        sbox[i] = inv
            ^ inv.rotate_left(1)
            ^ inv.rotate_left(2)
            ^ inv.rotate_left(3)
            ^ inv.rotate_left(4)
            ^ 0x63;
    }
    sbox
}

fn aes256_expand_key(key: &[u8]) -> [[u8; 16]; 15] {
    let sbox = aes_sbox();
    let mut w = [[0u8; 4]; 60];
    for i in 0..8 {
        w[i].copy_from_slice(&key[i * 4..i * 4 + 4]);
    }
    let rcon = [0x01u8, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40];
    for i in 8..60 {
        let mut temp = w[i - 1];
        if i % 8 == 0 {
            temp = [
                sbox[temp[1] as usize] ^ rcon[i / 8 - 1],
                sbox[temp[2] as usize],
                sbox[temp[3] as usize],
                sbox[temp[0] as usize],
            ];
        } else if i % 8 == 4 {
            temp = [
                sbox[temp[0] as usize],
                sbox[temp[1] as usize],
                sbox[temp[2] as usize],
                sbox[temp[3] as usize],
            ];
        }
        for j in 0..4 {
            w[i][j] = w[i - 8][j] ^ temp[j];
        }
    }
    let mut round_keys = [[0u8; 16]; 15];
    for (round, rk) in round_keys.iter_mut().enumerate() {
        for col in 0..4 {
            rk[col * 4..col * 4 + 4].copy_from_slice(&w[round * 4 + col]);
        }
    }
    round_keys
}

fn aes256_encrypt_block(round_keys: &[[u8; 16]; 15], input: &[u8; 16]) -> [u8; 16] {
    let sbox = aes_sbox();
    let mut state = *input;
    let add_round_key = |state: &mut [u8; 16], round: usize| {
        for i in 0..16 {
            state[i] ^= round_keys[round][i];
        }
    };
    add_round_key(&mut state, 0);
    for round in 1..14 {
        for b in state.iter_mut() {
            *b = sbox[*b as usize];
        }
        // ShiftRows (state is column-major: state[col*4+row])
        let s = state;
        for row in 0..4 {
            for col in 0..4 {
                state[col * 4 + row] = s[((col + row) % 4) * 4 + row];
            }
        }
        // MixColumns
        for col in 0..4 {
            let a = [
                state[col * 4],
                state[col * 4 + 1],
                state[col * 4 + 2],
                state[col * 4 + 3],
            ];
            state[col * 4] = gf_mul(a[0], 2) ^ gf_mul(a[1], 3) ^ a[2] ^ a[3];
            state[col * 4 + 1] = a[0] ^ gf_mul(a[1], 2) ^ gf_mul(a[2], 3) ^ a[3];
            state[col * 4 + 2] = a[0] ^ a[1] ^ gf_mul(a[2], 2) ^ gf_mul(a[3], 3);
            state[col * 4 + 3] = gf_mul(a[0], 3) ^ a[1] ^ a[2] ^ gf_mul(a[3], 2);
        }
        add_round_key(&mut state, round);
    }
    for b in state.iter_mut() {
        *b = sbox[*b as usize];
    }
    let s = state;
    for row in 0..4 {
        for col in 0..4 {
            state[col * 4 + row] = s[((col + row) % 4) * 4 + row];
        }
    }
    add_round_key(&mut state, 14);
    state
}

fn ghash_mul(x: &[u8; 16], y: &[u8; 16]) -> [u8; 16] {
    // GF(2^128) with the GCM polynomial, bit-reflected convention.
    let mut z = [0u8; 16];
    let mut v = *y;
    for i in 0..128 {
        if (x[i / 8] >> (7 - i % 8)) & 1 != 0 {
            for j in 0..16 {
                z[j] ^= v[j];
            }
        }
        let lsb = v[15] & 1;
        for j in (1..16).rev() {
            v[j] = (v[j] >> 1) | (v[j - 1] << 7);
        }
        v[0] >>= 1;
        if lsb != 0 {
            v[0] ^= 0xe1;
        }
    }
    z
}

fn ghash(h: &[u8; 16], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut y = [0u8; 16];
    let absorb = |data: &[u8], y: &mut [u8; 16]| {
        for chunk in data.chunks(16) {
            let mut block = [0u8; 16];
            block[..chunk.len()].copy_from_slice(chunk);
            for i in 0..16 {
                y[i] ^= block[i];
            }
            *y = ghash_mul(y, h);
        }
    };
    absorb(aad, &mut y);
    absorb(ciphertext, &mut y);
    let mut len_block = [0u8; 16];
    len_block[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    len_block[8..].copy_from_slice(&((ciphertext.len() as u64) * 8).to_be_bytes());
    for i in 0..16 {
        y[i] ^= len_block[i];
    }
    ghash_mul(&y, h)
}

/// AES-256-GCM encrypt, 12-byte nonce, 16-byte tag (`.NET AesGcm(key, 16)`
/// as used by the original). Returns (ciphertext, tag).
pub fn aes256_gcm_encrypt(
    key: &[u8],
    nonce: &[u8; 12],
    plaintext: &[u8],
    aad: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    debug_assert_eq!(key.len(), 32);
    let round_keys = aes256_expand_key(key);
    let h = aes256_encrypt_block(&round_keys, &[0u8; 16]);
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let mut ciphertext = Vec::with_capacity(plaintext.len());
    let mut counter: u32 = 2;
    for chunk in plaintext.chunks(16) {
        let mut ctr_block = j0;
        ctr_block[12..].copy_from_slice(&counter.to_be_bytes());
        let keystream = aes256_encrypt_block(&round_keys, &ctr_block);
        ciphertext.extend(chunk.iter().zip(&keystream).map(|(p, k)| p ^ k));
        counter += 1;
    }
    let s = ghash(&h, aad, &ciphertext);
    let mask = aes256_encrypt_block(&round_keys, &j0);
    let mut tag = [0u8; 16];
    for i in 0..16 {
        tag[i] = s[i] ^ mask[i];
    }
    (ciphertext, tag)
}

/// AES-256-GCM decrypt + tag verification (verification/tests; the
/// client only encrypts).
pub fn aes256_gcm_decrypt(
    key: &[u8],
    nonce: &[u8; 12],
    ciphertext: &[u8],
    aad: &[u8],
    tag: &[u8; 16],
) -> Option<Vec<u8>> {
    debug_assert_eq!(key.len(), 32);
    let round_keys = aes256_expand_key(key);
    let h = aes256_encrypt_block(&round_keys, &[0u8; 16]);
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let s = ghash(&h, aad, ciphertext);
    let mask = aes256_encrypt_block(&round_keys, &j0);
    let mut expected = [0u8; 16];
    for i in 0..16 {
        expected[i] = s[i] ^ mask[i];
    }
    if !fixed_time_eq(&expected, tag) {
        return None;
    }
    let mut plaintext = Vec::with_capacity(ciphertext.len());
    let mut counter: u32 = 2;
    for chunk in ciphertext.chunks(16) {
        let mut ctr_block = j0;
        ctr_block[12..].copy_from_slice(&counter.to_be_bytes());
        let keystream = aes256_encrypt_block(&round_keys, &ctr_block);
        plaintext.extend(chunk.iter().zip(&keystream).map(|(c, k)| c ^ k));
        counter += 1;
    }
    Some(plaintext)
}
