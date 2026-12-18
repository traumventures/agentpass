//! Vault cryptography.
//!
//! * Every vault has an X25519 key pair. The public key lives in the vault
//!   file, so values can be added while the vault is locked.
//! * Values are sealed to the public key (ECIES: ephemeral X25519,
//!   HKDF-SHA256, ChaCha20-Poly1305). The vault id and the secret's key name
//!   are authenticated, so ciphertexts cannot be moved between keys/vaults.
//! * The private key is wrapped once per passkey with a key derived (HKDF)
//!   from that passkey's WebAuthn PRF output (XChaCha20-Poly1305).
//!
//! Decrypted material only ever lives in [`SecureBuf`]s.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Tag, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::secmem::SecureBuf;

pub const KEY_LEN: usize = 32;
pub const PRF_LEN: usize = 32;
const TAG_LEN: usize = 16;
const VALUE_PREFIX: &str = "ap1:";
const WRAP_PREFIX: &str = "apw1:";
const FIELD_PREFIX: &str = "ap2:";
const FIELD_V3_PREFIX: &str = "ap3:";
const CLOSED_PREFIX: &str = "apc:";
const MAC_PREFIX: &str = "am1:";
/// Length of the metadata digest stored with the vault key.
pub const DIGEST_LEN: usize = 32;
/// Upper bound for a single secret value.
pub const MAX_VALUE_LEN: usize = 1 << 20;

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("malformed ciphertext")]
    Malformed,
    #[error("decryption failed (wrong key, or the ciphertext was modified or moved)")]
    Decrypt,
    #[error("secret value is too large (max {MAX_VALUE_LEN} bytes)")]
    TooLarge,
    #[error("secure memory: {0}")]
    Memory(#[from] std::io::Error),
    #[error("random number generator failed: {0}")]
    Random(String),
}

pub fn random_bytes<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut out = [0u8; N];
    getrandom::getrandom(&mut out).map_err(|e| CryptoError::Random(e.to_string()))?;
    Ok(out)
}

/// A uniformly random string of `len` characters from `alphabet` (at most
/// 256 distinct bytes), generated straight into locked memory.
pub fn random_secret(len: usize, alphabet: &[u8]) -> Result<SecureBuf, CryptoError> {
    assert!(!alphabet.is_empty() && alphabet.len() <= 256);
    if len > MAX_VALUE_LEN {
        return Err(CryptoError::TooLarge);
    }
    // Rejection sampling: bytes at or above `limit` would bias the result.
    let limit = 256 - 256 % alphabet.len();
    let mut out = SecureBuf::new(len)?;
    let mut pool = Zeroizing::new([0u8; 64]);
    let mut i = 0;
    while i < len {
        getrandom::getrandom(pool.as_mut()).map_err(|e| CryptoError::Random(e.to_string()))?;
        for &b in pool.iter() {
            if i == len {
                break;
            }
            if (b as usize) < limit {
                out.as_mut_slice()[i] = alphabet[b as usize % alphabet.len()];
                i += 1;
            }
        }
    }
    Ok(out)
}

pub fn b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn from_b64url(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).ok()
}

pub fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

pub fn from_b64(s: &str) -> Option<Vec<u8>> {
    STANDARD.decode(s).ok()
}

/// A vault private key, held in locked memory.
pub struct PrivateKey(SecureBuf);

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PrivateKey([REDACTED])")
    }
}

impl PrivateKey {
    pub fn generate() -> Result<Self, CryptoError> {
        let mut buf = SecureBuf::new(KEY_LEN)?;
        getrandom::getrandom(buf.as_mut_slice()).map_err(|e| CryptoError::Random(e.to_string()))?;
        Ok(Self(buf))
    }

    fn scalar(&self) -> Zeroizing<[u8; KEY_LEN]> {
        let mut k = Zeroizing::new([0u8; KEY_LEN]);
        k.copy_from_slice(self.0.as_slice());
        k
    }

    pub fn public_key(&self) -> [u8; KEY_LEN] {
        x25519_dalek::x25519(*self.scalar(), x25519_dalek::X25519_BASEPOINT_BYTES)
    }

    fn diffie_hellman(&self, public: &[u8; KEY_LEN]) -> Zeroizing<[u8; KEY_LEN]> {
        Zeroizing::new(x25519_dalek::x25519(*self.scalar(), *public))
    }

    /// Raw key bytes. Only for tests that check memory scrubbing.
    #[doc(hidden)]
    pub fn expose(&self) -> &[u8] {
        self.0.as_slice()
    }

    pub fn addr(&self) -> usize {
        self.0.addr()
    }
}

/// One kind of sealed value: its AAD tag, HKDF info and text prefix.
struct Domain {
    aad: &'static [u8],
    info: &'static [u8],
    prefix: &'static str,
}

/// v1 values, bound to the vault id and the secret's name.
const V1_VALUE: Domain = Domain {
    aad: b"agentpass v1 value\0",
    info: b"agentpass v1 value key",
    prefix: VALUE_PREFIX,
};

/// v2 item fields, bound to the vault id, the item's stable id and the field
/// name (not the item's name, so items can be renamed while locked).
const V2_FIELD: Domain = Domain {
    aad: b"agentpass v2 field\0",
    info: b"agentpass v2 field key",
    prefix: FIELD_PREFIX,
};

/// v3 item fields: like v2, plus who may read them (`use` or `none` for
/// agents). Only someone holding the vault key can move a value from `none`
/// to `use` (it has to be resealed), so editing the plain-text `agents`
/// setting in the file cannot open an item to agents.
const V3_FIELD: Domain = Domain {
    aad: b"agentpass v3 field\0",
    info: b"agentpass v3 field key",
    prefix: FIELD_V3_PREFIX,
};
/// A field closed to agents while the vault was locked: its sealed text
/// wrapped once more, bound to the item's new id, so putting back the old
/// `agents` line (and the item's old signature) does not reopen it.
const CLOSED_FIELD: Domain = Domain {
    aad: b"agentpass closed field\0",
    info: b"agentpass closed field key",
    prefix: CLOSED_PREFIX,
};

fn aad(domain: &Domain, parts: &[&str]) -> Vec<u8> {
    let mut aad = domain.aad.to_vec();
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            aad.push(0);
        }
        aad.extend_from_slice(part.as_bytes());
    }
    aad
}

fn value_cipher(
    domain: &Domain,
    shared: &[u8; KEY_LEN],
    eph_pub: &[u8; KEY_LEN],
    recipient: &[u8; KEY_LEN],
) -> Result<ChaCha20Poly1305, CryptoError> {
    if shared.iter().all(|&b| b == 0) {
        // Low-order point.
        return Err(CryptoError::Malformed);
    }
    let mut salt = [0u8; 2 * KEY_LEN];
    salt[..KEY_LEN].copy_from_slice(eph_pub);
    salt[KEY_LEN..].copy_from_slice(recipient);
    let hk = Hkdf::<Sha256>::new(Some(&salt), shared);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(domain.info, key.as_mut())
        .expect("valid HKDF length");
    Ok(ChaCha20Poly1305::new(key.as_ref().into()))
}

fn seal(
    domain: &Domain,
    public: &[u8; KEY_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<String, CryptoError> {
    // A closed field wraps a sealed text (base64, a third larger).
    let max = if domain.prefix == CLOSED_PREFIX {
        2 * MAX_VALUE_LEN
    } else {
        MAX_VALUE_LEN
    };
    if plaintext.len() > max {
        return Err(CryptoError::TooLarge);
    }
    let eph = Zeroizing::new(random_bytes::<KEY_LEN>()?);
    let eph_pub = x25519_dalek::x25519(*eph, x25519_dalek::X25519_BASEPOINT_BYTES);
    let shared = Zeroizing::new(x25519_dalek::x25519(*eph, *public));
    let cipher = value_cipher(domain, &shared, &eph_pub, public)?;
    // Each value uses a fresh ephemeral key, so a fixed nonce is safe.
    let nonce = Default::default();
    let mut buf = Zeroizing::new(Vec::with_capacity(KEY_LEN + plaintext.len() + TAG_LEN));
    buf.extend_from_slice(&eph_pub);
    buf.extend_from_slice(plaintext);
    let tag = cipher
        .encrypt_in_place_detached(&nonce, aad, &mut buf[KEY_LEN..])
        .map_err(|_| CryptoError::Malformed)?;
    buf.extend_from_slice(&tag);
    Ok(format!("{}{}", domain.prefix, b64(&buf)))
}

fn open(
    domain: &Domain,
    key: &PrivateKey,
    public: &[u8; KEY_LEN],
    aad: &[u8],
    sealed: &str,
) -> Result<SecureBuf, CryptoError> {
    let raw = sealed
        .strip_prefix(domain.prefix)
        .and_then(from_b64)
        .ok_or(CryptoError::Malformed)?;
    if raw.len() < KEY_LEN + TAG_LEN {
        return Err(CryptoError::Malformed);
    }
    let eph_pub: [u8; KEY_LEN] = raw[..KEY_LEN].try_into().unwrap();
    let (ct, tag) = raw[KEY_LEN..].split_at(raw.len() - KEY_LEN - TAG_LEN);
    let shared = key.diffie_hellman(&eph_pub);
    let cipher = value_cipher(domain, &shared, &eph_pub, public)?;
    let mut out = SecureBuf::from_slice(ct)?;
    cipher
        .decrypt_in_place_detached(
            &Default::default(),
            aad,
            out.as_mut_slice(),
            Tag::from_slice(tag),
        )
        .map_err(|_| CryptoError::Decrypt)?;
    Ok(out)
}

/// Encrypts a v1 value to the vault's public key (bound to its name).
pub fn seal_value(
    public: &[u8; KEY_LEN],
    vault_id: &str,
    key_name: &str,
    plaintext: &[u8],
) -> Result<String, CryptoError> {
    seal(
        &V1_VALUE,
        public,
        &aad(&V1_VALUE, &[vault_id, key_name]),
        plaintext,
    )
}

/// Decrypts a sealed v1 value straight into locked memory.
pub fn open_value(
    key: &PrivateKey,
    public: &[u8; KEY_LEN],
    vault_id: &str,
    key_name: &str,
    sealed: &str,
) -> Result<SecureBuf, CryptoError> {
    open(
        &V1_VALUE,
        key,
        public,
        &aad(&V1_VALUE, &[vault_id, key_name]),
        sealed,
    )
}

/// Encrypts one field of an item to the vault's public key, bound to the
/// agents setting `access` (`use` or `none`). Only the public key is needed,
/// so agents can add values while the vault is locked.
pub fn seal_field(
    public: &[u8; KEY_LEN],
    vault_id: &str,
    item_id: &str,
    field: &str,
    access: &str,
    plaintext: &[u8],
) -> Result<String, CryptoError> {
    seal(
        &V3_FIELD,
        public,
        &aad(&V3_FIELD, &[vault_id, item_id, field, access]),
        plaintext,
    )
}
/// Decrypts one v3 field sealed for `access` straight into locked memory.
pub fn open_field(
    key: &PrivateKey,
    public: &[u8; KEY_LEN],
    vault_id: &str,
    item_id: &str,
    field: &str,
    access: &str,
    sealed: &str,
) -> Result<SecureBuf, CryptoError> {
    open(
        &V3_FIELD,
        key,
        public,
        &aad(&V3_FIELD, &[vault_id, item_id, field, access]),
        sealed,
    )
}

/// Decrypts a v2 field (written before the agents setting was bound to the
/// value); it is resealed as v3 on the next unlock.
pub fn open_field_v2(
    key: &PrivateKey,
    public: &[u8; KEY_LEN],
    vault_id: &str,
    item_id: &str,
    field: &str,
    sealed: &str,
) -> Result<SecureBuf, CryptoError> {
    open(
        &V2_FIELD,
        key,
        public,
        &aad(&V2_FIELD, &[vault_id, item_id, field]),
        sealed,
    )
}

/// True for a v3 field (bound to the item's agents setting).
pub fn is_v3_field(sealed: &str) -> bool {
    sealed.starts_with(FIELD_V3_PREFIX)
}

/// Wraps a sealed field (`ap1:`/`ap2:`/`ap3:`, bound to `old_item_id`) so
/// that it opens only as closed to agents, bound to `new_item_id`. Needs
/// only the public key: closing an item works while the vault is locked.
pub fn close_field(
    public: &[u8; KEY_LEN],
    vault_id: &str,
    new_item_id: &str,
    field: &str,
    old_item_id: &str,
    sealed: &str,
) -> Result<String, CryptoError> {
    let mut inner = Vec::with_capacity(old_item_id.len() + 1 + sealed.len());
    inner.extend_from_slice(old_item_id.as_bytes());
    inner.push(0);
    inner.extend_from_slice(sealed.as_bytes());
    seal(
        &CLOSED_FIELD,
        public,
        &aad(&CLOSED_FIELD, &[vault_id, new_item_id, field]),
        &inner,
    )
}

/// Unwraps a closed field: the old item id and the sealed text inside
/// (itself closed again if the item was closed twice while locked).
pub fn open_closed_field(
    key: &PrivateKey,
    public: &[u8; KEY_LEN],
    vault_id: &str,
    item_id: &str,
    field: &str,
    sealed: &str,
) -> Result<(String, String), CryptoError> {
    let inner = open(
        &CLOSED_FIELD,
        key,
        public,
        &aad(&CLOSED_FIELD, &[vault_id, item_id, field]),
        sealed,
    )?;
    let text = std::str::from_utf8(inner.as_slice()).map_err(|_| CryptoError::Malformed)?;
    let (old_id, sealed) = text.split_once('\0').ok_or(CryptoError::Malformed)?;
    if old_id.contains('\0') {
        return Err(CryptoError::Malformed);
    }
    Ok((old_id.to_owned(), sealed.to_owned()))
}

/// True for a field closed while the vault was locked ([`close_field`]).
pub fn is_closed_field(sealed: &str) -> bool {
    sealed.starts_with(CLOSED_PREFIX)
}

fn encode_parts(parts: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in parts {
        out.extend_from_slice(&(p.len() as u64).to_be_bytes());
        out.extend_from_slice(p.as_bytes());
    }
    out
}

fn meta_mac_key(key: &PrivateKey) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(b"agentpass v1 metadata"), key.0.as_slice());
    let mut k = Zeroizing::new([0u8; 32]);
    hk.expand(b"agentpass item metadata mac key", k.as_mut())
        .expect("valid HKDF length");
    k
}

/// Signs an item's metadata (HMAC-SHA256 with a key derived from the vault
/// key), so a change made by editing the file shows as unverified.
pub fn meta_mac(key: &PrivateKey, parts: &[&str]) -> String {
    use hmac::{Hmac, Mac};
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(meta_mac_key(key).as_ref())
        .expect("HMAC takes any key length");
    mac.update(&encode_parts(parts));
    format!("{MAC_PREFIX}{}", b64(&mac.finalize().into_bytes()))
}

/// Checks a [`meta_mac`] in constant time.
pub fn verify_meta_mac(key: &PrivateKey, parts: &[&str], sig: &str) -> bool {
    use hmac::{Hmac, Mac};
    let Some(raw) = sig.strip_prefix(MAC_PREFIX).and_then(from_b64) else {
        return false;
    };
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(meta_mac_key(key).as_ref())
        .expect("HMAC takes any key length");
    mac.update(&encode_parts(parts));
    mac.verify_slice(&raw).is_ok()
}

/// SHA-256 over the vault's protected metadata (recipients, scope, owners),
/// kept inside the vault key file: only a holder of the vault key can write
/// a matching one.
pub fn meta_digest(parts: &[&str]) -> [u8; DIGEST_LEN] {
    use sha2::Digest;
    let mut h = Sha256::new();
    h.update(b"agentpass v1 vault metadata\0");
    h.update(encode_parts(parts));
    h.finalize().into()
}

/// True for a v1 value (bound to the secret's name instead of an item id).
pub fn is_v1_value(sealed: &str) -> bool {
    sealed.starts_with(VALUE_PREFIX)
}

fn wrap_aad(vault_id: &str, credential_id: &str) -> Vec<u8> {
    let mut aad = b"agentpass v1 wrap\0".to_vec();
    aad.extend_from_slice(vault_id.as_bytes());
    aad.push(0);
    aad.extend_from_slice(credential_id.as_bytes());
    aad
}

fn wrap_cipher(prf_output: &[u8], vault_id: &str, credential_id: &str) -> XChaCha20Poly1305 {
    let hk = Hkdf::<Sha256>::new(Some(vault_id.as_bytes()), prf_output);
    let mut info = b"agentpass v1 wrap key\0".to_vec();
    info.extend_from_slice(credential_id.as_bytes());
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(&info, key.as_mut()).expect("valid HKDF length");
    XChaCha20Poly1305::new(key.as_ref().into())
}

/// Wraps the private key with a passkey's PRF output.
pub fn wrap_private_key(
    key: &PrivateKey,
    prf_output: &[u8],
    vault_id: &str,
    credential_id: &str,
) -> Result<String, CryptoError> {
    let cipher = wrap_cipher(prf_output, vault_id, credential_id);
    let nonce = random_bytes::<24>()?;
    let mut buf = Zeroizing::new(Vec::with_capacity(24 + KEY_LEN + TAG_LEN));
    buf.extend_from_slice(&nonce);
    buf.extend_from_slice(key.0.as_slice());
    let tag = cipher
        .encrypt_in_place_detached(
            XNonce::from_slice(&nonce),
            &wrap_aad(vault_id, credential_id),
            &mut buf[24..],
        )
        .map_err(|_| CryptoError::Malformed)?;
    buf.extend_from_slice(&tag);
    Ok(format!("{WRAP_PREFIX}{}", b64(&buf)))
}

/// Unwraps the private key with a passkey's PRF output and checks it against
/// the vault's public key.
pub fn unwrap_private_key(
    wrapped: &str,
    prf_output: &[u8],
    vault_id: &str,
    credential_id: &str,
    public: &[u8; KEY_LEN],
) -> Result<PrivateKey, CryptoError> {
    let raw = wrapped
        .strip_prefix(WRAP_PREFIX)
        .and_then(from_b64)
        .ok_or(CryptoError::Malformed)?;
    if raw.len() != 24 + KEY_LEN + TAG_LEN {
        return Err(CryptoError::Malformed);
    }
    let cipher = wrap_cipher(prf_output, vault_id, credential_id);
    let mut out = SecureBuf::from_slice(&raw[24..24 + KEY_LEN])?;
    cipher
        .decrypt_in_place_detached(
            XNonce::from_slice(&raw[..24]),
            &wrap_aad(vault_id, credential_id),
            out.as_mut_slice(),
            Tag::from_slice(&raw[24 + KEY_LEN..]),
        )
        .map_err(|_| CryptoError::Decrypt)?;
    let key = PrivateKey(out);
    if &key.public_key() != public {
        return Err(CryptoError::Decrypt);
    }
    Ok(key)
}

/// HKDF salt for deriving a passkey's age identity from its PRF output.
const RECIPIENT_SALT: &[u8] = b"agentpass v2 recipient";

/// The age identity of a passkey: an X25519 secret derived from the PRF
/// output and bound to the credential id. Deliberately not bound to a vault,
/// so the same passkey (with its PRF salt) can be a recipient of several
/// vaults, e.g. a shared company vault and a private one.
pub fn passkey_identity(
    prf_output: &[u8],
    credential_id: &str,
) -> Result<age::x25519::Identity, CryptoError> {
    use bech32::ToBase32;
    let hk = Hkdf::<Sha256>::new(Some(RECIPIENT_SALT), prf_output);
    let mut sk = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(credential_id.as_bytes(), sk.as_mut())
        .expect("valid HKDF length");
    let encoded = Zeroizing::new(
        bech32::encode("age-secret-key-", sk.to_base32(), bech32::Variant::Bech32)
            .map_err(|_| CryptoError::Malformed)?
            .to_uppercase(),
    );
    encoded
        .parse::<age::x25519::Identity>()
        .map_err(|_| CryptoError::Malformed)
}

/// Parses an `age1…` X25519 recipient.
pub fn parse_recipient(s: &str) -> Result<age::x25519::Recipient, CryptoError> {
    s.parse().map_err(|_| CryptoError::Malformed)
}

/// The vault's own age identity, derived from its private key. The vault
/// key file is also encrypted to it, so the daemon can read the metadata
/// digest in it with nothing but the vault key.
fn self_identity(key: &PrivateKey) -> Result<age::x25519::Identity, CryptoError> {
    derived_identity(b"agentpass v2 self recipient", b"vault key file", key)
}

/// The age identity of a person ([`crate::identity`]): an X25519 secret
/// derived from the identity's private key. Vaults name its recipient as a
/// member and encrypt their vault key file to it.
pub fn person_identity(key: &PrivateKey) -> Result<age::x25519::Identity, CryptoError> {
    derived_identity(b"agentpass identity", b"person", key)
}

fn derived_identity(
    salt: &[u8],
    info: &[u8],
    key: &PrivateKey,
) -> Result<age::x25519::Identity, CryptoError> {
    use bech32::ToBase32;
    let hk = Hkdf::<Sha256>::new(Some(salt), key.0.as_slice());
    let mut sk = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(info, sk.as_mut()).expect("valid HKDF length");
    let encoded = Zeroizing::new(
        bech32::encode("age-secret-key-", sk.to_base32(), bech32::Variant::Bech32)
            .map_err(|_| CryptoError::Malformed)?
            .to_uppercase(),
    );
    encoded
        .parse::<age::x25519::Identity>()
        .map_err(|_| CryptoError::Malformed)
}

/// Encrypts the vault's private key, followed by the metadata digest
/// ([`meta_digest`]), as an ASCII-armored age file to every recipient
/// (passkeys and paper keys) and to the vault itself. With stock
/// `rage -d -i`, the first 32 bytes are the key.
pub fn seal_vault_key(
    key: &PrivateKey,
    recipients: &[String],
    digest: &[u8; DIGEST_LEN],
) -> Result<String, CryptoError> {
    seal_key(key, recipients, self_identity(key)?.to_public(), digest)
}

/// Encrypts a person's identity key as an ASCII-armored age file to the
/// keys that unlock it (passkeys, paper keys) and to the identity itself.
pub fn seal_identity_key(key: &PrivateKey, recipients: &[String]) -> Result<String, CryptoError> {
    seal_key(key, recipients, person_identity(key)?.to_public(), &[])
}

/// Decrypts an identity file with one of its keys and checks the identity
/// against its recipient (`age1…`).
pub fn open_identity_key(
    armored: &str,
    with: &dyn age::Identity,
    recipient: &str,
) -> Result<PrivateKey, CryptoError> {
    let (key, _) = read_vault_key(armored, with)?;
    if person_identity(&key)?.to_public().to_string() != recipient {
        return Err(CryptoError::Decrypt);
    }
    Ok(key)
}

fn seal_key(
    key: &PrivateKey,
    recipients: &[String],
    own: age::x25519::Recipient,
    trailer: &[u8],
) -> Result<String, CryptoError> {
    use std::io::Write;
    let mut parsed = recipients
        .iter()
        .map(|r| parse_recipient(r))
        .collect::<Result<Vec<_>, _>>()?;
    if parsed.is_empty() {
        return Err(CryptoError::Malformed);
    }
    parsed.push(own);
    let encryptor =
        age::Encryptor::with_recipients(parsed.iter().map(|r| r as &dyn age::Recipient))
            .map_err(|_| CryptoError::Malformed)?;
    let mut out = Vec::new();
    let armor = age::armor::ArmoredWriter::wrap_output(&mut out, age::armor::Format::AsciiArmor)?;
    let mut w = encryptor.wrap_output(armor)?;
    w.write_all(key.0.as_slice())?;
    w.write_all(trailer)?;
    w.finish()?.finish()?;
    String::from_utf8(out).map_err(|_| CryptoError::Malformed)
}

/// Reads a vault key file: the key and, if it has one, the digest.
fn read_vault_key(
    armored: &str,
    identity: &dyn age::Identity,
) -> Result<(PrivateKey, Option<[u8; DIGEST_LEN]>), CryptoError> {
    use std::io::Read;
    let reader = age::armor::ArmoredReader::new(armored.as_bytes());
    let decryptor = age::Decryptor::new(reader).map_err(|_| CryptoError::Malformed)?;
    let mut r = decryptor
        .decrypt(std::iter::once(identity))
        .map_err(|_| CryptoError::Decrypt)?;
    let mut out = SecureBuf::new(KEY_LEN)?;
    r.read_exact(out.as_mut_slice())
        .map_err(|_| CryptoError::Decrypt)?;
    let mut rest = Vec::new();
    r.read_to_end(&mut rest).map_err(|_| CryptoError::Decrypt)?;
    let digest = match rest.len() {
        0 => None,
        DIGEST_LEN => Some(rest.try_into().expect("checked length")),
        _ => return Err(CryptoError::Malformed),
    };
    Ok((PrivateKey(out), digest))
}

/// Decrypts the vault key file with one identity and checks the key against
/// the vault's public key.
pub fn open_vault_key(
    armored: &str,
    identity: &dyn age::Identity,
    public: &[u8; KEY_LEN],
) -> Result<PrivateKey, CryptoError> {
    let (key, _) = read_vault_key(armored, identity)?;
    if &key.public_key() != public {
        return Err(CryptoError::Decrypt);
    }
    Ok(key)
}

/// The metadata digest in the vault key file, read with the vault key
/// itself. `None` for files written before it existed (or not for `key`).
pub fn vault_key_digest(armored: &str, key: &PrivateKey) -> Option<[u8; DIGEST_LEN]> {
    let identity = self_identity(key).ok()?;
    let (inner, digest) = read_vault_key(armored, &identity).ok()?;
    (inner.public_key() == key.public_key())
        .then_some(digest)
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (PrivateKey, [u8; 32]) {
        let k = PrivateKey::generate().unwrap();
        let p = k.public_key();
        (k, p)
    }

    #[test]
    fn value_roundtrip() {
        let (k, p) = setup();
        for msg in [&b""[..], b"x", b"hunter2", &[0u8; 5000][..]] {
            let s = seal_value(&p, "vault", "KEY", msg).unwrap();
            assert!(s.starts_with("ap1:"));
            let out = open_value(&k, &p, "vault", "KEY", &s).unwrap();
            assert_eq!(out.as_slice(), msg);
        }
    }

    #[test]
    fn sealing_is_randomised() {
        let (_, p) = setup();
        let a = seal_value(&p, "v", "K", b"same").unwrap();
        let b = seal_value(&p, "v", "K", b"same").unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn value_is_bound_to_key_name_and_vault() {
        let (k, p) = setup();
        let s = seal_value(&p, "vault", "A", b"secret").unwrap();
        assert!(matches!(
            open_value(&k, &p, "vault", "B", &s),
            Err(CryptoError::Decrypt)
        ));
        assert!(matches!(
            open_value(&k, &p, "other", "A", &s),
            Err(CryptoError::Decrypt)
        ));
    }

    #[test]
    fn wrong_private_key_fails() {
        let (_, p) = setup();
        let (k2, _) = setup();
        let s = seal_value(&p, "v", "K", b"secret").unwrap();
        assert!(open_value(&k2, &p, "v", "K", &s).is_err());
    }

    #[test]
    fn tampering_is_detected() {
        let (k, p) = setup();
        let s = seal_value(&p, "v", "K", b"secret").unwrap();
        let mut raw = from_b64(&s[4..]).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 1;
        let t = format!("ap1:{}", b64(&raw));
        assert!(open_value(&k, &p, "v", "K", &t).is_err());
        assert!(matches!(
            open_value(&k, &p, "v", "K", "ap1:!!"),
            Err(CryptoError::Malformed)
        ));
        assert!(matches!(
            open_value(&k, &p, "v", "K", "nope"),
            Err(CryptoError::Malformed)
        ));
    }

    #[test]
    fn too_large_values_are_rejected() {
        let (_, p) = setup();
        let big = vec![0u8; MAX_VALUE_LEN + 1];
        assert!(matches!(
            seal_value(&p, "v", "K", &big),
            Err(CryptoError::TooLarge)
        ));
    }

    #[test]
    fn random_secrets_use_the_alphabet_and_differ() {
        let a = random_secret(40, b"abc").unwrap();
        let b = random_secret(40, b"abc").unwrap();
        assert_eq!(a.as_slice().len(), 40);
        assert!(a.as_slice().iter().all(|c| b"abc".contains(c)));
        assert_ne!(a.as_slice(), b.as_slice());
        assert_eq!(random_secret(0, b"x").unwrap().as_slice(), b"");
        // Every character of a 62-letter alphabet shows up in a long sample.
        let alnum = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        let s = random_secret(5000, alnum).unwrap();
        assert!(alnum.iter().all(|c| s.as_slice().contains(c)));
    }

    #[test]
    fn wrap_roundtrip_and_binding() {
        let (k, p) = setup();
        let prf = [9u8; 32];
        let w = wrap_private_key(&k, &prf, "vault", "cred").unwrap();
        let k2 = unwrap_private_key(&w, &prf, "vault", "cred", &p).unwrap();
        assert_eq!(k2.expose(), k.expose());
        assert!(unwrap_private_key(&w, &[8u8; 32], "vault", "cred", &p).is_err());
        assert!(unwrap_private_key(&w, &prf, "vault", "other", &p).is_err());
        assert!(unwrap_private_key(&w, &prf, "other", "cred", &p).is_err());
        let (_, wrong_pub) = setup();
        assert!(unwrap_private_key(&w, &prf, "vault", "cred", &wrong_pub).is_err());
    }

    #[test]
    fn property_random_values_roundtrip() {
        let (k, p) = setup();
        for i in 0..200usize {
            let len = (random_bytes::<2>().unwrap()[0] as usize) * (i % 7 + 1);
            let mut msg = vec![0u8; len];
            getrandom::getrandom(&mut msg).unwrap();
            let name = format!("K{i}");
            let s = seal_value(&p, "v", &name, &msg).unwrap();
            assert_eq!(
                open_value(&k, &p, "v", &name, &s).unwrap().as_slice(),
                &msg[..]
            );
        }
    }

    #[test]
    fn field_roundtrip_and_binding() {
        let (k, p) = setup();
        let s = seal_field(&p, "vault", "01ITEM", "password", "use", b"hunter2").unwrap();
        assert!(s.starts_with("ap3:"));
        assert!(is_v3_field(&s));
        assert!(!is_v1_value(&s));
        let out = open_field(&k, &p, "vault", "01ITEM", "password", "use", &s).unwrap();
        assert_eq!(out.as_slice(), b"hunter2");
        for (v, i, f, a) in [
            ("other", "01ITEM", "password", "use"),
            ("vault", "01OTHER", "password", "use"),
            ("vault", "01ITEM", "username", "use"),
            // The agents setting is part of the binding.
            ("vault", "01ITEM", "password", "none"),
        ] {
            assert!(matches!(
                open_field(&k, &p, v, i, f, a, &s),
                Err(CryptoError::Decrypt)
            ));
        }
        // v1, v2 and v3 ciphertexts are not interchangeable.
        let v1 = seal_value(&p, "vault", "K", b"x").unwrap();
        assert!(is_v1_value(&v1));
        assert!(open_field(&k, &p, "vault", "K", "value", "use", &v1).is_err());
        assert!(open_value(&k, &p, "vault", "K", &s).is_err());
        assert!(open_field_v2(&k, &p, "vault", "01ITEM", "password", &s).is_err());
    }

    #[test]
    fn passkey_identity_is_deterministic_and_bound() {
        use age::secrecy::ExposeSecret;
        let prf = [7u8; 32];
        let a = passkey_identity(&prf, "cred").unwrap();
        let b = passkey_identity(&prf, "cred").unwrap();
        assert_eq!(a.to_string().expose_secret(), b.to_string().expose_secret());
        let c = passkey_identity(&prf, "other").unwrap();
        assert_ne!(a.to_public().to_string(), c.to_public().to_string());
        let d = passkey_identity(&[8u8; 32], "cred").unwrap();
        assert_ne!(a.to_public().to_string(), d.to_public().to_string());
        assert!(a.to_public().to_string().starts_with("age1"));
    }

    #[test]
    fn vault_key_opens_for_every_recipient_only() {
        let (k, p) = setup();
        let pk = passkey_identity(&[1u8; 32], "cred").unwrap();
        let paper = age::x25519::Identity::generate();
        let stranger = age::x25519::Identity::generate();
        let file = seal_vault_key(
            &k,
            &[pk.to_public().to_string(), paper.to_public().to_string()],
            &[7u8; DIGEST_LEN],
        )
        .unwrap();
        assert!(file.starts_with("-----BEGIN AGE ENCRYPTED FILE-----"));
        for id in [&pk, &paper] {
            let got = open_vault_key(&file, id, &p).unwrap();
            assert_eq!(got.expose(), k.expose());
        }
        assert!(matches!(
            open_vault_key(&file, &stranger, &p),
            Err(CryptoError::Decrypt)
        ));
        // A key file for another vault is rejected by the public key check.
        let (_, other_pub) = setup();
        assert!(matches!(
            open_vault_key(&file, &pk, &other_pub),
            Err(CryptoError::Decrypt)
        ));
        assert!(seal_vault_key(&k, &[], &[0; DIGEST_LEN]).is_err());
        assert!(seal_vault_key(&k, &["nope".into()], &[0; DIGEST_LEN]).is_err());
        assert!(open_vault_key("garbage", &pk, &p).is_err());
    }

    #[test]
    fn identity_key_opens_with_its_keys_and_matches_its_recipient() {
        let (id, _) = setup();
        let recipient = person_identity(&id).unwrap().to_public().to_string();
        assert!(recipient.starts_with("age1"));
        // Not the vault's self recipient of the same key.
        assert_ne!(
            recipient,
            self_identity(&id).unwrap().to_public().to_string()
        );
        let pk = passkey_identity(&[2u8; 32], "cred").unwrap();
        let paper = age::x25519::Identity::generate();
        let file = seal_identity_key(
            &id,
            &[pk.to_public().to_string(), paper.to_public().to_string()],
        )
        .unwrap();
        for with in [&pk, &paper] {
            let got = open_identity_key(&file, with, &recipient).unwrap();
            assert_eq!(got.expose(), id.expose());
        }
        let stranger = age::x25519::Identity::generate();
        assert!(open_identity_key(&file, &stranger, &recipient).is_err());
        let (other, _) = setup();
        let other_recipient = person_identity(&other).unwrap().to_public().to_string();
        assert!(open_identity_key(&file, &pk, &other_recipient).is_err());
        assert!(seal_identity_key(&id, &[]).is_err());
    }
}
