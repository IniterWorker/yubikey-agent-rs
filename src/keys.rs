//! Pure conversions between PIV/SPKI key material and SSH wire formats,
//! plus host-side signature preparation (hashing and RSA padding) that the
//! YubiKey PIV applet expects to be done by the host.

use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use ssh_agent_lib::proto::signature::RSA_SHA2_256;
use ssh_agent_lib::ssh_encoding::Encode;
use ssh_agent_lib::ssh_key::public::{EcdsaPublicKey, Ed25519PublicKey, KeyData, RsaPublicKey};
use ssh_agent_lib::ssh_key::{Algorithm, Mpint, PublicKey, Signature};
use thiserror::Error;
use x509_cert::der::{Decode, Encode as DerEncode};
use x509_cert::spki::{ObjectIdentifier, SubjectPublicKeyInfoRef};

const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_CURVE_P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_CURVE_P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const OID_RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const OID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");

/// Maximum raw input accepted for Ed25519 signing. The `yubikey` crate
/// builds GENERAL AUTHENTICATE payloads in a fixed 1024-byte buffer and
/// panics (`expect("large enough")`) if the input plus TLV overhead does
/// not fit; reject anything close to that limit ourselves.
pub const MAX_ED25519_SIGN_DATA: usize = 1000;

#[derive(Debug, Error)]
pub enum KeysError {
    #[error("unexpected public key type")]
    UnexpectedPublicKeyType,
    #[error("invalid public key encoding: {0}")]
    InvalidPublicKey(String),
    #[error("unsupported RSA size: {0} bytes")]
    UnsupportedRsaSize(usize),
    #[error("data too large to sign")]
    DataTooLarge,
    #[error("invalid signature from device")]
    InvalidSignature,
    #[error("{0}")]
    Ssh(String),
}

/// The kind of a key, as classified from its SPKI.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyKind {
    EcdsaP256,
    EcdsaP384,
    Rsa { modulus_len: usize },
    Ed25519,
}

impl KeyKind {
    /// Field/digest size for ECDSA kinds.
    pub fn ecdsa_size(self) -> Option<usize> {
        match self {
            KeyKind::EcdsaP256 => Some(32),
            KeyKind::EcdsaP384 => Some(48),
            _ => None,
        }
    }
}

/// Classify an SPKI (from a slot certificate or from `piv::generate`) and
/// convert it to SSH key data.
pub fn pubkey_from_spki(
    spki: &SubjectPublicKeyInfoRef<'_>,
) -> Result<(KeyData, KeyKind), KeysError> {
    let key_bytes = spki
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| KeysError::InvalidPublicKey("subjectPublicKey not octet-aligned".into()))?;
    let oid = spki.algorithm.oid;

    if oid == OID_EC_PUBLIC_KEY {
        let params = spki
            .algorithm
            .parameters
            .ok_or(KeysError::UnexpectedPublicKeyType)?;
        let params_der = params
            .to_der()
            .map_err(|_| KeysError::UnexpectedPublicKeyType)?;
        let curve = ObjectIdentifier::from_der(&params_der)
            .map_err(|_| KeysError::UnexpectedPublicKeyType)?;
        let kind = if curve == OID_CURVE_P256 {
            KeyKind::EcdsaP256
        } else if curve == OID_CURVE_P384 {
            KeyKind::EcdsaP384
        } else {
            return Err(KeysError::UnexpectedPublicKeyType);
        };
        let ec = EcdsaPublicKey::from_sec1_bytes(key_bytes)
            .map_err(|e| KeysError::InvalidPublicKey(e.to_string()))?;
        let curve_ok = matches!(
            (kind, ec),
            (KeyKind::EcdsaP256, EcdsaPublicKey::NistP256(_))
                | (KeyKind::EcdsaP384, EcdsaPublicKey::NistP384(_))
        );
        if !curve_ok {
            return Err(KeysError::InvalidPublicKey(
                "SEC1 point does not match SPKI curve".into(),
            ));
        }
        Ok((KeyData::Ecdsa(ec), kind))
    } else if oid == OID_RSA_ENCRYPTION {
        let (n, e) = parse_rsa_public_key_der(key_bytes)?;
        let modulus_len = n.len();
        let key = RsaPublicKey {
            e: Mpint::from_positive_bytes(e)
                .map_err(|err| KeysError::InvalidPublicKey(err.to_string()))?,
            n: Mpint::from_positive_bytes(n)
                .map_err(|err| KeysError::InvalidPublicKey(err.to_string()))?,
        };
        Ok((KeyData::Rsa(key), KeyKind::Rsa { modulus_len }))
    } else if oid == OID_ED25519 {
        let bytes: [u8; 32] = key_bytes
            .try_into()
            .map_err(|_| KeysError::InvalidPublicKey("Ed25519 key is not 32 bytes".into()))?;
        Ok((KeyData::Ed25519(Ed25519PublicKey(bytes)), KeyKind::Ed25519))
    } else {
        Err(KeysError::UnexpectedPublicKeyType)
    }
}

/// Build an `ssh_key::PublicKey` (wire blob / authorized_keys rendering)
/// from key data.
pub fn ssh_public_key(key_data: &KeyData) -> PublicKey {
    PublicKey::new(key_data.clone(), "")
}

/// SSH signature algorithm name for a key kind and agent sign flags.
///
/// RSA flag order matches the Go implementation (SHA-256 checked before
/// SHA-512), except for the no-flags case: Go falls back to `ssh-rsa`
/// (SHA-1), but `ssh-key` 0.6 (pulled in by `ssh-agent-lib`) cannot
/// construct or encode `ssh-rsa` signatures at all, so the fallback here
/// is `rsa-sha2-512`. Modern OpenSSH clients always set an explicit
/// SHA-2 flag for RSA keys, so the fallback only affects legacy clients.
pub fn signature_algorithm(kind: KeyKind, flags: u32) -> &'static str {
    match kind {
        KeyKind::EcdsaP256 => "ecdsa-sha2-nistp256",
        KeyKind::EcdsaP384 => "ecdsa-sha2-nistp384",
        KeyKind::Ed25519 => "ssh-ed25519",
        KeyKind::Rsa { .. } => {
            // SHA-256 flag wins over SHA-512 (Go order); SHA-512 flag
            // and no-flags both land on rsa-sha2-512 (see above).
            if flags & RSA_SHA2_256 != 0 {
                "rsa-sha2-256"
            } else {
                "rsa-sha2-512"
            }
        }
    }
}

#[derive(Clone, Copy)]
enum RsaHash {
    Sha1,
    Sha256,
    Sha512,
}

impl RsaHash {
    fn digest_info_prefix(self) -> &'static [u8] {
        // DER DigestInfo prefixes (RFC 8017 §9.2 notes).
        match self {
            RsaHash::Sha1 => &[
                0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04,
                0x14,
            ],
            RsaHash::Sha256 => &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x01, 0x05, 0x00, 0x04, 0x20,
            ],
            RsaHash::Sha512 => &[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x03, 0x05, 0x00, 0x04, 0x40,
            ],
        }
    }

    fn hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            RsaHash::Sha1 => Sha1::digest(data).to_vec(),
            RsaHash::Sha256 => Sha256::digest(data).to_vec(),
            RsaHash::Sha512 => Sha512::digest(data).to_vec(),
        }
    }
}

/// EMSA-PKCS1-v1_5-ENCODE (RFC 8017 §9.2).
fn pad_pkcs1v15(hash: RsaHash, digest: &[u8], em_len: usize) -> Result<Vec<u8>, KeysError> {
    let prefix = hash.digest_info_prefix();
    let t_len = prefix.len() + digest.len();
    if em_len < t_len + 11 {
        return Err(KeysError::UnsupportedRsaSize(em_len));
    }
    let mut em = Vec::with_capacity(em_len);
    em.push(0x00);
    em.push(0x01);
    em.resize(em_len - t_len - 1, 0xff);
    em.push(0x00);
    em.extend_from_slice(prefix);
    em.extend_from_slice(digest);
    debug_assert_eq!(em.len(), em_len);
    Ok(em)
}

/// Prepare the exact bytes to hand to the PIV GENERAL AUTHENTICATE command
/// (`piv::sign_data`) for the given key kind and signature algorithm.
pub fn prepare_sign_input(kind: KeyKind, alg: &str, data: &[u8]) -> Result<Vec<u8>, KeysError> {
    match kind {
        KeyKind::EcdsaP256 => Ok(Sha256::digest(data).to_vec()),
        KeyKind::EcdsaP384 => Ok(Sha384::digest(data).to_vec()),
        KeyKind::Ed25519 => {
            if data.len() > MAX_ED25519_SIGN_DATA {
                return Err(KeysError::DataTooLarge);
            }
            Ok(data.to_vec())
        }
        KeyKind::Rsa { modulus_len } => {
            let hash = match alg {
                "ssh-rsa" => RsaHash::Sha1,
                "rsa-sha2-256" => RsaHash::Sha256,
                "rsa-sha2-512" => RsaHash::Sha512,
                _ => {
                    return Err(KeysError::Ssh(format!(
                        "unknown RSA signature algorithm {alg}"
                    )));
                }
            };
            pad_pkcs1v15(hash, &hash.hash(data), modulus_len)
        }
    }
}

/// Parse card ECDSA output into `(r, s)` positive big-endian bytes.
/// Real PIV cards return a DER `SEQUENCE { INTEGER r, INTEGER s }`
/// (piv-go passes it straight through as a Go ECDSA signature; the
/// `yubikey` crate's signer feeds it to `DerSignature::from_bytes`).
/// A fixed-size raw `r‖s` is also accepted (test fakes).
fn ecdsa_components(raw: &[u8], size: usize) -> Result<(&[u8], &[u8]), KeysError> {
    if raw.len() == 2 * size && raw.first() != Some(&0x30) {
        return Ok((&raw[..size], &raw[size..]));
    }
    let (r, s) = parse_two_integer_der(raw).map_err(|_| KeysError::InvalidSignature)?;
    if r.len() > size || s.len() > size {
        return Err(KeysError::InvalidSignature);
    }
    Ok((r, s))
}

/// Convert raw card output into an SSH signature.
pub fn ssh_signature(kind: KeyKind, alg: &str, raw: &[u8]) -> Result<Signature, KeysError> {
    let blob: Vec<u8> = match kind {
        KeyKind::EcdsaP256 | KeyKind::EcdsaP384 => {
            let size = kind.ecdsa_size().expect("ECDSA kind");
            let (r_bytes, s_bytes) = ecdsa_components(raw, size)?;
            let r = Mpint::from_positive_bytes(r_bytes).map_err(|_| KeysError::InvalidSignature)?;
            let s = Mpint::from_positive_bytes(s_bytes).map_err(|_| KeysError::InvalidSignature)?;
            let mut blob = Vec::new();
            r.encode(&mut blob)
                .map_err(|_| KeysError::InvalidSignature)?;
            s.encode(&mut blob)
                .map_err(|_| KeysError::InvalidSignature)?;
            blob
        }
        KeyKind::Ed25519 => {
            if raw.len() != 64 {
                return Err(KeysError::InvalidSignature);
            }
            raw.to_vec()
        }
        KeyKind::Rsa { modulus_len } => {
            if raw.len() != modulus_len {
                return Err(KeysError::InvalidSignature);
            }
            raw.to_vec()
        }
    };
    let algorithm = Algorithm::new(alg).map_err(|e| KeysError::Ssh(e.to_string()))?;
    Signature::new(algorithm, blob).map_err(|e| KeysError::Ssh(e.to_string()))
}

/// Minimal DER parser for a `SEQUENCE` of exactly two `INTEGER`s —
/// the shape of both `RSAPublicKey { modulus, publicExponent }` and
/// an ECDSA signature `{ r, s }`. Returns both integers as positive
/// big-endian byte strings with any leading sign zero stripped.
fn parse_two_integer_der(der: &[u8]) -> Result<(&[u8], &[u8]), KeysError> {
    fn read_len(bytes: &[u8], pos: &mut usize) -> Result<usize, KeysError> {
        let first = *bytes.get(*pos).ok_or_else(|| invalid("truncated length"))?;
        *pos += 1;
        if first < 0x80 {
            return Ok(first as usize);
        }
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || *pos + n > bytes.len() {
            return Err(invalid("bad DER length"));
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | bytes[*pos + i] as usize;
        }
        *pos += n;
        Ok(len)
    }
    fn read_tlv<'a>(bytes: &'a [u8], pos: &mut usize, tag: u8) -> Result<&'a [u8], KeysError> {
        if bytes.get(*pos) != Some(&tag) {
            return Err(invalid("unexpected DER tag"));
        }
        *pos += 1;
        let len = read_len(bytes, pos)?;
        let end = pos
            .checked_add(len)
            .filter(|e| *e <= bytes.len())
            .ok_or_else(|| invalid("DER length out of bounds"))?;
        let value = &bytes[*pos..end];
        *pos = end;
        Ok(value)
    }
    fn invalid(msg: &str) -> KeysError {
        KeysError::InvalidPublicKey(msg.into())
    }

    let mut pos = 0;
    let seq = read_tlv(der, &mut pos, 0x30)?;
    if pos != der.len() {
        return Err(invalid("trailing data after SEQUENCE"));
    }
    let mut spos = 0;
    fn strip_sign_zero(b: &[u8]) -> &[u8] {
        let mut s = b;
        while s.len() > 1 && s[0] == 0 {
            s = &s[1..];
        }
        s
    }
    let modulus = strip_sign_zero(read_tlv(seq, &mut spos, 0x02)?);
    let exponent = strip_sign_zero(read_tlv(seq, &mut spos, 0x02)?);
    if spos != seq.len() || modulus.is_empty() || exponent.is_empty() {
        return Err(invalid("malformed two-INTEGER SEQUENCE"));
    }
    Ok((modulus, exponent))
}

fn parse_rsa_public_key_der(der: &[u8]) -> Result<(&[u8], &[u8]), KeysError> {
    parse_two_integer_der(der)
}
