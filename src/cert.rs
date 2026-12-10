//! Setup certificate construction.
//!
//! The certificate stored in the slot is only a vehicle for the public
//! key (the agent reads the SPKI back out of it), but its shape matches
//! the Go implementation: an ephemeral software P-256 parent signs a
//! certificate for the on-device key. Signing with the device key
//! instead would demand PIN verification plus a touch during setup.

use std::str::FromStr;

use rand_core::TryRng;
use thiserror::Error;
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder, CertificateBuilder};
use x509_cert::der::asn1::OctetString;
use x509_cert::der::oid::AssociatedOid;
use x509_cert::der::{DateTime, Encode};
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::KeyUsage;
use x509_cert::ext::pkix::KeyUsages;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::SubjectPublicKeyInfoOwned;
use x509_cert::time::{Time, Validity};

#[derive(Debug, Error)]
pub enum CertError {
    #[error("failed to generate parent key")]
    ParentKey,
    #[error("certificate error: {0}")]
    Build(String),
}

struct SetupProfile {
    issuer: Name,
    subject: Name,
}

impl BuilderProfile for SetupProfile {
    fn get_issuer(&self, _subject: &Name) -> Name {
        self.issuer.clone()
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        _spk: x509_cert::spki::SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: x509_cert::spki::SubjectPublicKeyInfoRef<'_>,
        _tbs: &x509_cert::TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<x509_cert::ext::Extension>> {
        Ok(vec![])
    }
}

/// Escape a value for use in an RFC 4514 distinguished-name string.
fn escape_dn_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for (i, c) in value.chars().enumerate() {
        let escape = matches!(c, ',' | '=' | '+' | '<' | '>' | '#' | ';' | '\\' | '"')
            || (c == ' ' && i == 0);
        if escape {
            out.push('\\');
        }
        out.push(c);
    }
    if out.ends_with(' ') && !out.ends_with("\\ ") {
        let len = out.len();
        out.insert(len - 1, '\\');
    }
    out
}

/// `now` with the year advanced by 42 (Go `AddDate(42, 0, 0)`),
/// clamping Feb 29 to Feb 28 in non-leap target years.
fn plus_42_years(now: DateTime) -> Result<DateTime, CertError> {
    let day = if now.month() == 2 && now.day() == 29 {
        28
    } else {
        now.day()
    };
    DateTime::new(
        now.year() + 42,
        now.month(),
        day,
        now.hour(),
        now.minutes(),
        now.seconds(),
    )
    .map_err(|e| CertError::Build(e.to_string()))
}

fn ephemeral_parent_key() -> Result<p256::ecdsa::SigningKey, CertError> {
    let mut rng = rand::rngs::SysRng;
    // Rejection-sample a valid P-256 scalar (all-zero / >= order are
    // rejected by `from_slice`; both are cryptographically negligible,
    // but loop anyway rather than fail).
    for _ in 0..16 {
        let mut bytes = [0u8; 32];
        rng.try_fill_bytes(&mut bytes)
            .map_err(|_| CertError::ParentKey)?;
        if let Ok(key) = p256::ecdsa::SigningKey::from_slice(&bytes) {
            return Ok(key);
        }
    }
    Err(CertError::ParentKey)
}

fn random_serial() -> Result<SerialNumber, CertError> {
    let mut rng = rand::rngs::SysRng;
    loop {
        let mut bytes = [0u8; 16];
        rng.try_fill_bytes(&mut bytes)
            .map_err(|_| CertError::ParentKey)?;
        if bytes.iter().all(|b| *b == 0) {
            continue;
        }
        return SerialNumber::new(&bytes).map_err(|e| CertError::Build(e.to_string()));
    }
}

/// Build the DER setup certificate for the device public key in `spki`.
/// Issuer: `O=yubikey-agent, OU=<version>`; subject: `CN=SSH key`;
/// validity now → +42 years; random 128-bit serial; a single KeyUsage
/// extension (digitalSignature | keyAgreement).
pub fn build_setup_certificate(
    spki: &SubjectPublicKeyInfoOwned,
    version: &str,
) -> Result<Vec<u8>, CertError> {
    let signer = ephemeral_parent_key()?;

    let issuer = Name::from_str(&format!("OU={},O=yubikey-agent", escape_dn_value(version)))
        .map_err(|e| CertError::Build(e.to_string()))?;
    let subject = Name::from_str("CN=SSH key").map_err(|e| CertError::Build(e.to_string()))?;

    let now = Time::now().map_err(|e| CertError::Build(e.to_string()))?;
    let not_after: Time = plus_42_years(now.to_date_time())?.into();
    let validity = Validity::new(now, not_after);

    let profile = SetupProfile { issuer, subject };
    let mut builder = CertificateBuilder::new(profile, random_serial()?, validity, spki.clone())
        .map_err(|e| CertError::Build(e.to_string()))?;
    let key_usage = KeyUsage(KeyUsages::DigitalSignature | KeyUsages::KeyAgreement);
    builder
        .add_extension(Extension {
            extn_id: KeyUsage::OID,
            critical: true,
            extn_value: OctetString::new(
                key_usage
                    .to_der()
                    .map_err(|e| CertError::Build(e.to_string()))?,
            )
            .map_err(|e| CertError::Build(e.to_string()))?,
        })
        .map_err(|e| CertError::Build(e.to_string()))?;

    let cert = builder
        .build::<_, ecdsa::der::Signature<_>>(&signer)
        .map_err(|e| CertError::Build(e.to_string()))?;
    cert.to_der().map_err(|e| CertError::Build(e.to_string()))
}
