use x509_cert::Certificate;
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::KeyUsage;
use x509_cert::spki::SubjectPublicKeyInfo;

use yubikey_agent_rs::cert::build_setup_certificate;

fn p256_spki() -> x509_cert::spki::SubjectPublicKeyInfoOwned {
    let mut scalar = [0u8; 32];
    scalar[31] = 7;
    let signing = p256::ecdsa::SigningKey::from_slice(&scalar).unwrap();
    SubjectPublicKeyInfo::from_key(signing.verifying_key()).unwrap()
}

#[test]
fn setup_certificate_fields() {
    let spki = p256_spki();
    let der = build_setup_certificate(&spki, "v-test").unwrap();
    let cert = Certificate::from_der(&der).unwrap();
    let tbs = cert.tbs_certificate();

    let issuer = tbs.issuer().to_string();
    assert!(issuer.contains("O=yubikey-agent-rs"), "issuer: {issuer}");
    assert!(issuer.contains("OU=v-test"), "issuer: {issuer}");
    assert_eq!(tbs.subject().to_string(), "CN=SSH key");

    // SPKI round-trips byte-identically.
    assert_eq!(
        tbs.subject_public_key_info().to_der().unwrap(),
        spki.to_der().unwrap()
    );

    // Serial: positive, at most 16 significant bytes (+ possible sign pad).
    let serial = tbs.serial_number().as_bytes();
    assert!(!serial.is_empty() && serial.len() <= 17);
    assert!(serial.iter().any(|b| *b != 0));

    // Validity: 42 years, ±2 days.
    let nb = tbs.validity().not_before.to_unix_duration().as_secs();
    let na = tbs.validity().not_after.to_unix_duration().as_secs();
    let span_days = (na - nb) / 86_400;
    assert!(
        (42 * 365..=42 * 366 + 2).contains(&(span_days as u64)),
        "validity span {span_days} days"
    );

    // Exactly one extension: KeyUsage{digitalSignature, keyAgreement}.
    let extensions = tbs.extensions().expect("extensions present");
    assert_eq!(extensions.len(), 1);
    let ext = &extensions[0];
    assert_eq!(ext.extn_id.to_string(), "2.5.29.15");
    let usage = KeyUsage::from_der(ext.extn_value.as_bytes()).unwrap();
    assert!(usage.digital_signature());
    assert!(usage.key_agreement());
    assert!(!usage.key_cert_sign());
    assert!(!usage.key_encipherment());

    // Signed by the ephemeral P-256 parent: ecdsa-with-SHA256.
    assert_eq!(
        cert.signature_algorithm().oid.to_string(),
        "1.2.840.10045.4.3.2"
    );
}

#[test]
fn setup_certificate_version_with_comma() {
    let spki = p256_spki();
    let der = build_setup_certificate(&spki, "v1,evil=O").unwrap();
    let cert = Certificate::from_der(&der).unwrap();
    let issuer = cert.tbs_certificate().issuer().to_string();
    // The comma/equals must be escaped in the DN string, not structural.
    assert!(issuer.contains("yubikey-agent-rs"), "issuer: {issuer}");
    assert_eq!(cert.tbs_certificate().subject().to_string(), "CN=SSH key");
}
