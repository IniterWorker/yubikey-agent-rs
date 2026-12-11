use num_bigint::BigUint;
use rsa::pkcs1::EncodeRsaPublicKey;
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::signature::{SignatureEncoding, Signer};
use rsa::traits::PublicKeyParts;
use ssh_agent_lib::ssh_encoding::Decode;
use ssh_agent_lib::ssh_key::Mpint;
use x509_cert::der::Decode as DerDecode;
use x509_cert::der::asn1::{Any, BitString};
use x509_cert::der::referenced::OwnedToRef;
use x509_cert::spki::{AlgorithmIdentifier, ObjectIdentifier, SubjectPublicKeyInfo};

use yubikey_agent_rs::keys::{
    KeyKind, MAX_ED25519_SIGN_DATA, prepare_sign_input, pubkey_from_spki, signature_algorithm,
    ssh_public_key, ssh_signature,
};

fn len_prefixed(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        out.extend_from_slice(&(part.len() as u32).to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

fn p256_spki() -> x509_cert::spki::SubjectPublicKeyInfoOwned {
    let mut scalar = [0u8; 32];
    scalar[31] = 1;
    let signing = p256::ecdsa::SigningKey::from_slice(&scalar).unwrap();
    SubjectPublicKeyInfo::from_key(signing.verifying_key()).unwrap()
}

#[test]
fn p256_spki_to_ssh_blob() {
    let spki = p256_spki();
    let (key_data, kind) = pubkey_from_spki(&spki.owned_to_ref()).unwrap();
    assert_eq!(kind, KeyKind::EcdsaP256);

    let pk = ssh_public_key(&key_data);
    let sec1 = match &key_data {
        ssh_agent_lib::ssh_key::public::KeyData::Ecdsa(ec) => ec.as_sec1_bytes().to_vec(),
        other => panic!("unexpected key data: {other:?}"),
    };
    assert_eq!(sec1.len(), 65);
    let expected = len_prefixed(&[b"ecdsa-sha2-nistp256", b"nistp256", &sec1]);
    assert_eq!(pk.to_bytes().unwrap(), expected);
    assert!(
        pk.to_openssh()
            .unwrap()
            .starts_with("ecdsa-sha2-nistp256 AAAA")
    );
}

#[test]
fn signature_algorithm_selection() {
    use ssh_agent_lib::proto::signature::{RSA_SHA2_256, RSA_SHA2_512};
    assert_eq!(
        signature_algorithm(KeyKind::EcdsaP256, 0),
        "ecdsa-sha2-nistp256"
    );
    assert_eq!(
        signature_algorithm(KeyKind::EcdsaP384, 0),
        "ecdsa-sha2-nistp384"
    );
    assert_eq!(signature_algorithm(KeyKind::Ed25519, 0), "ssh-ed25519");
    let rsa = KeyKind::Rsa { modulus_len: 256 };
    assert_eq!(signature_algorithm(rsa, RSA_SHA2_256), "rsa-sha2-256");
    // The SHA-256 flag is checked before SHA-512; keep that order.
    assert_eq!(
        signature_algorithm(rsa, RSA_SHA2_256 | RSA_SHA2_512),
        "rsa-sha2-256"
    );
    assert_eq!(signature_algorithm(rsa, RSA_SHA2_512), "rsa-sha2-512");
    // Documented deviation: ssh-key 0.6 cannot encode ssh-rsa signatures.
    assert_eq!(signature_algorithm(rsa, 0), "rsa-sha2-512");
}

#[test]
fn ecdsa_signature_mpint_encoding() {
    // r with the top bit set must encode with a leading 0x00.
    let mut raw = vec![0xffu8; 32];
    raw.extend_from_slice(&[0x01u8; 32]);
    let sig = ssh_signature(KeyKind::EcdsaP256, "ecdsa-sha2-nistp256", &raw).unwrap();
    let blob = sig.as_bytes();
    // First mpint: length 33 (0x00 + 32 bytes).
    assert_eq!(&blob[..4], &33u32.to_be_bytes());
    assert_eq!(blob[4], 0x00);
    let mut reader: &[u8] = blob;
    let r = Mpint::decode(&mut reader).unwrap();
    let s = Mpint::decode(&mut reader).unwrap();
    assert_eq!(r.as_positive_bytes().unwrap(), &[0xffu8; 32]);
    assert_eq!(s.as_positive_bytes().unwrap(), &[0x01u8; 32]);
    assert!(reader.is_empty());

    // Wrong raw length is rejected.
    assert!(ssh_signature(KeyKind::EcdsaP256, "ecdsa-sha2-nistp256", &[0u8; 63]).is_err());
    assert!(ssh_signature(KeyKind::EcdsaP384, "ecdsa-sha2-nistp384", &[0u8; 64]).is_err());
}

#[test]
fn ecdsa_signature_der_from_card() {
    // Real PIV cards return DER SEQUENCE { INTEGER r, INTEGER s } with
    // sign-padding zeros and short components (no fixed width).
    // r = 0xff01 (DER: 00 ff 01), s = 0x2a.
    let der = [
        0x30, 0x08, // SEQUENCE, len 8
        0x02, 0x03, 0x00, 0xff, 0x01, // INTEGER r
        0x02, 0x01, 0x2a, // INTEGER s
    ];
    let sig = ssh_signature(KeyKind::EcdsaP384, "ecdsa-sha2-nistp384", &der).unwrap();
    let mut reader: &[u8] = sig.as_bytes();
    let r = Mpint::decode(&mut reader).unwrap();
    let s = Mpint::decode(&mut reader).unwrap();
    assert_eq!(r.as_positive_bytes().unwrap(), &[0xff, 0x01]);
    assert_eq!(s.as_positive_bytes().unwrap(), &[0x2a]);
    // Non-DER garbage is rejected.
    assert!(
        ssh_signature(
            KeyKind::EcdsaP384,
            "ecdsa-sha2-nistp384",
            &[0x30, 0x03, 0x02, 0x01, 0x2a]
        )
        .is_err()
    );
}

#[test]
fn ed25519_guards() {
    let ok = prepare_sign_input(
        KeyKind::Ed25519,
        "ssh-ed25519",
        &[7u8; MAX_ED25519_SIGN_DATA],
    )
    .unwrap();
    assert_eq!(ok.len(), MAX_ED25519_SIGN_DATA);
    assert!(
        prepare_sign_input(
            KeyKind::Ed25519,
            "ssh-ed25519",
            &[7u8; MAX_ED25519_SIGN_DATA + 1]
        )
        .is_err()
    );
    assert!(ssh_signature(KeyKind::Ed25519, "ssh-ed25519", &[0u8; 63]).is_err());
    assert!(ssh_signature(KeyKind::Ed25519, "ssh-ed25519", &[0u8; 64]).is_ok());
}

fn rsa_private_key() -> rsa::RsaPrivateKey {
    rsa::RsaPrivateKey::from_pkcs8_der(include_bytes!("fixtures/rsa2048-priv.der")).unwrap()
}

fn recover_em(sig: &[u8], pubkey: &rsa::RsaPublicKey) -> Vec<u8> {
    let s = BigUint::from_bytes_be(sig);
    let e = BigUint::from_bytes_be(&pubkey.e().to_be_bytes());
    let n = BigUint::from_bytes_be(&pubkey.n().to_be_bytes());
    let m = s.modpow(&e, &n).to_bytes_be();
    let mut out = vec![0u8; 256 - m.len()];
    out.extend_from_slice(&m);
    out
}

#[test]
fn rsa_padding_matches_rsa_crate() {
    let priv_key = rsa_private_key();
    let pub_key = priv_key.to_public_key();
    let msg = b"hello yubikey-agent-rs";
    let kind = KeyKind::Rsa { modulus_len: 256 };

    macro_rules! check {
        ($hash:ty, $alg:expr) => {{
            let signing = SigningKey::<$hash>::new(priv_key.clone());
            let sig = signing.sign(msg);
            let em_theirs = recover_em(&sig.to_bytes(), &pub_key);
            let em_ours = prepare_sign_input(kind, $alg, msg).unwrap();
            assert_eq!(
                em_ours, em_theirs,
                "DigestInfo/padding mismatch for {}",
                $alg
            );
        }};
    }
    check!(sha1::Sha1, "ssh-rsa");
    check!(sha2::Sha256, "rsa-sha2-256");
    check!(sha2::Sha512, "rsa-sha2-512");
    // Modulus too small for SHA-512 DigestInfo + hash + 11.
    assert!(prepare_sign_input(KeyKind::Rsa { modulus_len: 90 }, "rsa-sha2-512", msg).is_err());
    // Raw signature length validation.
    assert!(ssh_signature(kind, "rsa-sha2-256", &[0u8; 255]).is_err());
}

#[test]
fn rsa_spki_to_ssh_blob() {
    let priv_key = rsa_private_key();
    let pub_key = priv_key.to_public_key();
    let pkcs1_der = pub_key.to_pkcs1_der().unwrap();
    let spki = SubjectPublicKeyInfo {
        algorithm: AlgorithmIdentifier {
            oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1"),
            parameters: Some(Any::from_der(&[0x05, 0x00]).unwrap()),
        },
        subject_public_key: BitString::from_bytes(pkcs1_der.as_bytes()).unwrap(),
    };
    let (key_data, kind) = pubkey_from_spki(&spki.owned_to_ref()).unwrap();
    assert_eq!(kind, KeyKind::Rsa { modulus_len: 256 });

    // Wire blob: string "ssh-rsa", mpint e, mpint n.
    let e_bytes = pub_key.e().to_be_bytes();
    let n_bytes = pub_key.n().to_be_bytes();
    let mpint = |input: &[u8]| -> Vec<u8> {
        let mut b = input;
        while b.len() > 1 && b[0] == 0 {
            b = &b[1..];
        }
        let mut v = Vec::new();
        let body: Vec<u8> = if b[0] & 0x80 != 0 {
            let mut t = vec![0u8];
            t.extend_from_slice(b);
            t
        } else {
            b.to_vec()
        };
        v.extend_from_slice(&(body.len() as u32).to_be_bytes());
        v.extend_from_slice(&body);
        v
    };
    let mut expected = len_prefixed(&[b"ssh-rsa"]);
    expected.extend_from_slice(&mpint(&e_bytes));
    expected.extend_from_slice(&mpint(&n_bytes));
    let pk = ssh_public_key(&key_data);
    assert_eq!(pk.to_bytes().unwrap(), expected);
}

#[test]
fn unknown_spki_oid_rejected() {
    let spki = SubjectPublicKeyInfo {
        algorithm: AlgorithmIdentifier {
            oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10"), // RSASSA-PSS
            parameters: None,
        },
        subject_public_key: BitString::from_bytes(&[1, 2, 3]).unwrap(),
    };
    let err = pubkey_from_spki(&spki.owned_to_ref()).unwrap_err();
    assert_eq!(err.to_string(), "unexpected public key type");
}
