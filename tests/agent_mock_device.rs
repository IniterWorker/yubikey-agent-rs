//! Agent protocol test over a real Unix socket against a software
//! fake PIV device holding a genuine P-256 key.
#![cfg(unix)]

use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use sha2::{Digest, Sha256};
use ssh_agent_lib::agent::Session;
use ssh_agent_lib::client::Client;
use ssh_agent_lib::proto::{PublicCredential, SignRequest};
use ssh_agent_lib::ssh_encoding::Decode;
use ssh_agent_lib::ssh_key::Mpint;
use x509_cert::spki::{SubjectPublicKeyInfo, SubjectPublicKeyInfoOwned};
use yubikey::piv::{AlgorithmId, SlotId};
use zeroize::Zeroizing;

use yubikey_agent_rs::actor::ActorHandle;
use yubikey_agent_rs::agent::{AgentSession, serve};
use yubikey_agent_rs::device::{DeviceError, DeviceFactory, DeviceSet, PinPrompt, Piv};
use yubikey_agent_rs::notify::TouchNotifier;

struct FakePiv {
    signing: p256::ecdsa::SigningKey,
}

impl Piv for FakePiv {
    fn serial(&self) -> u32 {
        4242
    }
    fn version_major(&self) -> u8 {
        5
    }
    fn read_cert_spki(
        &mut self,
        slot: SlotId,
    ) -> Result<Option<SubjectPublicKeyInfoOwned>, DeviceError> {
        if slot == SlotId::Authentication {
            Ok(Some(
                SubjectPublicKeyInfo::from_key(self.signing.verifying_key()).unwrap(),
            ))
        } else {
            Ok(None)
        }
    }
    fn attestation_ok(&mut self) -> bool {
        true
    }
    fn sign_data(
        &mut self,
        prepared: &[u8],
        _alg: AlgorithmId,
        _slot: SlotId,
    ) -> Result<Vec<u8>, DeviceError> {
        // Card semantics: input is the digest, output raw r||s.
        let sig: p256::ecdsa::Signature = self
            .signing
            .sign_prehash(prepared)
            .map_err(|e| DeviceError::message(e.to_string()))?;
        // Real cards return DER; mirror that here.
        Ok(sig.to_der().as_bytes().to_vec())
    }
    fn verify_pin(&mut self, _pin: &[u8]) -> Result<(), DeviceError> {
        Ok(())
    }
    fn pin_retries(&mut self) -> u8 {
        3
    }
    fn close_leave_card(self: Box<Self>) {}
}

struct FakeFactory {
    opens: Arc<AtomicUsize>,
}

impl DeviceFactory for FakeFactory {
    fn open_all(&mut self) -> Vec<Box<dyn Piv>> {
        self.opens.fetch_add(1, Ordering::SeqCst);
        let mut scalar = [0u8; 32];
        scalar[31] = 11;
        vec![Box::new(FakePiv {
            signing: p256::ecdsa::SigningKey::from_slice(&scalar).unwrap(),
        })]
    }
}

struct NoPrompt;
impl PinPrompt for NoPrompt {
    fn prompt(&mut self, _serial: u32, _retries: u8) -> Result<Zeroizing<Vec<u8>>, DeviceError> {
        Err(DeviceError::message("mock device needs no PIN"))
    }
}

fn verifying_key() -> p256::ecdsa::VerifyingKey {
    let mut scalar = [0u8; 32];
    scalar[31] = 11;
    *p256::ecdsa::SigningKey::from_slice(&scalar)
        .unwrap()
        .verifying_key()
}

async fn start_agent() -> (tempfile::TempDir, std::path::PathBuf, Arc<AtomicUsize>) {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("agent.sock");
    let opens = Arc::new(AtomicUsize::new(0));
    let set = DeviceSet::new(
        Box::new(FakeFactory {
            opens: Arc::clone(&opens),
        }),
        None,
        vec![SlotId::Authentication],
        Box::new(NoPrompt),
        Box::new(TouchNotifier::new()),
    );
    let actor = ActorHandle::spawn(set);
    let session = AgentSession::new(actor);
    let serve_sock = sock.clone();
    tokio::spawn(async move {
        let _ = serve(&serve_sock, session).await;
    });
    // Wait for the listener.
    for _ in 0..100 {
        if tokio::net::UnixStream::connect(&sock).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    (dir, sock, opens)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mock_device_agent_protocol() {
    let (_dir, sock, opens) = start_agent().await;
    let stream = tokio::net::UnixStream::connect(&sock).await.unwrap();
    let mut client = Client::new(stream);

    let ids = client.request_identities().await.unwrap();
    assert_eq!(ids.len(), 1);
    assert_eq!(ids[0].comment, "YubiKey #4242 PIV Slot 9a");

    // Sign and verify against the software key.
    let data = b"agent protocol test data".to_vec();
    let sig = client
        .sign(SignRequest {
            credential: ids[0].credential.clone(),
            data: data.clone(),
            flags: 0,
        })
        .await
        .unwrap();
    assert_eq!(sig.algorithm().as_str(), "ecdsa-sha2-nistp256");
    let mut reader: &[u8] = sig.as_bytes();
    let r = Mpint::decode(&mut reader).unwrap();
    let s = Mpint::decode(&mut reader).unwrap();
    let mut fixed = [0u8; 64];
    let rb = r.as_positive_bytes().unwrap();
    let sb = s.as_positive_bytes().unwrap();
    fixed[32 - rb.len()..32].copy_from_slice(rb);
    fixed[64 - sb.len()..].copy_from_slice(sb);
    let ecdsa_sig = p256::ecdsa::Signature::from_slice(&fixed).unwrap();
    verifying_key()
        .verify_prehash(&Sha256::digest(&data), &ecdsa_sig)
        .expect("signature must verify over the original data");

    // Unknown key → agent failure.
    let mut other_scalar = [0u8; 32];
    other_scalar[31] = 99;
    let other = p256::ecdsa::SigningKey::from_slice(&other_scalar).unwrap();
    let other_spki = SubjectPublicKeyInfo::from_key(other.verifying_key()).unwrap();
    use x509_cert::der::referenced::OwnedToRef;
    let (other_kd, _) =
        yubikey_agent_rs::keys::pubkey_from_spki(&other_spki.owned_to_ref()).unwrap();
    let result = client
        .sign(SignRequest {
            credential: PublicCredential::Key(other_kd),
            data: data.clone(),
            flags: 0,
        })
        .await;
    // The ssh-agent-lib client maps a generic Failure response to
    // ProtoError::UnexpectedResponse; wire-level failure is what matters.
    assert!(result.is_err(), "unknown key must fail");

    // remove_all (ssh-add -D) drops the session; next list re-opens.
    let opens_before = opens.load(Ordering::SeqCst);
    client.remove_all_identities().await.unwrap();
    let ids2 = client.request_identities().await.unwrap();
    assert_eq!(ids2.len(), 1);
    assert!(
        opens.load(Ordering::SeqCst) > opens_before,
        "device must be re-opened after remove_all"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn extension_returns_extension_failure() {
    use std::io::{Read, Write};
    let (_dir, sock, _opens) = start_agent().await;
    // Raw wire check: SSH_AGENT_FAILURE=5 vs SSH_AGENT_EXTENSION_FAILURE=28.
    // (The ssh-agent-lib client collapses both into an error.)
    let mut stream = std::os::unix::net::UnixStream::connect(&sock).unwrap();
    let mut payload = vec![27u8]; // SSH_AGENTC_EXTENSION
    for part in [&b"test@example.com"[..], &[1u8, 2, 3][..]] {
        payload.extend_from_slice(&(part.len() as u32).to_be_bytes());
        payload.extend_from_slice(part);
    }
    let mut frame = (payload.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(&payload);
    stream.write_all(&frame).unwrap();
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).unwrap();
    let len = u32::from_be_bytes(header) as usize;
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).unwrap();
    assert_eq!(body, vec![28], "expected SSH_AGENT_EXTENSION_FAILURE");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_ssh_add_against_mock_socket() {
    if Command::new("ssh-add").arg("-V").output().is_err() {
        eprintln!("ssh-add not on PATH; skipping");
        return;
    }
    let (_dir, sock, _opens) = start_agent().await;

    let out = Command::new("ssh-add")
        .arg("-L")
        .env("SSH_AUTH_SOCK", &sock)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "ssh-add -L: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.starts_with("ecdsa-sha2-nistp256 AAAA"), "{stdout}");

    let out = Command::new("ssh-add")
        .arg("-l")
        .env("SSH_AUTH_SOCK", &sock)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("YubiKey #4242 PIV Slot 9a"), "{stdout}");

    let out = Command::new("ssh-add")
        .arg("-D")
        .env("SSH_AUTH_SOCK", &sock)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "ssh-add -D: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}
