//! Device layer over the `yubikey` crate: PC/SC device set
//! reconciliation, health checks, identity listing, and the sign flow
//! with PIN-prompt-on-demand.
//!
//! Spike findings (Step 0, 2026-12-10; read-only parts verified against
//! a YubiKey 5C NFC fw 5.4.3, destructive parts from crate source — no
//! spare resettable key was available):
//!
//! (a) Empty slot: `Certificate::read` returns `Error::InvalidObject`
//!     (hardware-verified on empty slot 9d). That is the "no cert"
//!     sentinel; note the crate also maps fetch/parse failures to it.
//! (b) PIN required: `piv::sign_data` returns
//!     `Error::AuthenticationError` (source: `authenticated_command`
//!     maps `SecurityStatusError`). Wrong PIN: `Error::WrongPin{tries}`.
//! (c) PIN-cache persistence: the crate's PC/SC transactions end with
//!     leave-card disposition, so verification survives across crate
//!     calls while the `YubiKey` handle lives; but `pcsc::Card`'s Drop
//!     disconnects with **ResetCard**, so every handle we retire must pass
//!     through `disconnect(Disposition::LeaveCard)` explicitly or the
//!     PIN cache is lost. `get_pin_retries()` re-selects the PIV applet
//!     (drops verification) — only call it *before* `verify_pin`.
//! (d) Management-key setup sequence and (e) reset scripting: not
//!     hardware-verified (no spare); setup.rs follows the crate order
//!     `authenticate(default)` → `verify_pin(default)` →
//!     `new.set_protected()` → `authenticate(new)` → change PIN/PUK →
//!     generate → cert write.
//! (f) Version unification: `yubikey 0.9.0-rc.0` uses x509-cert 0.3 /
//!     spki 0.8 / der 0.8 — our direct pins match. `ssh-agent-lib 0.6`
//!     re-exports ssh-key **0.6.7** (not 0.7); all SSH types come from
//!     that re-export. Windows `NamedPipeListener` exists in 0.6.0.
//!     `rsa` must be pinned `=0.10.0-rc.19` (last with the `sha2`
//!     feature the `yubikey` crate requires).
//! (g) Ed25519: spike key fw 5.4.3 predates Ed25519 support; shipped
//!     unit-verified only (see final report).
//! (h) HW sign-off 2026-12-11: ECDSA card output is **DER**
//!     (`SEQUENCE { INTEGER r, INTEGER s }`), not raw `r‖s` — see
//!     `keys::ecdsa_components`. PIN verification persists across
//!     crate calls on one held handle, and drops on
//!     `close_all`/SIGHUP (Linux, fw 5.4.3), matching expected semantics.

use log::{debug, info, warn};
use ssh_agent_lib::proto::{Identity, PublicCredential};
use ssh_agent_lib::ssh_key::Signature;
use ssh_agent_lib::ssh_key::public::KeyData;
use thiserror::Error;
use x509_cert::spki::SubjectPublicKeyInfoOwned;
use yubikey::piv::{AlgorithmId, SlotId};
use zeroize::Zeroizing;

use crate::keys::{self, KeyKind, KeysError};
use crate::notify::TouchNotify;

#[derive(Debug, Error)]
pub enum DeviceError {
    #[error("{0}")]
    Message(String),
    /// The card demands PIN authentication before signing.
    #[error("authentication error")]
    Authentication,
    #[error("wrong PIN ({0} tries remaining)")]
    WrongPin(u8),
    #[error(transparent)]
    Keys(#[from] KeysError),
}

impl DeviceError {
    pub fn message(s: impl Into<String>) -> Self {
        DeviceError::Message(s.into())
    }
}

fn map_yk_error(e: yubikey::Error) -> DeviceError {
    match e {
        yubikey::Error::AuthenticationError => DeviceError::Authentication,
        yubikey::Error::WrongPin { tries } => DeviceError::WrongPin(tries),
        other => DeviceError::Message(other.to_string()),
    }
}

/// Source of PINs, injected for testability. Implementations block
/// (graphical prompt) and return the PIN bytes.
pub trait PinPrompt: Send {
    fn prompt(&mut self, serial: u32, retries: u8) -> Result<Zeroizing<Vec<u8>>, DeviceError>;
}

/// Narrow hardware seam over a single opened YubiKey. Public only so
/// integration tests can substitute a software fake; production code
/// uses the `yubikey`-crate-backed implementation in this module.
pub trait Piv: Send {
    fn serial(&self) -> u32;
    fn version_major(&self) -> u8;
    /// SPKI of the certificate in `slot`, or `None` if the slot holds
    /// no certificate.
    fn read_cert_spki(
        &mut self,
        slot: SlotId,
    ) -> Result<Option<SubjectPublicKeyInfoOwned>, DeviceError>;
    /// Health check: the factory attestation certificate is readable.
    fn attestation_ok(&mut self) -> bool;
    fn sign_data(
        &mut self,
        prepared: &[u8],
        alg: AlgorithmId,
        slot: SlotId,
    ) -> Result<Vec<u8>, DeviceError>;
    fn verify_pin(&mut self, pin: &[u8]) -> Result<(), DeviceError>;
    /// Remaining PIN retries; 0 if the query fails (the error is ignored; this only feeds the prompt text).
    fn pin_retries(&mut self) -> u8;
    /// Disconnect with leave-card disposition so the card's PIN cache
    /// survives (plain drop would reset the card).
    fn close_leave_card(self: Box<Self>);
}

/// Opens every currently attached device. Production: PC/SC reader
/// enumeration; readers that fail to open are skipped (internal unused readers).
pub trait DeviceFactory: Send {
    fn open_all(&mut self) -> Vec<Box<dyn Piv>>;
}

// ---------------- production Piv over the yubikey crate ----------------

struct YkPiv {
    yk: yubikey::YubiKey,
}

impl Piv for YkPiv {
    fn serial(&self) -> u32 {
        self.yk.serial().0
    }

    fn version_major(&self) -> u8 {
        self.yk.version().major
    }

    fn read_cert_spki(
        &mut self,
        slot: SlotId,
    ) -> Result<Option<SubjectPublicKeyInfoOwned>, DeviceError> {
        use x509_cert::der::referenced::RefToOwned;
        match yubikey::Certificate::read(&mut self.yk, slot) {
            Ok(cert) => Ok(Some(cert.subject_pki().ref_to_owned())),
            Err(yubikey::Error::InvalidObject) => Ok(None),
            Err(e) => Err(map_yk_error(e)),
        }
    }

    fn attestation_ok(&mut self) -> bool {
        yubikey::Certificate::read(&mut self.yk, SlotId::Attestation).is_ok()
    }

    fn sign_data(
        &mut self,
        prepared: &[u8],
        alg: AlgorithmId,
        slot: SlotId,
    ) -> Result<Vec<u8>, DeviceError> {
        yubikey::piv::sign_data(&mut self.yk, prepared, alg, slot)
            .map(|buf| buf.to_vec())
            .map_err(map_yk_error)
    }

    fn verify_pin(&mut self, pin: &[u8]) -> Result<(), DeviceError> {
        self.yk.verify_pin(pin).map_err(map_yk_error)
    }

    fn pin_retries(&mut self) -> u8 {
        self.yk.get_pin_retries().unwrap_or(0)
    }

    fn close_leave_card(self: Box<Self>) {
        if let Err((_, e)) = self.yk.disconnect(pcsc::Disposition::LeaveCard) {
            warn!("Failed to disconnect YubiKey with leave-card disposition: {e}");
        }
    }
}

/// Production factory: enumerate PC/SC readers via the `yubikey` crate.
pub struct PcscFactory;

impl DeviceFactory for PcscFactory {
    fn open_all(&mut self) -> Vec<Box<dyn Piv>> {
        let mut out: Vec<Box<dyn Piv>> = Vec::new();
        let mut ctx = match yubikey::reader::Context::open() {
            Ok(ctx) => ctx,
            Err(e) => {
                debug!("PC/SC context open failed: {e}");
                return out;
            }
        };
        let readers = match ctx.iter() {
            Ok(readers) => readers,
            Err(e) => {
                debug!("PC/SC reader enumeration failed: {e}");
                return out;
            }
        };
        for reader in readers {
            match reader.open() {
                Ok(yk) => out.push(Box::new(YkPiv { yk })),
                Err(e) => debug!("skipping reader {}: {e}", reader.name()),
            }
        }
        out
    }
}

// ---------------- device set ----------------

struct FoundKey {
    device_index: usize,
    serial: u32,
    slot: SlotId,
    kind: KeyKind,
    key_data: KeyData,
    blob: Vec<u8>,
}

pub struct DeviceSet {
    devices: Vec<Box<dyn Piv>>,
    factory: Box<dyn DeviceFactory>,
    serial_filter: Option<u32>,
    slots: Vec<SlotId>,
    slot_labels: Vec<(SlotId, String)>,
    prompt: Box<dyn PinPrompt>,
    notifier: Box<dyn TouchNotify>,
    ever_connected: bool,
}

impl DeviceSet {
    pub fn new(
        factory: Box<dyn DeviceFactory>,
        serial_filter: Option<u32>,
        slots: Vec<SlotId>,
        prompt: Box<dyn PinPrompt>,
        notifier: Box<dyn TouchNotify>,
    ) -> Self {
        Self {
            devices: Vec::new(),
            factory,
            serial_filter,
            slots,
            slot_labels: Vec::new(),
            prompt,
            notifier,
            ever_connected: false,
        }
    }

    /// Attach human-readable labels to slots; they appear in identity
    /// comments (e.g. `PIV Slot 9c (work)`), regardless of which physical
    /// (primary or backup) YubiKey currently provides that slot.
    pub fn with_slot_labels(mut self, slot_labels: Vec<(SlotId, String)>) -> Self {
        self.slot_labels = slot_labels;
        self
    }

    fn identity_comment(&self, serial: u32, slot: SlotId) -> String {
        let mut comment = format!("YubiKey #{serial} PIV Slot {:02x}", u8::from(slot));
        if let Some((_, label)) = self.slot_labels.iter().find(|(s, _)| *s == slot) {
            comment.push_str(&format!(" ({label})"));
        }
        comment
    }

    /// Reconcile the cached device set with what is currently attached:
    /// drop dead devices, open newly attached ones (serial filter
    /// applied). Ordering afterwards: serial ascending.
    fn ensure_devices(&mut self) -> Result<(), DeviceError> {
        // Health-check cached devices; drop dead ones.
        let mut dropped = false;
        let mut kept: Vec<Box<dyn Piv>> = Vec::new();
        for mut dev in std::mem::take(&mut self.devices) {
            if dev.attestation_ok() {
                kept.push(dev);
            } else {
                dropped = true;
                dev.close_leave_card();
            }
        }
        self.devices = kept;
        if dropped {
            info!("Reconnecting to the YubiKey...");
        }

        for candidate in self.factory.open_all() {
            let serial = candidate.serial();
            if self.serial_filter.is_some_and(|f| f != serial) {
                candidate.close_leave_card();
                continue;
            }
            if self.devices.iter().any(|d| d.serial() == serial) {
                candidate.close_leave_card();
                continue;
            }
            if !self.ever_connected {
                info!("Connecting to the YubiKey...");
                self.ever_connected = true;
            } else {
                info!("Connecting to YubiKey #{serial}...");
            }
            self.devices.push(candidate);
        }
        self.devices.sort_by_key(|d| d.serial());

        if self.devices.is_empty() {
            return Err(DeviceError::message("no YubiKey detected"));
        }
        Ok(())
    }

    fn collect_keys(&mut self) -> Result<Vec<FoundKey>, DeviceError> {
        self.ensure_devices()
            .map_err(|e| DeviceError::message(format!("could not reach YubiKey: {e}")))?;
        let strict_single = self.devices.len() == 1 && self.slots.len() == 1;
        let mut found = Vec::new();
        let mut hard_error: Option<DeviceError> = None;

        for (index, dev) in self.devices.iter_mut().enumerate() {
            let serial = dev.serial();
            for slot in self.slots.clone() {
                match dev.read_cert_spki(slot) {
                    Ok(None) => {
                        if strict_single {
                            return Err(DeviceError::message(
                                "could not get public key: certificate not found",
                            ));
                        }
                    }
                    Ok(Some(spki)) => {
                        use x509_cert::der::referenced::OwnedToRef;
                        match keys::pubkey_from_spki(&spki.owned_to_ref()) {
                            Ok((key_data, kind)) => {
                                let blob = keys::ssh_public_key(&key_data)
                                    .to_bytes()
                                    .map_err(|e| DeviceError::message(e.to_string()))?;
                                found.push(FoundKey {
                                    device_index: index,
                                    serial,
                                    slot,
                                    kind,
                                    key_data,
                                    blob,
                                });
                            }
                            Err(e) => {
                                if strict_single {
                                    return Err(DeviceError::message(format!(
                                        "could not get public key: {e}"
                                    )));
                                }
                                hard_error.get_or_insert_with(|| e.into());
                            }
                        }
                    }
                    Err(e) => {
                        if strict_single {
                            return Err(DeviceError::message(format!(
                                "could not get public key: {e}"
                            )));
                        }
                        hard_error.get_or_insert(e);
                    }
                }
            }
        }

        if found.is_empty()
            && let Some(e) = hard_error
        {
            return Err(e);
        }
        Ok(found)
    }

    /// Release devices whose handle can be dropped without losing the
    /// card-side PIN cache (macOS + YubiKey 5).
    fn maybe_release(&mut self) {
        #[cfg(target_os = "macos")]
        self.release_where(|d| d.version_major() >= 5);
    }

    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    fn release_where(&mut self, eligible: impl Fn(&dyn Piv) -> bool) {
        let mut kept: Vec<Box<dyn Piv>> = Vec::new();
        for dev in std::mem::take(&mut self.devices) {
            if eligible(&*dev) {
                dev.close_leave_card();
            } else {
                kept.push(dev);
            }
        }
        self.devices = kept;
    }

    pub fn list_identities(&mut self) -> Result<Vec<Identity>, DeviceError> {
        let result = self.collect_keys().map(|keys| {
            keys.into_iter()
                .map(|k| Identity {
                    credential: PublicCredential::Key(k.key_data),
                    comment: self.identity_comment(k.serial, k.slot),
                })
                .collect()
        });
        self.maybe_release();
        result
    }

    pub fn sign(
        &mut self,
        requested_blob: &[u8],
        data: &[u8],
        flags: u32,
    ) -> Result<Signature, DeviceError> {
        let result = self.sign_inner(requested_blob, data, flags);
        self.maybe_release();
        result
    }

    fn sign_inner(
        &mut self,
        requested_blob: &[u8],
        data: &[u8],
        flags: u32,
    ) -> Result<Signature, DeviceError> {
        let found = self.collect_keys()?;
        let key = found
            .into_iter()
            .find(|k| k.blob == requested_blob)
            .ok_or_else(|| {
                DeviceError::message("no private keys match the requested public key")
            })?;

        let alg = keys::signature_algorithm(key.kind, flags);
        let prepared = keys::prepare_sign_input(key.kind, alg, data)?;
        let alg_id = algorithm_id(key.kind)?;
        let dev = &mut self.devices[key.device_index];

        self.notifier.arm();
        let raw = match dev.sign_data(&prepared, alg_id, key.slot) {
            Ok(raw) => raw,
            Err(DeviceError::Authentication) => {
                // retries before verify: the crate's get_pin_retries
                // re-selects the applet, clearing verification state.
                let retries = dev.pin_retries();
                self.notifier.pause();
                let pin = match self.prompt.prompt(key.serial, retries) {
                    Ok(pin) => pin,
                    Err(e) => {
                        self.notifier.disarm();
                        return Err(e);
                    }
                };
                let verified = dev.verify_pin(&pin);
                drop(pin); // Zeroizing: wipes on drop.
                if let Err(e) = verified {
                    self.notifier.disarm();
                    return Err(e);
                }
                self.notifier.resume();
                match dev.sign_data(&prepared, alg_id, key.slot) {
                    Ok(raw) => raw,
                    Err(e) => {
                        self.notifier.disarm();
                        return Err(e);
                    }
                }
            }
            Err(e) => {
                self.notifier.disarm();
                return Err(e);
            }
        };
        self.notifier.disarm();
        Ok(keys::ssh_signature(key.kind, alg, &raw)?)
    }

    /// Drop every held session. Returns how many devices were dropped.
    pub fn close_all(&mut self) -> usize {
        let count = self.devices.len();
        for dev in std::mem::take(&mut self.devices) {
            dev.close_leave_card();
        }
        count
    }

    /// Number of currently held device sessions (diagnostics/tests).
    pub fn device_count(&self) -> usize {
        self.devices.len()
    }
}

fn algorithm_id(kind: KeyKind) -> Result<AlgorithmId, DeviceError> {
    Ok(match kind {
        KeyKind::EcdsaP256 => AlgorithmId::EccP256,
        KeyKind::EcdsaP384 => AlgorithmId::EccP384,
        KeyKind::Ed25519 => AlgorithmId::Ed25519,
        KeyKind::Rsa { modulus_len } => match modulus_len {
            128 => AlgorithmId::Rsa1024,
            256 => AlgorithmId::Rsa2048,
            384 => AlgorithmId::Rsa3072,
            512 => AlgorithmId::Rsa4096,
            other => return Err(KeysError::UnsupportedRsaSize(other).into()),
        },
    })
}

#[cfg(test)]
mod tests;
