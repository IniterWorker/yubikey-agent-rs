//! `-setup` provisioning mode, including its user-facing texts.
//! Management-key and reset sequences follow the hardware spike
//! notes in `device/mod.rs`.

use std::io::{Read, Write};

use x509_cert::der::referenced::OwnedToRef;
use yubikey::certificate::CertInfo;
use yubikey::piv::SlotId;
use yubikey::{Certificate, MgmKey, YubiKey};
use zeroize::Zeroizing;

use crate::cli::Cli;
use crate::keys::{pubkey_from_spki, ssh_public_key};

const DEFAULT_PIN: &[u8] = b"123456";
const DEFAULT_PUK: &[u8] = b"12345678";

/// YubiKey handle that disconnects with leave-card disposition on drop
/// (plain drop would reset the card).
struct OwnedYk(Option<YubiKey>);

impl OwnedYk {
    fn get_mut(&mut self) -> &mut YubiKey {
        self.0.as_mut().expect("YubiKey handle present")
    }
    fn disconnect(&mut self) {
        if let Some(yk) = self.0.take() {
            let _ = yk.disconnect(pcsc::Disposition::LeaveCard);
        }
    }
}

impl Drop for OwnedYk {
    fn drop(&mut self) {
        self.disconnect();
    }
}

fn open_all_yubikeys() -> Vec<OwnedYk> {
    let mut out = Vec::new();
    if let Ok(mut ctx) = yubikey::reader::Context::open()
        && let Ok(readers) = ctx.iter()
    {
        for reader in readers {
            if let Ok(yk) = reader.open() {
                out.push(OwnedYk(Some(yk)));
            }
        }
    }
    out
}

/// Entry point; never returns.
pub fn run_setup(cli: &Cli) -> ! {
    std::process::exit(setup_inner(cli))
}

fn setup_inner(cli: &Cli) -> i32 {
    // --- connect (refuse to guess among multiple keys) ---
    let mut candidates = open_all_yubikeys();
    if let Some(serial) = cli.serial {
        candidates.retain(|yk| yk.0.as_ref().is_some_and(|k| k.serial().0 == serial));
    }
    if candidates.is_empty() {
        return match cli.serial {
            Some(serial) => fatal(&format!(
                "Failed to connect to the YubiKey: no YubiKey detected with serial {serial}"
            )),
            None => fatal("Failed to connect to the YubiKey: no YubiKey detected"),
        };
    }
    if candidates.len() > 1 {
        let serials: Vec<String> = candidates
            .iter()
            .filter_map(|yk| yk.0.as_ref().map(|k| k.serial().0.to_string()))
            .collect();
        eprintln!(
            "Multiple YubiKeys detected (serials: {}).",
            serials.join(", ")
        );
        return fatal("Re-run with --serial <serial> to pick the YubiKey to set up.");
    }
    let mut yk = candidates.remove(0);
    let slots = cli.setup_slot_ids();

    // --- optional reset, then fall through into setup ---
    if cli.really_delete_all_piv_keys
        && let Some(code) = run_reset(&mut yk)
    {
        return code;
    }

    // --- refuse if any target slot already holds a certificate ---
    // Check every slot before changing any credential, so a multi-slot
    // run fails before mutating the device.
    for slot in &slots {
        match Certificate::read(yk.get_mut(), *slot) {
            Ok(_) => {
                eprintln!(
                    "‼️  This YubiKey looks already setup (slot {:02x} is in use)",
                    u8::from(*slot)
                );
                eprintln!();
                eprintln!("If you want to wipe all PIV keys and start fresh,");
                return fatal("use --really-delete-all-piv-keys ⚠️");
            }
            Err(yubikey::Error::InvalidObject) => {}
            Err(e) => {
                return fatal(&format!(
                    "Failed to access slot {:02x}: {e}",
                    u8::from(*slot)
                ));
            }
        }
    }

    // --- choose PIN/PUK ---
    println!("🔐 The PIN is up to 8 numbers, letters, or symbols. Not just numbers!");
    println!("❌ The key will be lost if the PIN and PUK are locked after 3 incorrect tries.");
    println!();
    let pin = match rpassword::prompt_password("Choose a new PIN/PUK: ") {
        Ok(pin) => Zeroizing::new(pin),
        Err(e) => return fatal(&format!("Failed to read PIN: {e}")),
    };
    if pin.len() < 6 || pin.len() > 8 {
        return fatal("The PIN needs to be 6-8 characters.");
    }
    match rpassword::prompt_password("Repeat PIN/PUK: ") {
        Ok(repeat) => {
            if Zeroizing::new(repeat).as_bytes() != pin.as_bytes() {
                return fatal("PINs don't match!");
            }
        }
        Err(e) => return fatal(&format!("Failed to read PIN: {e}")),
    }
    let pin_bytes: Zeroizing<Vec<u8>> = Zeroizing::new(pin.as_bytes().to_vec());

    println!();
    println!("🧪 Reticulating splines...");

    // --- management key: prove defaults, then set a random
    // PIN-protected one. Verify the default PIN first (provisioning in the classic order
    // changes the management key before checking the PIN, which can
    // strand a key whose PIN was already changed; ours fails before
    // mutating anything). PIN verification is also what the protected
    // metadata write requires.
    if let Err(e) = yk.get_mut().verify_pin(DEFAULT_PIN) {
        let _ = e;
        return remediation("PIN");
    }
    let default_mgm = match MgmKey::get_default(yk.get_mut()) {
        Ok(key) => key,
        Err(e) => return fatal(&format!("Failed to get the default Management Key: {e}")),
    };
    if yk.get_mut().authenticate(&default_mgm).is_err() {
        return remediation("Management Key");
    }
    let new_mgm = match MgmKey::generate_for(yk.get_mut(), &mut rand::rngs::SysRng) {
        Ok(key) => key,
        Err(e) => return fatal(&e.to_string()),
    };
    if let Err(e) = new_mgm.set_protected(yk.get_mut()) {
        return fatal(&format!(
            "Failed to store the Management Key on the device: {e}"
        ));
    }
    if let Err(e) = yk.get_mut().authenticate(&new_mgm) {
        return fatal(&format!(
            "Failed to authenticate with the new Management Key: {e}"
        ));
    }

    // --- rotate PIN/PUK to the chosen value ---
    if yk.get_mut().change_pin(DEFAULT_PIN, &pin_bytes).is_err() {
        return remediation("PIN");
    }
    if yk.get_mut().change_puk(DEFAULT_PUK, &pin_bytes).is_err() {
        return remediation("PUK");
    }

    // --- generate one key + certificate per target slot ---
    let mut authorized_keys: Vec<(SlotId, String)> = Vec::new();
    for slot in &slots {
        let slot_hex = format!("{:02x}", u8::from(*slot));
        let spki = match yubikey::piv::generate(
            yk.get_mut(),
            *slot,
            cli.algorithm.into(),
            cli.pin_policy.into(),
            cli.touch_policy.into(),
        ) {
            Ok(spki) => spki,
            Err(yubikey::Error::NotSupported) => {
                return fatal(&format!(
                    "Failed to generate key in slot {slot_hex}: not supported (algorithm requires newer YubiKey firmware)"
                ));
            }
            Err(e) => return fatal(&format!("Failed to generate key in slot {slot_hex}: {e}")),
        };

        // --- certificate carrying the public key ---
        let der = match crate::cert::build_setup_certificate(&spki, crate::VERSION) {
            Ok(der) => der,
            Err(e) => {
                return fatal(&format!(
                    "Failed to generate certificate for slot {slot_hex}: {e}"
                ));
            }
        };
        let cert = match Certificate::from_bytes(der) {
            Ok(cert) => cert,
            Err(e) => {
                return fatal(&format!(
                    "Failed to parse certificate for slot {slot_hex}: {e}"
                ));
            }
        };
        if let Err(e) = cert.write(yk.get_mut(), *slot, CertInfo::Uncompressed) {
            return fatal(&format!(
                "Failed to store certificate in slot {slot_hex}: {e}"
            ));
        }

        let ssh_key = match pubkey_from_spki(&spki.owned_to_ref()) {
            Ok((key_data, _)) => ssh_public_key(&key_data),
            Err(e) => {
                return fatal(&format!(
                    "Failed to generate public key for slot {slot_hex}: {e}"
                ));
            }
        };
        let authorized = match ssh_key.to_openssh() {
            Ok(line) => line,
            Err(e) => {
                return fatal(&format!(
                    "Failed to generate public key for slot {slot_hex}: {e}"
                ));
            }
        };
        authorized_keys.push((*slot, authorized));
    }

    // --- report ---
    let slot_labels = cli.slot_label_pairs();
    println!();
    println!("✅ Done! This YubiKey is secured and ready to use.");
    println!("🤏 When the YubiKey blinks, touch it to authorize the login.");
    println!();
    if authorized_keys.len() == 1 {
        println!("🔑 Here's your new shiny SSH public key:");
        println!("{}", authorized_keys[0].1);
    } else {
        println!("🔑 Here are your new shiny SSH public keys:");
        for (slot, authorized) in &authorized_keys {
            println!();
            match slot_labels.iter().find(|(s, _)| s == slot) {
                Some((_, label)) => println!("Slot {:02x} ({label}):", u8::from(*slot)),
                None => println!("Slot {:02x}:", u8::from(*slot)),
            }
            println!("{authorized}");
        }
    }
    println!("Next steps: ensure yubikey-agent-rs is running via launchd/systemd/...,");
    println!("set the SSH_AUTH_SOCK environment variable, and test with \"ssh-add -L\"");
    println!();
    println!("💭 Remember: everything breaks, have a backup plan for when this YubiKey does.");
    0
}

/// Print a fatal error (setup mode: plain stderr, no log prefix)
/// and yield the exit code.
fn fatal(msg: &str) -> i32 {
    eprintln!("{msg}");
    1
}

/// The remediation block printed when a factory default (PIN / PUK /
/// Management Key) does not authenticate.
fn remediation(what: &str) -> i32 {
    eprintln!("‼️  The default {what} did not work");
    eprintln!();
    eprintln!("If you know what you're doing, reset PIN, PUK, and");
    eprintln!("Management Key to the defaults before retrying.");
    eprintln!();
    eprintln!("If you want to wipe all PIV keys and start fresh,");
    fatal("use --really-delete-all-piv-keys ⚠️")
}

/// Reset sub-flow. Returns `Some(exit_code)` to abort setup, `None` to
/// continue into provisioning with the (reopened) device in `yk`.
fn run_reset(yk: &mut OwnedYk) -> Option<i32> {
    print!("Do you want to reset the PIV applet? This will delete all PIV keys. Type \"delete\": ");
    let _ = std::io::stdout().flush();
    let mut response = String::new();
    let mut stdin = std::io::stdin().lock();
    let mut byte = [0u8; 1];
    // Read one line (avoids needing a BufRead over stdin lock types).
    loop {
        match stdin.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                if byte[0] == b'\n' {
                    break;
                }
                response.push(byte[0] as char);
            }
            Err(e) => return Some(fatal(&format!("Failed to read response: {e}"))),
        }
    }
    if response.trim() != "delete" {
        return Some(fatal("Aborting..."));
    }

    println!("Resetting YubiKey PIV applet...");
    let serial = yk.get_mut().serial();
    if let Err(e) = block_pin_and_puk(yk.get_mut()) {
        return Some(fatal(&format!("Failed to reset YubiKey: {e}")));
    }
    if let Err(e) = yk.get_mut().reset_device() {
        return Some(fatal(&format!("Failed to reset YubiKey: {e}")));
    }
    // Reopen with a fresh handle now that the applet is back to
    // factory state.
    yk.disconnect();
    match YubiKey::open_by_serial(serial) {
        Ok(fresh) => {
            yk.0 = Some(fresh);
            None
        }
        Err(e) => Some(fatal(&format!("Failed to connect to the YubiKey: {e}"))),
    }
}

/// PIV reset requires both PIN and PUK blocked. Exhaust their retries
/// with rotating wrong guesses (rotating so a guess that happens to
/// be the real credential does not loop forever), bounded.
fn block_pin_and_puk(yk: &mut YubiKey) -> Result<(), yubikey::Error> {
    const WRONG: [&[u8]; 4] = [b"00000000", b"11111111", b"22222222", b"33333333"];

    let mut guess = 0;
    for _ in 0..16 {
        match yk.verify_pin(WRONG[guess % WRONG.len()]) {
            Ok(()) => guess += 1,
            Err(yubikey::Error::WrongPin { tries: 0 }) | Err(yubikey::Error::PinLocked) => break,
            Err(yubikey::Error::WrongPin { .. }) => {}
            Err(e) => return Err(e),
        }
    }

    let mut guess = 0;
    for _ in 0..16 {
        match yk.unblock_pin(WRONG[guess % WRONG.len()], b"123456") {
            Ok(()) => guess += 1,
            Err(yubikey::Error::WrongPin { tries: 0 }) | Err(yubikey::Error::PinLocked) => {
                return Ok(());
            }
            Err(yubikey::Error::WrongPin { .. }) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
