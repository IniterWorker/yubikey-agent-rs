//! Assuan (pinentry) client test against a scripted fake pinentry.
#![cfg(all(unix, not(target_os = "macos")))]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use yubikey_agent_rs::device::PinPrompt;
use yubikey_agent_rs::prompt::RealPinPrompt;

fn write_fake_pinentry(dir: &Path, name: &str, getpin_response: &str, log: &Path) -> PathBuf {
    let script = format!(
        r#"#!/bin/sh
printf 'OK fake pinentry ready\n'
while IFS= read -r line; do
  printf '%s\n' "$line" >> '{log}'
  case "$line" in
    GETPIN*) {getpin_response} ;;
    BYE*) printf 'OK closing\n'; exit 0 ;;
    *) printf 'OK\n' ;;
  esac
done
"#,
        log = log.display(),
        getpin_response = getpin_response,
    );
    let path = dir.join(name);
    std::fs::write(&path, script).unwrap();
    let mut perms = std::fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&path, perms).unwrap();
    path
}

/// Executing a script microseconds after writing it can race the
/// filesystem close (ETXTBSY) on some systems; retry spawn only.
fn prompt_retrying_busy(
    prompt: &mut RealPinPrompt,
    serial: u32,
    retries: u8,
) -> Result<zeroize::Zeroizing<Vec<u8>>, yubikey_agent_rs::device::DeviceError> {
    let mut attempt = prompt.prompt(serial, retries);
    for _ in 0..20 {
        match &attempt {
            Err(e) if e.to_string().contains("Text file busy") => {
                std::thread::sleep(std::time::Duration::from_millis(50));
                attempt = prompt.prompt(serial, retries);
            }
            _ => break,
        }
    }
    attempt
}

#[test]
fn assuan_getpin_percent_decoding_and_commands() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("pinentry.log");
    let program = write_fake_pinentry(
        dir.path(),
        "fake-pinentry",
        "printf 'D 123%%25456\\nOK\\n'",
        &log,
    );
    let mut prompt = RealPinPrompt::with_program_override(program);
    let pin = prompt_retrying_busy(&mut prompt, 22729491, 3).unwrap();
    assert_eq!(&*pin, b"123%456");

    let recorded = std::fs::read_to_string(&log).unwrap();
    for expected in [
        "SETTITLE yubikey-agent-rs PIN Prompt",
        "SETDESC YubiKey serial number: 22729491 (3 tries remaining)",
        "SETPROMPT Please enter your PIN:",
        "OPTION allow-external-password-cache",
        "SETKEYINFO --yubikey-id-22729491",
        "GETPIN",
        "BYE",
    ] {
        assert!(
            recorded.contains(expected),
            "missing {expected:?} in:\n{recorded}"
        );
    }
    // SETKEYINFO must precede GETPIN for keychain caching to apply.
    assert!(recorded.find("SETKEYINFO") < recorded.find("GETPIN"));
}

#[test]
fn assuan_cancel_is_error() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("pinentry.log");
    let program = write_fake_pinentry(
        dir.path(),
        "fake-pinentry-cancel",
        "printf 'ERR 67108949 canceled\\n'",
        &log,
    );
    let mut prompt = RealPinPrompt::with_program_override(program);
    let err = prompt_retrying_busy(&mut prompt, 22729491, 2).unwrap_err();
    assert!(err.to_string().contains("canceled"), "{err}");
}
