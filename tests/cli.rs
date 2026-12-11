use clap::Parser;
use yubikey::piv::SlotId;

use std::str::FromStr;
use yubikey_agent_rs::cli::{
    AlgorithmArg, Cli, PinPolicyArg, SlotArg, TouchPolicyArg, normalize_argv,
};

fn try_parse(args: &[&str]) -> Result<Cli, clap::Error> {
    let argv = normalize_argv(std::iter::once("yubikey-agent-rs").chain(args.iter().copied()));
    Cli::try_parse_from(argv)
}

#[test]
fn defaults_are_classic() {
    let cli = try_parse(&["-l", "/tmp/x.sock"]).unwrap();
    assert_eq!(
        cli.listen.as_deref(),
        Some(std::path::Path::new("/tmp/x.sock"))
    );
    assert!(!cli.setup);
    assert!(!cli.really_delete_all_piv_keys);
    assert_eq!(cli.serial, None);
    assert_eq!(cli.slot_ids(), vec![SlotId::Authentication]);
    assert_eq!(cli.slot.0, SlotId::Authentication);
    assert_eq!(cli.algorithm, AlgorithmArg::EcdsaP256);
    assert_eq!(cli.pin_policy, PinPolicyArg::Once);
    assert_eq!(cli.touch_policy, TouchPolicyArg::Always);
}

#[test]
fn classic_single_dash_flags() {
    let cli = try_parse(&["-setup", "-really-delete-all-piv-keys"]).unwrap();
    assert!(cli.setup);
    assert!(cli.really_delete_all_piv_keys);
    let cli = try_parse(&["--setup"]).unwrap();
    assert!(cli.setup);
}

#[test]
fn slots_and_new_flags() {
    let cli = try_parse(&[
        "-l",
        "/tmp/x.sock",
        "--serial",
        "22729491",
        "--slots",
        "9a,9c,82",
    ])
    .unwrap();
    assert_eq!(cli.serial, Some(22729491));
    let slots = cli.slot_ids();
    assert_eq!(slots.len(), 3);
    assert_eq!(slots[0], SlotId::Authentication);
    assert_eq!(slots[1], SlotId::Signature);
    assert_eq!(u8::from(slots[2]), 0x82);

    let cli = try_parse(&[
        "--setup",
        "--slot",
        "9d",
        "--algorithm",
        "rsa4096",
        "--pin-policy",
        "always",
        "--touch-policy",
        "cached",
    ])
    .unwrap();
    assert_eq!(cli.slot.0, SlotId::KeyManagement);
    assert_eq!(cli.algorithm, AlgorithmArg::Rsa4096);
}

#[test]
fn slot_parser_rejects() {
    for bad in ["f9", "zz", "9b", "81", "96", "9", ""] {
        assert!(
            SlotArg::from_str(bad).is_err(),
            "slot {bad:?} must be rejected"
        );
    }
    for good in ["9a", "9C", "9d", "9e", "82", "95"] {
        assert!(SlotArg::from_str(good).is_ok(), "slot {good:?} must parse");
    }
}

#[test]
fn positional_args_rejected() {
    assert!(try_parse(&["-l", "/tmp/x.sock", "extra"]).is_err());
    assert!(try_parse(&["--nonsense"]).is_err());
}

#[cfg(windows)]
#[test]
fn windows_pipe_path() {
    let cli = try_parse(&["-l", r"\\.\pipe\yubikey-agent-rs"]).unwrap();
    assert_eq!(
        cli.listen.as_deref(),
        Some(std::path::Path::new(r"\\.\pipe\yubikey-agent-rs"))
    );
}
