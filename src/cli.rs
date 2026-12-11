//! Command-line interface.
//!
//! Accepts classic single-dash flags (`-l`, `-setup`,
//! `-really-delete-all-piv-keys`) as used by existing scripts, the
//! systemd unit: the two long single-dash flags are
//! rewritten to double-dash form before clap parses argv.

use std::ffi::OsString;
use std::path::PathBuf;
use std::str::FromStr;

use clap::{Parser, ValueEnum};
use yubikey::piv::{AlgorithmId, SlotId};
use yubikey::{PinPolicy, TouchPolicy};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotArg(pub SlotId);

impl FromStr for SlotArg {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let lower = s.to_ascii_lowercase();
        let slot = match lower.as_str() {
            "9a" => SlotId::Authentication,
            "9c" => SlotId::Signature,
            "9d" => SlotId::KeyManagement,
            "9e" => SlotId::CardAuthentication,
            _ => {
                let byte = u8::from_str_radix(&lower, 16)
                    .ok()
                    .filter(|b| (0x82..=0x95).contains(b))
                    .ok_or_else(|| format!("unsupported slot: {s}"))?;
                SlotId::try_from(byte).map_err(|_| format!("unsupported slot: {s}"))?
            }
        };
        Ok(SlotArg(slot))
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotLabelArg {
    pub slot: SlotId,
    pub label: String,
}

impl FromStr for SlotLabelArg {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (slot, label) = s
            .split_once('=')
            .ok_or_else(|| format!("slot label must be SLOT=LABEL: {s}"))?;
        let label = label.trim();
        if label.is_empty()
            || label.len() > 48
            || !label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.'))
        {
            return Err(format!("invalid slot label: {s}"));
        }
        Ok(Self {
            slot: SlotArg::from_str(slot)?.0,
            label: label.to_string(),
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum AlgorithmArg {
    #[default]
    #[value(name = "ecdsa-p256")]
    EcdsaP256,
    #[value(name = "ecdsa-p384")]
    EcdsaP384,
    #[value(name = "rsa2048")]
    Rsa2048,
    #[value(name = "rsa3072")]
    Rsa3072,
    #[value(name = "rsa4096")]
    Rsa4096,
    #[value(name = "ed25519")]
    Ed25519,
}

impl From<AlgorithmArg> for AlgorithmId {
    fn from(arg: AlgorithmArg) -> Self {
        match arg {
            AlgorithmArg::EcdsaP256 => AlgorithmId::EccP256,
            AlgorithmArg::EcdsaP384 => AlgorithmId::EccP384,
            AlgorithmArg::Rsa2048 => AlgorithmId::Rsa2048,
            AlgorithmArg::Rsa3072 => AlgorithmId::Rsa3072,
            AlgorithmArg::Rsa4096 => AlgorithmId::Rsa4096,
            AlgorithmArg::Ed25519 => AlgorithmId::Ed25519,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum PinPolicyArg {
    #[default]
    #[value(name = "once")]
    Once,
    #[value(name = "always")]
    Always,
    #[value(name = "never")]
    Never,
}

impl From<PinPolicyArg> for PinPolicy {
    fn from(arg: PinPolicyArg) -> Self {
        match arg {
            PinPolicyArg::Once => PinPolicy::Once,
            PinPolicyArg::Always => PinPolicy::Always,
            PinPolicyArg::Never => PinPolicy::Never,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum TouchPolicyArg {
    #[default]
    #[value(name = "always")]
    Always,
    #[value(name = "cached")]
    Cached,
    #[value(name = "never")]
    Never,
}

impl From<TouchPolicyArg> for TouchPolicy {
    fn from(arg: TouchPolicyArg) -> Self {
        match arg {
            TouchPolicyArg::Always => TouchPolicy::Always,
            TouchPolicyArg::Cached => TouchPolicy::Cached,
            TouchPolicyArg::Never => TouchPolicy::Never,
        }
    }
}

const LONG_ABOUT: &str = "\tyubikey-agent-rs -setup\n\n\t\tGenerate a new SSH key on the attached YubiKey.\n\n\tyubikey-agent-rs -l PATH\n\n\t\tRun the agent, listening on the UNIX socket at PATH.";

#[derive(Clone, Debug, Parser)]
#[command(name = "yubikey-agent-rs", disable_version_flag = true, long_about = LONG_ABOUT)]
pub struct Cli {
    /// agent: path of the UNIX socket to listen on
    /// (on Windows: named pipe path, e.g. \\.\pipe\yubikey-agent-rs)
    #[arg(short = 'l', long = "listen", value_name = "PATH")]
    pub listen: Option<PathBuf>,

    /// setup: configure a new YubiKey
    #[arg(long = "setup")]
    pub setup: bool,

    /// setup: reset the PIV applet first (deletes all PIV keys)
    #[arg(long = "really-delete-all-piv-keys")]
    pub really_delete_all_piv_keys: bool,

    /// only use the YubiKey with this serial number
    #[arg(long = "serial", value_name = "SERIAL")]
    pub serial: Option<u32>,

    /// agent: pinentry program to use instead of resolving one from
    /// gpg-agent.conf / PATH (ignored on macOS)
    #[arg(long = "pinentry-program", value_name = "PATH")]
    pub pinentry_program: Option<PathBuf>,

    /// agent: comma-separated PIV slots to serve (hex, e.g. 9a,9c)
    #[arg(
        long = "slots",
        value_delimiter = ',',
        default_value = "9a",
        value_name = "SLOTS"
    )]
    pub slots: Vec<SlotArg>,

    /// agent: label for a slot in identity comments, as SLOT=LABEL
    /// (comma-separated and/or repeated, e.g. 9a=personal,9c=work)
    #[arg(long = "slot-label", value_delimiter = ',', value_name = "SLOT=LABEL")]
    pub slot_labels: Vec<SlotLabelArg>,

    /// setup: PIV slot(s) to provision in this run (hex, comma-separated
    /// and/or repeated, e.g. 9a,9c)
    #[arg(
        long = "slot",
        value_delimiter = ',',
        default_value = "9a",
        value_name = "SLOT"
    )]
    pub slot: Vec<SlotArg>,

    /// setup: key algorithm to generate
    #[arg(long = "algorithm", value_enum, default_value_t = AlgorithmArg::EcdsaP256)]
    pub algorithm: AlgorithmArg,

    /// setup: PIN policy for the generated key
    #[arg(long = "pin-policy", value_enum, default_value_t = PinPolicyArg::Once)]
    pub pin_policy: PinPolicyArg,

    /// setup: touch policy for the generated key
    #[arg(long = "touch-policy", value_enum, default_value_t = TouchPolicyArg::Always)]
    pub touch_policy: TouchPolicyArg,
}

impl Cli {
    pub fn slot_ids(&self) -> Vec<SlotId> {
        self.slots.iter().map(|s| s.0).collect()
    }

    pub fn slot_label_pairs(&self) -> Vec<(SlotId, String)> {
        self.slot_labels
            .iter()
            .map(|l| (l.slot, l.label.clone()))
            .collect()
    }

    /// Setup target slots, in the order given, duplicates removed.
    pub fn setup_slot_ids(&self) -> Vec<SlotId> {
        let mut slots: Vec<SlotId> = Vec::new();
        for slot in self.slot.iter().map(|s| s.0) {
            if !slots.contains(&slot) {
                slots.push(slot);
            }
        }
        slots
    }
}

/// Rewrite classic single-dash long flags to the double-dash
/// form clap expects. Only exact argv entries are rewritten.
pub fn normalize_argv<I, S>(args: I) -> Vec<OsString>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    args.into_iter()
        .map(|arg| {
            let arg: OsString = arg.into();
            match arg.to_str() {
                Some("-setup") => OsString::from("--setup"),
                Some("-really-delete-all-piv-keys") => {
                    OsString::from("--really-delete-all-piv-keys")
                }
                _ => arg,
            }
        })
        .collect()
}

/// Parse process argv (with single-dash flag normalization). Exits the process
/// on parse error (code 2) or for `--help` (code 0), as clap does.
pub fn parse() -> Cli {
    Cli::parse_from(normalize_argv(std::env::args_os()))
}

/// Render usage text to a string (for the no-mode-selected path,
/// answered with usage + exit 1).
pub fn usage() -> String {
    use clap::CommandFactory;
    let mut cmd = Cli::command();
    let mut buf = Vec::new();
    let _ = cmd.write_long_help(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}
