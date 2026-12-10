//! PIN prompt.
//!
//! macOS: a JavaScript-for-Automation dialog via `osascript` (same
//! script as the Go implementation). Everywhere else (Linux, Windows,
//! other Unix): a `pinentry` program spoken to over the Assuan
//! protocol. On Windows this requires a user-installed pinentry
//! (e.g. from Gpg4win); if none is found the prompt fails with a
//! logged, actionable error.

use std::path::PathBuf;

use zeroize::Zeroizing;

use crate::device::{DeviceError, PinPrompt};

#[derive(Default)]
pub struct RealPinPrompt {
    // Unused on macOS, where the prompt is an osascript dialog.
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    program_override: Option<PathBuf>,
}

impl RealPinPrompt {
    pub fn new() -> Self {
        Self {
            program_override: None,
        }
    }

    /// Use a specific pinentry program instead of resolving one from
    /// `gpg-agent.conf` / `PATH`. (Test seam; also usable by packagers.)
    pub fn with_program_override(program: PathBuf) -> Self {
        Self {
            program_override: Some(program),
        }
    }
}

impl PinPrompt for RealPinPrompt {
    fn prompt(&mut self, serial: u32, retries: u8) -> Result<Zeroizing<Vec<u8>>, DeviceError> {
        #[cfg(target_os = "macos")]
        {
            return macos::get_pin(serial, retries);
        }
        #[cfg(not(target_os = "macos"))]
        {
            assuan::get_pin(self.program_override.as_deref(), serial, retries)
        }
    }
}

// ---------------- macOS (osascript / JXA) ----------------

/// Render the JXA script (byte-compatible with `prompt_darwin.go`;
/// serial/retries are integers, so no escaping is needed).
#[cfg(any(target_os = "macos", test))]
fn render_jxa(serial: u32, retries: u8) -> String {
    format!(
        "\nvar app = Application.currentApplication()\napp.includeStandardAdditions = true\napp.displayDialog(\n\t\"YubiKey serial number: {serial} \" +\n\t\"({retries} tries remaining)\\n\\n\" +\n\t\"Please enter your PIN:\", {{\n    defaultAnswer: \"\",\n\twithTitle: \"yubikey-agent PIN prompt\",\n    buttons: [\"Cancel\", \"OK\"],\n    defaultButton: \"OK\",\n\tcancelButton: \"Cancel\",\n    hiddenAnswer: true,\n}})"
    )
}

#[cfg(target_os = "macos")]
mod macos {
    use std::io::Write;
    use std::process::{Command, Stdio};

    use super::render_jxa;
    use crate::device::DeviceError;
    use zeroize::Zeroizing;

    pub fn get_pin(serial: u32, retries: u8) -> Result<Zeroizing<Vec<u8>>, DeviceError> {
        let script = render_jxa(serial, retries);
        let mut child = Command::new("osascript")
            .args(["-s", "se", "-l", "JavaScript"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| DeviceError::message(format!("failed to execute osascript: {e}")))?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(script.as_bytes());
        }
        let output = child
            .wait_with_output()
            .map_err(|e| DeviceError::message(format!("failed to execute osascript: {e}")))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let first = stderr.lines().next().unwrap_or("");
            return Err(DeviceError::message(format!(
                "failed to execute osascript: {} ({first})",
                output.status
            )));
        }
        #[derive(serde::Deserialize)]
        struct Response {
            #[serde(rename = "textReturned")]
            text_returned: String,
        }
        let response: Response = serde_json::from_slice(&output.stdout)
            .map_err(|e| DeviceError::message(format!("failed to parse osascript output: {e}")))?;
        Ok(Zeroizing::new(response.text_returned.into_bytes()))
    }
}

// ---------------- Assuan (pinentry) everywhere else ----------------

#[cfg(not(target_os = "macos"))]
mod assuan {
    use std::env;
    use std::fs;
    use std::io::{BufRead, BufReader, Write};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};

    use zeroize::Zeroizing;

    use crate::device::DeviceError;

    fn err(msg: impl Into<String>) -> DeviceError {
        DeviceError::message(msg.into())
    }

    struct ChildGuard(Child);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn gpg_agent_conf_path() -> Option<PathBuf> {
        if let Some(home) = env::var_os("GNUPGHOME") {
            return Some(PathBuf::from(home).join("gpg-agent.conf"));
        }
        #[cfg(windows)]
        {
            env::var_os("APPDATA")
                .map(|base| PathBuf::from(base).join("gnupg").join("gpg-agent.conf"))
        }
        #[cfg(not(windows))]
        {
            env::var_os("HOME")
                .map(|base| PathBuf::from(base).join(".gnupg").join("gpg-agent.conf"))
        }
    }

    fn pinentry_program_from_conf() -> Option<PathBuf> {
        let path = gpg_agent_conf_path()?;
        let contents = fs::read_to_string(path).ok()?;
        let mut program = None;
        for line in contents.lines() {
            let line = line.trim();
            if line.starts_with('#') {
                continue;
            }
            let mut fields = line.split_whitespace();
            if fields.next() == Some("pinentry-program")
                && let Some(last) = line.split_whitespace().last()
            {
                program = Some(PathBuf::from(last));
            }
        }
        program
    }

    fn find_on_path(names: &[&str]) -> Option<PathBuf> {
        let path_var = env::var_os("PATH")?;
        for dir in env::split_paths(&path_var) {
            for name in names {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
        None
    }

    pub fn find_pinentry_program(override_path: Option<&Path>) -> Result<PathBuf, DeviceError> {
        if let Some(program) = override_path {
            return Ok(program.to_path_buf());
        }
        if let Some(program) = pinentry_program_from_conf() {
            return Ok(program);
        }
        #[cfg(windows)]
        let names: &[&str] = &["pinentry.exe", "pinentry-w32.exe"];
        #[cfg(not(windows))]
        let names: &[&str] = &["pinentry"];
        find_on_path(names).ok_or_else(|| {
            err(
                "no pinentry program found: install a pinentry (on Windows, e.g. Gpg4win) \
                 or set pinentry-program in gpg-agent.conf",
            )
        })
    }

    fn escape(arg: &str) -> String {
        let mut out = String::with_capacity(arg.len());
        for c in arg.chars() {
            match c {
                '%' => out.push_str("%25"),
                '\r' => out.push_str("%0D"),
                '\n' => out.push_str("%0A"),
                _ => out.push(c),
            }
        }
        out
    }

    fn percent_decode(input: &[u8]) -> Vec<u8> {
        fn hex_val(b: u8) -> Option<u8> {
            match b {
                b'0'..=b'9' => Some(b - b'0'),
                b'a'..=b'f' => Some(b - b'a' + 10),
                b'A'..=b'F' => Some(b - b'A' + 10),
                _ => None,
            }
        }
        let mut out = Vec::with_capacity(input.len());
        let mut i = 0;
        while i < input.len() {
            if input[i] == b'%'
                && let (Some(hi), Some(lo)) = (
                    input.get(i + 1).copied().and_then(hex_val),
                    input.get(i + 2).copied().and_then(hex_val),
                )
            {
                out.push(hi * 16 + lo);
                i += 3;
            } else {
                out.push(input[i]);
                i += 1;
            }
        }
        out
    }

    struct AssuanClient {
        child: ChildGuard,
        reader: BufReader<std::process::ChildStdout>,
    }

    impl AssuanClient {
        fn read_line(&mut self) -> Result<String, DeviceError> {
            let mut line = String::new();
            if self
                .reader
                .read_line(&mut line)
                .map_err(|e| err(format!("pinentry: {e}")))?
                == 0
            {
                return Err(err("pinentry closed the connection"));
            }
            Ok(line.trim_end_matches(['\r', '\n']).to_string())
        }

        /// Send one command; on success return any `D` data lines.
        /// `ERR` responses fail unless `tolerate_err` is set (pinentry
        /// implementations differ in which OPTIONs they accept).
        fn cmd(&mut self, line: &str, tolerate_err: bool) -> Result<Vec<u8>, DeviceError> {
            let stdin = self
                .child
                .0
                .stdin
                .as_mut()
                .ok_or_else(|| err("pinentry stdin unavailable"))?;
            stdin
                .write_all(format!("{line}\n").as_bytes())
                .and_then(|()| stdin.flush())
                .map_err(|e| err(format!("pinentry: {e}")))?;
            let mut data = Vec::new();
            loop {
                let response = self.read_line()?;
                if response == "OK" || response.starts_with("OK ") {
                    return Ok(data);
                } else if let Some(payload) = response.strip_prefix("D ") {
                    data.extend_from_slice(&percent_decode(payload.as_bytes()));
                } else if response.starts_with("ERR") {
                    if tolerate_err {
                        return Ok(data);
                    }
                    return Err(err(format!("pinentry: {response}")));
                }
                // S/# status and comment lines: keep reading.
            }
        }
    }

    pub fn get_pin(
        override_path: Option<&Path>,
        serial: u32,
        retries: u8,
    ) -> Result<Zeroizing<Vec<u8>>, DeviceError> {
        let program = find_pinentry_program(override_path)?;
        let mut child = Command::new(&program)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| {
                err(format!(
                    "failed to start pinentry program {}: {e}",
                    program.display()
                ))
            })?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| err("pinentry stdout unavailable"))?;
        let mut client = AssuanClient {
            child: ChildGuard(child),
            reader: BufReader::new(stdout),
        };

        let greeting = client.read_line()?;
        if !greeting.starts_with("OK") {
            return Err(err(format!("pinentry: unexpected greeting: {greeting}")));
        }

        if let Ok(tty) = env::var("GPG_TTY")
            && !tty.is_empty()
        {
            client.cmd(&format!("OPTION ttyname={}", escape(&tty)), true)?;
        }
        if let Ok(term) = env::var("TERM")
            && !term.is_empty()
        {
            client.cmd(&format!("OPTION ttytype={}", escape(&term)), true)?;
        }
        #[cfg(unix)]
        {
            if let Ok(display) = env::var("DISPLAY")
                && !display.is_empty()
            {
                client.cmd(&format!("OPTION display={}", escape(&display)), true)?;
            }
            if let Ok(display) = env::var("WAYLAND_DISPLAY")
                && !display.is_empty()
            {
                client.cmd(
                    &format!("OPTION wayland-display={}", escape(&display)),
                    true,
                )?;
            }
        }
        // Opt-in OS keychain PIN caching, keyed per YubiKey serial
        // (same as the Go implementation via go-pinentry-minimal).
        client.cmd("OPTION allow-external-password-cache", true)?;
        client.cmd(&format!("SETKEYINFO --yubikey-id-{serial}"), true)?;

        client.cmd(
            &format!("SETTITLE {}", escape("yubikey-agent PIN Prompt")),
            false,
        )?;
        client.cmd(
            &format!(
                "SETDESC {}",
                escape(&format!(
                    "YubiKey serial number: {serial} ({retries} tries remaining)"
                ))
            ),
            false,
        )?;
        client.cmd(
            &format!("SETPROMPT {}", escape("Please enter your PIN:")),
            false,
        )?;
        let pin = Zeroizing::new(client.cmd("GETPIN", false)?);
        let _ = client.cmd("BYE", true);
        Ok(pin)
    }
}

#[cfg(test)]
mod tests {
    use super::render_jxa;

    #[test]
    fn jxa_script_rendering_matches_go() {
        let expected = "\nvar app = Application.currentApplication()\napp.includeStandardAdditions = true\napp.displayDialog(\n\t\"YubiKey serial number: 12345678 \" +\n\t\"(3 tries remaining)\\n\\n\" +\n\t\"Please enter your PIN:\", {\n    defaultAnswer: \"\",\n\twithTitle: \"yubikey-agent PIN prompt\",\n    buttons: [\"Cancel\", \"OK\"],\n    defaultButton: \"OK\",\n\tcancelButton: \"Cancel\",\n    hiddenAnswer: true,\n})";
        assert_eq!(render_jxa(12345678, 3), expected);
    }
}
