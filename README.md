# yubikey-agent

yubikey-agent is a seamless ssh-agent for YubiKeys.

* **Easy to use.** A one-command setup, one environment variable, and it just runs in the background.
* **Indestructible.** Tolerates unplugging, sleep, and suspend. Never needs restarting.
* **Compatible.** Provides a public key that works with all services and servers.
* **Secure.** The key is generated on the YubiKey and can't be extracted. Every session requires the PIN, every login requires a touch. Setup takes care of PUK and management key.

Written in Rust, it's based on the [`yubikey`](https://github.com/iqlusioninc/yubikey.rs) crate (PIV over PC/SC) and [`ssh-agent-lib`](https://github.com/wiktor-k/ssh-agent-lib). Keys provisioned by the original Go implementation work unchanged.

## Installation

### Building from source

You need a Rust toolchain (1.89+) and PC/SC development files:

| OS | Prerequisites |
| --- | --- |
| Linux (Debian/Ubuntu) | `sudo apt install libpcsclite-dev pcscd` and a `pinentry` program |
| Linux (Arch) | `pcsclite` package; enable `pcscd.socket`; a `pinentry` program |
| macOS | none (PCSC.framework is built in) |
| Windows | none (WinSCard is built in); a `pinentry` program at runtime (see below) |

```
cargo build --release
sudo cp target/release/yubikey-agent /usr/local/bin/
```

Nix users can use the provided flake: `nix build` produces the binary, and `nix develop` opens a shell with the full toolchain (Rust, pcsclite, `ykman`, OpenSSH).

Then, with a fresh (or reset) YubiKey plugged in:

```
yubikey-agent -setup # generate a new key on the YubiKey
```

### Running the agent

#### Linux (systemd)

Follow [the manual systemd installation instructions](systemd.md), then add to your shell profile:

```
export SSH_AUTH_SOCK="${XDG_RUNTIME_DIR}/yubikey-agent/yubikey-agent.sock"
```

#### macOS (launchd)

Create `~/Library/LaunchAgents/io.filippo.yubikey-agent.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>io.filippo.yubikey-agent</string>
	<key>ProgramArguments</key>
	<array>
		<string>/usr/local/bin/yubikey-agent</string>
		<string>-l</string>
		<string>/Users/YOU/Library/Caches/yubikey-agent.sock</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
</dict>
</plist>
```

Load it with `launchctl load ~/Library/LaunchAgents/io.filippo.yubikey-agent.plist`, then add to your shell profile:

```
export SSH_AUTH_SOCK="$HOME/Library/Caches/yubikey-agent.sock"
```

#### Windows

Windows has no Unix sockets for OpenSSH; yubikey-agent serves a named pipe instead, which OpenSSH for Windows understands when `SSH_AUTH_SOCK` is set to the pipe path:

```
yubikey-agent.exe -l \\.\pipe\yubikey-agent
setx SSH_AUTH_SOCK \\.\pipe\yubikey-agent
```

PIN prompts on Windows use a `pinentry` program, which you must install yourself (for example the one bundled with Gpg4win) and either put on `PATH` as `pinentry.exe` or point at it with `pinentry-program` in `%APPDATA%\gnupg\gpg-agent.conf`. If no pinentry is found, signing fails with a clear error in the agent log.

To start at login, create a Task Scheduler task ("At log on" trigger) running `yubikey-agent.exe -l \\.\pipe\yubikey-agent`. There is no installer.

## Advanced topics

### Setup options

`-setup` defaults match the classic behavior (Auth slot `9a`, ECDSA P-256, PIN policy `once`, touch policy `always`). They can be changed:

```
yubikey-agent -setup --algorithm ecdsa-p384   # or rsa2048, rsa3072, rsa4096, ed25519
yubikey-agent -setup --slot 9d --pin-policy always --touch-policy cached
```

RSA-3072/4096 and Ed25519 require firmware 5.7 or newer. On-device RSA-4096 generation takes up to a minute.

The agent serves **all attached YubiKeys** by default and picks up keys plugged in after it started:

```
yubikey-agent -l PATH --serial 12345678   # only this YubiKey
yubikey-agent -l PATH --slots 9a,9c       # also serve slot 9c
```

Setup with more than one YubiKey attached refuses to guess and asks for `--serial` (provisioning is destructive).

### Coexisting with other `ssh-agent`s

It's possible to configure `ssh-agent`s on a per-host basis. For example, to only use `yubikey-agent` when connecting to `example.com`, add to `~/.ssh/config` instead of setting `SSH_AUTH_SOCK`:

```
Host example.com
    IdentityAgent /path/to/yubikey-agent.sock
```

### Conflicts with `gpg-agent` and YubiKey Manager

yubikey-agent holds its PC/SC session so the YubiKey caches the PIN verification after first use. Other applications (gpg-agent, YubiKey Manager) may be unable to use the PIV applet meanwhile. To release the YubiKey without stopping the agent:

```
ssh-add -D          # any platform
kill -HUP <pid>     # Unix; with systemd: systemctl --user reload yubikey-agent
```

The next SSH operation reconnects automatically. On macOS with a YubiKey 5 the session is released after every operation (the PIN cache persists there), so this dance is rarely needed. FIDO2 is never affected.

### Changing PIN and PUK

Use YubiKey Manager. `yubikey-agent -setup` sets the PUK to the same value as the PIN.

```
killall -HUP yubikey-agent
ykman piv access change-pin
ykman piv access change-puk
```

### Unblocking the PIN with the PUK

After three wrong PIN tries the PIN locks; unblock it with the PUK (= PIN, as set by `-setup`):

```
ykman piv access unblock-pin
```

If the PUK is also locked (three wrong tries), the keys are irrecoverable. Reset the PIV applet and start over with `yubikey-agent -setup -really-delete-all-piv-keys`.

### Manual setup and technical details

yubikey-agent only officially supports YubiKeys set up with `yubikey-agent -setup`. In practice, any YubiKey PIV key + certificate (RSA, ECDSA P-256/P-384, or Ed25519) in a served slot works at runtime, with any PIN and touch policy — skip setup and use `ssh-add -L` to view the public key.

`-setup` generates a random management key and stores it in PIN-protected metadata on the device, so tools like `ykman` can manage the key after PIN verification. On firmware 5.7+ the management key is AES-192 (3DES on older firmware).

### Differences from the Go implementation

* **Fixed:** setup works on firmware 5.7+ (AES management keys); Go/piv-go v1 hard-coded 3DES and failed there.
* **New:** multiple YubiKeys, `--slots`, key types RSA-3072/4096 and Ed25519, P-384, Windows named-pipe support.
* YubiKey **NEO** and non-Yubico PIV tokens are not supported (the Rust `yubikey` crate is YubiKey-specific; the Go version tolerated some).
* PC/SC sessions are shared-mode per operation rather than one held transaction; other apps can interleave, and `ssh-add -D` drops the cached handles. Note the underlying Rust crate keeps the verified PIN in process memory for reconnects after first use.
* Legacy `ssh-rsa` (SHA-1) signatures: when a client requests RSA signing without SHA-2 flags, the agent answers with `rsa-sha2-512` (the Rust SSH stack cannot encode `ssh-rsa` signatures). Modern OpenSSH always negotiates SHA-2 for RSA.

### Alternatives

Native FIDO2 SSH keys, `gpg-agent` with OpenPGP applet keys, PKCS#11 via `ssh-add -s`, Secure Enclave agents (Secretive, SeKey), and `pivy-agent` cover neighboring designs; yubikey-agent focuses on the PIV applet with a one-command setup, PIN entry via `pinentry` at use time, and a stock SSH public key that works everywhere.
