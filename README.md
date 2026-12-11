# yubikey-agent-rs

[![CI](https://github.com/IniterWorker/yubikey-agent-rs/actions/workflows/ci.yaml/badge.svg)](https://github.com/IniterWorker/yubikey-agent-rs/actions/workflows/ci.yaml)

yubikey-agent-rs is a seamless ssh-agent for YubiKeys.

* **Easy to use.** A one-command setup, one environment variable, and it just runs in the background.
* **Indestructible.** Tolerates unplugging, sleep, and suspend. Never needs restarting.
* **Compatible.** Provides a public key that works with all services and servers.
* **Secure.** The key is generated on the YubiKey and can't be extracted. Every session requires the PIN, every login requires a touch. Setup takes care of PUK and management key.

Written in Rust, it's based on the [`yubikey`](https://github.com/iqlusioninc/yubikey.rs) crate (PIV over PC/SC) and [`ssh-agent-lib`](https://github.com/wiktor-k/ssh-agent-lib).

## Installation

### Building from source

You need a Rust toolchain (1.89+) and PC/SC development files:

| OS | Prerequisites |
| --- | --- |
| Linux (Debian/Ubuntu) | `sudo apt install libpcsclite-dev pcscd` and a `pinentry` program |
| Linux (Arch) | `pcsclite` package; enable `pcscd.socket`; a `pinentry` program |
| macOS | none (PCSC.framework is built in) |
| Windows | none (WinSCard is built in); a `pinentry` program at runtime (see below) |

```bash
git clone git@github.com:IniterWorker/yubikey-agent-rs.git
cd yubikey-agent-rs
cargo build --release
sudo cp target/release/yubikey-agent-rs /usr/local/bin/
```

Nix users can use the provided flake without a checkout: `nix run github:IniterWorker/yubikey-agent-rs -- -setup` provisions a key, `nix build` in a checkout produces the binary, and `nix develop` opens a shell with the full toolchain (Rust, pcsclite, `ykman`, OpenSSH). NixOS and Home Manager users should prefer the modules below.

Then, with a fresh (or reset) YubiKey plugged in:

```
yubikey-agent-rs -setup # generate a new key on the YubiKey
```

### NixOS and Home Manager

The flake provides `nixosModules.default`, `homeManagerModules.default`, `overlays.default` (adding `pkgs.yubikey-agent-rs`), `packages.<system>.default`, and `apps.<system>.default`.

Add the flake input (with `inputs.nixpkgs.follows = "nixpkgs"`), import the NixOS module, and enable the service:

```nix
{
  imports = [ inputs.yubikey-agent-rs.nixosModules.default ];

  services.yubikey-agent-rs = {
    enable = true;
    # Optional. When unset, the module uses programs.gnupg.agent.pinentryPackage.
    pinentryPackage = pkgs.pinentry-qt;
  };
}
```

This installs the package, enables `pcscd` with the CCID driver and udev rules, starts one hardened systemd **user** service per login, and points `SSH_AUTH_SOCK` at `$XDG_RUNTIME_DIR/yubikey-agent-rs/yubikey-agent-rs.sock`. No `--serial` is set by default: the agent serves every attached YubiKey and picks up keys plugged in later.

#### Dedicated streams with profiles (personal/work, primary/backup)

Provision each physical YubiKey with the **same slot layout** — both slots in one run:

```bash
yubikey-agent-rs -setup --slot 9a,9c --slot-label 9a=personal,9c=work
# With several keys attached, add --serial <serial> for the key being provisioned.
```

Setup prints one public key per slot, headed by its label. Put every physical key's line (primary first, then backups) into that profile's `publicKeys`, and authorize **every** listed key on the target servers/accounts:

```nix
services.yubikey-agent-rs.profiles = {
  personal = {
    slot = "9a";
    default = true; # every host not routed elsewhere
    publicKeys = [
      "ecdsa-sha2-nistp256 AAAA_REPLACE_WITH_PRIMARY_9A"
      "ecdsa-sha2-nistp256 AAAA_REPLACE_WITH_BACKUP_9A"
    ];
  };
  work = {
    slot = "9c";
    hosts = [ "git.corp.example" "*.corp.example" "10.10.*" ];
    user = "git";
    publicKeys = [
      "ecdsa-sha2-nistp256 AAAA_REPLACE_WITH_PRIMARY_9C"
      "ecdsa-sha2-nistp256 AAAA_REPLACE_WITH_BACKUP_9C"
    ];
  };
};
```

The module then, declaratively:

* runs **one** agent serving `--slots 9a,9c` from **all** attached YubiKeys (no serial filter), so unplugging the primary and plugging in a backup needs no restart or reconfiguration;
* labels identities by profile regardless of the physical key, e.g. `YubiKey #22729491 PIV Slot 9c (work)` in `ssh-add -l`;
* installs each public key as a file and generates SSH `Match` blocks with `IdentityAgent`, `IdentitiesOnly yes`, and one `IdentityFile` per physical key. OpenSSH offers them in order and signs with whichever key is plugged in. The default profile's block excludes every specifically routed pattern, so personal identities are not offered to work hosts.

Host patterns are OpenSSH globs (`*`, `?`) matched against the host name or IP address as typed; CIDR notation is not supported by OpenSSH client patterns — use globs such as `10.10.*`, or SSH host aliases.

For services where several accounts share one host name (personal + work GitHub on `github.com`), host patterns cannot distinguish accounts. Give the non-default profile an alias instead — `aliases.github-work = { hostName = "github.com"; user = "git"; }` — and clone with `git@github-work:org/repo.git`. The generated config routes that alias (`Match originalhost`) to exactly that profile's keys and excludes it from the default profile. A Git `url.<base>.insteadOf` rewrite per organization can map the canonical `git@github.com:org/` prefix onto the alias transparently.

Home Manager users import `inputs.yubikey-agent-rs.homeManagerModules.default` and use the same `services.yubikey-agent-rs` options; public keys and SSH blocks then land in `~/.ssh/yubikey-agent-rs/` and `~/.ssh/config`. The host still needs pcscd (on NixOS: `services.pcscd.enable = true`, or use the NixOS module above which sets it). Other module options include `serial` (single-key restriction), `slots`/`slotLabels` (when not using profiles), `excludeHosts` (patterns handled by another agent/file key, excluded from the default profile), `extraArgs`, `environment`, `setSshAuthSock`, and `generateSshConfig`.

### Running the agent

#### Linux (systemd)

Follow [the manual systemd installation instructions](systemd.md), then add to your shell profile:

```
export SSH_AUTH_SOCK="${XDG_RUNTIME_DIR}/yubikey-agent-rs/yubikey-agent-rs.sock"
```

#### macOS (launchd)

Create `~/Library/LaunchAgents/yubikey-agent-rs.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>yubikey-agent-rs</string>
	<key>ProgramArguments</key>
	<array>
		<string>/usr/local/bin/yubikey-agent-rs</string>
		<string>-l</string>
		<string>/Users/YOU/Library/Caches/yubikey-agent-rs.sock</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
</dict>
</plist>
```

Load it with `launchctl load ~/Library/LaunchAgents/yubikey-agent-rs.plist`, then add to your shell profile:

```
export SSH_AUTH_SOCK="$HOME/Library/Caches/yubikey-agent-rs.sock"
```

#### Windows

Windows has no Unix sockets for OpenSSH; yubikey-agent-rs serves a named pipe instead, which OpenSSH for Windows understands when `SSH_AUTH_SOCK` is set to the pipe path:

```
yubikey-agent-rs.exe -l \\.\pipe\yubikey-agent-rs
setx SSH_AUTH_SOCK \\.\pipe\yubikey-agent-rs
```

PIN prompts on Windows use a `pinentry` program, which you must install yourself (for example the one bundled with Gpg4win) and either put on `PATH` as `pinentry.exe` or point at it with `pinentry-program` in `%APPDATA%\gnupg\gpg-agent.conf`. If no pinentry is found, signing fails with a clear error in the agent log.

To start at login, create a Task Scheduler task ("At log on" trigger) running `yubikey-agent-rs.exe -l \\.\pipe\yubikey-agent-rs`. There is no installer.

## Advanced topics

### Setup options

`-setup` defaults match the classic behavior (Auth slot `9a`, ECDSA P-256, PIN policy `once`, touch policy `always`). They can be changed:

```
yubikey-agent-rs -setup --algorithm ecdsa-p384   # or rsa2048, rsa3072, rsa4096, ed25519
yubikey-agent-rs -setup --slot 9d --pin-policy always --touch-policy cached
yubikey-agent-rs -setup --slot 9a,9c --slot-label 9a=personal,9c=work # both slots, one run
```

RSA-3072/4096 and Ed25519 require firmware 5.7 or newer. On-device RSA-4096 generation takes up to a minute. Multi-slot setup checks that every target slot is empty before changing any credential, then generates one key + certificate per slot with the chosen algorithm/policies and prints each public key under its slot/label heading.

The agent serves **all attached YubiKeys** by default and picks up keys plugged in after it started:

```
yubikey-agent-rs -l PATH --serial 12345678   # only this YubiKey
yubikey-agent-rs -l PATH --slots 9a,9c --slot-label 9a=personal,9c=work # labeled slots
yubikey-agent-rs -l PATH --pinentry-program /path/to/pinentry           # explicit pinentry
```

Setup with more than one YubiKey attached refuses to guess and asks for `--serial` (provisioning is destructive).

### Multiple YubiKeys and SSH configuration

By default, one `yubikey-agent-rs` instance serves every attached YubiKey and every configured slot. It also picks up YubiKeys plugged in after it starts, so no restart is needed when keys are added or removed. List the identities it currently offers with:

```bash
ssh-add -L
```

Each identity's comment identifies the physical device and slot, plus the slot label when `--slot-label` (or a Nix profile) is used:

```text
ecdsa-sha2-nistp384 AAAA... YubiKey #11111111 PIV Slot 9a (personal)
ecdsa-sha2-nistp256 AAAA... YubiKey #22222222 PIV Slot 9a (personal)
ecdsa-sha2-nistp256 AAAA... YubiKey #22222222 PIV Slot 9c (work)
```

OpenSSH offers public keys before requesting a signature, so normally only the key accepted by the server triggers a PIN prompt or touch. With no additional SSH configuration, OpenSSH may try the available identities in agent order.

#### Save each public key

To control which key is used for each host, save the public-key lines separately. These files contain only public keys; private-key operations always remain on the YubiKey.

```bash
mkdir -p ~/.ssh/yubikeys

ssh-add -L | grep 'YubiKey #11111111 PIV Slot 9a' \
  > ~/.ssh/yubikeys/work.pub

ssh-add -L | grep 'YubiKey #22222222 PIV Slot 9a' \
  > ~/.ssh/yubikeys/personal.pub
```

Replace the serial numbers and slot with those shown by `ssh-add -L` or `ssh-add -l` on your system.

#### Select a key for each host

Use `IdentityFile` to select an identity and `IdentitiesOnly yes` to prevent OpenSSH from offering the other agent identities:

```sshconfig
Host github-work
    HostName github.com
    User git
    IdentityFile ~/.ssh/yubikeys/work.pub
    IdentitiesOnly yes

Host github-personal
    HostName github.com
    User git
    IdentityFile ~/.ssh/yubikeys/personal.pub
    IdentitiesOnly yes

Host server.example
    IdentityFile ~/.ssh/yubikeys/work.pub
    IdentitiesOnly yes
```

The host aliases also let the same SSH server be used with different keys, for example with separate GitHub accounts:

```bash
git clone github-work:example/work-repository.git
git clone github-personal:example/personal-repository.git
```

#### Primary and backup YubiKeys for the same stream

Give the primary and backup keys the same slot layout, save each physical key's public-key line for a slot to its own file, authorize all of them on the server, and list every file for that stream (primary first). OpenSSH tries them in order and signs with whichever key is plugged in — swapping keys needs no SSH or agent reconfiguration (do not set `--serial`):

```sshconfig
Match host git.corp.example,*.corp.example,10.10.*
    User git
    IdentityFile ~/.ssh/yubikeys/work-primary.pub
    IdentityFile ~/.ssh/yubikeys/work-backup.pub
    IdentitiesOnly yes
```

The NixOS/Home Manager `profiles` options above generate exactly this (plus a default-profile block excluding the routed patterns).

#### Run one agent instance per YubiKey

For stricter separation, run one filtered instance per physical key, each on its own socket:

```bash
yubikey-agent-rs \
  -l ~/.ssh/yubikey-work.sock \
  --serial 11111111

yubikey-agent-rs \
  -l ~/.ssh/yubikey-personal.sock \
  --serial 22222222
```

Then select the socket in `~/.ssh/config`:

```sshconfig
Host work.example
    IdentityAgent ~/.ssh/yubikey-work.sock

Host personal.example
    IdentityAgent ~/.ssh/yubikey-personal.sock
```

When running multiple instances under systemd, give each instance its own socket and `RuntimeDirectory=`. Combining `IdentityAgent` with `IdentityFile` and `IdentitiesOnly yes` is also possible when an instance serves multiple slots.

#### Select among multiple slots

By default the agent serves slot `9a`. To serve additional slots from every selected YubiKey:

```bash
yubikey-agent-rs -l PATH --slots 9a,9c
```

To serve one slot from one device only:

```bash
yubikey-agent-rs -l PATH --serial 11111111 --slots 9c
```

Each slot appears as a separate identity, such as `YubiKey #11111111 PIV Slot 9a` and `YubiKey #11111111 PIV Slot 9c`. Save the desired identity to a public-key file and select it with `IdentityFile` as shown above.

SSH configuration cannot select an identity by YubiKey serial number or agent comment directly. Use SSH's public-key identity—the `IdentityFile`—or run separate filtered agents and select between them with `IdentityAgent`.

#### Provision multiple YubiKeys

Provision and verify each YubiKey separately, using the same slot layout on each so backup keys are drop-in replacements. When more than one is attached, setup requires `--serial` because provisioning is destructive:

```bash
yubikey-agent-rs -setup --serial 11111111 --slot 9a,9c --slot-label 9a=personal,9c=work
yubikey-agent-rs -setup --serial 22222222 --slot 9a,9c --slot-label 9a=personal,9c=work
```

Keep the public keys printed by each setup run (one per slot), or retrieve them later with `ssh-add -L` while the relevant YubiKey is attached. Every physical key's public keys must be authorized wherever they should work.

### Coexisting with other `ssh-agent`s

It's possible to configure `ssh-agent`s on a per-host basis. For example, to only use `yubikey-agent-rs` when connecting to `example.com`, add to `~/.ssh/config` instead of setting `SSH_AUTH_SOCK`:

```
Host example.com
    IdentityAgent /path/to/yubikey-agent-rs.sock
```

### Conflicts with `gpg-agent` and YubiKey Manager

yubikey-agent-rs holds its PC/SC session so the YubiKey caches the PIN verification after first use. Other applications (gpg-agent, YubiKey Manager) may be unable to use the PIV applet meanwhile. To release the YubiKey without stopping the agent:

```
ssh-add -D          # any platform
kill -HUP <pid>     # Unix; with systemd: systemctl --user reload yubikey-agent-rs
```

The next SSH operation reconnects automatically. On macOS with a YubiKey 5 the session is released after every operation (the PIN cache persists there), so this dance is rarely needed. FIDO2 is never affected.

### Changing PIN and PUK

Use YubiKey Manager. `yubikey-agent-rs -setup` sets the PUK to the same value as the PIN.

```
killall -HUP yubikey-agent-rs
ykman piv access change-pin
ykman piv access change-puk
```

### Unblocking the PIN with the PUK

After three wrong PIN tries the PIN locks; unblock it with the PUK (= PIN, as set by `-setup`):

```
ykman piv access unblock-pin
```

If the PUK is also locked (three wrong tries), the keys are irrecoverable. Reset the PIV applet and start over with `yubikey-agent-rs -setup -really-delete-all-piv-keys`.

### Manual setup and technical details

yubikey-agent-rs only officially supports YubiKeys set up with `yubikey-agent-rs -setup`. In practice, any YubiKey PIV key + certificate (RSA, ECDSA P-256/P-384, or Ed25519) in a served slot works at runtime, with any PIN and touch policy — skip setup and use `ssh-add -L` to view the public key.

`-setup` generates a random management key and stores it in PIN-protected metadata on the device, so tools like `ykman` can manage the key after PIN verification. On firmware 5.7+ the management key is AES-192 (3DES on older firmware).

### Notes and limitations

* Setup works across firmware generations: AES-192 management keys on firmware 5.7+, 3DES on older firmware.
* Multiple attached YubiKeys, `--slots`, key types RSA-3072/4096 and Ed25519, P-384, and Windows named-pipe support are available.
* YubiKey **NEO** and non-Yubico PIV tokens are not supported (the Rust `yubikey` crate is YubiKey-specific).
* PC/SC sessions are shared-mode per operation rather than one held transaction; other apps can interleave, and `ssh-add -D` drops the cached handles. Note the underlying Rust crate keeps the verified PIN in process memory for reconnects after first use.
* Legacy `ssh-rsa` (SHA-1) signatures: when a client requests RSA signing without SHA-2 flags, the agent answers with `rsa-sha2-512` (the Rust SSH stack cannot encode `ssh-rsa` signatures). Modern OpenSSH always negotiates SHA-2 for RSA.

### Alternatives

Native FIDO2 SSH keys, `gpg-agent` with OpenPGP applet keys, PKCS#11 via `ssh-add -s`, Secure Enclave agents (Secretive, SeKey), and `pivy-agent` cover neighboring designs; yubikey-agent-rs focuses on the PIV applet with a one-command setup, PIN entry via `pinentry` at use time, and a stock SSH public key that works everywhere.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.
