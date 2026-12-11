# Manual Linux setup with systemd

Note: this is usually only necessary in case your distribution doesn't already
provide a yubikey-agent-rs as a package.

NixOS users do not need this manual setup: import the flake's
`nixosModules.default` and set `services.yubikey-agent-rs.enable = true`
(see the README's "NixOS and Home Manager" section).

First, install a Rust toolchain and the PC/SC development library
(`libpcsclite-dev` on Debian/Ubuntu, `pcsclite` on Arch; Nix users can use
`nix build` / `nix develop` from this repo's flake), build `yubikey-agent-rs` and
place it in `$PATH`.

```text
$ git clone git@github.com:IniterWorker/yubikey-agent-rs.git && cd yubikey-agent-rs
$ cargo build --release && sudo cp target/release/yubikey-agent-rs /usr/local/bin/
```

Make sure you have a `pinentry` program that works for you (terminal-based or graphical) in `$PATH`.

Use `yubikey-agent-rs -setup` to create a new key on the YubiKey. To provision
several dedicated slots in one run (for example personal on `9a`, work on `9c`):

```text
$ yubikey-agent-rs -setup --slot 9a,9c --slot-label 9a=personal,9c=work
```

When serving more than slot `9a`, extend the unit's `ExecStart=` with the same
slots/labels, for example `--slots 9a,9c --slot-label 9a=personal,9c=work`.

Then, create a systemd user service at `~/.config/systemd/user/yubikey-agent-rs.service`
with the contents of [yubikey-agent-rs.service](contrib/systemd/user/yubikey-agent-rs.service).

Depending on your distribution (`systemd <=239` or no user namespace support),
you might need to edit the `ExecStart=` line and some of the sandboxing
options.

Refresh systemd, make sure that the PC/SC daemon is available, and start the yubikey-agent-rs.

```text
$ systemctl daemon-reload --user
$ sudo systemctl enable --now pcscd.socket
$ systemctl --user enable --now yubikey-agent-rs
```

Finally, add the following line to your shell profile and restart it.

```
export SSH_AUTH_SOCK="${XDG_RUNTIME_DIR}/yubikey-agent-rs/yubikey-agent-rs.sock"
```

To release the YubiKey for other applications (e.g. YubiKey Manager) without
stopping the agent, run `ssh-add -D` or `systemctl --user reload yubikey-agent-rs`.
