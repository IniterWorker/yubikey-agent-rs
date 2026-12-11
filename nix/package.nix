{
  lib,
  stdenv,
  rustPlatform,
  pkg-config,
  pcsclite,
  libnotify,
  procps,
}:

let
  cargoToml = lib.importTOML ../Cargo.toml;
in
rustPlatform.buildRustPackage {
  pname = "yubikey-agent-rs";
  inherit (cargoToml.package) version;

  src = ../.;
  cargoLock.lockFile = ../Cargo.lock;

  nativeBuildInputs = [ pkg-config ];
  buildInputs = lib.optionals stdenv.hostPlatform.isLinux [ pcsclite ];

  # `notify-send` is not guaranteed to be on a systemd user service's PATH.
  postPatch = lib.optionalString stdenv.hostPlatform.isLinux ''
    substituteInPlace src/notify.rs \
      --replace-fail 'Command::new("notify-send")' 'Command::new("${lib.getExe libnotify}")'
  '';

  postInstall = lib.optionalString stdenv.hostPlatform.isLinux ''
    install -Dm0444 contrib/systemd/user/yubikey-agent-rs.service \
      $out/lib/systemd/user/yubikey-agent-rs.service
    substituteInPlace $out/lib/systemd/user/yubikey-agent-rs.service \
      --replace-fail 'ExecStart=yubikey-agent-rs' "ExecStart=$out/bin/yubikey-agent-rs" \
      --replace-fail 'ExecReload=/bin/kill' 'ExecReload=${lib.getExe' procps "kill"}'
  '';

  # Tests include a mock-device agent socket test; no hardware needed.
  doCheck = true;

  meta = {
    description = "Seamless ssh-agent for YubiKeys";
    homepage = "https://github.com/IniterWorker/yubikey-agent-rs";
    license = with lib.licenses; [
      mit
      asl20
    ];
    mainProgram = "yubikey-agent-rs";
    platforms = lib.platforms.linux ++ lib.platforms.darwin;
  };
}
