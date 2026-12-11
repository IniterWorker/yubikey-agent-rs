{
  description = "yubikey-agent-rs — seamless ssh-agent for YubiKeys (Rust)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (pkgs: {
        default = pkgs.rustPlatform.buildRustPackage {
          pname = "yubikey-agent-rs";
          version = "0.2.0";
          src = ./.;
          cargoLock.lockFile = ./Cargo.lock;
          nativeBuildInputs = [ pkgs.pkg-config ];
          buildInputs = pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [ pkgs.pcsclite ];
          # Tests include a mock-device agent socket test; no hardware needed.
          doCheck = true;
          meta = {
            description = "Seamless ssh-agent for YubiKeys";
            mainProgram = "yubikey-agent-rs";
            license = with pkgs.lib.licenses; [ mit asl20 ];
          };
        };
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages =
            [
              pkgs.cargo
              pkgs.rustc
              pkgs.rustfmt
              pkgs.clippy
              pkgs.rust-analyzer
              pkgs.pkg-config
              # Runtime / hardware test tools
              pkgs.yubikey-manager
              pkgs.openssh
            ]
            ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [
              pkgs.libnotify # notify-send (touch notification)
              pkgs.pinentry-curses
            ];

          buildInputs = pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [ pkgs.pcsclite ];

          # Cargo-built binaries in the shell need libpcsclite at runtime.
          LD_LIBRARY_PATH = pkgs.lib.optionalString pkgs.stdenv.hostPlatform.isLinux (
            pkgs.lib.makeLibraryPath [ pkgs.pcsclite ]
          );

          shellHook = ''
            echo "yubikey-agent-rs dev shell: $(rustc --version)"
            echo "  cargo build / cargo test"
            echo "  pcscd must be running for hardware access (services.pcscd.enable on NixOS)"
          '';
        };
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt-rfc-style);
    };
}
