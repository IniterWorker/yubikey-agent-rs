{
  description = "yubikey-agent-rs — seamless ssh-agent for YubiKeys (Rust)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    home-manager = {
      url = "github:nix-community/home-manager";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      home-manager,
    }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      testProfiles = {
        personal = {
          slot = "9a";
          default = true;
          publicKeys = [
            "ecdsa-sha2-nistp256 AAAA-personal-primary"
            "ecdsa-sha2-nistp256 AAAA-personal-backup"
          ];
        };
        work = {
          slot = "9c";
          hosts = [
            "git.corp.example"
            "*.corp.example"
            "10.10.*"
          ];
          aliases.github-work = {
            hostName = "github.com";
            user = "git";
          };
          user = "git";
          publicKeys = [
            "ecdsa-sha2-nistp256 AAAA-work-primary"
            "ecdsa-sha2-nistp256 AAAA-work-backup"
          ];
        };
      };

      mkChecks =
        pkgs:
        let
          inherit (pkgs.stdenv.hostPlatform) system;
          nixosEval = nixpkgs.lib.nixosSystem {
            inherit system;
            modules = [
              self.nixosModules.default
              {
                services.yubikey-agent-rs = {
                  enable = true;
                  pinentryPackage = pkgs.pinentry-curses;
                  profiles = testProfiles;
                  excludeHosts = [ "git.k8s.home" ];
                };
                system.stateVersion = "24.11";
              }
            ];
          };
          hmEval = home-manager.lib.homeManagerConfiguration {
            inherit pkgs;
            modules = [
              self.homeManagerModules.default
              {
                home = {
                  username = "tester";
                  homeDirectory = "/home/tester";
                  stateVersion = "24.11";
                };
                services.yubikey-agent-rs = {
                  enable = true;
                  pinentryPackage = pkgs.pinentry-curses;
                  profiles = testProfiles;
                  excludeHosts = [ "git.k8s.home" ];
                };
              }
            ];
          };
        in
        {
          package = self.packages.${system}.default;
        }
        // nixpkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          modules =
            pkgs.runCommand "yubikey-agent-rs-module-check"
              {
                nixosExecStart = nixosEval.config.systemd.user.services.yubikey-agent-rs.serviceConfig.ExecStart;
                nixosSshConfig = nixosEval.config.programs.ssh.extraConfig;
                hmUnitText = hmEval.config.systemd.user.services.yubikey-agent-rs.Service.ExecStart;
                hmSshConfig = hmEval.config.home.file.".ssh/config".text;
                passAsFile = [
                  "nixosExecStart"
                  "nixosSshConfig"
                  "hmUnitText"
                  "hmSshConfig"
                ];
              }
              ''
                set -eu
                grep -F -- '--slots 9a,9c' "$nixosExecStartPath"
                grep -F -- '--slot-label' "$nixosExecStartPath"
                grep -F '9a=personal,9c=work' "$nixosExecStartPath"
                grep -F -- '--pinentry-program /nix/store/' "$nixosExecStartPath"
                grep -F 'Match host git.corp.example,*.corp.example,10.10.*' "$nixosSshConfigPath"
                grep -F 'Host github-work' "$nixosSshConfigPath"
                grep -F 'Match originalhost github-work' "$nixosSshConfigPath"
                grep -F 'Match host !git.corp.example,!*.corp.example,!10.10.*,!git.k8s.home,* originalhost !github-work,*' "$nixosSshConfigPath"
                grep -F 'User git' "$nixosSshConfigPath"
                grep -F 'IdentityFile /etc/yubikey-agent-rs/keys/work-1.pub' "$nixosSshConfigPath"
                grep -F 'IdentityFile /etc/yubikey-agent-rs/keys/work-2.pub' "$nixosSshConfigPath"
                grep -F 'IdentityFile /etc/yubikey-agent-rs/keys/personal-2.pub' "$nixosSshConfigPath"
                grep -F 'IdentityAgent /run/user/%i/yubikey-agent-rs/yubikey-agent-rs.sock' "$nixosSshConfigPath"

                grep -F -- '--slots 9a,9c' "$hmUnitTextPath"
                grep -F -- '--slot-label' "$hmUnitTextPath"
                grep -F '9a=personal,9c=work' "$hmUnitTextPath"
                grep -F 'Match host git.corp.example,*.corp.example,10.10.*' "$hmSshConfigPath"
                grep -F 'Host github-work' "$hmSshConfigPath"
                grep -F 'Match originalhost github-work' "$hmSshConfigPath"
                grep -F 'originalhost !github-work,*' "$hmSshConfigPath"
                grep -F 'IdentityFile /home/tester/.ssh/yubikey-agent-rs/work-2.pub' "$hmSshConfigPath"
                grep -F 'IdentityFile /home/tester/.ssh/yubikey-agent-rs/personal-1.pub' "$hmSshConfigPath"
                mkdir -p $out
                echo ok > $out/ok
              '';
        };
    in
    {
      packages = forAllSystems (
        pkgs:
        let
          package = pkgs.callPackage ./nix/package.nix { };
        in
        {
          default = package;
          yubikey-agent-rs = package;
        }
      );

      apps = forAllSystems (
        pkgs:
        let
          package = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
        in
        {
          default = {
            type = "app";
            program = nixpkgs.lib.getExe package;
            meta = package.meta;
          };
          yubikey-agent-rs = self.apps.${pkgs.stdenv.hostPlatform.system}.default;
        }
      );

      overlays.default = final: _prev: {
        yubikey-agent-rs = final.callPackage ./nix/package.nix { };
      };

      nixosModules = {
        default = ./nix/nixos.nix;
        yubikey-agent-rs = ./nix/nixos.nix;
      };

      homeManagerModules = {
        default = ./nix/home-manager.nix;
        yubikey-agent-rs = ./nix/home-manager.nix;
      };

      checks = forAllSystems mkChecks;

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = [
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
