{
  config,
  lib,
  pkgs,
  ...
}:

let
  common = import ./common.nix { inherit lib; };
  cfg = config.services.yubikey-agent-rs;

  pinentryPackage =
    if cfg.pinentryPackage != null then
      cfg.pinentryPackage
    else
      config.programs.gnupg.agent.pinentryPackage;
  pinentryProgram = if pinentryPackage != null then lib.getExe pinentryPackage else null;

  socketArg = "%t/${cfg.runtimeDirectory}/${cfg.socketName}";
  # %i is OpenSSH's user-ID token; this resolves to the same path systemd's
  # %t gives the service for the invoking user.
  sshSocket = "/run/user/%i/${cfg.runtimeDirectory}/${cfg.socketName}";
  pubkeyBase = "/etc/yubikey-agent-rs/keys";
  routed = common.routedProfiles cfg;
in
{
  options.services.yubikey-agent-rs = common.mkOptions { inherit pkgs; };

  config = lib.mkIf cfg.enable (
    lib.mkMerge [
      {
        assertions = common.assertions cfg;

        environment.systemPackages = [ cfg.package ];

        # pcscd with the CCID driver and udev rules is required for the
        # agent to reach any YubiKey.
        services.pcscd.enable = true;

        systemd.user.services.yubikey-agent-rs = {
          description = "Seamless ssh-agent for YubiKeys";
          wantedBy = [ "default.target" ];
          path = lib.optional (pinentryPackage != null) pinentryPackage ++ [ pkgs.libnotify ];
          environment = cfg.environment;
          serviceConfig = {
            ExecStart = "${lib.getExe cfg.package} ${
              lib.escapeShellArgs (common.agentArgs cfg socketArg pinentryProgram)
            }";
            ExecReload = "${lib.getExe' pkgs.procps "kill"} -HUP $MAINPID";
            IPAddressDeny = "any";
            RestrictAddressFamilies = "AF_UNIX";
            RestrictNamespaces = "yes";
            RestrictRealtime = "yes";
            RestrictSUIDSGID = "yes";
            LockPersonality = "yes";
            SystemCallFilter = [
              "@system-service"
              "~@privileged @resources"
            ];
            SystemCallErrorNumber = "EPERM";
            SystemCallArchitectures = "native";
            NoNewPrivileges = "yes";
            KeyringMode = "private";
            UMask = "0177";
            RuntimeDirectory = cfg.runtimeDirectory;
          };
        };
      }

      (lib.mkIf cfg.setSshAuthSock {
        environment.extraInit = ''
          if [ -z "$SSH_AUTH_SOCK" -a -n "$XDG_RUNTIME_DIR" ]; then
            export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/${cfg.runtimeDirectory}/${cfg.socketName}"
          fi
        '';
      })

      (lib.mkIf (cfg.generateSshConfig && routed != [ ]) {
        environment.etc = lib.listToAttrs (
          lib.concatMap (
            p:
            lib.imap0 (
              i: key:
              lib.nameValuePair "yubikey-agent-rs/keys/${common.publicKeyFileName p.name i}" {
                text = common.publicKeyText key;
                mode = "0644";
              }
            ) p.publicKeys
          ) routed
        );

        programs.ssh.extraConfig = common.renderSshConfig cfg pubkeyBase sshSocket;
      })
    ]
  );
}
