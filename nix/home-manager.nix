{
  config,
  lib,
  pkgs,
  ...
}:

let
  common = import ./common.nix { inherit lib; };
  cfg = config.services.yubikey-agent-rs;
  gpgAgent = config.services.gpg-agent;

  pinentryPackage =
    if cfg.pinentryPackage != null then
      cfg.pinentryPackage
    else if gpgAgent.enable then
      gpgAgent.pinentry.package
    else
      null;
  pinentryProgram =
    if cfg.pinentryPackage != null then
      lib.getExe cfg.pinentryPackage
    else if pinentryPackage != null then
      lib.getExe' pinentryPackage gpgAgent.pinentry.program
    else
      null;

  socketArg = "%t/${cfg.runtimeDirectory}/${cfg.socketName}";
  sshSocket = "/run/user/%i/${cfg.runtimeDirectory}/${cfg.socketName}";
  pubkeyRelBase = ".ssh/yubikey-agent-rs";
  pubkeyBase = "${config.home.homeDirectory}/${pubkeyRelBase}";
  routed = common.routedProfiles cfg;
in
{
  options.services.yubikey-agent-rs = common.mkOptions { inherit pkgs; };

  config = lib.mkIf cfg.enable (
    lib.mkMerge [
      {
        assertions = (common.assertions cfg) ++ [
          {
            assertion = pkgs.stdenv.hostPlatform.isLinux;
            message = "services.yubikey-agent-rs: the Home Manager module currently supports Linux (systemd user services) only.";
          }
        ];

        home.packages = [ cfg.package ];

        # The host must run pcscd with the CCID driver; on NixOS that is
        # `services.pcscd.enable = true` (the NixOS module in this flake
        # sets it for you). Home Manager cannot enable system services.
        systemd.user.services.yubikey-agent-rs = {
          Unit.Description = "Seamless ssh-agent for YubiKeys";
          Service = {
            ExecStart = "${lib.getExe cfg.package} ${
              lib.escapeShellArgs (common.agentArgs cfg socketArg pinentryProgram)
            }";
            ExecReload = "${lib.getExe' pkgs.procps "kill"} -HUP $MAINPID";
            Environment = lib.mapAttrsToList (name: value: "${name}=${value}") cfg.environment;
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
          Install.WantedBy = [ "default.target" ];
        };
      }

      (lib.mkIf cfg.setSshAuthSock {
        home.sessionVariables.SSH_AUTH_SOCK = "$XDG_RUNTIME_DIR/${cfg.runtimeDirectory}/${cfg.socketName}";
      })

      (lib.mkIf (cfg.generateSshConfig && routed != [ ]) {
        home.file = lib.listToAttrs (
          lib.concatMap (
            p:
            lib.imap0 (
              i: key:
              lib.nameValuePair "${pubkeyRelBase}/${common.publicKeyFileName p.name i}" {
                text = common.publicKeyText key;
              }
            ) p.publicKeys
          ) routed
        );

        programs.ssh = {
          enable = true;
          settings = lib.listToAttrs (
            map (
              block:
              lib.nameValuePair block.alias (
                {
                  HostName = block.hostName;
                }
                // lib.optionalAttrs (block.user != null) { User = block.user; }
                // lib.optionalAttrs (block.port != null) { Port = block.port; }
              )
            ) (common.sshAliasBlocks cfg)
            ++ map (
              block:
              lib.nameValuePair "yubikey-agent-rs-${block.name}" (
                {
                  inherit (block) header;
                  IdentityAgent = sshSocket;
                  IdentitiesOnly = true;
                  IdentityFile = block.identityFiles;
                }
                // lib.optionalAttrs (block.user != null) { User = block.user; }
              )
            ) (common.sshBlocks cfg pubkeyBase)
          );
        };
      })
    ]
  );
}
