{ lib }:

let
  slotRegex = "(9a|9c|9d|9e|8[2-9]|9[0-5])";
  profileNameRegex = "[A-Za-z0-9][A-Za-z0-9._-]*";
  slotLabelRegex = "[A-Za-z0-9][A-Za-z0-9 ._-]*";

  slotType = lib.types.strMatching slotRegex;
  hostPatternType = lib.types.strMatching "[^,! ]+";

  aliasType = lib.types.submodule {
    options = {
      hostName = lib.mkOption {
        type = lib.types.str;
        example = "github.com";
        description = "Real host name this SSH alias connects to.";
      };
      user = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "git";
        description = "Remote user for this alias (defaults to the profile's user).";
      };
      port = lib.mkOption {
        type = lib.types.nullOr lib.types.port;
        default = null;
        description = "Remote port for this alias.";
      };
    };
  };

  profileType = lib.types.submodule {
    options = {
      slot = lib.mkOption {
        type = slotType;
        example = "9c";
        description = ''
          PIV slot carrying this profile on every physical YubiKey, for
          example "9a" for personal and "9c" for work.
        '';
      };

      hosts = lib.mkOption {
        type = lib.types.listOf hostPatternType;
        default = [ ];
        example = [
          "git.corp.example"
          "*.corp.example"
          "10.10.*"
        ];
        description = ''
          OpenSSH host patterns routed to this profile. Patterns are shell
          globs matched against the target host name or IP address as given
          on the ssh command line (CIDR notation is not supported by
          OpenSSH client patterns; use globs such as "10.10.*").
        '';
      };

      aliases = lib.mkOption {
        type = lib.types.attrsOf aliasType;
        default = { };
        example = lib.literalExpression ''
          {
            github-work = {
              hostName = "github.com";
              user = "git";
            };
          }
        '';
        description = ''
          SSH host aliases routed to this profile, for services where
          several accounts share one host name (for example personal and
          work GitHub accounts on github.com). Each alias generates a
          Host block plus a Match originalhost block selecting exactly
          this profile's keys, and the default profile excludes these
          aliases. Use the alias in place of the host name, e.g.
          `git clone git@github-work:org/repo.git`.
        '';
      };

      publicKeys = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        example = [ "ecdsa-sha2-nistp256 AAAA... primary" ];
        description = ''
          OpenSSH public key lines for this profile's slot, one per physical
          YubiKey (primary first, then backups). ssh offers them in order
          and uses whichever key is currently plugged in, so swapping in a
          backup YubiKey needs no reconfiguration. Every listed key must
          also be authorized on the target servers. Get the lines from
          `ssh-add -L` with the corresponding YubiKey plugged in.
        '';
      };

      default = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Use this profile for every host not routed to another profile.
          At most one profile may be the default.
        '';
      };

      user = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "git";
        description = "Remote user written into this profile's generated SSH block.";
      };
    };
  };

  profileList = cfg: lib.mapAttrsToList (name: profile: profile // { inherit name; }) cfg.profiles;

  routedProfiles =
    cfg:
    lib.filter (p: p.publicKeys != [ ] && (p.default || p.hosts != [ ] || p.aliases != { })) (
      profileList cfg
    );

  effectiveSlots =
    cfg: if cfg.profiles == { } then cfg.slots else lib.unique (map (p: p.slot) (profileList cfg));

  effectiveSlotLabels =
    cfg: cfg.slotLabels // lib.listToAttrs (map (p: lib.nameValuePair p.slot p.name) (profileList cfg));

  agentArgs =
    cfg: socketArg: pinentryProgram:
    [
      "-l"
      socketArg
      "--slots"
      (lib.concatStringsSep "," (effectiveSlots cfg))
    ]
    ++ lib.optionals (effectiveSlotLabels cfg != { }) [
      "--slot-label"
      (lib.concatStringsSep "," (
        lib.mapAttrsToList (slot: label: "${slot}=${label}") (effectiveSlotLabels cfg)
      ))
    ]
    ++ lib.optionals (cfg.serial != null) [
      "--serial"
      (toString cfg.serial)
    ]
    ++ lib.optionals (pinentryProgram != null) [
      "--pinentry-program"
      pinentryProgram
    ]
    ++ cfg.extraArgs;

  publicKeyFileName = profileName: index: "${profileName}-${toString (index + 1)}.pub";

  publicKeyText = key: if lib.hasSuffix "\n" key then key else "${key}\n";

  specificPatterns =
    cfg: lib.concatLists (map (p: p.hosts) (lib.filter (p: !p.default) (routedProfiles cfg)));

  # Hosts never claimed by the default profile: its routed counterparts
  # plus hosts managed completely outside these profiles (another
  # agent or a file key), whose IdentityFile set must stay exclusive.
  defaultExcludedPatterns = cfg: (specificPatterns cfg) ++ cfg.excludeHosts;

  sshAliasBlocks =
    cfg:
    lib.concatMap (
      p:
      lib.mapAttrsToList (alias: a: {
        inherit alias;
        inherit (a) hostName port;
        user = if a.user != null then a.user else p.user;
        profile = p.name;
      }) p.aliases
    ) (routedProfiles cfg);

  # Routed identity blocks per profile: a Match host block for
  # hosts/default plus a Match originalhost block for aliases sharing a
  # canonical host name with other accounts. `pubkeyBase` is the absolute
  # directory the caller installs the public key files into.
  sshBlocks =
    cfg: pubkeyBase:
    let
      aliases = map (b: b.alias) (sshAliasBlocks cfg);
    in
    lib.concatMap (
      p:
      let
        identityFiles = lib.imap0 (i: _: "${pubkeyBase}/${publicKeyFileName p.name i}") p.publicKeys;
        patterns =
          if p.default then
            # Exclude every specifically routed or externally managed
            # pattern so IdentityFile entries from the default profile
            # never leak into dedicated streams.
            map (pattern: "!${pattern}") (defaultExcludedPatterns cfg) ++ [ "*" ]
          else
            p.hosts;
        defaultHeader =
          "Match host ${lib.concatStringsSep "," patterns}"
          +
            lib.optionalString (p.default && aliases != [ ])
              " originalhost ${lib.concatStringsSep "," (map (alias: "!${alias}") aliases ++ [ "*" ])}";
      in
      lib.optional (p.default || p.hosts != [ ]) {
        inherit (p) name user;
        header = defaultHeader;
        inherit identityFiles;
      }
      ++ lib.optional (p.aliases != { }) {
        name = "${p.name}-alias";
        inherit (p) user;
        header = "Match originalhost ${lib.concatStringsSep "," (lib.attrNames p.aliases)}";
        inherit identityFiles;
      }
    ) (routedProfiles cfg);

  renderSshBlock =
    identityAgent: block:
    lib.concatStringsSep "\n" (
      [ block.header ]
      ++ lib.optional (block.user != null) "  User ${block.user}"
      ++ [
        "  IdentityAgent ${identityAgent}"
        "  IdentitiesOnly yes"
      ]
      ++ map (file: "  IdentityFile ${file}") block.identityFiles
    );

  renderSshAliasBlock =
    block:
    lib.concatStringsSep "\n" (
      [
        "Host ${block.alias}"
        "  HostName ${block.hostName}"
      ]
      ++ lib.optional (block.user != null) "  User ${block.user}"
      ++ lib.optional (block.port != null) "  Port ${toString block.port}"
    );

  renderSshConfig =
    cfg: pubkeyBase: identityAgent:
    lib.concatMapStringsSep "\n\n" renderSshAliasBlock (sshAliasBlocks cfg)
    + lib.optionalString (sshAliasBlocks cfg != [ ]) "\n\n"
    + lib.concatMapStringsSep "\n\n" (renderSshBlock identityAgent) (sshBlocks cfg pubkeyBase)
    + "\n";

  assertions =
    cfg:
    let
      profiles = profileList cfg;
      slots = map (p: p.slot) profiles;
      specific = lib.concatLists (map (p: p.hosts) (lib.filter (p: !p.default) profiles));
      excluded = specific ++ cfg.excludeHosts;
      aliases = lib.concatMap (p: lib.attrNames p.aliases) profiles;
    in
    [
      {
        assertion = lib.all (name: builtins.match profileNameRegex name != null) (
          lib.attrNames cfg.profiles
        );
        message = "services.yubikey-agent-rs: profile names must match ${profileNameRegex} (they are used as slot labels and file names).";
      }
      {
        assertion = lib.all (slot: builtins.match slotRegex slot != null) (lib.attrNames cfg.slotLabels);
        message = "services.yubikey-agent-rs: slotLabels keys must be PIV slots such as \"9a\" or \"9c\".";
      }
      {
        assertion = lib.all (label: builtins.match slotLabelRegex label != null) (
          lib.attrValues cfg.slotLabels
        );
        message = "services.yubikey-agent-rs: slotLabels values must match ${slotLabelRegex}.";
      }
      {
        assertion = lib.length slots == lib.length (lib.unique slots);
        message = "services.yubikey-agent-rs: each PIV slot may belong to only one profile.";
      }
      {
        assertion = lib.length (lib.filter (p: p.default) profiles) <= 1;
        message = "services.yubikey-agent-rs: at most one profile may set default = true.";
      }
      {
        assertion = lib.length excluded == lib.length (lib.unique excluded);
        message = "services.yubikey-agent-rs: host patterns must not repeat across profiles' hosts and excludeHosts.";
      }
      {
        assertion = lib.length aliases == lib.length (lib.unique aliases);
        message = "services.yubikey-agent-rs: each SSH alias may belong to only one profile.";
      }
      {
        assertion = lib.all (alias: builtins.match profileNameRegex alias != null) aliases;
        message = "services.yubikey-agent-rs: SSH alias names must match ${profileNameRegex}.";
      }
      {
        assertion =
          !cfg.generateSshConfig
          || lib.all (p: (p.default || p.hosts != [ ] || p.aliases != { }) -> p.publicKeys != [ ]) profiles;
        message = "services.yubikey-agent-rs: profiles with hosts, aliases or default = true need publicKeys (primary + backup keys) so ssh can select the right slot; or set generateSshConfig = false.";
      }
      {
        assertion = effectiveSlots cfg != [ ];
        message = "services.yubikey-agent-rs: at least one slot must be served.";
      }
      {
        assertion =
          builtins.match "[A-Za-z0-9][A-Za-z0-9._-]*" cfg.runtimeDirectory != null
          && builtins.match "[A-Za-z0-9][A-Za-z0-9._-]*" cfg.socketName != null;
        message = "services.yubikey-agent-rs: runtimeDirectory and socketName must be single path components.";
      }
    ];

  mkOptions =
    { pkgs }:
    {
      enable = lib.mkEnableOption "seamless ssh-agent for YubiKeys";

      package = lib.mkOption {
        type = lib.types.package;
        default = pkgs."yubikey-agent-rs" or (pkgs.callPackage ./package.nix { });
        defaultText = lib.literalExpression "pkgs.yubikey-agent-rs";
        description = "The yubikey-agent-rs package to use.";
      };

      serial = lib.mkOption {
        type = lib.types.nullOr lib.types.int;
        default = null;
        example = 22729491;
        description = ''
          Restrict the agent to the YubiKey with this serial number.
          Leave unset (the default) to serve every attached YubiKey, so a
          backup key can be swapped in without reconfiguration.
        '';
      };

      slots = lib.mkOption {
        type = lib.types.listOf slotType;
        default = [ "9a" ];
        example = [
          "9a"
          "9c"
        ];
        description = ''
          PIV slots served by the agent when no profiles are defined.
          When profiles are defined, the served slots are the union of the
          profile slots and this option is ignored.
        '';
      };

      slotLabels = lib.mkOption {
        type = lib.types.attrsOf lib.types.str;
        default = { };
        example = {
          "9a" = "personal";
          "9c" = "work";
        };
        description = ''
          Human-readable label per slot, shown in `ssh-add -l` identity
          comments. Profile names automatically label their slots and take
          precedence over this option.
        '';
      };

      profiles = lib.mkOption {
        type = lib.types.attrsOf profileType;
        default = { };
        example = lib.literalExpression ''
          {
            personal = {
              slot = "9a";
              default = true;
              publicKeys = [ "ecdsa-sha2-nistp256 AAAA... primary-9a" "ecdsa-sha2-nistp256 AAAA... backup-9a" ];
            };
            work = {
              slot = "9c";
              hosts = [ "git.corp.example" "*.corp.example" "10.10.*" ];
              user = "git";
              publicKeys = [ "ecdsa-sha2-nistp256 AAAA... primary-9c" "ecdsa-sha2-nistp256 AAAA... backup-9c" ];
            };
          }
        '';
        description = ''
          Named key profiles mapping a PIV slot to a dedicated SSH stream.
          The agent serves the union of profile slots from every attached
          YubiKey, labels identities with the profile name, and (with
          generateSshConfig) routes each profile's hosts to exactly that
          slot's public keys on whichever physical key is plugged in.
        '';
      };

      excludeHosts = lib.mkOption {
        type = lib.types.listOf hostPatternType;
        default = [ ];
        example = [ "git.internal.example" ];
        description = ''
          OpenSSH host patterns handled outside these profiles (another
          agent or a file key). They are excluded from the default
          profile's generated Match block, so the default profile's
          identities are never offered to them.
        '';
      };

      pinentryPackage = lib.mkOption {
        type = lib.types.nullOr lib.types.package;
        default = null;
        example = lib.literalExpression "pkgs.pinentry-qt";
        description = ''
          Pinentry package used for PIN prompts. Its main program is passed
          to the agent as --pinentry-program. When null, the platform's
          configured gpg-agent pinentry is used where available, otherwise
          the agent resolves one from gpg-agent.conf / PATH at runtime.
        '';
      };

      runtimeDirectory = lib.mkOption {
        type = lib.types.str;
        default = "yubikey-agent-rs";
        description = "Runtime directory (under $XDG_RUNTIME_DIR) holding the agent socket.";
      };

      socketName = lib.mkOption {
        type = lib.types.str;
        default = "yubikey-agent-rs.sock";
        description = "File name of the agent socket inside runtimeDirectory.";
      };

      extraArgs = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "Extra command line arguments passed to the agent.";
      };

      environment = lib.mkOption {
        type = lib.types.attrsOf lib.types.str;
        default = { };
        example = {
          RUST_LOG = "debug";
        };
        description = "Environment variables set for the agent service.";
      };

      setSshAuthSock = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = ''
          Point SSH_AUTH_SOCK at this agent. Disable if another agent owns
          SSH_AUTH_SOCK and hosts reach this agent only via the generated
          IdentityAgent configuration.
        '';
      };

      generateSshConfig = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = ''
          Generate SSH client configuration routing each profile's hosts to
          that profile's slot (Match blocks with IdentityAgent,
          IdentitiesOnly and one IdentityFile per physical YubiKey).
        '';
      };
    };
in
{
  inherit
    agentArgs
    assertions
    effectiveSlotLabels
    effectiveSlots
    mkOptions
    profileList
    publicKeyFileName
    publicKeyText
    renderSshBlock
    renderSshConfig
    routedProfiles
    sshAliasBlocks
    sshBlocks
    ;
}
