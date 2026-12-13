# NixOS module for the local Roborock server.
#
# The non-secret settings are written to config.toml in the Nix store. Secrets
# never enter the store. They are passed to the service as systemd credentials
# and referenced from config.toml with the "_file" variants of their keys.
self:

{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.roborock-local-server;

  settingsFormat = pkgs.formats.toml { };

  serviceName = "roborock-local-server";
  stateDirectory = "/var/lib/${serviceName}";
  credentialsDirectory = "/run/credentials/${serviceName}.service";

  # Secrets that are passed as systemd credentials, keyed by credential name.
  # Each entry lists the source file on the host and the config key that
  # receives the path of the credential.
  credentials = lib.filterAttrs (_: credential: credential.source != null) {
    admin_password_hash = {
      source = cfg.adminPasswordHashFile;
      section = "admin";
      key = "password_hash_file";
    };
    admin_session_secret = {
      source = cfg.sessionSecretFile;
      section = "admin";
      key = "session_secret_file";
    };
    protocol_login_pin_hash = {
      source = cfg.protocolLoginPinHashFile;
      section = "admin";
      key = "protocol_login_pin_hash_file";
    };
    turn_password = {
      source = cfg.turnPasswordFile;
      section = "turn";
      key = "password_file";
    };
    tls_certificate = {
      source = certificateSource;
      section = "tls";
      key = "cert_file";
    };
    tls_key = {
      source = keySource;
      section = "tls";
      key = "key_file";
    };
  };

  acmeDirectory = config.security.acme.certs.${cfg.useACMEHost}.directory;

  certificateSource =
    if cfg.useACMEHost != null then "${acmeDirectory}/fullchain.pem" else cfg.certificateFile;

  keySource = if cfg.useACMEHost != null then "${acmeDirectory}/key.pem" else cfg.certificateKeyFile;

  credentialSettings = lib.foldlAttrs (
    settings: name: credential:
    lib.recursiveUpdate settings {
      ${credential.section}.${credential.key} = "${credentialsDirectory}/${name}";
    }
  ) { } credentials;

  # Options that are null are left out, so that the server applies its own
  # defaults for them.
  configFile = settingsFormat.generate "roborock-local-server.toml" (
    lib.filterAttrsRecursive (_: value: value != null) (
      lib.recursiveUpdate cfg.settings credentialSettings
    )
  );

  # Inline secrets would end up in the world-readable Nix store.
  inlineSecretKeys = [
    "admin.password_hash"
    "admin.session_secret"
    "admin.protocol_login_pin_hash"
    "turn.password"
    "network.localkey"
    "network.mqtt_password"
    "tls.acme_eab_kid"
    "tls.acme_eab_hmac_key"
  ];

  inlineSecretsInSettings = lib.filter (
    path: lib.hasAttrByPath (lib.splitString "." path) cfg.settings
  ) inlineSecretKeys;

  network = cfg.settings.network;
  turn = cfg.settings.turn;
  terminatesTls = network.listener_mode == "local_tls";
  providesTurn = turn.mode == "provided";

  broker = cfg.settings.broker;
  runsEmbeddedBroker = broker.mode == "embedded";

  # Every port that the server or one of the programs it starts listens on.
  listenerPorts = [
    network.https_port
    network.mqtt_tls_port
  ]
  ++ lib.optional providesTurn turn.port
  # The server uses port 18830 for the embedded broker when none is set.
  ++ lib.optional runsEmbeddedBroker (if broker.port != null then broker.port else 18830);

  needsPrivilegedPorts = lib.any (port: port < 1024) listenerPorts;

  # The TURN relay started by the server uses this fixed range of UDP ports.
  turnRelayPorts = {
    from = 49160;
    to = 49179;
  };

  # The server rejects port 0, which lib.types.port would allow.
  serverPort = lib.types.ints.between 1 65535;

  absolutePathOption =
    description: example:
    lib.mkOption {
      type = lib.types.nullOr (lib.types.strMatching "/.*");
      default = null;
      inherit example;
      description = ''
        Absolute path to a file that contains the ${description}.

        The file is read by systemd when the service starts and is passed to the
        server as a credential, so it can be owned by root and be readable only
        by root. The path is a string on purpose, so that the file is not copied
        into the Nix store. Restart the service after the file changes.
      '';
    };
in
{
  options.services.roborock-local-server = {
    enable = lib.mkEnableOption "the local Roborock server";

    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      defaultText = lib.literalExpression "roborock-local-server.packages.\${system}.default";
      description = "The roborock-local-server package to use.";
    };

    openFirewall = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Whether to open the HTTPS and MQTT TLS ports in the firewall. When the
        server runs the TURN relay itself, the TURN port and the relay port range
        are opened as well.

        The HTTPS and MQTT ports are not opened when a reverse proxy terminates
        TLS, because the server then speaks plain HTTP and MQTT, which should only
        be reachable by the proxy.
      '';
    };

    adminPasswordHashFile = absolutePathOption "admin password hash, as printed by `roborock-local-server hash-password`" "/run/secrets/roborock/admin-password-hash";

    sessionSecretFile = absolutePathOption "admin session secret of at least 24 characters, for example from `roborock-local-server generate-secret`" "/run/secrets/roborock/session-secret";

    protocolLoginPinHashFile = absolutePathOption "hash of the 6-digit protocol login PIN, as printed by `roborock-local-server hash-password`" "/run/secrets/roborock/protocol-login-pin-hash";

    turnPasswordFile = absolutePathOption "TURN password, which is required unless `settings.turn.mode` is `disabled`" "/run/secrets/roborock/turn-password";

    certificateFile = absolutePathOption "TLS certificate chain in PEM format" "/var/lib/certificates/fullchain.pem";

    certificateKeyFile = absolutePathOption "TLS private key in PEM format" "/var/lib/certificates/key.pem";

    useACMEHost = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "example.com";
      description = ''
        Name of a certificate from {option}`security.acme.certs` to serve. The
        service is restarted whenever the certificate is renewed.

        The certificate must cover the stack hostname and any other names the
        vacuums use. Not every vacuum trusts every certificate authority, so set
        {option}`security.acme.certs.<name>.server` and
        {option}`security.acme.certs.<name>.keyType` to a combination that is
        known to work with your vacuum.
      '';
    };

    settings = lib.mkOption {
      description = ''
        Settings written to config.toml. See config.example.toml in the source
        repository for all available settings.

        Do not put secrets here, because the file is stored in the Nix store.
        Use the options ending in `File` instead.
      '';
      default = { };
      type = lib.types.submodule {
        freeformType = settingsFormat.type;

        options = {
          network = {
            stack_fqdn = lib.mkOption {
              type = lib.types.str;
              example = "api-roborock.example.com";
              description = ''
                The hostname of the server. It must start with `api-`. The server
                checks the hostname when it starts.
              '';
            };

            listener_mode = lib.mkOption {
              type = lib.types.enum [
                "local_tls"
                "external_tls"
              ];
              default = "local_tls";
              description = ''
                Whether the server terminates TLS itself, or a reverse proxy in front
                of it does.
              '';
            };

            https_port = lib.mkOption {
              type = serverPort;
              default = 555;
              description = "Port of the HTTPS listener.";
            };

            mqtt_tls_port = lib.mkOption {
              type = serverPort;
              default = 8881;
              description = "Port of the MQTT TLS listener.";
            };
          };

          storage.data_dir = lib.mkOption {
            type = lib.types.str;
            default = stateDirectory;
            readOnly = true;
            description = "Directory that holds all state of the server.";
          };

          tls.mode = lib.mkOption {
            type = lib.types.enum [ "provided" ];
            default = "provided";
            description = ''
              How the server gets its certificate. Only certificates provided by the
              host are supported, either from files or from {option}`security.acme`.
            '';
          };

          admin.protocol_login_email = lib.mkOption {
            type = lib.types.strMatching ".+@.+";
            example = "you@example.com";
            description = ''
              Email address that Home Assistant and the Roborock app use to log in to
              the server.
            '';
          };

          broker = {
            mode = lib.mkOption {
              type = lib.types.enum [
                "embedded"
                "external"
              ];
              default = "embedded";
              description = ''
                Whether the server runs its own Mosquitto broker, or connects to an
                existing one at `broker.host` and `broker.port`.
              '';
            };

            port = lib.mkOption {
              type = lib.types.nullOr serverPort;
              default = null;
              description = ''
                Port of the MQTT broker. When it is not set, the server uses 18830 for
                the embedded broker and 1883 for an external one.
              '';
            };
          };

          turn = {
            mode = lib.mkOption {
              type = lib.types.enum [
                "disabled"
                "provided"
                "external"
              ];
              default = "disabled";
              description = ''
                Whether to run a TURN relay for the camera preview inside the server,
                to advertise an external TURN server, or to do neither.
              '';
            };

            port = lib.mkOption {
              type = serverPort;
              default = 3478;
              description = "UDP port of the TURN server.";
            };
          };
        };
      };
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = !(cfg.settings.turn ? enabled);
        message = ''
          services.roborock-local-server.settings.turn.enabled is an old form of the
          TURN settings. Use settings.turn.mode instead.
        '';
      }
      {
        assertion = inlineSecretsInSettings == [ ];
        message = ''
          services.roborock-local-server.settings must not contain secrets, because
          they would be stored in the world-readable Nix store. Found:
          ${lib.concatStringsSep ", " inlineSecretsInSettings}. Use the options
          ending in File instead.
        '';
      }
      {
        assertion =
          cfg.adminPasswordHashFile != null
          && cfg.sessionSecretFile != null
          && cfg.protocolLoginPinHashFile != null;
        message = ''
          services.roborock-local-server requires adminPasswordHashFile,
          sessionSecretFile and protocolLoginPinHashFile.
        '';
      }
      {
        assertion = turn.mode == "disabled" || cfg.turnPasswordFile != null;
        message = "services.roborock-local-server.turnPasswordFile is required when turn.mode is not disabled.";
      }
      {
        assertion =
          cfg.useACMEHost == null || (cfg.certificateFile == null && cfg.certificateKeyFile == null);
        message = "services.roborock-local-server.useACMEHost cannot be combined with certificateFile or certificateKeyFile.";
      }
      {
        assertion =
          !terminatesTls
          || cfg.useACMEHost != null
          || (cfg.certificateFile != null && cfg.certificateKeyFile != null);
        message = ''
          services.roborock-local-server needs a certificate. Set useACMEHost, or both
          certificateFile and certificateKeyFile.
        '';
      }
    ];

    security.acme.certs = lib.mkIf (cfg.useACMEHost != null) {
      ${cfg.useACMEHost}.reloadServices = [ "${serviceName}.service" ];
    };

    # Behind a reverse proxy, the HTTPS and MQTT listeners speak plain text and
    # stay closed. The TURN relay is reached directly by the vacuums, so it is
    # opened in both cases.
    networking.firewall = lib.mkIf cfg.openFirewall {
      allowedTCPPorts = lib.optionals terminatesTls [
        network.https_port
        network.mqtt_tls_port
      ];
      allowedUDPPorts = lib.optional providesTurn turn.port;
      allowedUDPPortRanges = lib.optional providesTurn turnRelayPorts;
    };

    systemd.services.${serviceName} = {
      description = "Local Roborock server";
      documentation = [ "https://github.com/Python-roborock/local_roborock_server" ];

      wantedBy = [ "multi-user.target" ];
      wants = [
        "network-online.target"
      ]
      ++ lib.optional (cfg.useACMEHost != null) "acme-${cfg.useACMEHost}.service";
      after = [
        "network-online.target"
      ]
      ++ lib.optional (cfg.useACMEHost != null) "acme-${cfg.useACMEHost}.service";

      # Restart the server when its settings change.
      restartTriggers = [ configFile ];

      serviceConfig = {
        ExecStart = "${lib.getExe cfg.package} serve --config ${configFile}";
        Restart = "on-failure";
        RestartSec = 5;

        # Credentials are copies that systemd takes when the service starts. The
        # server reloads certificate files that change, but it never sees a new
        # version of a credential, and it cannot reload its settings. So there is
        # no ExecReload, and systemd restarts the service instead, for example
        # after a certificate renewal. Every start reads the credentials again.
        LoadCredential = lib.mapAttrsToList (name: credential: "${name}:${credential.source}") credentials;

        DynamicUser = true;
        StateDirectory = serviceName;
        StateDirectoryMode = "0700";
        WorkingDirectory = stateDirectory;
        UMask = "0077";

        AmbientCapabilities = lib.optional needsPrivilegedPorts "CAP_NET_BIND_SERVICE";
        # An empty string clears the bounding set. An empty list would leave
        # out the setting and keep the default set of systemd.
        CapabilityBoundingSet = if needsPrivilegedPorts then [ "CAP_NET_BIND_SERVICE" ] else [ "" ];

        NoNewPrivileges = true;
        PrivateTmp = true;
        PrivateDevices = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        ProtectClock = true;
        ProtectHostname = true;
        ProtectKernelLogs = true;
        ProtectKernelModules = true;
        ProtectKernelTunables = true;
        ProtectControlGroups = true;
        ProtectProc = "invisible";
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
          "AF_UNIX"
        ]
        # The TURN relay lists the network interfaces through netlink.
        ++ lib.optional providesTurn "AF_NETLINK";
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        LockPersonality = true;
        RemoveIPC = true;
      };
    };
  };
}
