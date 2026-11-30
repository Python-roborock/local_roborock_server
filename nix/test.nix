# Integration test of the NixOS module.
#
# The "server" machine terminates TLS itself with a self-signed certificate.
# The "proxied" machine is configured for a reverse proxy that terminates TLS,
# so its HTTPS and MQTT ports must stay closed. It listens on unprivileged
# ports, except for the embedded MQTT broker, which is moved to a privileged
# port to check that the service may still bind it. Both run the embedded MQTT
# broker and the TURN relay. A client machine checks which ports are reachable
# through the firewall and allocates TURN relays on both servers. The test also
# checks that dashboard changes survive a restart and that no secret ends up in
# the generated config file.
self:

{ lib, pkgs, ... }:

let
  serverFqdn = "api-roborock.test";
  proxiedFqdn = "api-proxied.test";
  adminPassword = "correct horse battery staple";
  protocolLoginPin = "123456";
  turnPassword = "turn-test-password";

  # Every machine resolves the stack hostnames to the matching server.
  hosts =
    { nodes, ... }:
    {
      networking.hosts = {
        ${nodes.server.networking.primaryIPAddress} = [ serverFqdn ];
        ${nodes.proxied.networking.primaryIPAddress} = [ proxiedFqdn ];
      };
    };

  # A self-signed certificate is enough to test the TLS listeners. It is only
  # used inside the test, so it may live in the Nix store.
  certificate =
    pkgs.runCommand "roborock-test-certificate" { nativeBuildInputs = [ pkgs.openssl ]; }
      ''
        mkdir $out
        openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
          -subj "/CN=${serverFqdn}" -addext "subjectAltName=DNS:${serverFqdn}" \
          -keyout $out/key.pem -out $out/fullchain.pem
      '';

  serverMachine =
    {
      stackFqdn,
      listenerMode,
      httpsPort,
      mqttTlsPort,
      brokerPort,
    }:
    { config, ... }:
    {
      imports = [
        self.nixosModules.default
        hosts
      ];

      services.roborock-local-server = {
        enable = true;
        openFirewall = true;
        adminPasswordHashFile = "/run/roborock-secrets/admin-password-hash";
        sessionSecretFile = "/run/roborock-secrets/session-secret";
        protocolLoginPinHashFile = "/run/roborock-secrets/protocol-login-pin-hash";
        turnPasswordFile = "/run/roborock-secrets/turn-password";
        settings = {
          network = {
            stack_fqdn = stackFqdn;
            listener_mode = listenerMode;
            https_port = httpsPort;
            mqtt_tls_port = mqttTlsPort;
          };
          broker.port = brokerPort;
          admin.protocol_login_email = "user@example.com";
          turn = {
            mode = "provided";
            host = stackFqdn;
          };
        };
      }
      // lib.optionalAttrs (listenerMode == "local_tls") {
        certificateFile = "${certificate}/fullchain.pem";
        certificateKeyFile = "${certificate}/key.pem";
      };

      # Secrets are created at runtime, as a secret manager would do. The test
      # passwords themselves are part of this script, but the generated
      # hashes and the session secret only exist at runtime, so the test can
      # check that none of them reach the generated config file.
      systemd.services.roborock-test-secrets = {
        wantedBy = [ "roborock-local-server.service" ];
        before = [ "roborock-local-server.service" ];
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
        };
        script =
          let
            server = lib.getExe config.services.roborock-local-server.package;
          in
          ''
            install -d -m 0700 /run/roborock-secrets
            cd /run/roborock-secrets
            umask 0077
            ${server} hash-password --password '${adminPassword}' > admin-password-hash
            ${server} hash-password --password '${protocolLoginPin}' > protocol-login-pin-hash
            ${server} generate-secret > session-secret
            echo '${turnPassword}' > turn-password
          '';
      };
    };
in
{
  name = "roborock-local-server";

  nodes = {
    server = serverMachine {
      stackFqdn = serverFqdn;
      listenerMode = "local_tls";
      httpsPort = 555;
      mqttTlsPort = 8881;
      brokerPort = 18830;
    };

    proxied = serverMachine {
      stackFqdn = proxiedFqdn;
      listenerMode = "external_tls";
      httpsPort = 8555;
      mqttTlsPort = 8881;
      brokerPort = 188;
    };

    client = {
      imports = [ hosts ];
      environment.systemPackages = [
        pkgs.openssl
        pkgs.coturn
      ];
    };
  };

  testScript = ''
    import json

    start_all()

    for machine, https_port in [(server, 555), (proxied, 8555)]:
        machine.wait_for_unit("roborock-local-server.service")
        machine.wait_for_open_port(https_port)
        machine.wait_for_open_port(8881)
        machine.wait_until_succeeds("ss --listening --udp --numeric | grep -q ':3478 '")

    with subtest("The embedded MQTT broker runs as a child of the service"):
        server.succeed("systemctl status roborock-local-server.service | grep -q mosquitto")

    with subtest("The service runs unprivileged and keeps its state in the state directory"):
        user = server.succeed("systemctl show -P User roborock-local-server.service").strip()
        assert user == "roborock-local-server", user
        capabilities = server.succeed("systemctl show -P CapabilityBoundingSet roborock-local-server.service").strip()
        assert capabilities == "cap_net_bind_service", capabilities
        server.succeed("test -d /var/lib/private/roborock-local-server/state")

    with subtest("No secret is written to the generated config file"):
        command = server.succeed("systemctl show -P ExecStart roborock-local-server.service")
        config_file = next(word for word in command.split() if word.endswith(".toml"))
        config = server.succeed(f"cat {config_file}")
        for name in ["admin-password-hash", "protocol-login-pin-hash", "session-secret", "turn-password"]:
            secret = server.succeed(f"cat /run/roborock-secrets/{name}").strip()
            assert secret not in config, f"{name} found in {config_file}"

    with subtest("The TLS listeners are reachable through the firewall"):
        client.wait_until_succeeds("curl --silent --insecure --fail https://${serverFqdn}:555/admin")
        client.succeed("openssl s_client -connect ${serverFqdn}:8881 -servername ${serverFqdn} < /dev/null")

    with subtest("An embedded broker on a privileged port can start"):
        proxied.wait_for_open_port(188)
        proxied.succeed("systemctl status roborock-local-server.service | grep -q mosquitto")

    with subtest("Behind a reverse proxy, the plain listeners stay closed"):
        proxied.succeed("curl --silent --fail http://localhost:8555/admin")
        client.fail("curl --silent --connect-timeout 3 http://${proxiedFqdn}:8555/admin")
        client.fail("timeout 5 bash -c '< /dev/tcp/${proxiedFqdn}/8881'")

    with subtest("A client can allocate a relay on both TURN servers"):
        for fqdn in ["${serverFqdn}", "${proxiedFqdn}"]:
            client.succeed(
                f"timeout 30 turnutils_uclient -n 1 -m 1 -y -u roborock -w '${turnPassword}' {fqdn}"
            )

    def admin(method, path, body=None):
        data = f"--data '{json.dumps(body)}' --header 'Content-Type: application/json'" if body else ""
        output = server.succeed(
            f"curl --silent --insecure --fail --cookie-jar /tmp/cookies --cookie /tmp/cookies "
            f"--request {method} {data} https://localhost:555{path}"
        )
        return json.loads(output)

    with subtest("Dashboard toggles survive a restart"):
        admin("POST", "/admin/api/login", {"password": "${adminPassword}"})
        changed = admin("POST", "/admin/api/auth", {"new_connections_enabled": False})
        assert changed["new_connections_enabled"] is False, changed

        server.systemctl("restart roborock-local-server.service")
        server.wait_for_open_port(555)

        admin("POST", "/admin/api/login", {"password": "${adminPassword}"})
        current = admin("GET", "/admin/api/auth")
        assert current["new_connections_enabled"] is False, current
  '';
}
