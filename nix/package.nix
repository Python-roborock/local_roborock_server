# Builds the server from the uv.lock of this repository.
#
# The Python environment is assembled by uv2nix, which installs the locked
# wheels from PyPI. The resulting program is wrapped so that it finds the
# external tools it starts at runtime: Mosquitto for the embedded MQTT broker,
# coturn for the optional TURN relay, and OpenSSL and curl for certificate work.
# The server looks for acme.sh at a fixed path of the container image, which is
# replaced with acme.sh from Nix.
{
  lib,
  callPackage,
  stdenvNoCC,
  makeWrapper,
  python312,
  mosquitto,
  coturn,
  openssl,
  curl,
  acme-sh,
  workspace,
  pyproject-nix,
  pyproject-build-systems,
}:

let
  pythonSet = (callPackage pyproject-nix.build.packages { python = python312; }).overrideScope (
    lib.composeManyExtensions [
      pyproject-build-systems.overlays.wheel
      (workspace.mkPyprojectOverlay { sourcePreference = "wheel"; })
      (final: prev: {
        roborock-local-server = prev.roborock-local-server.overrideAttrs (old: {
          postPatch = (old.postPatch or "") + ''
            substituteInPlace src/roborock_local_server/certs.py \
              --replace-fail '"/opt/acme.sh/acme.sh"' '"${lib.getExe acme-sh}"'
          '';
        });
      })
    ]
  );

  venv = pythonSet.mkVirtualEnv "roborock-local-server-env" workspace.deps.default;

  application = pythonSet.roborock-local-server;
in
stdenvNoCC.mkDerivation {
  pname = "roborock-local-server";
  inherit (application) version;

  dontUnpack = true;

  nativeBuildInputs = [ makeWrapper ];

  installPhase = ''
    runHook preInstall

    makeWrapper ${venv}/bin/roborock-local-server $out/bin/roborock-local-server \
      --prefix PATH : ${
        lib.makeBinPath [
          mosquitto
          coturn
          openssl
          curl
        ]
      }

    runHook postInstall
  '';

  doInstallCheck = true;

  installCheckPhase = ''
    runHook preInstallCheck

    $out/bin/roborock-local-server --help > /dev/null

    # Check that acme.sh is found. The native extensions come from prebuilt
    # wheels, so use each of them once to make sure that their shared libraries
    # load.
    ${venv}/bin/python -c '
    from roborock_local_server.certs import ACME_SH_PATH
    assert ACME_SH_PATH.is_file(), ACME_SH_PATH

    import gmpy2
    from Crypto.Cipher import AES
    from cryptography.hazmat.primitives.asymmetric import rsa
    from PIL import Image

    assert gmpy2.mpz(2) ** 64 == 18446744073709551616
    AES.new(bytes(16), AES.MODE_ECB).encrypt(bytes(16))
    rsa.generate_private_key(public_exponent=65537, key_size=2048)
    Image.new("RGB", (1, 1)).tobytes()
    '

    runHook postInstallCheck
  '';

  passthru = {
    inherit venv pythonSet;
  };

  meta = {
    description = "Private local server for Roborock vacuums";
    homepage = "https://github.com/Python-roborock/local_roborock_server";
    license = lib.licenses.mit;
    mainProgram = "roborock-local-server";
    platforms = lib.platforms.linux;
  };
}
