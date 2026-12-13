{
  description = "Private local server for Roborock vacuums";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

    pyproject-nix = {
      url = "github:pyproject-nix/pyproject.nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    uv2nix = {
      url = "github:pyproject-nix/uv2nix";
      inputs.pyproject-nix.follows = "pyproject-nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    pyproject-build-systems = {
      url = "github:pyproject-nix/build-system-pkgs";
      inputs.pyproject-nix.follows = "pyproject-nix";
      inputs.uv2nix.follows = "uv2nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      pyproject-nix,
      uv2nix,
      pyproject-build-systems,
    }:
    let
      inherit (nixpkgs) lib;

      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];

      forAllSystems = function: lib.genAttrs systems (system: function nixpkgs.legacyPackages.${system});

      # The Python dependencies are taken from uv.lock, so the package uses
      # exactly the versions that the project is tested with. The source only
      # contains the files that are needed to build the package, so that changes
      # to the documentation, the tests or the Nix files do not rebuild it.
      workspace = uv2nix.lib.workspace.loadWorkspace {
        workspaceRoot = lib.fileset.toSource {
          root = ./.;
          fileset = lib.fileset.unions [
            ./pyproject.toml
            ./uv.lock
            ./README.md
            ./LICENSE
            ./src
          ];
        };
      };
    in
    {
      packages = forAllSystems (pkgs: {
        roborock-local-server = pkgs.callPackage ./nix/package.nix {
          inherit workspace pyproject-nix pyproject-build-systems;
        };
        default = self.packages.${pkgs.stdenv.hostPlatform.system}.roborock-local-server;
      });

      nixosModules = {
        roborock-local-server = import ./nix/module.nix self;
        default = self.nixosModules.roborock-local-server;
      };

      checks = forAllSystems (pkgs: {
        package = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
        nixos = pkgs.testers.runNixOSTest (import ./nix/test.nix self);
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = [
            pkgs.python312
            pkgs.uv
            pkgs.mosquitto
            pkgs.coturn
            pkgs.openssl
            pkgs.nixfmt
          ];
          env = {
            # Let uv manage the virtual environment with the Python from Nix.
            UV_PYTHON = lib.getExe pkgs.python312;
            UV_PYTHON_DOWNLOADS = "never";
          };
        };
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt-tree);
    };
}
