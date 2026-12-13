{
  description = "Shared layered YAML configuration and compile-time CLI authentication plugins";

  inputs = {
    # Rolling unstable for current Rust toolchain and crane compatibility.
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-parts = {
      url = "github:hercules-ci/flake-parts";
      inputs.nixpkgs-lib.follows = "nixpkgs";
    };
    systems.url = "github:nix-systems/default";
  };

  outputs =
    {
      flake-parts,
      ...
    }@inputs:
    let
      craneChecks = import ./nix/crane-checks.nix;
    in
    flake-parts.lib.mkFlake { inherit inputs; } {
      systems = import inputs.systems;
      imports = [
        inputs.flake-parts.flakeModules.partitions
      ];

      flake = {
        lib.mkCraneChecks = craneChecks.mkCraneChecks;
        flakeModules.crane-checks = craneChecks.flakeModule;
      };

      partitionedAttrs = {
        checks = "dev";
        devShells = "dev";
        formatter = "dev";
        packages = "dev";
      };

      partitions.dev = {
        extraInputsFlake = ./dev;
        module = {
          imports = [ ./dev/flake-module.nix ];
        };
      };
    };
}
