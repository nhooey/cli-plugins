{
  description = "Development-only flake inputs for cli-plugins";

  inputs = {
    # Prefixed with `dev-` so flake-parts partitions do not shadow root inputs.
    dev-nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    dev-flake-parts = {
      url = "github:hercules-ci/flake-parts";
      inputs.nixpkgs-lib.follows = "dev-nixpkgs";
    };
    dev-systems.url = "github:nix-systems/default";
    citena.url = "github:nhooey/citena";
    crane.url = "github:ipetkov/crane";
    devshell = {
      url = "github:numtide/devshell";
      inputs.nixpkgs.follows = "dev-nixpkgs";
    };
    nix-dev-modules = {
      url = "github:nhooey/nix-dev-modules";
      inputs = {
        nixpkgs.follows = "dev-nixpkgs";
        flake-parts.follows = "dev-flake-parts";
        systems.follows = "dev-systems";
      };
    };
    treefmt-nix = {
      url = "github:numtide/treefmt-nix";
      inputs.nixpkgs.follows = "dev-nixpkgs";
    };
  };

  outputs = _: { };
}
