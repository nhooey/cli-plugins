{
  inputs,
  ...
}:
{
  imports = [
    inputs.devshell.flakeModule
    inputs.treefmt-nix.flakeModule
  ];

  perSystem =
    {
      lib,
      pkgs,
      ...
    }:
    let
      craneLib = inputs.crane.mkLib pkgs;
      src = lib.fileset.toSource {
        root = ../.;
        fileset = lib.fileset.unions [
          (craneLib.fileset.commonCargoSources ../.)
          ../clippy.toml
        ];
      };
      commonArgs = {
        inherit src;
        strictDeps = true;
        pname = "cli-plugins";
        version = "0.1.0";
        buildInputs = lib.optionals pkgs.stdenv.hostPlatform.isDarwin [
          pkgs.libiconv
        ];
      };
      cargoArtifacts = craneLib.buildDepsOnly commonArgs;
    in
    {
      checks = {
        cli-plugins-build = craneLib.buildPackage (
          commonArgs
          // {
            inherit cargoArtifacts;
            doCheck = false;
          }
        );

        cli-plugins-clippy = craneLib.cargoClippy (
          commonArgs
          // {
            inherit cargoArtifacts;
            cargoClippyExtraArgs = "--all-targets -- --deny warnings";
          }
        );

        cli-plugins-nextest = craneLib.cargoNextest (
          commonArgs
          // {
            inherit cargoArtifacts;
            partitions = 1;
            partitionType = "count";
          }
        );
      };

      devshells.default = {
        name = "cli-plugins";
        motd = ''
          Welcome to the cli-plugins dev shell. Run `menu` for commands.
        '';
        packages = [
          pkgs.cargo
          pkgs.cargo-nextest
          pkgs.clippy
          pkgs.nixfmt
          pkgs.rustc
          pkgs.rustfmt
        ];
        commands = [
          # checks
          {
            category = "checks";
            name = "lint";
            help = "Run clippy across all targets with warnings denied";
            command = "cargo clippy --all-targets -- -D warnings";
          }
          {
            category = "checks";
            name = "tests";
            help = "Run workspace tests with cargo-nextest";
            command = "cargo nextest run --workspace";
          }

          # dependencies
          {
            category = "dependencies";
            name = "update-flake";
            help = "Update root and dev flake lockfiles";
            command = "nix flake update && nix flake update --flake ./dev";
          }
        ];
      };

      treefmt = {
        projectRootFile = "flake.nix";
        programs = {
          nixfmt.enable = true;
          rustfmt.enable = true;
        };
      };
    };
}
