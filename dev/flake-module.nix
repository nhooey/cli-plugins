{
  inputs,
  ...
}:
let
  craneChecks = import ../nix/crane-checks.nix;
in
{
  imports = [
    inputs.devshell.flakeModule
    inputs.treefmt-nix.flakeModule
    inputs.nix-dev-modules.flakeModules.default
  ];

  perSystem =
    {
      lib,
      pkgs,
      ...
    }:
    let
      craneLib = inputs.crane.mkLib pkgs;
      craneResult = craneChecks.mkCraneChecks {
        inherit lib pkgs craneLib;
        root = ../.;
        pname = "cli-plugins";
        version = "0.1.0";
        extraFilesets = [
          ../clippy.toml
          (lib.fileset.fileFilter (file: file.hasExt "yaml") ../crates)
        ];
      };
    in
    {
      packages = {
        default = craneResult.package;
        cli-plugins = craneResult.package;
      };

      checks = craneResult.checks // {
        crane-checks-eval = import ../tests/crane-checks.nix {
          inherit lib pkgs craneLib;
          inherit (craneChecks) mkCraneChecks;
          root = ../.;
        };
      };

      nixDevModules = {
        analysisShell = {
          enable = true;
          name = "cli-plugins-analysis";
          languages = [ "rust" ];
          extraPackages = [
            pkgs.cargo
            pkgs.rustc
          ];
        };

        treefmtPresets = {
          enable = true;
          markdown = false;
          rust = true;
        };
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
    };
}
