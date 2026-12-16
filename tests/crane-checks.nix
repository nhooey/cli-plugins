{
  lib,
  pkgs,
  craneLib,
  mkCraneChecks,
  root,
}:
let
  defaultResult = mkCraneChecks {
    inherit
      pkgs
      lib
      craneLib
      root
      ;
    pname = "cli-plugins";
    version = "0.1.0";
    extraFilesets = [ (root + "/clippy.toml") ];
  };

  releaseResult = mkCraneChecks {
    inherit
      pkgs
      lib
      craneLib
      root
      ;
    pname = "cli-plugins";
    version = "0.1.0";
    releaseTestProfile = true;
    enableCargoTest = true;
    includeBuildCheck = false;
    cargoExtraArgs = "--locked --workspace";
    clippyArgs = "--all-targets --all-features -- --deny warnings";
    nextestArgs = "--no-fail-fast";
    extraEnv = {
      CRANE_CHECKS_TEST_VAR = "ok";
    };
  };

  tests = [
    {
      name = "clippy sets doInstallCargoArtifacts = false";
      expr = defaultResult.clippy.doInstallCargoArtifacts;
      expected = false;
    }
    {
      name = "nextest sets doInstallCargoArtifacts = false";
      expr = defaultResult.nextest.doInstallCargoArtifacts;
      expected = false;
    }
    {
      name = "cargoTest sets doInstallCargoArtifacts = false";
      expr = defaultResult.cargoTest.doInstallCargoArtifacts;
      expected = false;
    }
    {
      name = "devCargoArtifacts sets CARGO_PROFILE to empty string";
      expr = defaultResult.devCargoArtifacts.CARGO_PROFILE;
      expected = "";
    }
    {
      name = "clippy sets CARGO_PROFILE to empty string by default";
      expr = defaultResult.clippy.CARGO_PROFILE;
      expected = "";
    }
    {
      name = "nextest sets CARGO_PROFILE to empty string by default";
      expr = defaultResult.nextest.CARGO_PROFILE;
      expected = "";
    }
    {
      name = "cargoTest sets CARGO_PROFILE to empty string by default";
      expr = defaultResult.cargoTest.CARGO_PROFILE;
      expected = "";
    }
    {
      name = "releaseCargoArtifacts uses default release profile (CARGO_PROFILE unset)";
      expr = defaultResult.releaseCargoArtifacts ? CARGO_PROFILE;
      expected = false;
    }
    {
      name = "releaseCargoArtifacts skips dev-dependency checks when releaseTestProfile is false";
      expr = defaultResult.releaseCargoArtifacts.doCheck;
      expected = false;
    }
    {
      name = "package uses release profile (CARGO_PROFILE unset)";
      expr = defaultResult.package ? CARGO_PROFILE;
      expected = false;
    }
    {
      name = "package disables duplicate test runs (doCheck = false)";
      expr = defaultResult.package.doCheck;
      expected = false;
    }
    {
      name = "devCargoArtifacts and releaseCargoArtifacts are distinct derivations";
      expr = defaultResult.devCargoArtifacts.drvPath != defaultResult.releaseCargoArtifacts.drvPath;
      expected = true;
    }
    {
      name = "clippy consumes devCargoArtifacts by default";
      expr = defaultResult.clippy.cargoArtifacts.drvPath == defaultResult.devCargoArtifacts.drvPath;
      expected = true;
    }
    {
      name = "nextest consumes devCargoArtifacts by default";
      expr = defaultResult.nextest.cargoArtifacts.drvPath == defaultResult.devCargoArtifacts.drvPath;
      expected = true;
    }
    {
      name = "package consumes releaseCargoArtifacts";
      expr = defaultResult.package.cargoArtifacts.drvPath == defaultResult.releaseCargoArtifacts.drvPath;
      expected = true;
    }
    {
      name = "default checks set includes build, clippy, and nextest without cargoTest";
      expr = builtins.sort builtins.lessThan (builtins.attrNames defaultResult.checks);
      expected = [
        "cli-plugins-build"
        "cli-plugins-clippy"
        "cli-plugins-nextest"
      ];
    }
    {
      name = "releaseTestProfile switches clippy to releaseCargoArtifacts and unsets CARGO_PROFILE";
      expr =
        !(releaseResult.clippy ? CARGO_PROFILE)
        && releaseResult.clippy.cargoArtifacts.drvPath == releaseResult.releaseCargoArtifacts.drvPath;
      expected = true;
    }
    {
      name = "releaseTestProfile switches nextest to releaseCargoArtifacts and unsets CARGO_PROFILE";
      expr =
        !(releaseResult.nextest ? CARGO_PROFILE)
        && releaseResult.nextest.cargoArtifacts.drvPath == releaseResult.releaseCargoArtifacts.drvPath;
      expected = true;
    }
    {
      name = "releaseTestProfile enables doCheck on releaseCargoArtifacts";
      expr = releaseResult.releaseCargoArtifacts.doCheck;
      expected = true;
    }
    {
      name = "enableCargoTest and includeBuildCheck control generated checks attrset";
      expr = builtins.sort builtins.lessThan (builtins.attrNames releaseResult.checks);
      expected = [
        "cli-plugins-clippy"
        "cli-plugins-nextest"
        "cli-plugins-test"
      ];
    }
    {
      name = "extraEnv propagates into derivation env";
      expr = releaseResult.nextest.CRANE_CHECKS_TEST_VAR;
      expected = "ok";
    }
    {
      name = "filtered source includes Cargo.toml";
      expr = builtins.pathExists "${defaultResult.src}/Cargo.toml";
      expected = true;
    }
    {
      name = "filtered source includes .config/nextest.toml";
      expr = builtins.pathExists "${defaultResult.src}/.config/nextest.toml";
      expected = true;
    }
    {
      name = "filtered source includes extraFilesets (clippy.toml)";
      expr = builtins.pathExists "${defaultResult.src}/clippy.toml";
      expected = true;
    }
    {
      name = "filtered source excludes README.md";
      expr = builtins.pathExists "${defaultResult.src}/README.md";
      expected = false;
    }
  ];

  failures = builtins.filter (t: t.expr != t.expected) tests;
  formatFailure =
    f: "  - ${f.name}: expected ${builtins.toJSON f.expected}, got ${builtins.toJSON f.expr}";
in
if failures == [ ] then
  pkgs.emptyFile
else
  throw "mkCraneChecks eval tests failed:\n${lib.concatMapStringsSep "\n" formatFailure failures}"
