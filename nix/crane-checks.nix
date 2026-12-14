let
  mkCraneChecks =
    {
      pkgs,
      lib ? pkgs.lib,
      craneLib,
      root ? null,
      src ? null,
      pname ? null,
      version ? null,
      extraFilesets ? [ ],
      cargoExtraArgs ? null,
      nativeBuildInputs ? [ ],
      buildInputs ? [ ],
      includeDarwinLibiconv ? true,
      extraEnv ? { },
      clippyArgs ? "--all-targets -- --deny warnings",
      nextestArgs ? "",
      cargoTestArgs ? "",
      partitions ? 1,
      partitionType ? "count",
      releaseTestProfile ? false,
      enableCargoTest ? false,
      includeBuildCheck ? true,
      checkPrefix ? null,
      extraCommonArgs ? { },
      extraPackageArgs ? { },
      extraClippyArgs ? { },
      extraNextestArgs ? { },
      extraCargoTestArgs ? { },
    }:
    let
      resolvedSrc =
        if src != null then
          src
        else if root != null then
          lib.fileset.toSource {
            inherit root;
            fileset = lib.fileset.unions (
              [
                (craneLib.fileset.commonCargoSources root)
                (lib.fileset.maybeMissing (root + "/.config/nextest.toml"))
              ]
              ++ extraFilesets
            );
          }
        else
          throw "mkCraneChecks: either `root` or `src` must be provided";

      darwinBuildInputs = lib.optionals (includeDarwinLibiconv && pkgs.stdenv.hostPlatform.isDarwin) [
        pkgs.libiconv
      ];

      baseCommonArgs = {
        src = resolvedSrc;
        strictDeps = true;
        inherit nativeBuildInputs;
        buildInputs = darwinBuildInputs ++ buildInputs;
      }
      // lib.optionalAttrs (pname != null) { inherit pname; }
      // lib.optionalAttrs (version != null) { inherit version; }
      // lib.optionalAttrs (cargoExtraArgs != null) { inherit cargoExtraArgs; }
      // lib.optionalAttrs (extraEnv != { }) { env = extraEnv; };

      commonArgs =
        baseCommonArgs
        // extraCommonArgs
        // lib.optionalAttrs (extraEnv != { } && extraCommonArgs ? env) {
          env = extraEnv // extraCommonArgs.env;
        };

      devProfileArgs = {
        CARGO_PROFILE = "";
      };

      devCargoArtifacts = craneLib.buildDepsOnly (commonArgs // devProfileArgs);

      releaseCargoArtifacts = craneLib.buildDepsOnly (
        commonArgs
        // {
          doCheck = releaseTestProfile;
        }
      );

      testProfileArgs = lib.optionalAttrs (!releaseTestProfile) devProfileArgs;
      testCargoArtifacts = if releaseTestProfile then releaseCargoArtifacts else devCargoArtifacts;

      leafCheckArgs = testProfileArgs // {
        cargoArtifacts = testCargoArtifacts;
        doInstallCargoArtifacts = false;
      };

      package = craneLib.buildPackage (
        commonArgs
        // {
          cargoArtifacts = releaseCargoArtifacts;
          doCheck = false;
        }
        // extraPackageArgs
      );

      clippy = craneLib.cargoClippy (
        commonArgs
        // leafCheckArgs
        // {
          cargoClippyExtraArgs = clippyArgs;
        }
        // extraClippyArgs
      );

      nextest = craneLib.cargoNextest (
        commonArgs
        // leafCheckArgs
        // {
          inherit partitions partitionType;
          cargoNextestExtraArgs = nextestArgs;
        }
        // extraNextestArgs
      );

      cargoTest = craneLib.cargoTest (
        commonArgs
        // leafCheckArgs
        // {
          cargoTestExtraArgs = cargoTestArgs;
        }
        // extraCargoTestArgs
      );

      resolvedCheckPrefix =
        if checkPrefix != null then
          checkPrefix
        else if pname != null then
          "${pname}-"
        else
          "";

      checks = {
        "${resolvedCheckPrefix}clippy" = clippy;
        "${resolvedCheckPrefix}nextest" = nextest;
      }
      // lib.optionalAttrs includeBuildCheck {
        "${resolvedCheckPrefix}build" = package;
      }
      // lib.optionalAttrs enableCargoTest {
        "${resolvedCheckPrefix}test" = cargoTest;
      };
    in
    {
      src = resolvedSrc;
      inherit
        commonArgs
        devCargoArtifacts
        releaseCargoArtifacts
        package
        clippy
        nextest
        cargoTest
        checks
        ;
    };
in
{
  inherit mkCraneChecks;
}
