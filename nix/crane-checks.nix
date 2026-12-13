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

  flakeModule =
    {
      lib,
      flake-parts-lib,
      ...
    }:
    let
      inherit (lib)
        mkEnableOption
        mkIf
        mkOption
        types
        ;
    in
    {
      options.perSystem = flake-parts-lib.mkPerSystemOption (
        {
          config,
          pkgs,
          ...
        }:
        let
          cfg = config.craneChecks;
        in
        {
          options.craneChecks = {
            enable = mkEnableOption "shared Crane Rust package and check derivations";

            craneLib = mkOption {
              type = types.raw;
              description = "Crane library instance created with `crane.mkLib pkgs`.";
            };

            root = mkOption {
              type = types.nullOr types.path;
              default = null;
              description = "Repository root path for `lib.fileset.toSource` filtering.";
            };

            src = mkOption {
              type = types.nullOr (types.either types.path types.package);
              default = null;
              description = "Pre-filtered source derivation; overrides `root` when set.";
            };

            pname = mkOption {
              type = types.nullOr types.str;
              default = null;
              description = "Package name override (inferred from Cargo.toml when null).";
            };

            version = mkOption {
              type = types.nullOr types.str;
              default = null;
              description = "Package version override (inferred from Cargo.toml when null).";
            };

            extraFilesets = mkOption {
              type = types.listOf types.anything;
              default = [ ];
              description = "Additional filesets or paths to union into the filtered Rust source.";
            };

            cargoExtraArgs = mkOption {
              type = types.nullOr types.str;
              default = null;
              description = "Extra arguments forwarded to Cargo commands.";
            };

            nativeBuildInputs = mkOption {
              type = types.listOf types.package;
              default = [ ];
              description = "Additional nativeBuildInputs for all Crane derivations.";
            };

            buildInputs = mkOption {
              type = types.listOf types.package;
              default = [ ];
              description = "Additional buildInputs for all Crane derivations.";
            };

            includeDarwinLibiconv = mkOption {
              type = types.bool;
              default = true;
              description = "Automatically include `pkgs.libiconv` in `buildInputs` on Darwin.";
            };

            extraEnv = mkOption {
              type = types.attrsOf types.anything;
              default = { };
              description = "Additional environment variables merged into `env`.";
            };

            clippyArgs = mkOption {
              type = types.str;
              default = "--all-targets -- --deny warnings";
              description = "Arguments passed to `cargoClippyExtraArgs`.";
            };

            nextestArgs = mkOption {
              type = types.str;
              default = "";
              description = "Arguments passed to `cargoNextestExtraArgs`.";
            };

            cargoTestArgs = mkOption {
              type = types.str;
              default = "";
              description = "Arguments passed to `cargoTestExtraArgs`.";
            };

            partitions = mkOption {
              type = types.ints.positive;
              default = 1;
              description = "Number of nextest partitions.";
            };

            partitionType = mkOption {
              type = types.str;
              default = "count";
              description = "Nextest partition type (`count` or `hash`).";
            };

            releaseTestProfile = mkOption {
              type = types.bool;
              default = false;
              description = "Compile clippy/nextest/cargoTest with release profile instead of dev.";
            };

            enableCargoTest = mkOption {
              type = types.bool;
              default = false;
              description = "Expose `cargoTest` as a check in `checks`.";
            };

            includeBuildCheck = mkOption {
              type = types.bool;
              default = true;
              description = "Expose the release `package` build as a check in `checks`.";
            };

            exportDefaultPackage = mkOption {
              type = types.bool;
              default = true;
              description = "Expose the release `package` as `packages.default` (and `packages.<pname>` when `pname` is set).";
            };

            checkPrefix = mkOption {
              type = types.nullOr types.str;
              default = null;
              description = "Prefix for generated check names (defaults to `<pname>-`).";
            };

            extraCommonArgs = mkOption {
              type = types.attrsOf types.anything;
              default = { };
              description = "Extra attributes merged into `commonArgs`.";
            };

            extraPackageArgs = mkOption {
              type = types.attrsOf types.anything;
              default = { };
              description = "Extra attributes merged into `buildPackage`.";
            };

            extraClippyArgs = mkOption {
              type = types.attrsOf types.anything;
              default = { };
              description = "Extra attributes merged into `cargoClippy`.";
            };

            extraNextestArgs = mkOption {
              type = types.attrsOf types.anything;
              default = { };
              description = "Extra attributes merged into `cargoNextest`.";
            };

            extraCargoTestArgs = mkOption {
              type = types.attrsOf types.anything;
              default = { };
              description = "Extra attributes merged into `cargoTest`.";
            };

            outputs = mkOption {
              type = types.raw;
              readOnly = true;
              description = "Generated outputs from `mkCraneChecks`.";
            };
          };

          config = mkIf cfg.enable (
            let
              result = mkCraneChecks {
                inherit pkgs lib;
                inherit (cfg)
                  craneLib
                  root
                  src
                  pname
                  version
                  extraFilesets
                  cargoExtraArgs
                  nativeBuildInputs
                  buildInputs
                  includeDarwinLibiconv
                  extraEnv
                  clippyArgs
                  nextestArgs
                  cargoTestArgs
                  partitions
                  partitionType
                  releaseTestProfile
                  enableCargoTest
                  includeBuildCheck
                  checkPrefix
                  extraCommonArgs
                  extraPackageArgs
                  extraClippyArgs
                  extraNextestArgs
                  extraCargoTestArgs
                  ;
              };
            in
            {
              craneChecks.outputs = result;
              checks = result.checks;
              packages = mkIf cfg.exportDefaultPackage (
                {
                  default = result.package;
                }
                // lib.optionalAttrs (cfg.pname != null) {
                  ${cfg.pname} = result.package;
                }
              );
            }
          );
        }
      );
    };
in
{
  inherit mkCraneChecks flakeModule;
}
