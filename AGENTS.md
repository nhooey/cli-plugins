# Working on this repository

This repository is a Cargo workspace with six crates providing layered YAML configuration and compile-time CLI authentication plugins, plus a Nix Crane check helper exported from `nix/crane-checks.nix`.
`README.md` summarizes each crate; `flake.nix` exports `lib.mkCraneChecks` and delegates contributor checks and dev shells to the `dev/` partition.

## Layout

- **`crates/cli-plugin-config`:** layered XDG YAML configuration facade over `figment`, `etcetera`, and `serde_yaml_ng` with composable defaults fragments (`LoadSpec::with_defaults_fragment` / `with_defaults_fragments`), optional system layer, and configurable environment key casing (`kebab-case` or `snake_case`).
- **`crates/cli-auth-traits`:** pure capability traits (`TokenResolver`, `HttpTransport`, `ChildCredentials`, `CommandElevator`, `NixAccessToken`, `AuthPreflight`), token adapters (`TokenTransport`, `TokenNixAccess`, `TokenChildEnv`), serializable non-secret plan/preflight metadata, secret wrappers, and feature-gated `testing` doubles (`MemoryProbe`, `FakeEffects`) with zero HTTP or async dependencies.
- **`crates/cli-plugin-credentinel`:** zero-secret Unix-socket proxy plugin (`gh.sock`/`git.sock`) implementing `HttpTransport`, `ChildCredentials`, `NixAccessToken`, and `AuthPreflight`, exporting `DEFAULTS_YAML` from `config/credentinel.default.yaml`.
- **`crates/cli-plugin-env`:** scope-limited environment token plugin (`GH_TOKEN`/`GITHUB_TOKEN`) with placeholder rejection, exporting `DEFAULTS_YAML` from `config/env.default.yaml`.
- **`crates/cli-plugin-secretspec`:** SecretSpec planner using `toml`, memoized `secretspec get`, `secretspec run`, and child environment sanitization, exporting `DEFAULTS_YAML` from `config/secretspec.default.yaml`.
- **`crates/cli-auth-octocrab`:** adapter turning `TransportSpec` into an `octocrab::Octocrab` client for direct TLS bearer auth or HTTP/1.1 over a Unix socket.
- **`nix/crane-checks.nix`:** exported `mkCraneChecks` helper for Rust Crane flakes.
- **`tests/crane-checks.nix`:** Nix evaluation test suite for `mkCraneChecks`, wired in `dev/flake-module.nix`.
- **`dev/`:** `flake-parts` development partition holding contributor checks, `devShells`, and `treefmt` configuration.
- **`.agents/skills.yaml`:** declares the repository's skill family and extra skills reconciled into `.agents/skills/` by `direnv`.

## Style

- `unsafe_code = "forbid"` at the workspace level.
- Workspace Clippy lints deny `unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented`, `dbg_macro`, `indexing_slicing`, `wildcard_enum_match_arm`, `print_stdout`, `print_stderr`, and `exit`.
- Keep domain logic pure over immutable values and isolate I/O effects behind explicit traits.
- Keep public files, commits, and pull requests free of private repository names and local home-directory paths.

## Checks

There is no hosted CI.
Stage new files before running Nix checks, because Nix evaluates only tracked files.

- `nix fmt`: formats Nix (`nixfmt`) and Rust (`rustfmt`) via `treefmt-nix`.
- `cargo nextest run --workspace` and `cargo clippy --all-targets -- -D warnings`.
- `nix flake check`: runs Crane build, clippy, nextest, `crane-checks-eval`, and `formatting`.

## Dev shell

Enter it with `nix develop` (or `direnv`).
It provides `cargo`, `cargo-nextest`, `rustc`, `clippy`, `rustfmt`, and `nixfmt`, while `direnv` reconciles the repository's skills into `.agents/skills/` from `.agents/skills.yaml`.
