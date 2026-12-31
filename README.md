# cli-plugins

Shared Rust workspace providing layered XDG YAML configuration (`cli-plugin-config`) and compile-time authentication plugin capabilities (`cli-auth-traits`, `cli-plugin-credentinel`, `cli-plugin-env`, `cli-plugin-secretspec`, `cli-auth-octocrab`).

## Crates

- `crates/cli-plugin-config`: 6-layer YAML configuration facade (`defaults` -> `system` -> `user` -> `project` -> `env` -> `--set`) over `figment`, `etcetera::base_strategy::Xdg`, and `serde_yaml_ng` with composable defaults fragments (`LoadSpec::with_defaults_fragment` / `with_defaults_fragments`), configurable `EnvKeyCase` (`kebab-case` or `snake_case`), provenance rendering, secret-prefix rejection, and project/plan trust-boundary enforcement.
- `crates/cli-auth-traits`: Pure capability traits (`TokenResolver`, `HttpTransport`, `ChildCredentials`, `CommandElevator`, `NixAccessToken`, `AuthPreflight`), `Plan`/`Planned`/`Mechanism`/`EnvDelta`/`CommandSpec`/`TransportSpec`/`NixAccess`/`Chain`, shared token adapters (`TokenTransport`, `TokenNixAccess`, `TokenChildEnv`), serializable non-secret metadata, feature-gated `testing` doubles (`MemoryProbe`, `FakeEffects`), and `secrecy::SecretString` wrappers with zero HTTP or async dependencies.
- `crates/cli-plugin-credentinel`: Zero-secret Credentinel Unix-socket proxy plugin probing `gh.sock` and `git.sock` for `HttpTransport`, `ChildCredentials`, `NixAccessToken` (`GitTransportOnly`), and `AuthPreflight` without ever implementing `TokenResolver` or `CommandElevator`, exporting `DEFAULTS_YAML` from `config/credentinel.default.yaml`.
- `crates/cli-plugin-env`: Scope-limited environment token plugin (`GH_TOKEN`/`GITHUB_TOKEN`) with placeholder rejection (`reject-values: [credentinel-placeholder]`), exporting `DEFAULTS_YAML` from `config/env.default.yaml`.
- `crates/cli-plugin-secretspec`: Unified SecretSpec planner using the `toml` crate, memoized `secretspec get`, `secretspec run`, immediate transparency notices, and `GH_TOKEN` stripping on child environments, exporting `DEFAULTS_YAML` from `config/secretspec.default.yaml`.
- `crates/cli-auth-octocrab`: Adapter turning `TransportSpec` into an `octocrab::Octocrab` client for direct TLS bearer auth or plain HTTP/1.1 over a Unix socket (`UdsConnector`).

## Verification

```bash
cargo nextest run --workspace
cargo clippy --all-targets -- -D warnings
nix fmt
nix flake check
```
