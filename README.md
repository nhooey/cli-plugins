# cli-plugins

Shared Rust workspace providing layered XDG YAML configuration (`cli-plugin-config`) and compile-time authentication plugin capabilities (`cli-auth-traits`, `cli-plugin-env`, `cli-plugin-secretspec`, `cli-auth-octocrab`).

## Crates

- `crates/cli-plugin-config`: 5-layer YAML configuration facade over `figment`, `etcetera::base_strategy::Xdg`, and `serde_yaml_ng` with provenance rendering, secret-prefix rejection, and project/plan trust-boundary enforcement.
- `crates/cli-auth-traits`: Pure capability traits (`TokenResolver`, `HttpTransport`, `ChildCredentials`, `CommandElevator`, `NixAccessToken`, `AuthPreflight`), `Plan`/`Planned`/`Mechanism`/`EnvDelta`/`CommandSpec`/`TransportSpec`/`NixAccess`/`Chain`, and `secrecy::SecretString` wrappers with zero HTTP or async dependencies.
- `crates/cli-plugin-env`: Scope-limited environment token plugin (`GH_TOKEN`/`GITHUB_TOKEN`) with placeholder rejection (`reject-values: [credentinel-placeholder]`).
- `crates/cli-plugin-secretspec`: Unified SecretSpec planner using the `toml` crate, memoized `secretspec get`, `secretspec run`, immediate transparency notices, and `GH_TOKEN` stripping on child environments.
- `crates/cli-auth-octocrab`: Adapter turning `TransportSpec` into an `octocrab::Octocrab` client for direct TLS bearer auth or plain HTTP/1.1 over a Unix socket (`UdsConnector`).

## Verification

```bash
cargo nextest run --workspace
cargo clippy --all-targets -- -D warnings
nix fmt
nix flake check
```
