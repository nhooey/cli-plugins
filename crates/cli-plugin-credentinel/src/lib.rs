//! Zero-secret Unix-socket proxy authentication plugin (`plugins.credentinel`).
//!
//! Routes GitHub API requests (`gh.sock`), child `gh`/`git` environments (`GH_CONFIG_DIR` and
//! `GIT_CONFIG_*` SOCKS5 settings over `git.sock`), and Nix `git+` flake fetches through a local
//! Credentinel proxy daemon without ever bringing real credentials into the client process.
//!
//! Intentionally never implements [`cli_auth_traits::TokenResolver`] or
//! [`cli_auth_traits::CommandElevator`]: Credentinel holds secrets strictly outside the client
//! process boundary.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use cli_auth_traits::{
    ApiBase, AuthEnv, AuthError, AuthPreflight, AuthRequest, Capability, ChildCredentials, Effects,
    EnvDelta, EnvValue, Finding, HttpTransport, Mechanism, NixAccess, NixAccessToken, Plan,
    Planned, Probe, ProviderId, Scope, Severity, TransportSpec, abbreviate_home,
};
use cli_plugin_config::expand_tilde;
use serde::{Deserialize, Serialize};

/// Shipped YAML defaults fragment for `plugins.credentinel`.
///
/// Loaded at compile time from `config/credentinel.default.yaml` and kept in sync with
/// [`CredentinelPluginConfig::default`]. Compose into [`cli_plugin_config::LoadSpec`] via
/// [`cli_plugin_config::LoadSpec::with_defaults_fragment`] or
/// [`cli_plugin_config::LoadSpec::with_defaults_fragments`] ahead of an application's shipped
/// defaults file.
pub const DEFAULTS_YAML: &str = include_str!("../config/credentinel.default.yaml");

/// Real GitHub token prefixes forbidden in [`CredentinelPluginConfig::placeholder`].
const FORBIDDEN_SECRET_PREFIXES: &[&str] = &["ghp_", "github_pat_", "ghs_", "gho_"];

/// Configuration schema for `plugins.credentinel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct CredentinelPluginConfig {
    /// Directory holding Credentinel's Unix domain sockets (default `"~/.credentinel/s"`).
    #[serde(default = "default_socket_dir")]
    pub socket_dir: String,
    /// GitHub API HTTP/1.1 Unix socket filename or explicit path (default `"gh.sock"`).
    #[serde(default = "default_gh_socket")]
    pub gh_socket: String,
    /// Optional Git SOCKS5 Unix socket filename or explicit path (default `Some("git.sock")`).
    #[serde(default = "default_git_socket")]
    pub git_socket: Option<String>,
    /// `gh` configuration directory containing `config.yml` with `http_unix_socket`
    /// (default `"~/.credentinel/gh"`).
    #[serde(default = "default_gh_config_dir")]
    pub gh_config_dir: String,
    /// Non-secret placeholder token validated by the Credentinel proxy daemon
    /// (default `"credentinel-placeholder"`).
    #[serde(default = "default_placeholder")]
    pub placeholder: String,
    /// Plain HTTP API base URL sent over `gh.sock` (default `"http://api.github.com"`).
    #[serde(default = "default_api_base")]
    pub api_base: String,
    /// Scopes this plugin is allowed to satisfy (default `[Scope::Standard]`).
    #[serde(default = "default_scopes")]
    pub scopes: Vec<Scope>,
}

impl Default for CredentinelPluginConfig {
    fn default() -> Self {
        Self {
            socket_dir: default_socket_dir(),
            gh_socket: default_gh_socket(),
            git_socket: default_git_socket(),
            gh_config_dir: default_gh_config_dir(),
            placeholder: default_placeholder(),
            api_base: default_api_base(),
            scopes: default_scopes(),
        }
    }
}

fn default_socket_dir() -> String {
    "~/.credentinel/s".to_owned()
}

fn default_gh_socket() -> String {
    "gh.sock".to_owned()
}

#[allow(clippy::unnecessary_wraps)] // Required by serde(default = "...") for Option<String>.
fn default_git_socket() -> Option<String> {
    Some("git.sock".to_owned())
}

fn default_gh_config_dir() -> String {
    "~/.credentinel/gh".to_owned()
}

fn default_placeholder() -> String {
    "credentinel-placeholder".to_owned()
}

fn default_api_base() -> String {
    ApiBase::github_http().as_str().to_owned()
}

fn default_scopes() -> Vec<Scope> {
    vec![Scope::Standard]
}

struct ResolvedConfig {
    gh_socket: PathBuf,
    git_socket: Option<PathBuf>,
    gh_config_dir: PathBuf,
    placeholder: String,
    api_base: ApiBase,
}

/// Credentinel Unix-socket proxy authentication plugin (`plugins.credentinel`).
///
/// Implements [`HttpTransport`], [`ChildCredentials`], [`NixAccessToken`], and [`AuthPreflight`].
/// Explicitly never implements [`cli_auth_traits::TokenResolver`] or
/// [`cli_auth_traits::CommandElevator`].
#[derive(Debug, Clone, Default)]
pub struct CredentinelPlugin {
    config: CredentinelPluginConfig,
}

impl CredentinelPlugin {
    /// Plugin identifier (`"credentinel"`).
    pub const ID: ProviderId = ProviderId("credentinel");

    /// Creates a new [`CredentinelPlugin`] from its configuration.
    #[must_use]
    pub fn new(config: CredentinelPluginConfig) -> Self {
        Self { config }
    }

    /// Returns the plugin's configuration.
    #[must_use]
    pub fn config(&self) -> &CredentinelPluginConfig {
        &self.config
    }

    fn resolve_config(&self, env: &AuthEnv) -> Result<ResolvedConfig, AuthError> {
        let socket_dir_raw = validate_non_empty_path("socket-dir", &self.config.socket_dir)?;
        let gh_socket_raw = validate_non_empty_path("gh-socket", &self.config.gh_socket)?;
        let gh_config_dir_raw =
            validate_non_empty_path("gh-config-dir", &self.config.gh_config_dir)?;
        let placeholder = validate_placeholder(&self.config.placeholder)?;
        let api_base = validate_api_base(&self.config.api_base)?;

        let home = env.home.as_deref();
        let socket_dir = expand_tilde(socket_dir_raw, home);
        let gh_socket = resolve_socket_path(&socket_dir, gh_socket_raw, home);
        let git_socket = match self.config.git_socket.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(raw) => {
                if raw.contains('\0') {
                    return Err(AuthError::InvalidConfig(
                        "credentinel `git-socket` must not contain NUL bytes".to_owned(),
                    ));
                }
                Some(resolve_socket_path(&socket_dir, raw, home))
            }
        };
        let gh_config_dir = expand_tilde(gh_config_dir_raw, home);

        Ok(ResolvedConfig {
            gh_socket,
            git_socket,
            gh_config_dir,
            placeholder,
            api_base,
        })
    }

    fn check_scope(&self, scope: Scope) -> Option<Planned> {
        if self.config.scopes.contains(&scope) {
            None
        } else {
            Some(Planned::Skip {
                provider: Self::ID,
                why: format!(
                    "credentinel serves scopes {:?}, not {scope:?}",
                    self.config.scopes
                ),
            })
        }
    }

    fn plan_gh_capability(
        &self,
        capability: Capability,
        req: &AuthRequest,
        env: &AuthEnv,
        probe: &dyn Probe,
    ) -> Result<Planned, AuthError> {
        let resolved = self.resolve_config(env)?;
        if let Some(skip) = self.check_scope(req.scope) {
            return Ok(skip);
        }

        if !probe.is_socket(&resolved.gh_socket) {
            return Ok(Planned::Skip {
                provider: Self::ID,
                why: format!(
                    "credentinel gh socket {} is not available",
                    abbreviate_home(&resolved.gh_socket, env.home.as_deref())
                ),
            });
        }

        let live_git_socket = resolved
            .git_socket
            .filter(|git_path| probe.is_socket(git_path));

        Ok(Planned::Ready(Plan {
            provider: Self::ID,
            capability,
            scope: req.scope,
            mechanism: Mechanism::UnixSocketProxy {
                gh_socket: resolved.gh_socket,
                git_socket: live_git_socket,
                gh_config_dir: resolved.gh_config_dir,
                placeholder: resolved.placeholder,
            },
        }))
    }
}

impl HttpTransport for CredentinelPlugin {
    fn id(&self) -> ProviderId {
        Self::ID
    }

    fn plan_transport(
        &self,
        req: &AuthRequest,
        env: &AuthEnv,
        probe: &dyn Probe,
    ) -> Result<Planned, AuthError> {
        self.plan_gh_capability(Capability::HttpTransport, req, env, probe)
    }

    fn open_transport(
        &self,
        plan: &Plan,
        env: &AuthEnv,
        fx: &mut dyn Effects,
    ) -> Result<TransportSpec, AuthError> {
        if plan.provider != Self::ID {
            return Err(AuthError::WrongCapability {
                provider: plan.provider,
                capability: Capability::HttpTransport,
            });
        }
        let Mechanism::UnixSocketProxy {
            gh_socket,
            placeholder,
            ..
        } = &plan.mechanism
        else {
            return Err(AuthError::WrongCapability {
                provider: plan.provider,
                capability: Capability::HttpTransport,
            });
        };

        let resolved = self.resolve_config(env)?;
        if let Some(line) = plan.notice(env.home.as_deref()) {
            fx.notice(&line);
        }

        Ok(TransportSpec::UnixSocketProxy {
            socket: gh_socket.clone(),
            api_base: resolved.api_base,
            authorization: format!("token {placeholder}"),
        })
    }
}

impl ChildCredentials for CredentinelPlugin {
    fn id(&self) -> ProviderId {
        Self::ID
    }

    fn plan_child(
        &self,
        req: &AuthRequest,
        env: &AuthEnv,
        probe: &dyn Probe,
    ) -> Result<Planned, AuthError> {
        self.plan_gh_capability(Capability::ChildCredentials, req, env, probe)
    }

    fn child_env(
        &self,
        plan: &Plan,
        env: &AuthEnv,
        fx: &mut dyn Effects,
    ) -> Result<EnvDelta, AuthError> {
        if plan.provider != Self::ID {
            return Err(AuthError::WrongCapability {
                provider: plan.provider,
                capability: Capability::ChildCredentials,
            });
        }
        let Mechanism::UnixSocketProxy {
            git_socket,
            gh_config_dir,
            placeholder,
            ..
        } = &plan.mechanism
        else {
            return Err(AuthError::WrongCapability {
                provider: plan.provider,
                capability: Capability::ChildCredentials,
            });
        };

        if let Some(line) = plan.notice(env.home.as_deref()) {
            fx.notice(&line);
        }

        let mut set = BTreeMap::new();
        set.insert("GH_TOKEN".to_owned(), EnvValue::Plain(placeholder.clone()));
        set.insert(
            "GH_CONFIG_DIR".to_owned(),
            EnvValue::Plain(gh_config_dir.to_string_lossy().into_owned()),
        );
        let mut remove = BTreeSet::new();
        // Strip ambient GITHUB_TOKEN so children rely solely on the Credentinel placeholder path.
        remove.insert("GITHUB_TOKEN".to_owned());
        let base = EnvDelta { set, remove };

        Ok(match git_socket {
            Some(git_sock) => base.then(git_socks5_env_delta(git_sock)),
            None => base,
        })
    }
}

impl NixAccessToken for CredentinelPlugin {
    fn id(&self) -> ProviderId {
        Self::ID
    }

    fn plan_nix(
        &self,
        req: &AuthRequest,
        env: &AuthEnv,
        probe: &dyn Probe,
    ) -> Result<Planned, AuthError> {
        let resolved = self.resolve_config(env)?;
        if let Some(skip) = self.check_scope(req.scope) {
            return Ok(skip);
        }

        let Some(git_sock) = resolved.git_socket else {
            return Ok(Planned::Skip {
                provider: Self::ID,
                why: "credentinel `git-socket` is unset; git transport unavailable for Nix"
                    .to_owned(),
            });
        };

        if !probe.is_socket(&git_sock) {
            return Ok(Planned::Skip {
                provider: Self::ID,
                why: format!(
                    "credentinel git socket {} is not available",
                    abbreviate_home(&git_sock, env.home.as_deref())
                ),
            });
        }

        Ok(Planned::Ready(Plan {
            provider: Self::ID,
            capability: Capability::NixAccessToken,
            scope: req.scope,
            mechanism: Mechanism::UnixSocketProxy {
                gh_socket: resolved.gh_socket,
                git_socket: Some(git_sock),
                gh_config_dir: resolved.gh_config_dir,
                placeholder: resolved.placeholder,
            },
        }))
    }

    fn nix_access(
        &self,
        plan: &Plan,
        env: &AuthEnv,
        fx: &mut dyn Effects,
    ) -> Result<NixAccess, AuthError> {
        if plan.provider != Self::ID {
            return Err(AuthError::WrongCapability {
                provider: plan.provider,
                capability: Capability::NixAccessToken,
            });
        }
        let Mechanism::UnixSocketProxy {
            git_socket: Some(git_sock),
            ..
        } = &plan.mechanism
        else {
            return Err(AuthError::WrongCapability {
                provider: plan.provider,
                capability: Capability::NixAccessToken,
            });
        };

        if let Some(line) = plan.notice(env.home.as_deref()) {
            fx.notice(&line);
        }

        Ok(NixAccess::GitTransportOnly {
            env: git_socks5_env_delta(git_sock),
            note: format!(
                "routing git+ flake fetches via credentinel git socket ({}); github: tarball inputs remain unauthenticated",
                abbreviate_home(git_sock, env.home.as_deref())
            ),
        })
    }
}

impl AuthPreflight for CredentinelPlugin {
    fn id(&self) -> ProviderId {
        Self::ID
    }

    fn preflight(
        &self,
        needs: &[(Capability, Scope)],
        env: &AuthEnv,
        probe: &dyn Probe,
    ) -> Vec<Finding> {
        let resolved = match self.resolve_config(env) {
            Ok(resolved) => resolved,
            Err(err) => {
                let cap = needs
                    .first()
                    .map_or(Capability::AuthPreflight, |&(cap, _)| cap);
                return vec![Finding {
                    severity: Severity::Blocking,
                    provider: Self::ID,
                    capability: cap,
                    message: err.to_string(),
                    remedy: Some("fix `plugins.credentinel` configuration values".to_owned()),
                }];
            }
        };

        let home = env.home.as_deref();
        let mut findings = Vec::new();
        for &(capability, scope) in needs {
            self.preflight_need(capability, scope, &resolved, home, probe, &mut findings);
        }
        findings
    }
}

impl CredentinelPlugin {
    fn preflight_need(
        &self,
        capability: Capability,
        scope: Scope,
        resolved: &ResolvedConfig,
        home: Option<&Path>,
        probe: &dyn Probe,
        findings: &mut Vec<Finding>,
    ) {
        if !matches!(
            capability,
            Capability::TokenResolver | Capability::CommandElevator
        ) && !self.config.scopes.contains(&scope)
        {
            findings.push(Finding {
                severity: Severity::Warning,
                provider: Self::ID,
                capability,
                message: format!(
                    "credentinel is configured for scopes {:?}, not {scope:?}",
                    self.config.scopes
                ),
                remedy: Some(
                    "configure another provider for this scope or add it to `plugins.credentinel.scopes`"
                        .to_owned(),
                ),
            });
        }

        match capability {
            Capability::TokenResolver | Capability::CommandElevator => {
                findings.push(Finding {
                    severity: Severity::Blocking,
                    provider: Self::ID,
                    capability,
                    message: format!(
                        "credentinel does not implement {capability:?} because secrets never enter the client process"
                    ),
                    remedy: Some(
                        "configure `secretspec` or `env` for capabilities that require an in-process token or command elevation"
                            .to_owned(),
                    ),
                });
            }
            Capability::HttpTransport => {
                check_gh_socket(capability, &resolved.gh_socket, home, probe, findings);
            }
            Capability::ChildCredentials => {
                preflight_child_credentials(resolved, home, probe, findings);
            }
            Capability::NixAccessToken => {
                preflight_nix_access(resolved, home, probe, findings);
            }
            Capability::AuthPreflight => {
                check_gh_socket(capability, &resolved.gh_socket, home, probe, findings);
                check_optional_git_socket(
                    capability,
                    resolved.git_socket.as_deref(),
                    home,
                    probe,
                    "credentinel git socket",
                    findings,
                );
            }
        }
    }
}

fn preflight_child_credentials(
    resolved: &ResolvedConfig,
    home: Option<&Path>,
    probe: &dyn Probe,
    findings: &mut Vec<Finding>,
) {
    check_gh_socket(
        Capability::ChildCredentials,
        &resolved.gh_socket,
        home,
        probe,
        findings,
    );
    let gh_config_file = resolved.gh_config_dir.join("config.yml");
    if !probe.is_file(&gh_config_file) {
        findings.push(Finding {
            severity: Severity::Warning,
            provider: CredentinelPlugin::ID,
            capability: Capability::ChildCredentials,
            message: format!(
                "gh config file {} was not found",
                abbreviate_home(&gh_config_file, home)
            ),
            remedy: Some(
                "ensure `config.yml` under `plugins.credentinel.gh-config-dir` sets `http_unix_socket`"
                    .to_owned(),
            ),
        });
    }
    check_optional_git_socket(
        Capability::ChildCredentials,
        resolved.git_socket.as_deref(),
        home,
        probe,
        "credentinel git socket (git child transport will not route through credentinel)",
        findings,
    );
}

fn preflight_nix_access(
    resolved: &ResolvedConfig,
    home: Option<&Path>,
    probe: &dyn Probe,
    findings: &mut Vec<Finding>,
) {
    match &resolved.git_socket {
        None => {
            findings.push(Finding {
                severity: Severity::Blocking,
                provider: CredentinelPlugin::ID,
                capability: Capability::NixAccessToken,
                message: "credentinel `git-socket` is unset; Nix git transport cannot route through credentinel"
                    .to_owned(),
                remedy: Some(
                    "set `plugins.credentinel.git-socket` (default `git.sock`) or configure another provider for `nix-access-token`"
                        .to_owned(),
                ),
            });
        }
        Some(git_sock) if !probe.is_socket(git_sock) => {
            findings.push(Finding {
                severity: Severity::Blocking,
                provider: CredentinelPlugin::ID,
                capability: Capability::NixAccessToken,
                message: format!(
                    "credentinel git socket {} is not available",
                    abbreviate_home(git_sock, home)
                ),
                remedy: Some(
                    "start `credentinel-daemon` or verify `plugins.credentinel.socket-dir`"
                        .to_owned(),
                ),
            });
        }
        Some(git_sock) => {
            findings.push(Finding {
                severity: Severity::Info,
                provider: CredentinelPlugin::ID,
                capability: Capability::NixAccessToken,
                message: format!(
                    "credentinel git socket {} covers `git+` flake inputs; `github:` tarball fetches remain unauthenticated",
                    abbreviate_home(git_sock, home)
                ),
                remedy: None,
            });
        }
    }
}

fn check_optional_git_socket(
    capability: Capability,
    git_socket: Option<&Path>,
    home: Option<&Path>,
    probe: &dyn Probe,
    subject: &str,
    findings: &mut Vec<Finding>,
) {
    if let Some(git_sock) = git_socket {
        if !probe.is_socket(git_sock) {
            findings.push(Finding {
                severity: Severity::Warning,
                provider: CredentinelPlugin::ID,
                capability,
                message: format!("{subject} {} is not available", abbreviate_home(git_sock, home)),
                remedy: Some(
                    "start `credentinel-daemon` with `sockets.git` enabled or verify `plugins.credentinel.socket-dir`"
                        .to_owned(),
                ),
            });
        }
    }
}

fn check_gh_socket(
    capability: Capability,
    gh_socket: &Path,
    home: Option<&Path>,
    probe: &dyn Probe,
    findings: &mut Vec<Finding>,
) {
    if !probe.is_socket(gh_socket) {
        findings.push(Finding {
            severity: Severity::Blocking,
            provider: CredentinelPlugin::ID,
            capability,
            message: format!(
                "credentinel gh socket {} is not available",
                abbreviate_home(gh_socket, home)
            ),
            remedy: Some(
                "start `credentinel-daemon` or verify `plugins.credentinel.socket-dir`".to_owned(),
            ),
        });
    }
}

fn validate_non_empty_path<'a>(field: &str, raw: &'a str) -> Result<&'a str, AuthError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AuthError::InvalidConfig(format!(
            "credentinel `{field}` must be non-empty"
        )));
    }
    if trimmed.contains('\0') {
        return Err(AuthError::InvalidConfig(format!(
            "credentinel `{field}` must not contain NUL bytes"
        )));
    }
    Ok(trimmed)
}

fn validate_placeholder(raw: &str) -> Result<String, AuthError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AuthError::InvalidConfig(
            "credentinel `placeholder` must be non-empty".to_owned(),
        ));
    }
    if trimmed.contains(['\0', '\r', '\n']) {
        return Err(AuthError::InvalidConfig(
            "credentinel `placeholder` must be a single line without NUL bytes".to_owned(),
        ));
    }
    for &prefix in FORBIDDEN_SECRET_PREFIXES {
        if trimmed.starts_with(prefix) {
            return Err(AuthError::InvalidConfig(format!(
                "credentinel `placeholder` must not look like a real GitHub token (matched prefix {prefix:?})"
            )));
        }
    }
    Ok(trimmed.to_owned())
}

fn validate_api_base(raw: &str) -> Result<ApiBase, AuthError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains(['\0', '\r', '\n']) {
        return Err(AuthError::InvalidConfig(
            "credentinel `api-base` must be a non-empty single-line URI".to_owned(),
        ));
    }
    if !trimmed.starts_with("http://") {
        return Err(AuthError::InvalidConfig(format!(
            "credentinel `api-base` must use plain `http://` over the Unix socket, got {trimmed:?}"
        )));
    }
    Ok(ApiBase::new(trimmed))
}

fn resolve_socket_path(socket_dir: &Path, raw: &str, home: Option<&Path>) -> PathBuf {
    let expanded = expand_tilde(raw, home);
    if expanded.is_absolute() {
        expanded
    } else {
        socket_dir.join(expanded)
    }
}

/// Formats Credentinel's SOCKS5-over-Unix-socket URL for `git` (`socks5h://localhost/<path>`).
#[must_use]
pub fn socks5h_unix_url(git_socket: &Path) -> String {
    format!(
        "socks5h://localhost/{}",
        git_socket.to_string_lossy().trim_start_matches('/')
    )
}

/// Builds the pure [`EnvDelta`] configuring `git` to rewrite GitHub remotes to plain HTTP and
/// route them through Credentinel's `git.sock` SOCKS5 proxy.
#[must_use]
pub fn git_socks5_env_delta(git_socket: &Path) -> EnvDelta {
    let socks5_url = socks5h_unix_url(git_socket);
    let entries: [(&str, &str); 5] = [
        ("url.http://github.com/.insteadOf", "https://github.com/"),
        ("url.http://github.com/.insteadOf", "git@github.com:"),
        ("url.http://github.com/.insteadOf", "ssh://git@github.com/"),
        ("http.http://github.com/.proxy", &socks5_url),
        ("credential.helper", ""),
    ];
    let mut set = BTreeMap::new();
    set.insert(
        "GIT_CONFIG_COUNT".to_owned(),
        EnvValue::Plain(entries.len().to_string()),
    );
    for (idx, (key, value)) in entries.iter().enumerate() {
        set.insert(
            format!("GIT_CONFIG_KEY_{idx}"),
            EnvValue::Plain((*key).to_owned()),
        );
        set.insert(
            format!("GIT_CONFIG_VALUE_{idx}"),
            EnvValue::Plain((*value).to_owned()),
        );
    }
    EnvDelta {
        set,
        remove: BTreeSet::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cli_auth_traits::testing::{FakeEffects, MemoryProbe};
    use cli_auth_traits::{Chain, NonePlugin, Reason, nix_env};
    use cli_plugin_config::{ConfigError, LoadSpec, NamedYaml, load_from};

    const CAPABILITIES_DEFAULTS_YAML: &str =
        include_str!("../tests/fixtures/capabilities_defaults.yaml");
    const USER_UNSET_GIT_SOCKET_YAML: &str =
        include_str!("../tests/fixtures/user_unset_git_socket.yaml");
    const PROJECT_UNTRUSTED_SOCKET_DIR_YAML: &str =
        include_str!("../tests/fixtures/project_untrusted_socket_dir.yaml");

    fn std_req() -> AuthRequest {
        AuthRequest {
            scope: Scope::Standard,
            reason: Reason::new("sync pull requests").unwrap(),
        }
    }

    fn merge_req() -> AuthRequest {
        AuthRequest {
            scope: Scope::Merge,
            reason: Reason::new("merge pull request").unwrap(),
        }
    }

    fn base_env() -> AuthEnv {
        AuthEnv {
            vars: BTreeMap::new(),
            home: Some(PathBuf::from("/home/tester")),
            xdg_config_home: Some(PathBuf::from("/home/tester/.config")),
            project_root: Some(PathBuf::from("/work/repo")),
        }
    }

    fn live_sockets_probe() -> MemoryProbe {
        MemoryProbe::new()
            .with_socket("/home/tester/.credentinel/s/gh.sock")
            .with_socket("/home/tester/.credentinel/s/git.sock")
            .with_file(
                "/home/tester/.credentinel/gh/config.yml",
                "http_unix_socket: /home/tester/.credentinel/s/gh.sock\n",
            )
    }

    #[test]
    fn http_transport_plans_and_opens_unix_socket_proxy_when_gh_sock_present() {
        let plugin = CredentinelPlugin::default();
        let env = base_env();
        let mut fx = FakeEffects::new().with_probe(live_sockets_probe());

        let Planned::Ready(plan) = plugin.plan_transport(&std_req(), &env, &fx).unwrap() else {
            panic!("expected Ready");
        };
        assert_eq!(plan.provider, CredentinelPlugin::ID);
        assert_eq!(plan.capability, Capability::HttpTransport);
        assert_eq!(
            plan.mechanism,
            Mechanism::UnixSocketProxy {
                gh_socket: PathBuf::from("/home/tester/.credentinel/s/gh.sock"),
                git_socket: Some(PathBuf::from("/home/tester/.credentinel/s/git.sock")),
                gh_config_dir: PathBuf::from("/home/tester/.credentinel/gh"),
                placeholder: "credentinel-placeholder".to_owned(),
            }
        );

        let TransportSpec::UnixSocketProxy {
            socket,
            api_base,
            authorization,
        } = plugin.open_transport(&plan, &env, &mut fx).unwrap()
        else {
            panic!("expected UnixSocketProxy");
        };
        assert_eq!(socket, PathBuf::from("/home/tester/.credentinel/s/gh.sock"));
        assert_eq!(api_base, ApiBase::github_http());
        assert_eq!(authorization, "token credentinel-placeholder");
        assert_eq!(
            fx.notices(),
            vec!["auth: routing GitHub requests through credentinel (~/.credentinel/s/gh.sock)"]
        );
        assert_eq!(fx.capture_count(), 0);
    }

    fn resolve_child_env(
        plugin: &CredentinelPlugin,
        env: &AuthEnv,
        fx: &mut FakeEffects,
    ) -> EnvDelta {
        let Planned::Ready(plan) = plugin.plan_child(&std_req(), env, fx).unwrap() else {
            panic!("expected Ready");
        };
        plugin.child_env(&plan, env, fx).unwrap()
    }

    #[test]
    fn child_credentials_configures_gh_and_git_socks5_and_strips_github_token() {
        let plugin = CredentinelPlugin::default();
        let env = base_env();
        let mut fx = FakeEffects::new().with_probe(live_sockets_probe());
        let delta = resolve_child_env(&plugin, &env, &mut fx);

        assert_eq!(
            delta.set.get("GH_TOKEN").unwrap().expose(),
            "credentinel-placeholder"
        );
        assert_eq!(
            delta.set.get("GH_CONFIG_DIR").unwrap().expose(),
            "/home/tester/.credentinel/gh"
        );
        assert_eq!(delta.set.get("GIT_CONFIG_COUNT").unwrap().expose(), "5");
        assert_eq!(
            delta.set.get("GIT_CONFIG_KEY_3").unwrap().expose(),
            "http.http://github.com/.proxy"
        );
        assert_eq!(
            delta.set.get("GIT_CONFIG_VALUE_3").unwrap().expose(),
            "socks5h://localhost/home/tester/.credentinel/s/git.sock"
        );
        assert_eq!(
            delta.set.get("GIT_CONFIG_KEY_4").unwrap().expose(),
            "credential.helper"
        );
        assert_eq!(delta.set.get("GIT_CONFIG_VALUE_4").unwrap().expose(), "");
        assert!(delta.remove.contains("GITHUB_TOKEN"));
        assert_eq!(fx.notices().len(), 1);
    }

    #[test]
    fn child_credentials_omits_git_config_when_only_gh_sock_is_present() {
        let plugin = CredentinelPlugin::default();
        let env = base_env();
        let mut fx = FakeEffects::new().with_socket("/home/tester/.credentinel/s/gh.sock");
        let delta = resolve_child_env(&plugin, &env, &mut fx);

        assert_eq!(
            delta.set.get("GH_TOKEN").unwrap().expose(),
            "credentinel-placeholder"
        );
        assert!(!delta.set.contains_key("GIT_CONFIG_COUNT"));
        assert!(delta.remove.contains("GITHUB_TOKEN"));
    }

    #[test]
    fn nix_access_returns_git_transport_only_when_git_sock_is_present() {
        let plugin = CredentinelPlugin::default();
        let env = base_env();
        let mut fx = FakeEffects::new().with_socket("/home/tester/.credentinel/s/git.sock");

        let Planned::Ready(plan) = plugin.plan_nix(&std_req(), &env, &fx).unwrap() else {
            panic!("expected Ready");
        };
        assert_eq!(plan.capability, Capability::NixAccessToken);

        let access = plugin.nix_access(&plan, &env, &mut fx).unwrap();
        let NixAccess::GitTransportOnly {
            env: ref git_env,
            ref note,
        } = access
        else {
            panic!("expected GitTransportOnly");
        };
        assert_eq!(git_env.set.get("GIT_CONFIG_COUNT").unwrap().expose(), "5");
        assert!(note.contains("~/.credentinel/s/git.sock"));
        assert!(note.contains("unauthenticated"));

        let merged = nix_env(Some("warn-dirty = false"), &access);
        assert_eq!(merged.set.get("GIT_CONFIG_COUNT").unwrap().expose(), "5");
        assert!(!merged.set.contains_key("NIX_CONFIG"));
    }

    #[test]
    fn skips_cleanly_when_sockets_are_missing_and_falls_back_in_chain() {
        let credentinel = CredentinelPlugin::default();
        let none = NonePlugin;
        let env = base_env();
        let probe = MemoryProbe::new();

        assert!(matches!(
            credentinel
                .plan_transport(&std_req(), &env, &probe)
                .unwrap(),
            Planned::Skip {
                provider: CredentinelPlugin::ID,
                ..
            }
        ));
        assert!(matches!(
            credentinel.plan_child(&std_req(), &env, &probe).unwrap(),
            Planned::Skip {
                provider: CredentinelPlugin::ID,
                ..
            }
        ));
        assert!(matches!(
            credentinel.plan_nix(&std_req(), &env, &probe).unwrap(),
            Planned::Skip {
                provider: CredentinelPlugin::ID,
                ..
            }
        ));

        let chain = Chain::<dyn HttpTransport> {
            capability: Capability::HttpTransport,
            providers: vec![&credentinel, &none],
        };
        let (plan, _) = chain
            .select(Scope::Standard, |p| {
                p.plan_transport(&std_req(), &env, &probe)
            })
            .unwrap();
        assert_eq!(plan.provider, NonePlugin::ID);
    }

    #[test]
    fn skips_merge_scope_by_default() {
        let plugin = CredentinelPlugin::default();
        let env = base_env();
        let probe = live_sockets_probe();

        let Planned::Skip { why, .. } = plugin.plan_transport(&merge_req(), &env, &probe).unwrap()
        else {
            panic!("expected Skip for Merge scope");
        };
        assert!(why.contains("Merge"));
    }

    #[test]
    fn rejects_invalid_config_and_secret_like_placeholders() {
        let env = base_env();
        let probe = live_sockets_probe();

        let invalid_configs = [
            CredentinelPluginConfig {
                socket_dir: "   ".to_owned(),
                ..CredentinelPluginConfig::default()
            },
            CredentinelPluginConfig {
                gh_socket: "gh\0.sock".to_owned(),
                ..CredentinelPluginConfig::default()
            },
            CredentinelPluginConfig {
                git_socket: Some("git\0.sock".to_owned()),
                ..CredentinelPluginConfig::default()
            },
            CredentinelPluginConfig {
                gh_config_dir: String::new(),
                ..CredentinelPluginConfig::default()
            },
            CredentinelPluginConfig {
                placeholder: "bad\r\nheader".to_owned(),
                ..CredentinelPluginConfig::default()
            },
            CredentinelPluginConfig {
                placeholder: "ghp_real_token_must_never_be_here".to_owned(),
                ..CredentinelPluginConfig::default()
            },
            CredentinelPluginConfig {
                api_base: "https://api.github.com".to_owned(),
                ..CredentinelPluginConfig::default()
            },
        ];

        for cfg in invalid_configs {
            let plugin = CredentinelPlugin::new(cfg);
            let err = plugin.plan_transport(&std_req(), &env, &probe).unwrap_err();
            assert!(
                matches!(err, AuthError::InvalidConfig(_)),
                "expected InvalidConfig, got {err:?}"
            );
            assert!(!err.to_string().contains("real_token_must_never_be_here"));
        }
    }

    #[test]
    fn rejects_mismatched_plan_provider_or_mechanism() {
        let plugin = CredentinelPlugin::default();
        let env = base_env();
        let mut fx = FakeEffects::new();
        let wrong_plan = Plan {
            provider: NonePlugin::ID,
            capability: Capability::HttpTransport,
            scope: Scope::Standard,
            mechanism: Mechanism::Anonymous {
                why: "test".to_owned(),
            },
        };

        assert!(matches!(
            plugin
                .open_transport(&wrong_plan, &env, &mut fx)
                .unwrap_err(),
            AuthError::WrongCapability {
                capability: Capability::HttpTransport,
                ..
            }
        ));
        assert!(matches!(
            plugin.child_env(&wrong_plan, &env, &mut fx).unwrap_err(),
            AuthError::WrongCapability {
                capability: Capability::ChildCredentials,
                ..
            }
        ));
        assert!(matches!(
            plugin.nix_access(&wrong_plan, &env, &mut fx).unwrap_err(),
            AuthError::WrongCapability {
                capability: Capability::NixAccessToken,
                ..
            }
        ));
    }

    #[test]
    fn preflight_reports_blocking_warning_and_info_findings_without_side_effects() {
        let plugin = CredentinelPlugin::default();
        let env = base_env();

        // Healthy sockets + config.yml: only Info note for NixAccessToken.
        let healthy_probe = live_sockets_probe();
        let healthy_findings = plugin.preflight(
            &[
                (Capability::HttpTransport, Scope::Standard),
                (Capability::ChildCredentials, Scope::Standard),
                (Capability::NixAccessToken, Scope::Standard),
            ],
            &env,
            &healthy_probe,
        );
        assert_eq!(healthy_findings.len(), 1);
        assert_eq!(healthy_findings[0].severity, Severity::Info);
        assert_eq!(healthy_findings[0].capability, Capability::NixAccessToken);

        // Missing sockets + unsupported capabilities.
        let empty_probe = MemoryProbe::new();
        let missing_findings = plugin.preflight(
            &[
                (Capability::TokenResolver, Scope::Standard),
                (Capability::CommandElevator, Scope::Merge),
                (Capability::HttpTransport, Scope::Standard),
                (Capability::ChildCredentials, Scope::Standard),
                (Capability::NixAccessToken, Scope::Standard),
            ],
            &env,
            &empty_probe,
        );
        assert!(missing_findings.iter().any(|f| {
            f.capability == Capability::TokenResolver && f.severity == Severity::Blocking
        }));
        assert!(missing_findings.iter().any(|f| {
            f.capability == Capability::CommandElevator && f.severity == Severity::Blocking
        }));
        assert!(missing_findings.iter().any(|f| {
            f.capability == Capability::HttpTransport
                && f.severity == Severity::Blocking
                && f.message.contains("gh.sock")
        }));
        assert!(missing_findings.iter().any(|f| {
            f.capability == Capability::ChildCredentials
                && f.severity == Severity::Warning
                && f.message.contains("config.yml")
        }));
        assert!(missing_findings.iter().any(|f| {
            f.capability == Capability::NixAccessToken
                && f.severity == Severity::Blocking
                && f.message.contains("git.sock")
        }));

        // Findings serialize cleanly to JSON.
        let encoded = serde_json::to_value(&missing_findings).unwrap();
        assert!(encoded.is_array());
    }

    #[test]
    fn exported_defaults_yaml_matches_default_struct_and_supports_sparse_overrides() {
        #[derive(Debug, Deserialize)]
        #[serde(deny_unknown_fields, rename_all = "kebab-case")]
        struct PluginOnlyConfig {
            plugins: PluginsSection,
        }

        #[derive(Debug, Deserialize)]
        #[serde(deny_unknown_fields, rename_all = "kebab-case")]
        struct PluginsSection {
            credentinel: CredentinelPluginConfig,
        }

        let env_vars = BTreeMap::new();
        let base_spec = LoadSpec::new("example-cli", DEFAULTS_YAML, &env_vars, &[]);
        let loaded = load_from::<PluginOnlyConfig>(&base_spec).unwrap();
        assert_eq!(
            loaded.value.plugins.credentinel,
            CredentinelPluginConfig::default()
        );
        for path in [
            "plugins.credentinel.socket-dir",
            "plugins.credentinel.gh-socket",
            "plugins.credentinel.git-socket",
            "plugins.credentinel.gh-config-dir",
            "plugins.credentinel.placeholder",
            "plugins.credentinel.api-base",
            "plugins.credentinel.scopes",
        ] {
            assert_eq!(loaded.provenance(path).as_deref(), Some("defaults"));
        }

        let overridden_spec = base_spec.with_user_yaml(NamedYaml {
            label: "user: ~/.config/example-cli/config.yaml",
            yaml: USER_UNSET_GIT_SOCKET_YAML,
        });
        let overridden = load_from::<PluginOnlyConfig>(&overridden_spec).unwrap();
        assert_eq!(
            overridden.value.plugins.credentinel.socket_dir,
            "/run/credentinel"
        );
        assert_eq!(overridden.value.plugins.credentinel.git_socket, None);
        assert_eq!(overridden.value.plugins.credentinel.gh_socket, "gh.sock");
        assert_eq!(
            overridden
                .provenance("plugins.credentinel.socket-dir")
                .as_deref(),
            Some("user: ~/.config/example-cli/config.yaml")
        );
        assert_eq!(
            overridden
                .provenance("plugins.credentinel.git-socket")
                .as_deref(),
            Some("user: ~/.config/example-cli/config.yaml")
        );
        assert_eq!(
            overridden
                .provenance("plugins.credentinel.gh-socket")
                .as_deref(),
            Some("defaults")
        );
    }

    #[test]
    fn debug_output_contains_no_secret_material_and_loads_via_cli_plugin_config() {
        #[derive(Debug, Deserialize)]
        #[serde(deny_unknown_fields, rename_all = "kebab-case")]
        struct RootConfig {
            plugins: PluginsSection,
            capabilities: BTreeMap<String, Vec<String>>,
        }

        #[derive(Debug, Deserialize)]
        #[serde(deny_unknown_fields, rename_all = "kebab-case")]
        struct PluginsSection {
            credentinel: CredentinelPluginConfig,
        }

        let env_vars = BTreeMap::new();
        let spec = LoadSpec::new("example-cli", CAPABILITIES_DEFAULTS_YAML, &env_vars, &[])
            .with_defaults_fragment(DEFAULTS_YAML);
        let loaded = load_from::<RootConfig>(&spec).unwrap();
        assert_eq!(
            loaded.value.plugins.credentinel,
            CredentinelPluginConfig::default()
        );
        assert_eq!(
            loaded.value.capabilities.get("http-transport").unwrap(),
            &vec!["credentinel".to_owned(), "none".to_owned()]
        );
        assert_eq!(
            loaded
                .provenance("plugins.credentinel.socket-dir")
                .as_deref(),
            Some("defaults")
        );
        assert_eq!(
            loaded.provenance("capabilities.http-transport").as_deref(),
            Some("defaults")
        );

        let plugin = CredentinelPlugin::new(loaded.value.plugins.credentinel);
        let debug_text = format!("{plugin:?}");
        assert!(debug_text.contains("credentinel-placeholder"));
        assert!(!debug_text.contains("ghp_"));

        // Trust boundary rejects project overrides of plugins.credentinel.*.
        let untrusted = spec.with_project_yaml(NamedYaml {
            label: "project: .example.yaml",
            yaml: PROJECT_UNTRUSTED_SOCKET_DIR_YAML,
        });
        assert!(matches!(
            load_from::<RootConfig>(&untrusted).unwrap_err(),
            ConfigError::TrustBoundaryViolation { .. }
        ));
    }
}
