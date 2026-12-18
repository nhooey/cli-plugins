//! Capability traits and pure values for CLI authentication plugins.
//!
//! Intentionally carries zero HTTP or async dependencies so CLIs that only need
//! child-process credentials or Nix access tokens never pull in `octocrab`, `hyper`, or `tokio`.
#![forbid(unsafe_code)]

#[cfg(feature = "testing")]
pub mod testing;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};

use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Rights a credential must carry. [`Scope::Merge`] exists so an everyday token can never satisfy it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Scope {
    /// Everyday read/write operations (PR sync, status, flake updates).
    Standard,
    /// Elevated merge operations (`gh pr merge`, `auth exec --scope merge`).
    Merge,
}

/// One capability a plugin may provide. Closed set: adding one is a semver-major change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Capability {
    /// Raw token resolution in process (never implemented by Credentinel).
    TokenResolver,
    /// In-process HTTP client route to GitHub (`DirectBearer` or `UnixSocketProxy`).
    HttpTransport,
    /// Standard-scope environment delta for `gh`, `git`, and sibling CLI children.
    ChildCredentials,
    /// Merge-scope elevation for a batch of commands.
    CommandElevator,
    /// Authentication for Nix flake fetchers (`NIX_CONFIG` or git transport).
    NixAccessToken,
    /// Read-only readiness checks without reading secrets.
    AuthPreflight,
}

/// A plugin's YAML key under `plugins:` (`"env"`, `"secretspec"`, `"credentinel"`, `"none"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct ProviderId(pub &'static str);

impl fmt::Display for ProviderId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

/// Non-empty, single-line reason shown by SecretSpec and stored by Credentinel.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct Reason(String);

impl Reason {
    /// Validates and constructs a [`Reason`].
    ///
    /// # Errors
    /// Returns [`AuthError::InvalidReason`] when `raw` is blank or spans multiple lines.
    pub fn new(raw: &str) -> Result<Self, AuthError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.contains(['\n', '\r']) {
            Err(AuthError::InvalidReason(raw.to_owned()))
        } else {
            Ok(Self(trimmed.to_owned()))
        }
    }

    /// Returns the trimmed reason string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// What a caller asks for when planning authentication.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct AuthRequest {
    /// Required credential scope.
    pub scope: Scope,
    /// Human-readable single-line reason for audit and transparency notices.
    pub reason: Reason,
}

/// The ambient environment, captured once at the edge. `Debug` prints keys, never values.
#[derive(Clone, Default)]
pub struct AuthEnv {
    /// Process environment variables.
    pub vars: BTreeMap<String, String>,
    /// User home directory (`$HOME`).
    pub home: Option<PathBuf>,
    /// XDG config directory (`$XDG_CONFIG_HOME`).
    pub xdg_config_home: Option<PathBuf>,
    /// Active repository or project root directory.
    pub project_root: Option<PathBuf>,
}

impl AuthEnv {
    /// Looks up a variable in [`Self::vars`] and returns `Some` only when non-empty after trimming.
    #[must_use]
    pub fn non_empty_var(&self, name: &str) -> Option<&str> {
        self.vars
            .get(name)
            .map(|v| v.trim())
            .filter(|v| !v.is_empty())
    }

    /// Resolves the effective XDG config home (`xdg_config_home`, else `home/.config`).
    #[must_use]
    pub fn effective_xdg_config_home(&self) -> Option<PathBuf> {
        if let Some(ref xdg) = self.xdg_config_home {
            if !xdg.as_os_str().is_empty() {
                return Some(xdg.clone());
            }
        }
        if let Some(xdg_var) = self.non_empty_var("XDG_CONFIG_HOME") {
            return Some(PathBuf::from(xdg_var));
        }
        self.home.as_ref().map(|h| h.join(".config"))
    }
}

impl fmt::Debug for AuthEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthEnv")
            .field("vars", &self.vars.keys().collect::<Vec<_>>())
            .field("home", &self.home)
            .field("xdg_config_home", &self.xdg_config_home)
            .field("project_root", &self.project_root)
            .finish()
    }
}

/// Where a SecretSpec manifest came from, for `auth plan` and error text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ManifestSource {
    /// Explicitly configured via YAML, env, or CLI.
    Configured,
    /// Auto-discovered from `<project_root>/secretspec.toml`.
    ProjectDiscovery,
    /// Auto-discovered from `${XDG_CONFIG_HOME:-~/.config}/secretspec/github.toml`.
    UserDiscovery,
}

/// Every way a credential can travel. Closed enum by design (no `#[non_exhaustive]`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "kebab-case",
    rename_all_fields = "kebab-case"
)]
pub enum Mechanism {
    /// Use an inherited environment variable's value (`GH_TOKEN`, `GITHUB_TOKEN`).
    EnvVar {
        /// Environment variable name.
        name: String,
    },
    /// One `secretspec get --file --profile --reason <secret>`, memoized per run.
    SecretSpecGet {
        /// Resolved path to the SecretSpec manifest.
        file: PathBuf,
        /// Profile name inside the manifest.
        profile: String,
        /// Secret key name inside the profile.
        secret: String,
        /// Reason passed to `secretspec get --reason`.
        reason: Reason,
        /// How `file` was discovered.
        source: ManifestSource,
    },
    /// Wrap a child in `secretspec run --file --profile --reason --`; the token never enters this process.
    SecretSpecRun {
        /// Resolved path to the SecretSpec manifest.
        file: PathBuf,
        /// Profile name inside the manifest.
        profile: String,
        /// Reason passed to `secretspec run --reason`.
        reason: Reason,
    },
    /// Plain HTTP over a Unix socket; a daemon injects the real credential.
    UnixSocketProxy {
        /// Path to the GitHub API Unix socket (`gh.sock`).
        gh_socket: PathBuf,
        /// Optional path to the Git SOCKS5 Unix socket (`git.sock`).
        git_socket: Option<PathBuf>,
        /// Path to the `gh` config directory setting `http_unix_socket`.
        gh_config_dir: PathBuf,
        /// Placeholder token value validated by the proxy daemon.
        placeholder: String,
    },
    /// Explicitly unauthenticated (only via the `none` plugin; never a silent fallback).
    Anonymous {
        /// Explanation for why anonymous access was selected.
        why: String,
    },
}

/// A provider's pure decision for one capability and request.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct Plan {
    /// Plugin that produced this plan.
    pub provider: ProviderId,
    /// Capability being served.
    pub capability: Capability,
    /// Scope being served.
    pub scope: Scope,
    /// Mechanism chosen by the provider.
    pub mechanism: Mechanism,
}

impl Plan {
    /// Returns this plan re-tagged for `capability`.
    #[must_use]
    pub fn for_capability(self, capability: Capability) -> Self {
        Self { capability, ..self }
    }

    /// The single transparency line printed by the edge before any prompt or subprocess runs.
    #[must_use]
    pub fn notice(&self, home: Option<&Path>) -> Option<String> {
        match &self.mechanism {
            Mechanism::SecretSpecGet {
                file,
                profile,
                secret,
                reason,
                ..
            } => Some(format!(
                "auth: reading {secret} via secretspec ({}, profile={profile}, reason=\"{}\")",
                abbreviate_home(file, home),
                reason.as_str()
            )),
            Mechanism::SecretSpecRun {
                file,
                profile,
                reason,
            } => Some(format!(
                "auth: elevating via secretspec run ({}, profile={profile}, reason=\"{}\")",
                abbreviate_home(file, home),
                reason.as_str()
            )),
            Mechanism::UnixSocketProxy { gh_socket, .. } => Some(format!(
                "auth: routing GitHub requests through credentinel ({})",
                abbreviate_home(gh_socket, home)
            )),
            Mechanism::EnvVar { .. } | Mechanism::Anonymous { .. } => None,
        }
    }
}

/// Outcome of planning: serve, or step aside for the next provider in the chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Planned {
    /// Provider can satisfy the request with this plan.
    Ready(Plan),
    /// Provider cannot satisfy the request; try the next provider in the chain.
    Skip {
        /// Plugin identifier.
        provider: ProviderId,
        /// Human-readable reason the plugin stepped aside.
        why: String,
    },
}

impl Planned {
    /// Re-tags a [`Planned::Ready`] plan with `capability`, leaving [`Planned::Skip`] unchanged.
    #[must_use]
    pub fn for_capability(self, capability: Capability) -> Self {
        match self {
            Self::Ready(plan) => Self::Ready(plan.for_capability(capability)),
            skip @ Self::Skip { .. } => skip,
        }
    }
}

/// A value placed in a child's environment. `Debug` redacts [`EnvValue::Secret`].
#[derive(Clone)]
pub enum EnvValue {
    /// Non-secret value safe to display in logs.
    Plain(String),
    /// Secret value redacted in `Debug` and zeroized on drop.
    Secret(SecretString),
}

impl EnvValue {
    /// Exposes the underlying string value (only at the process-spawning edge).
    #[must_use]
    pub fn expose(&self) -> &str {
        match self {
            Self::Plain(s) => s.as_str(),
            Self::Secret(s) => s.expose_secret(),
        }
    }
}

impl fmt::Debug for EnvValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plain(s) => f.debug_tuple("Plain").field(s).finish(),
            Self::Secret(_) => f.write_str("Secret([REDACTED])"),
        }
    }
}

/// Pure environment edit; `Debug` redacts [`EnvValue::Secret`] values.
#[derive(Clone, Default)]
pub struct EnvDelta {
    /// Variables to set in the child environment.
    pub set: BTreeMap<String, EnvValue>,
    /// Variables to remove from the child environment.
    pub remove: BTreeSet<String>,
}

impl EnvDelta {
    /// Right-biased composition: `later` wins per key, and a later `remove` drops an earlier `set`.
    #[must_use]
    pub fn then(self, later: Self) -> Self {
        let set = self
            .set
            .into_iter()
            .filter(|(k, _)| !later.remove.contains(k))
            .chain(later.set)
            .collect::<BTreeMap<_, _>>();
        let remove = self
            .remove
            .into_iter()
            .filter(|k| !set.contains_key(k))
            .chain(later.remove)
            .collect();
        Self { set, remove }
    }
}

impl fmt::Debug for EnvDelta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnvDelta")
            .field("set", &self.set)
            .field("remove", &self.remove)
            .finish()
    }
}

/// A child process as pure data; the edge turns it into `std::process::Command`.
#[derive(Debug, Clone)]
pub struct CommandSpec {
    /// Executable name or path.
    pub program: OsString,
    /// Arguments passed to `program`.
    pub args: Vec<OsString>,
    /// Environment edits applied to the child.
    pub env: EnvDelta,
    /// Optional working directory override.
    pub cwd: Option<PathBuf>,
}

/// Base URL for REST and GraphQL: `https://api.github.com` for TLS, `http://api.github.com` for a socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApiBase(String);

impl ApiBase {
    /// Creates an [`ApiBase`] from a URL string.
    #[must_use]
    pub fn new(url: impl Into<String>) -> Self {
        Self(url.into())
    }

    /// Standard direct HTTPS GitHub API base (`https://api.github.com`).
    #[must_use]
    pub fn github_https() -> Self {
        Self("https://api.github.com".to_owned())
    }

    /// Plain HTTP GitHub API base for Unix-socket proxies (`http://api.github.com`).
    #[must_use]
    pub fn github_http() -> Self {
        Self("http://api.github.com".to_owned())
    }

    /// Returns the base URL string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// How an in-process HTTP client must reach GitHub. `Debug` redacts bearer tokens.
pub enum TransportSpec {
    /// TLS straight to GitHub; the token lives in this process.
    DirectBearer {
        /// API base URL (typically `https://api.github.com`).
        api_base: ApiBase,
        /// Bearer token held in a zeroizing [`SecretString`].
        token: SecretString,
    },
    /// Plain HTTP/1.1 to `socket`, whatever the URL's host; `authorization` is sent verbatim.
    UnixSocketProxy {
        /// Path to the proxy Unix domain socket.
        socket: PathBuf,
        /// API base URL (typically `http://api.github.com`).
        api_base: ApiBase,
        /// Verbatim `Authorization` header value (for example `"token credentinel-placeholder"`).
        authorization: String,
    },
    /// Explicitly unauthenticated direct HTTPS requests.
    Anonymous {
        /// API base URL.
        api_base: ApiBase,
    },
}

impl fmt::Debug for TransportSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DirectBearer { api_base, .. } => f
                .debug_struct("DirectBearer")
                .field("api_base", api_base)
                .field("token", &"[REDACTED]")
                .finish(),
            Self::UnixSocketProxy {
                socket,
                api_base,
                authorization,
            } => f
                .debug_struct("UnixSocketProxy")
                .field("socket", socket)
                .field("api_base", api_base)
                .field("authorization", authorization)
                .finish(),
            Self::Anonymous { api_base } => f
                .debug_struct("Anonymous")
                .field("api_base", api_base)
                .finish(),
        }
    }
}

/// How `nix flake update` / `nix flake lock` may authenticate. `Debug` redacts tokens.
pub enum NixAccess {
    /// Merge `access-tokens = <host>=<token>` into `NIX_CONFIG`.
    AccessToken {
        /// Hostname (typically `"github.com"`).
        host: String,
        /// Access token held in a zeroizing [`SecretString`].
        token: SecretString,
    },
    /// No token for `github:` tarballs; `git+...` inputs go through `git`'s config (e.g. `git.sock`).
    GitTransportOnly {
        /// Git environment configuration for child Nix processes.
        env: EnvDelta,
        /// Explanation note for diagnostics.
        note: String,
    },
    /// Explicitly anonymous (60 REST requests/hour; private inputs fail).
    Anonymous {
        /// Explanation for why anonymous access is used.
        why: String,
    },
}

impl fmt::Debug for NixAccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AccessToken { host, .. } => f
                .debug_struct("AccessToken")
                .field("host", host)
                .field("token", &"[REDACTED]")
                .finish(),
            Self::GitTransportOnly { env, note } => f
                .debug_struct("GitTransportOnly")
                .field("env", env)
                .field("note", note)
                .finish(),
            Self::Anonymous { why } => f.debug_struct("Anonymous").field("why", why).finish(),
        }
    }
}

/// A preflight readiness finding; never contains secret material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct Finding {
    /// Finding severity.
    pub severity: Severity,
    /// Plugin that emitted the finding.
    pub provider: ProviderId,
    /// Capability inspected.
    pub capability: Capability,
    /// Human-readable diagnostic message.
    pub message: String,
    /// Optional remediation hint.
    pub remedy: Option<String>,
}

/// Severity level for [`Finding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Severity {
    /// Informational message.
    Info,
    /// Non-fatal warning.
    Warning,
    /// Blocking issue that will prevent authentication from succeeding.
    Blocking,
}

/// Errors never hold secret bytes.
#[derive(Debug, Error)]
pub enum AuthError {
    /// The caller supplied a blank or multiline reason.
    #[error("invalid reason {0:?}: must be one non-empty line")]
    InvalidReason(String),
    /// No provider in the chain could satisfy the requested capability and scope.
    #[error(
        "no provider can serve {capability:?} for {scope:?}: {}",
        render_skips(skipped)
    )]
    NoProvider {
        /// Requested capability.
        capability: Capability,
        /// Requested scope.
        scope: Scope,
        /// Providers skipped along with their reasons.
        skipped: Vec<(ProviderId, String)>,
    },
    /// A plan was passed to a provider or capability that does not match it.
    #[error("plan for {provider:?} reached {capability:?}, which it does not implement")]
    WrongCapability {
        /// Provider recorded in the plan.
        provider: ProviderId,
        /// Capability invoked.
        capability: Capability,
    },
    /// Required external binary was not found on `PATH`.
    #[error("`{program}` was not found on PATH")]
    NotFound {
        /// Program name.
        program: String,
    },
    /// External command exited with a non-zero status.
    #[error("`{program}` failed (exit {exit}): {stderr}")]
    Failed {
        /// Program name.
        program: String,
        /// Exit code or signal description.
        exit: String,
        /// Captured stderr text.
        stderr: String,
    },
    /// External command or environment variable returned an empty value.
    #[error("`{program}` returned an empty value for {what}")]
    Empty {
        /// Program or source name.
        program: String,
        /// Name of the expected value.
        what: String,
    },
    /// Configuration error detected while planning (for example malformed manifest).
    #[error("auth configuration error: {0}")]
    InvalidConfig(String),
}

/// Read-only probes allowed while planning and in preflight.
pub trait Probe {
    /// Reads a UTF-8 file if it exists and is readable.
    fn read_to_string(&self, path: &Path) -> Option<String>;
    /// Returns `true` if `path` exists and is a regular file.
    fn is_file(&self, path: &Path) -> bool;
    /// Returns `true` if `path` exists and is a Unix domain socket.
    fn is_socket(&self, path: &Path) -> bool;
    /// Returns `true` if `program` is executable on `PATH`.
    fn command_on_path(&self, program: &str) -> bool;
}

/// Effects allowed while carrying out a plan. Production: real process runner; tests: fake effects.
pub trait Effects: Probe {
    /// Runs `cmd` with stdin closed and captures stdout as a [`SecretString`].
    ///
    /// # Errors
    /// Returns [`AuthError::NotFound`] or [`AuthError::Failed`]; stderr is kept, stdout never is.
    fn capture(&mut self, cmd: &CommandSpec) -> Result<SecretString, AuthError>;
    /// Writes one transparency line to stderr and flushes it immediately before any prompt appears.
    fn notice(&mut self, line: &str);
    /// Looks up a previously resolved secret for an equal [`Plan`].
    fn cached(&mut self, plan: &Plan) -> Option<SecretString>;
    /// Memoizes a resolved secret for `plan` so equal plans read their secret once per run.
    fn remember(&mut self, plan: &Plan, secret: &SecretString);
}

/// A raw token in process. Only `env` and `secretspec` implement it; Credentinel cannot.
pub trait TokenResolver {
    /// Plugin identifier.
    fn id(&self) -> ProviderId;
    /// Pure planning step; runs no subprocesses.
    ///
    /// # Errors
    /// Returns [`AuthError`] on invalid configuration.
    fn plan_token(
        &self,
        req: &AuthRequest,
        env: &AuthEnv,
        probe: &dyn Probe,
    ) -> Result<Planned, AuthError>;
    /// Effectful token resolution step.
    ///
    /// # Errors
    /// Returns [`AuthError`] if the variable is missing or the subprocess fails.
    fn resolve_token(
        &self,
        plan: &Plan,
        env: &AuthEnv,
        fx: &mut dyn Effects,
    ) -> Result<SecretString, AuthError>;
    /// Plans a token and re-tags any [`Planned::Ready`] outcome with `capability`.
    ///
    /// # Errors
    /// Returns [`AuthError`] on invalid configuration.
    fn plan_token_for(
        &self,
        capability: Capability,
        req: &AuthRequest,
        env: &AuthEnv,
        probe: &dyn Probe,
    ) -> Result<Planned, AuthError> {
        self.plan_token(req, env, probe)
            .map(|planned| planned.for_capability(capability))
    }

    /// Adapts this resolver to [`NixAccessToken`] targeting `host` via [`TokenNixAccess`].
    #[must_use]
    fn as_nix(&self, host: impl Into<String>) -> TokenNixAccess<'_, Self>
    where
        Self: Sized,
    {
        TokenNixAccess::new(self, host)
    }
}

/// An in-process HTTP client's route to GitHub (`octocrab`, `reqwest`).
pub trait HttpTransport {
    /// Plugin identifier.
    fn id(&self) -> ProviderId;
    /// Pure planning step.
    ///
    /// # Errors
    /// Returns [`AuthError`] on invalid configuration.
    fn plan_transport(
        &self,
        req: &AuthRequest,
        env: &AuthEnv,
        probe: &dyn Probe,
    ) -> Result<Planned, AuthError>;
    /// Opens the planned [`TransportSpec`].
    ///
    /// # Errors
    /// Returns [`AuthError`] if token resolution or transport setup fails.
    fn open_transport(
        &self,
        plan: &Plan,
        env: &AuthEnv,
        fx: &mut dyn Effects,
    ) -> Result<TransportSpec, AuthError>;
}

/// Standard-scope environment for `gh`, `git`, and sibling CLIs run as children.
pub trait ChildCredentials {
    /// Plugin identifier.
    fn id(&self) -> ProviderId;
    /// Pure planning step.
    ///
    /// # Errors
    /// Returns [`AuthError`] on invalid configuration.
    fn plan_child(
        &self,
        req: &AuthRequest,
        env: &AuthEnv,
        probe: &dyn Probe,
    ) -> Result<Planned, AuthError>;
    /// Produces the [`EnvDelta`] for child processes.
    ///
    /// # Errors
    /// Returns [`AuthError`] if credential resolution fails.
    fn child_env(
        &self,
        plan: &Plan,
        env: &AuthEnv,
        fx: &mut dyn Effects,
    ) -> Result<EnvDelta, AuthError>;
}

/// Merge-scope elevation for a batch of commands (`gh pr merge`, `auth exec --scope merge`).
pub trait CommandElevator {
    /// Plugin identifier.
    fn id(&self) -> ProviderId;
    /// `req.scope` must be [`Scope::Merge`]; implementations return [`Planned::Skip`] otherwise.
    ///
    /// # Errors
    /// Returns [`AuthError`] on invalid configuration.
    fn plan_elevation(
        &self,
        req: &AuthRequest,
        env: &AuthEnv,
        probe: &dyn Probe,
    ) -> Result<Planned, AuthError>;
    /// Opens an [`ElevatedSession`] (at most one secret read for `SecretSpecGet`, or zero for `SecretSpecRun`).
    ///
    /// # Errors
    /// Returns [`AuthError`] if secret resolution fails.
    fn open_session(
        &self,
        plan: &Plan,
        env: &AuthEnv,
        fx: &mut dyn Effects,
    ) -> Result<ElevatedSession, AuthError>;
}

/// The result of opening elevation; wrapping a command is pure.
#[derive(Debug, Clone)]
pub struct ElevatedSession {
    provider: ProviderId,
    delta: EnvDelta,
    prefix: Vec<OsString>,
}

impl ElevatedSession {
    /// Creates an [`ElevatedSession`].
    #[must_use]
    pub fn new(provider: ProviderId, delta: EnvDelta, prefix: Vec<OsString>) -> Self {
        Self {
            provider,
            delta,
            prefix,
        }
    }

    /// Returns the provider that opened this session.
    #[must_use]
    pub fn provider(&self) -> ProviderId {
        self.provider
    }

    /// Returns the environment delta applied to wrapped commands.
    #[must_use]
    pub fn delta(&self) -> &EnvDelta {
        &self.delta
    }

    /// Wraps `cmd` with the session's prefix (if any) and merges its environment delta.
    #[must_use]
    pub fn wrap(&self, cmd: CommandSpec) -> CommandSpec {
        match self.prefix.split_first() {
            None => CommandSpec {
                env: cmd.env.then(self.delta.clone()),
                ..cmd
            },
            Some((program, rest)) => CommandSpec {
                program: program.clone(),
                args: rest
                    .iter()
                    .cloned()
                    .chain(std::iter::once(cmd.program))
                    .chain(cmd.args)
                    .collect(),
                env: cmd.env.then(self.delta.clone()),
                cwd: cmd.cwd,
            },
        }
    }
}

/// Access for Nix's flake fetchers.
pub trait NixAccessToken {
    /// Plugin identifier.
    fn id(&self) -> ProviderId;
    /// Pure planning step.
    ///
    /// # Errors
    /// Returns [`AuthError`] on invalid configuration.
    fn plan_nix(
        &self,
        req: &AuthRequest,
        env: &AuthEnv,
        probe: &dyn Probe,
    ) -> Result<Planned, AuthError>;
    /// Produces the [`NixAccess`] specification.
    ///
    /// # Errors
    /// Returns [`AuthError`] if token resolution fails.
    fn nix_access(
        &self,
        plan: &Plan,
        env: &AuthEnv,
        fx: &mut dyn Effects,
    ) -> Result<NixAccess, AuthError>;
}

/// Read-only readiness checks: no secret read, no `secretspec get`, no socket connect beyond `stat`.
pub trait AuthPreflight {
    /// Plugin identifier.
    fn id(&self) -> ProviderId;
    /// Checks readiness for the required `(Capability, Scope)` pairs.
    fn preflight(
        &self,
        needs: &[(Capability, Scope)],
        env: &AuthEnv,
        probe: &dyn Probe,
    ) -> Vec<Finding>;
}

/// The providers bound to one capability, tried in YAML order.
pub struct Chain<'a, T: ?Sized> {
    /// Capability served by this chain.
    pub capability: Capability,
    /// Ordered list of providers to try.
    pub providers: Vec<&'a T>,
}

impl<'a, T: ?Sized> Chain<'a, T> {
    /// Returns the first provider whose plan is [`Planned::Ready`], else every skip reason.
    ///
    /// # Errors
    /// Returns the first planning error, or [`AuthError::NoProvider`] if all providers skipped.
    pub fn select(
        &self,
        scope: Scope,
        plan_with: impl Fn(&T) -> Result<Planned, AuthError>,
    ) -> Result<(Plan, &'a T), AuthError> {
        let mut skipped = Vec::new();
        for provider in &self.providers {
            match plan_with(provider)? {
                Planned::Ready(plan) => return Ok((plan, *provider)),
                Planned::Skip { provider: id, why } => skipped.push((id, why)),
            }
        }
        Err(AuthError::NoProvider {
            capability: self.capability,
            scope,
            skipped,
        })
    }
}

/// Maps a resolved [`TokenResolver`] secret into a child-process [`EnvDelta`].
///
/// Any [`TokenResolver`] implementing [`TokenChildEnv`] automatically implements
/// [`ChildCredentials`] via `cli-auth-traits`, sharing capability re-tagging and
/// token resolution across token-based plugins.
pub trait TokenChildEnv: TokenResolver {
    /// Builds the child [`EnvDelta`] from a resolved token.
    fn env_for_token(&self, token: SecretString) -> EnvDelta;
}

impl<R: TokenChildEnv> ChildCredentials for R {
    fn id(&self) -> ProviderId {
        TokenResolver::id(self)
    }

    fn plan_child(
        &self,
        req: &AuthRequest,
        env: &AuthEnv,
        probe: &dyn Probe,
    ) -> Result<Planned, AuthError> {
        self.plan_token_for(Capability::ChildCredentials, req, env, probe)
    }

    fn child_env(
        &self,
        plan: &Plan,
        env: &AuthEnv,
        fx: &mut dyn Effects,
    ) -> Result<EnvDelta, AuthError> {
        self.resolve_token(plan, env, fx)
            .map(|token| self.env_for_token(token))
    }
}

/// Adapter letting any [`TokenResolver`] serve [`HttpTransport`] over direct TLS bearer auth.
pub struct TokenTransport<'a, R: ?Sized> {
    /// Underlying token resolver.
    pub resolver: &'a R,
    /// GitHub API base URL (typically `https://api.github.com`).
    pub api_base: ApiBase,
}

impl<R: TokenResolver + ?Sized> HttpTransport for TokenTransport<'_, R> {
    fn id(&self) -> ProviderId {
        self.resolver.id()
    }

    fn plan_transport(
        &self,
        req: &AuthRequest,
        env: &AuthEnv,
        probe: &dyn Probe,
    ) -> Result<Planned, AuthError> {
        self.resolver
            .plan_token_for(Capability::HttpTransport, req, env, probe)
    }

    fn open_transport(
        &self,
        plan: &Plan,
        env: &AuthEnv,
        fx: &mut dyn Effects,
    ) -> Result<TransportSpec, AuthError> {
        self.resolver
            .resolve_token(plan, env, fx)
            .map(|token| TransportSpec::DirectBearer {
                api_base: self.api_base.clone(),
                token,
            })
    }
}

/// Adapter letting any [`TokenResolver`] serve [`NixAccessToken`] via `NIX_CONFIG` `access-tokens`.
pub struct TokenNixAccess<'a, R: ?Sized> {
    /// Underlying token resolver.
    pub resolver: &'a R,
    /// Target hostname for `access-tokens = <host>=<token>` (typically `"github.com"`).
    pub host: String,
}

impl<'a, R: ?Sized> TokenNixAccess<'a, R> {
    /// Creates a [`TokenNixAccess`] adapter targeting `host`.
    #[must_use]
    pub fn new(resolver: &'a R, host: impl Into<String>) -> Self {
        Self {
            resolver,
            host: host.into(),
        }
    }

    /// Creates a [`TokenNixAccess`] adapter targeting `"github.com"`.
    #[must_use]
    pub fn github(resolver: &'a R) -> Self {
        Self::new(resolver, "github.com")
    }
}

impl<R: TokenResolver + ?Sized> NixAccessToken for TokenNixAccess<'_, R> {
    fn id(&self) -> ProviderId {
        self.resolver.id()
    }

    fn plan_nix(
        &self,
        req: &AuthRequest,
        env: &AuthEnv,
        probe: &dyn Probe,
    ) -> Result<Planned, AuthError> {
        self.resolver
            .plan_token_for(Capability::NixAccessToken, req, env, probe)
    }

    fn nix_access(
        &self,
        plan: &Plan,
        env: &AuthEnv,
        fx: &mut dyn Effects,
    ) -> Result<NixAccess, AuthError> {
        self.resolver
            .resolve_token(plan, env, fx)
            .map(|token| NixAccess::AccessToken {
                host: self.host.clone(),
                token,
            })
    }
}

impl<R: TokenResolver> NixAccessToken for R {
    fn id(&self) -> ProviderId {
        TokenResolver::id(self)
    }

    fn plan_nix(
        &self,
        req: &AuthRequest,
        env: &AuthEnv,
        probe: &dyn Probe,
    ) -> Result<Planned, AuthError> {
        TokenNixAccess::github(self).plan_nix(req, env, probe)
    }

    fn nix_access(
        &self,
        plan: &Plan,
        env: &AuthEnv,
        fx: &mut dyn Effects,
    ) -> Result<NixAccess, AuthError> {
        TokenNixAccess::github(self).nix_access(plan, env, fx)
    }
}

/// Explicitly unauthenticated plugin (`plugins: none`). Never implements [`TokenResolver`] or [`CommandElevator`].
#[derive(Debug, Clone, Copy, Default)]
pub struct NonePlugin;

impl NonePlugin {
    /// Plugin identifier (`"none"`).
    pub const ID: ProviderId = ProviderId("none");
}

impl HttpTransport for NonePlugin {
    fn id(&self) -> ProviderId {
        Self::ID
    }

    fn plan_transport(
        &self,
        req: &AuthRequest,
        _env: &AuthEnv,
        _probe: &dyn Probe,
    ) -> Result<Planned, AuthError> {
        Ok(Planned::Ready(Plan {
            provider: Self::ID,
            capability: Capability::HttpTransport,
            scope: req.scope,
            mechanism: Mechanism::Anonymous {
                why: "explicitly configured `none` plugin".to_owned(),
            },
        }))
    }

    fn open_transport(
        &self,
        plan: &Plan,
        _env: &AuthEnv,
        _fx: &mut dyn Effects,
    ) -> Result<TransportSpec, AuthError> {
        if plan.provider != Self::ID {
            return Err(AuthError::WrongCapability {
                provider: plan.provider,
                capability: Capability::HttpTransport,
            });
        }
        Ok(TransportSpec::Anonymous {
            api_base: ApiBase::github_https(),
        })
    }
}

impl ChildCredentials for NonePlugin {
    fn id(&self) -> ProviderId {
        Self::ID
    }

    fn plan_child(
        &self,
        req: &AuthRequest,
        _env: &AuthEnv,
        _probe: &dyn Probe,
    ) -> Result<Planned, AuthError> {
        Ok(Planned::Ready(Plan {
            provider: Self::ID,
            capability: Capability::ChildCredentials,
            scope: req.scope,
            mechanism: Mechanism::Anonymous {
                why: "explicitly configured `none` plugin".to_owned(),
            },
        }))
    }

    fn child_env(
        &self,
        plan: &Plan,
        _env: &AuthEnv,
        _fx: &mut dyn Effects,
    ) -> Result<EnvDelta, AuthError> {
        if plan.provider != Self::ID {
            return Err(AuthError::WrongCapability {
                provider: plan.provider,
                capability: Capability::ChildCredentials,
            });
        }
        let mut remove = BTreeSet::new();
        remove.insert("GH_TOKEN".to_owned());
        remove.insert("GITHUB_TOKEN".to_owned());
        Ok(EnvDelta {
            set: BTreeMap::new(),
            remove,
        })
    }
}

impl NixAccessToken for NonePlugin {
    fn id(&self) -> ProviderId {
        Self::ID
    }

    fn plan_nix(
        &self,
        req: &AuthRequest,
        _env: &AuthEnv,
        _probe: &dyn Probe,
    ) -> Result<Planned, AuthError> {
        Ok(Planned::Ready(Plan {
            provider: Self::ID,
            capability: Capability::NixAccessToken,
            scope: req.scope,
            mechanism: Mechanism::Anonymous {
                why: "explicitly configured `none` plugin".to_owned(),
            },
        }))
    }

    fn nix_access(
        &self,
        plan: &Plan,
        _env: &AuthEnv,
        _fx: &mut dyn Effects,
    ) -> Result<NixAccess, AuthError> {
        if plan.provider != Self::ID {
            return Err(AuthError::WrongCapability {
                provider: plan.provider,
                capability: Capability::NixAccessToken,
            });
        }
        Ok(NixAccess::Anonymous {
            why: "explicitly configured `none` plugin".to_owned(),
        })
    }
}

impl AuthPreflight for NonePlugin {
    fn id(&self) -> ProviderId {
        Self::ID
    }

    fn preflight(
        &self,
        needs: &[(Capability, Scope)],
        _env: &AuthEnv,
        _probe: &dyn Probe,
    ) -> Vec<Finding> {
        needs
            .iter()
            .map(|&(capability, _)| Finding {
                severity: Severity::Info,
                provider: Self::ID,
                capability,
                message: "configured for anonymous (unauthenticated) access".to_owned(),
                remedy: None,
            })
            .collect()
    }
}

/// Replaces a leading `home` prefix in `path` with `~` for concise human-readable notices.
#[must_use]
pub fn abbreviate_home(path: &Path, home: Option<&Path>) -> String {
    if let Some(home_dir) = home {
        if let Ok(stripped) = path.strip_prefix(home_dir) {
            if stripped.as_os_str().is_empty() {
                return "~".to_owned();
            }
            return format!("~/{}", stripped.display());
        }
    }
    path.display().to_string()
}

/// Formats skipped provider reasons for [`AuthError::NoProvider`].
#[must_use]
pub fn render_skips(skipped: &[(ProviderId, String)]) -> String {
    if skipped.is_empty() {
        return "no providers configured".to_owned();
    }
    skipped
        .iter()
        .map(|(id, why)| format!("{id}: {why}"))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Merges `<host>=<token>` into an existing `NIX_CONFIG` string without dropping tokens for other hosts.
///
/// Rewrites the first non-comment `access-tokens = ...` line (dropping any existing `<host>=` entry
/// and appending `<host>=<token>`), or appends a new `access-tokens = <host>=<token>` line if none exists.
#[must_use]
pub fn merge_nix_config_access_token(
    existing: Option<&str>,
    host: &str,
    token: &SecretString,
) -> SecretString {
    let host_prefix = format!("{host}=");
    let new_entry = format!("{host}={}", token.expose_secret());
    let mut lines: Vec<String> = existing
        .unwrap_or("")
        .lines()
        .map(ToOwned::to_owned)
        .collect();

    let mut replaced = false;
    for line in &mut lines {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            continue;
        }
        if let Some((lhs, rhs)) = trimmed.split_once('=') {
            if lhs.trim() == "access-tokens" {
                let mut entries: Vec<&str> = rhs
                    .split_whitespace()
                    .filter(|entry| !entry.starts_with(&host_prefix))
                    .collect();
                entries.push(&new_entry);
                *line = format!("access-tokens = {}", entries.join(" "));
                replaced = true;
                break;
            }
        }
    }

    if !replaced {
        lines.push(format!("access-tokens = {new_entry}"));
    }

    SecretString::from(lines.join("\n"))
}

/// Converts a [`NixAccess`] plan result into a pure [`EnvDelta`] with `NIX_CONFIG` redacted as [`EnvValue::Secret`].
#[must_use]
pub fn nix_env(existing_nix_config: Option<&str>, access: &NixAccess) -> EnvDelta {
    match access {
        NixAccess::AccessToken { host, token } => {
            let merged = merge_nix_config_access_token(existing_nix_config, host, token);
            let mut set = BTreeMap::new();
            set.insert("NIX_CONFIG".to_owned(), EnvValue::Secret(merged));
            EnvDelta {
                set,
                remove: BTreeSet::new(),
            }
        }
        NixAccess::GitTransportOnly { env, .. } => env.clone(),
        NixAccess::Anonymous { .. } => EnvDelta::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reason_rejects_blank_and_multiline() {
        assert!(Reason::new("").is_err());
        assert!(Reason::new("   ").is_err());
        assert!(Reason::new("line1\nline2").is_err());
        assert!(Reason::new("line1\rline2").is_err());
        assert_eq!(Reason::new("  sync PRs  ").unwrap().as_str(), "sync PRs");
    }

    #[test]
    fn env_delta_then_is_right_biased() {
        let mut first = EnvDelta::default();
        first.set.insert(
            "GITHUB_TOKEN".to_owned(),
            EnvValue::Secret(SecretString::from("secret-1")),
        );
        first.set.insert(
            "GH_TOKEN".to_owned(),
            EnvValue::Plain("placeholder".to_owned()),
        );
        first.remove.insert("OLD".to_owned());

        let mut second = EnvDelta::default();
        second.remove.insert("GH_TOKEN".to_owned());
        second
            .set
            .insert("OLD".to_owned(), EnvValue::Plain("restored".to_owned()));

        let combined = first.then(second);
        assert!(combined.set.contains_key("GITHUB_TOKEN"));
        assert!(!combined.set.contains_key("GH_TOKEN"));
        assert!(combined.remove.contains("GH_TOKEN"));
        assert!(!combined.remove.contains("OLD"));
        assert_eq!(combined.set.get("OLD").unwrap().expose(), "restored");
    }

    #[test]
    fn debug_output_redacts_secrets_everywhere() {
        let secret = SecretString::from("ghp_super_secret_token_value");
        let mut delta = EnvDelta::default();
        delta
            .set
            .insert("GITHUB_TOKEN".to_owned(), EnvValue::Secret(secret.clone()));
        assert!(!format!("{delta:?}").contains("ghp_super_secret_token_value"));

        let transport = TransportSpec::DirectBearer {
            api_base: ApiBase::github_https(),
            token: secret.clone(),
        };
        assert!(!format!("{transport:?}").contains("ghp_super_secret_token_value"));

        let nix = NixAccess::AccessToken {
            host: "github.com".to_owned(),
            token: secret.clone(),
        };
        assert!(!format!("{nix:?}").contains("ghp_super_secret_token_value"));

        let nix_delta = nix_env(None, &nix);
        assert!(!format!("{nix_delta:?}").contains("ghp_super_secret_token_value"));

        let env = AuthEnv {
            vars: BTreeMap::from([(
                "GH_TOKEN".to_owned(),
                "ghp_super_secret_token_value".to_owned(),
            )]),
            home: None,
            xdg_config_home: None,
            project_root: None,
        };
        assert!(!format!("{env:?}").contains("ghp_super_secret_token_value"));
        assert!(format!("{env:?}").contains("GH_TOKEN"));
    }

    #[test]
    fn merge_nix_config_preserves_other_hosts_and_replaces_github() {
        let token = SecretString::from("new-token");
        let existing = "# comment\nexperimental-features = nix-command flakes\naccess-tokens = gitlab.com=gl-tok github.com=old-tok\n";
        let merged = merge_nix_config_access_token(Some(existing), "github.com", &token);
        assert_eq!(
            merged.expose_secret(),
            "# comment\nexperimental-features = nix-command flakes\naccess-tokens = gitlab.com=gl-tok github.com=new-token"
        );
    }

    #[test]
    fn merge_nix_config_appends_when_missing() {
        let token = SecretString::from("fresh-token");
        let merged =
            merge_nix_config_access_token(Some("warn-dirty = false"), "github.com", &token);
        assert_eq!(
            merged.expose_secret(),
            "warn-dirty = false\naccess-tokens = github.com=fresh-token"
        );
    }

    #[test]
    fn plan_and_planned_for_capability_retag_ready_and_preserve_skip() {
        let plan = Plan {
            provider: ProviderId("env"),
            capability: Capability::TokenResolver,
            scope: Scope::Standard,
            mechanism: Mechanism::EnvVar {
                name: "GH_TOKEN".to_owned(),
            },
        };
        let retagged = plan.clone().for_capability(Capability::ChildCredentials);
        assert_eq!(retagged.capability, Capability::ChildCredentials);
        assert_eq!(retagged.provider, ProviderId("env"));

        let ready = Planned::Ready(plan).for_capability(Capability::NixAccessToken);
        assert!(matches!(
            ready,
            Planned::Ready(Plan {
                capability: Capability::NixAccessToken,
                ..
            })
        ));

        let skip = Planned::Skip {
            provider: ProviderId("env"),
            why: "unset".to_owned(),
        }
        .for_capability(Capability::NixAccessToken);
        assert_eq!(
            skip,
            Planned::Skip {
                provider: ProviderId("env"),
                why: "unset".to_owned(),
            }
        );
    }

    struct StubResolver;

    impl TokenResolver for StubResolver {
        fn id(&self) -> ProviderId {
            ProviderId("stub")
        }

        fn plan_token(
            &self,
            req: &AuthRequest,
            _env: &AuthEnv,
            _probe: &dyn Probe,
        ) -> Result<Planned, AuthError> {
            Ok(Planned::Ready(Plan {
                provider: ProviderId("stub"),
                capability: Capability::TokenResolver,
                scope: req.scope,
                mechanism: Mechanism::EnvVar {
                    name: "STUB_TOKEN".to_owned(),
                },
            }))
        }

        fn resolve_token(
            &self,
            _plan: &Plan,
            _env: &AuthEnv,
            _fx: &mut dyn Effects,
        ) -> Result<SecretString, AuthError> {
            Ok(SecretString::from("stub-secret-value"))
        }
    }

    struct NoopEffects;

    impl Probe for NoopEffects {
        fn read_to_string(&self, _path: &Path) -> Option<String> {
            None
        }

        fn is_file(&self, _path: &Path) -> bool {
            false
        }

        fn is_socket(&self, _path: &Path) -> bool {
            false
        }

        fn command_on_path(&self, _program: &str) -> bool {
            false
        }
    }

    impl Effects for NoopEffects {
        fn capture(&mut self, _cmd: &CommandSpec) -> Result<SecretString, AuthError> {
            Err(AuthError::NotFound {
                program: "noop".to_owned(),
            })
        }

        fn notice(&mut self, _line: &str) {}

        fn cached(&mut self, _plan: &Plan) -> Option<SecretString> {
            None
        }

        fn remember(&mut self, _plan: &Plan, _secret: &SecretString) {}
    }

    #[test]
    fn token_nix_access_adapter_and_blanket_impl_target_hosts() {
        let resolver = StubResolver;
        let req = AuthRequest {
            scope: Scope::Standard,
            reason: Reason::new("update flake lock").unwrap(),
        };
        let env = AuthEnv::default();
        let mut fx = NoopEffects;

        let Planned::Ready(default_plan) = resolver.plan_nix(&req, &env, &fx).unwrap() else {
            panic!("expected Ready");
        };
        assert_eq!(default_plan.capability, Capability::NixAccessToken);
        let NixAccess::AccessToken { host, token } =
            resolver.nix_access(&default_plan, &env, &mut fx).unwrap()
        else {
            panic!("expected AccessToken");
        };
        assert_eq!(host, "github.com");
        assert_eq!(token.expose_secret(), "stub-secret-value");

        let enterprise = TokenNixAccess::new(&resolver, "ghe.example.com");
        let Planned::Ready(custom_plan) = enterprise.plan_nix(&req, &env, &fx).unwrap() else {
            panic!("expected Ready");
        };
        let NixAccess::AccessToken { host, token } =
            enterprise.nix_access(&custom_plan, &env, &mut fx).unwrap()
        else {
            panic!("expected AccessToken");
        };
        assert_eq!(host, "ghe.example.com");
        assert_eq!(token.expose_secret(), "stub-secret-value");
    }

    #[test]
    fn non_secret_metadata_types_serialize_cleanly_to_json() {
        let plan = Plan {
            provider: ProviderId("credentinel"),
            capability: Capability::HttpTransport,
            scope: Scope::Standard,
            mechanism: Mechanism::UnixSocketProxy {
                gh_socket: PathBuf::from("/run/credentinel/gh.sock"),
                git_socket: Some(PathBuf::from("/run/credentinel/git.sock")),
                gh_config_dir: PathBuf::from("/home/tester/.credentinel/gh"),
                placeholder: "credentinel-placeholder".to_owned(),
            },
        };
        let ready_json = serde_json::to_value(Planned::Ready(plan)).unwrap();
        assert_eq!(ready_json["ready"]["provider"], "credentinel");
        assert_eq!(ready_json["ready"]["capability"], "http-transport");
        assert_eq!(ready_json["ready"]["scope"], "standard");
        assert_eq!(
            ready_json["ready"]["mechanism"]["kind"],
            "unix-socket-proxy"
        );
        assert_eq!(
            ready_json["ready"]["mechanism"]["gh-socket"],
            "/run/credentinel/gh.sock"
        );

        let finding = Finding {
            severity: Severity::Blocking,
            provider: ProviderId("secretspec"),
            capability: Capability::CommandElevator,
            message: "manifest missing".to_owned(),
            remedy: Some("create manifest".to_owned()),
        };
        let finding_json = serde_json::to_value(&finding).unwrap();
        assert_eq!(finding_json["severity"], "blocking");
        assert_eq!(finding_json["provider"], "secretspec");
        assert_eq!(finding_json["capability"], "command-elevator");
        assert_eq!(finding_json["remedy"], "create manifest");

        let source_json = serde_json::to_value(ManifestSource::ProjectDiscovery).unwrap();
        assert_eq!(source_json, "project-discovery");
    }
}
