//! Unified SecretSpec authentication plugin (`plugins.secretspec`).
//!
//! Uses the [`toml`] crate to probe manifests (including inline tables), supports explicit
//! configuration plus project/user auto-discovery, handles `SECRETSPEC_PROFILE` (merge scope only)
//! and `SECRETSPEC_REASON`, memoizes `secretspec get` per run, emits transparency notices
//! immediately before invoking `secretspec`, and strips `GH_TOKEN` from child environments when
//! injecting `GITHUB_TOKEN`.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use cli_auth_traits::{
    ApiBase, AuthEnv, AuthError, AuthPreflight, AuthRequest, Capability, ChildCredentials,
    CommandElevator, CommandSpec, Effects, ElevatedSession, EnvDelta, EnvValue, Finding,
    ManifestSource, Mechanism, NixAccess, NixAccessToken, Plan, Planned, Probe, ProviderId, Reason,
    Scope, Severity, TokenResolver, TokenTransport,
};
use cli_plugin_config::expand_tilde;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};

/// Profile mapping for [`Scope::Standard`] and [`Scope::Merge`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct SecretSpecProfiles {
    /// Profile used for [`Scope::Standard`] requests (default `"default"`).
    #[serde(default = "default_standard_profile")]
    pub standard: String,
    /// Profile used for [`Scope::Merge`] requests (default `"pull-request-merge"`).
    #[serde(default = "default_merge_profile")]
    pub merge: String,
}

impl Default for SecretSpecProfiles {
    fn default() -> Self {
        Self {
            standard: default_standard_profile(),
            merge: default_merge_profile(),
        }
    }
}

fn default_standard_profile() -> String {
    "default".to_owned()
}

fn default_merge_profile() -> String {
    "pull-request-merge".to_owned()
}

fn default_secret() -> String {
    "GITHUB_TOKEN".to_owned()
}

/// How [`CommandElevator`] executes merge-scope elevation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ElevationMode {
    /// One `secretspec get` read shared across every command in the batch.
    #[default]
    Get,
    /// Wrap each command in `secretspec run --file ... --profile ... --reason ... --`.
    Run,
}

/// Configuration schema for `plugins.secretspec`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct SecretSpecPluginConfig {
    /// Optional explicit manifest path (absolute or `~/...`). `None` or `""` enables discovery.
    #[serde(default)]
    pub file: Option<String>,
    /// Secret key inside the selected profile (default `"GITHUB_TOKEN"`).
    #[serde(default = "default_secret")]
    pub secret: String,
    /// Profile names per scope.
    #[serde(default)]
    pub profiles: SecretSpecProfiles,
    /// Elevation mode for merge-scope commands.
    #[serde(default)]
    pub elevation: ElevationMode,
}

impl Default for SecretSpecPluginConfig {
    fn default() -> Self {
        Self {
            file: None,
            secret: default_secret(),
            profiles: SecretSpecProfiles::default(),
            elevation: ElevationMode::Get,
        }
    }
}

/// SecretSpec authentication plugin (`plugins.secretspec`).
#[derive(Debug, Clone, Default)]
pub struct SecretSpecPlugin {
    config: SecretSpecPluginConfig,
    merge_profile_from_cli: bool,
}

impl SecretSpecPlugin {
    /// Plugin identifier (`"secretspec"`).
    pub const ID: ProviderId = ProviderId("secretspec");

    /// Creates a new [`SecretSpecPlugin`] from its configuration.
    #[must_use]
    pub fn new(config: SecretSpecPluginConfig) -> Self {
        Self {
            config,
            merge_profile_from_cli: false,
        }
    }

    /// Marks whether `profiles.merge` came from an explicit CLI `--set`, which takes precedence
    /// over `SECRETSPEC_PROFILE` in merge scope.
    #[must_use]
    pub fn with_merge_profile_from_cli(mut self, from_cli: bool) -> Self {
        self.merge_profile_from_cli = from_cli;
        self
    }

    /// Returns the plugin's configuration.
    #[must_use]
    pub fn config(&self) -> &SecretSpecPluginConfig {
        &self.config
    }

    /// Adapts this plugin to [`cli_auth_traits::HttpTransport`] via [`TokenTransport`].
    #[must_use]
    pub fn as_http(&self, api_base: ApiBase) -> TokenTransport<'_, Self> {
        TokenTransport {
            resolver: self,
            api_base,
        }
    }

    fn effective_profile(&self, scope: Scope, env: &AuthEnv) -> Result<String, AuthError> {
        let profile = match scope {
            Scope::Standard => self.config.profiles.standard.trim().to_owned(),
            Scope::Merge => {
                if !self.merge_profile_from_cli {
                    if let Some(env_profile) = env.non_empty_var("SECRETSPEC_PROFILE") {
                        return Ok(env_profile.to_owned());
                    }
                }
                self.config.profiles.merge.trim().to_owned()
            }
        };
        if profile.is_empty() {
            return Err(AuthError::InvalidConfig(format!(
                "secretspec profile for {scope:?} must be non-empty"
            )));
        }
        Ok(profile)
    }

    fn effective_reason(req: &AuthRequest, env: &AuthEnv) -> Result<Reason, AuthError> {
        match env.non_empty_var("SECRETSPEC_REASON") {
            Some(override_reason) => Reason::new(override_reason),
            None => Ok(req.reason.clone()),
        }
    }

    fn effective_secret(&self) -> Result<&str, AuthError> {
        let secret = self.config.secret.trim();
        if secret.is_empty() {
            return Err(AuthError::InvalidConfig(
                "secretspec secret name must be non-empty".to_owned(),
            ));
        }
        Ok(secret)
    }

    fn discover_manifest(
        &self,
        profile: &str,
        secret: &str,
        env: &AuthEnv,
        probe: &dyn Probe,
    ) -> Result<Option<(PathBuf, ManifestSource)>, AuthError> {
        if let Some(raw_file) = self.config.file.as_deref().map(str::trim) {
            if !raw_file.is_empty() {
                if raw_file.contains('\0') {
                    return Err(AuthError::InvalidConfig(
                        "secretspec file path must not contain NUL bytes".to_owned(),
                    ));
                }
                let path = expand_tilde(raw_file, env.home.as_deref());
                if let Some(contents) = probe.read_to_string(&path) {
                    // Validate TOML syntax early if the file is readable.
                    let _ = manifest_declares_secret(&contents, profile, secret, &path)?;
                }
                return Ok(Some((path, ManifestSource::Configured)));
            }
        }

        // 1. Project auto-discovery: `<project_root>/secretspec.toml` if it declares the secret.
        if let Some(ref project_root) = env.project_root {
            let project_manifest = project_root.join("secretspec.toml");
            if let Some(contents) = probe.read_to_string(&project_manifest) {
                if manifest_declares_secret(&contents, profile, secret, &project_manifest)? {
                    return Ok(Some((project_manifest, ManifestSource::ProjectDiscovery)));
                }
            }
        }

        // 2. User auto-discovery: `${XDG_CONFIG_HOME:-~/.config}/secretspec/github.toml`.
        if let Some(xdg) = env.effective_xdg_config_home() {
            let user_manifest = xdg.join("secretspec").join("github.toml");
            if let Some(contents) = probe.read_to_string(&user_manifest) {
                if manifest_declares_secret(&contents, profile, secret, &user_manifest)? {
                    return Ok(Some((user_manifest, ManifestSource::UserDiscovery)));
                }
            } else if probe.is_file(&user_manifest) {
                return Ok(Some((user_manifest, ManifestSource::UserDiscovery)));
            }
        }

        Ok(None)
    }
}

/// Parses a SecretSpec TOML manifest using the [`toml`] crate and checks whether
/// `[profiles.<profile>].<secret>` (including inline-table syntax) is declared.
///
/// # Errors
/// Returns [`AuthError::InvalidConfig`] if `contents` is malformed TOML.
pub fn manifest_declares_secret(
    contents: &str,
    profile: &str,
    secret: &str,
    path: &Path,
) -> Result<bool, AuthError> {
    let parsed: toml::Value = toml::from_str(contents).map_err(|err| {
        AuthError::InvalidConfig(format!(
            "malformed secretspec manifest {}: {err}",
            path.display()
        ))
    })?;

    let Some(profiles) = parsed.get("profiles").and_then(toml::Value::as_table) else {
        return Ok(false);
    };
    let Some(profile_table) = profiles.get(profile).and_then(toml::Value::as_table) else {
        return Ok(false);
    };
    Ok(profile_table.contains_key(secret))
}

impl TokenResolver for SecretSpecPlugin {
    fn id(&self) -> ProviderId {
        Self::ID
    }

    fn plan_token(
        &self,
        req: &AuthRequest,
        env: &AuthEnv,
        probe: &dyn Probe,
    ) -> Result<Planned, AuthError> {
        let profile = self.effective_profile(req.scope, env)?;
        let secret = self.effective_secret()?.to_owned();
        let reason = Self::effective_reason(req, env)?;

        let Some((file, source)) = self.discover_manifest(&profile, &secret, env, probe)? else {
            return Ok(Planned::Skip {
                provider: Self::ID,
                why: format!(
                    "no secretspec manifest declares profile {profile:?} secret {secret:?}"
                ),
            });
        };

        Ok(Planned::Ready(Plan {
            provider: Self::ID,
            capability: Capability::TokenResolver,
            scope: req.scope,
            mechanism: Mechanism::SecretSpecGet {
                file,
                profile,
                secret,
                reason,
                source,
            },
        }))
    }

    fn resolve_token(
        &self,
        plan: &Plan,
        env: &AuthEnv,
        fx: &mut dyn Effects,
    ) -> Result<SecretString, AuthError> {
        if plan.provider != Self::ID {
            return Err(AuthError::WrongCapability {
                provider: plan.provider,
                capability: Capability::TokenResolver,
            });
        }
        let Mechanism::SecretSpecGet {
            file,
            profile,
            secret,
            reason,
            ..
        } = &plan.mechanism
        else {
            return Err(AuthError::WrongCapability {
                provider: plan.provider,
                capability: Capability::TokenResolver,
            });
        };

        // Normalize capability so equal SecretSpecGet plans across capabilities hit memoization.
        let cache_key = Plan {
            capability: Capability::TokenResolver,
            ..plan.clone()
        };
        if let Some(cached) = fx.cached(&cache_key) {
            return Ok(cached);
        }

        // Flush transparency notice BEFORE invoking `secretspec get` so prompts are explained first.
        if let Some(line) = plan.notice(env.home.as_deref()) {
            fx.notice(&line);
        }

        let cmd = CommandSpec {
            program: OsString::from("secretspec"),
            args: vec![
                OsString::from("get"),
                OsString::from("--file"),
                file.as_os_str().to_os_string(),
                OsString::from("--profile"),
                OsString::from(profile),
                OsString::from("--reason"),
                OsString::from(reason.as_str()),
                OsString::from(secret),
            ],
            env: EnvDelta::default(),
            cwd: None,
        };

        let raw = fx.capture(&cmd)?;
        let trimmed = raw.expose_secret().trim();
        if trimmed.is_empty() {
            return Err(AuthError::Empty {
                program: "secretspec".to_owned(),
                what: secret.clone(),
            });
        }
        let token = SecretString::from(trimmed.to_owned());
        fx.remember(&cache_key, &token);
        Ok(token)
    }
}

impl ChildCredentials for SecretSpecPlugin {
    fn id(&self) -> ProviderId {
        Self::ID
    }

    fn plan_child(
        &self,
        req: &AuthRequest,
        env: &AuthEnv,
        probe: &dyn Probe,
    ) -> Result<Planned, AuthError> {
        self.plan_token(req, env, probe)
            .map(|planned| match planned {
                Planned::Ready(plan) => Planned::Ready(Plan {
                    capability: Capability::ChildCredentials,
                    ..plan
                }),
                skip @ Planned::Skip { .. } => skip,
            })
    }

    fn child_env(
        &self,
        plan: &Plan,
        env: &AuthEnv,
        fx: &mut dyn Effects,
    ) -> Result<EnvDelta, AuthError> {
        let token = self.resolve_token(plan, env, fx)?;
        Ok(github_token_delta_stripping_gh_token(token))
    }
}

impl CommandElevator for SecretSpecPlugin {
    fn id(&self) -> ProviderId {
        Self::ID
    }

    fn plan_elevation(
        &self,
        req: &AuthRequest,
        env: &AuthEnv,
        probe: &dyn Probe,
    ) -> Result<Planned, AuthError> {
        if req.scope != Scope::Merge {
            return Ok(Planned::Skip {
                provider: Self::ID,
                why: format!(
                    "command-elevator only serves Scope::Merge, not {:?}",
                    req.scope
                ),
            });
        }

        let profile = self.effective_profile(Scope::Merge, env)?;
        let secret = self.effective_secret()?.to_owned();
        let reason = Self::effective_reason(req, env)?;

        let Some((file, source)) = self.discover_manifest(&profile, &secret, env, probe)? else {
            return Ok(Planned::Skip {
                provider: Self::ID,
                why: format!(
                    "no secretspec manifest declares merge profile {profile:?} secret {secret:?}"
                ),
            });
        };

        let mechanism = match self.config.elevation {
            ElevationMode::Get => Mechanism::SecretSpecGet {
                file,
                profile,
                secret,
                reason,
                source,
            },
            ElevationMode::Run => Mechanism::SecretSpecRun {
                file,
                profile,
                reason,
            },
        };

        Ok(Planned::Ready(Plan {
            provider: Self::ID,
            capability: Capability::CommandElevator,
            scope: Scope::Merge,
            mechanism,
        }))
    }

    fn open_session(
        &self,
        plan: &Plan,
        env: &AuthEnv,
        fx: &mut dyn Effects,
    ) -> Result<ElevatedSession, AuthError> {
        if plan.provider != Self::ID {
            return Err(AuthError::WrongCapability {
                provider: plan.provider,
                capability: Capability::CommandElevator,
            });
        }

        match &plan.mechanism {
            Mechanism::SecretSpecGet { .. } => {
                let token = self.resolve_token(plan, env, fx)?;
                Ok(ElevatedSession::new(
                    Self::ID,
                    github_token_delta_stripping_gh_token(token),
                    Vec::new(),
                ))
            }
            Mechanism::SecretSpecRun {
                file,
                profile,
                reason,
            } => {
                if let Some(line) = plan.notice(env.home.as_deref()) {
                    fx.notice(&line);
                }
                let mut remove = BTreeSet::new();
                remove.insert("GH_TOKEN".to_owned());
                let delta = EnvDelta {
                    set: BTreeMap::new(),
                    remove,
                };
                let prefix = vec![
                    OsString::from("secretspec"),
                    OsString::from("run"),
                    OsString::from("--file"),
                    file.as_os_str().to_os_string(),
                    OsString::from("--profile"),
                    OsString::from(profile),
                    OsString::from("--reason"),
                    OsString::from(reason.as_str()),
                    OsString::from("--"),
                ];
                Ok(ElevatedSession::new(Self::ID, delta, prefix))
            }
            Mechanism::EnvVar { .. }
            | Mechanism::UnixSocketProxy { .. }
            | Mechanism::Anonymous { .. } => Err(AuthError::WrongCapability {
                provider: plan.provider,
                capability: Capability::CommandElevator,
            }),
        }
    }
}

impl NixAccessToken for SecretSpecPlugin {
    fn id(&self) -> ProviderId {
        Self::ID
    }

    fn plan_nix(
        &self,
        req: &AuthRequest,
        env: &AuthEnv,
        probe: &dyn Probe,
    ) -> Result<Planned, AuthError> {
        self.plan_token(req, env, probe)
            .map(|planned| match planned {
                Planned::Ready(plan) => Planned::Ready(Plan {
                    capability: Capability::NixAccessToken,
                    ..plan
                }),
                skip @ Planned::Skip { .. } => skip,
            })
    }

    fn nix_access(
        &self,
        plan: &Plan,
        env: &AuthEnv,
        fx: &mut dyn Effects,
    ) -> Result<NixAccess, AuthError> {
        let token = self.resolve_token(plan, env, fx)?;
        Ok(NixAccess::AccessToken {
            host: "github.com".to_owned(),
            token,
        })
    }
}

impl SecretSpecPlugin {
    fn preflight_need(
        &self,
        capability: Capability,
        scope: Scope,
        secret: &str,
        env: &AuthEnv,
        probe: &dyn Probe,
    ) -> Option<Finding> {
        let profile = match self.effective_profile(scope, env) {
            Ok(p) => p,
            Err(err) => {
                return Some(Finding {
                    severity: Severity::Blocking,
                    provider: Self::ID,
                    capability,
                    message: err.to_string(),
                    remedy: None,
                });
            }
        };

        let path = match self.discover_manifest(&profile, secret, env, probe) {
            Ok(Some((path, _))) => path,
            Ok(None) => {
                return Some(Finding {
                    severity: Severity::Blocking,
                    provider: Self::ID,
                    capability,
                    message: format!(
                        "no secretspec manifest found declaring [profiles.{profile}].{secret}"
                    ),
                    remedy: Some(
                        "set `plugins.secretspec.file` or create ~/.config/secretspec/github.toml"
                            .to_owned(),
                    ),
                });
            }
            Err(err) => {
                return Some(Finding {
                    severity: Severity::Blocking,
                    provider: Self::ID,
                    capability,
                    message: err.to_string(),
                    remedy: None,
                });
            }
        };

        if !probe.is_file(&path) {
            return Some(Finding {
                severity: Severity::Blocking,
                provider: Self::ID,
                capability,
                message: format!("secretspec manifest {} does not exist", path.display()),
                remedy: Some("create the manifest or update `plugins.secretspec.file`".to_owned()),
            });
        }

        if let Some(contents) = probe.read_to_string(&path) {
            match manifest_declares_secret(&contents, &profile, secret, &path) {
                Ok(true) => {}
                Ok(false) => {
                    return Some(Finding {
                        severity: Severity::Blocking,
                        provider: Self::ID,
                        capability,
                        message: format!(
                            "manifest {} does not declare [profiles.{profile}].{secret}",
                            path.display()
                        ),
                        remedy: Some(format!(
                            "add `{secret}` under `[profiles.{profile}]` in {}",
                            path.display()
                        )),
                    });
                }
                Err(err) => {
                    return Some(Finding {
                        severity: Severity::Blocking,
                        provider: Self::ID,
                        capability,
                        message: err.to_string(),
                        remedy: None,
                    });
                }
            }
        }

        None
    }
}

impl AuthPreflight for SecretSpecPlugin {
    fn id(&self) -> ProviderId {
        Self::ID
    }

    fn preflight(
        &self,
        needs: &[(Capability, Scope)],
        env: &AuthEnv,
        probe: &dyn Probe,
    ) -> Vec<Finding> {
        let mut findings = Vec::new();
        if !probe.command_on_path("secretspec") {
            let cap = needs
                .first()
                .map_or(Capability::AuthPreflight, |&(cap, _)| cap);
            findings.push(Finding {
                severity: Severity::Blocking,
                provider: Self::ID,
                capability: cap,
                message: "`secretspec` was not found on PATH".to_owned(),
                remedy: Some("install secretspec and ensure it is on PATH".to_owned()),
            });
        }

        let Ok(secret) = self.effective_secret() else {
            findings.push(Finding {
                severity: Severity::Blocking,
                provider: Self::ID,
                capability: Capability::AuthPreflight,
                message: "secretspec secret name is empty".to_owned(),
                remedy: Some("set `plugins.secretspec.secret` to a non-empty key".to_owned()),
            });
            return findings;
        };

        for &(capability, scope) in needs {
            if let Some(finding) = self.preflight_need(capability, scope, secret, env, probe) {
                findings.push(finding);
            }
        }

        findings
    }
}

fn github_token_delta_stripping_gh_token(token: SecretString) -> EnvDelta {
    let mut set = BTreeMap::new();
    set.insert("GITHUB_TOKEN".to_owned(), EnvValue::Secret(token));
    let mut remove = BTreeSet::new();
    // Always remove GH_TOKEN so `gh` never prefers an inherited placeholder over GITHUB_TOKEN.
    remove.insert("GH_TOKEN".to_owned());
    EnvDelta { set, remove }
}
