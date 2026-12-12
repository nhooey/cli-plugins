//! Scope-limited environment token authentication plugin (`plugins.env`).
//!
//! Reads configured environment variables (default `[GH_TOKEN, GITHUB_TOKEN]`) in order for
//! allowed scopes (default `[standard]`, never `merge`), while rejecting known placeholder values
//! such as `credentinel-placeholder` so they never reach `octocrab` or `NIX_CONFIG`.
#![forbid(unsafe_code)]

use cli_auth_traits::{
    ApiBase, AuthEnv, AuthError, AuthPreflight, AuthRequest, Capability, ChildCredentials, Effects,
    EnvDelta, Finding, Mechanism, NixAccess, NixAccessToken, Plan, Planned, Probe, ProviderId,
    Scope, Severity, TokenResolver, TokenTransport,
};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};

/// Configuration schema for `plugins.env`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct EnvPluginConfig {
    /// Environment variable names checked in order.
    #[serde(default = "default_variables")]
    pub variables: Vec<String>,
    /// Scopes this plugin is allowed to satisfy. Defaults to `[Scope::Standard]`.
    #[serde(default = "default_scopes")]
    pub scopes: Vec<Scope>,
    /// Values rejected as non-tokens (defaults to `["credentinel-placeholder"]`).
    #[serde(default = "default_reject_values")]
    pub reject_values: Vec<String>,
}

impl Default for EnvPluginConfig {
    fn default() -> Self {
        Self {
            variables: default_variables(),
            scopes: default_scopes(),
            reject_values: default_reject_values(),
        }
    }
}

fn default_variables() -> Vec<String> {
    vec!["GH_TOKEN".to_owned(), "GITHUB_TOKEN".to_owned()]
}

fn default_scopes() -> Vec<Scope> {
    vec![Scope::Standard]
}

fn default_reject_values() -> Vec<String> {
    vec!["credentinel-placeholder".to_owned()]
}

/// Environment-variable authentication plugin (`plugins.env`).
///
/// Intentionally does not implement [`cli_auth_traits::CommandElevator`]: merge elevation must
/// never be satisfied by an ambient environment token.
#[derive(Debug, Clone, Default)]
pub struct EnvPlugin {
    config: EnvPluginConfig,
}

impl EnvPlugin {
    /// Plugin identifier (`"env"`).
    pub const ID: ProviderId = ProviderId("env");

    /// Creates a new [`EnvPlugin`] from its configuration.
    #[must_use]
    pub fn new(config: EnvPluginConfig) -> Self {
        Self { config }
    }

    /// Returns the plugin's configuration.
    #[must_use]
    pub fn config(&self) -> &EnvPluginConfig {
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

    fn is_rejected(&self, value: &str) -> bool {
        self.config.reject_values.iter().any(|r| r == value)
    }
}

impl TokenResolver for EnvPlugin {
    fn id(&self) -> ProviderId {
        Self::ID
    }

    fn plan_token(
        &self,
        req: &AuthRequest,
        env: &AuthEnv,
        _probe: &dyn Probe,
    ) -> Result<Planned, AuthError> {
        if !self.config.scopes.contains(&req.scope) {
            return Ok(Planned::Skip {
                provider: Self::ID,
                why: format!(
                    "env serves scopes {:?}, not {:?}",
                    self.config.scopes, req.scope
                ),
            });
        }

        let mut rejected_vars = Vec::new();
        for var in &self.config.variables {
            if let Some(val) = env.non_empty_var(var) {
                if self.is_rejected(val) {
                    rejected_vars.push(var.clone());
                    continue;
                }
                return Ok(Planned::Ready(Plan {
                    provider: Self::ID,
                    capability: Capability::TokenResolver,
                    scope: req.scope,
                    mechanism: Mechanism::EnvVar { name: var.clone() },
                }));
            }
        }

        let why = if rejected_vars.is_empty() {
            format!(
                "none of [{}] are set and non-empty",
                self.config.variables.join(", ")
            )
        } else {
            format!(
                "skipped rejected placeholder value in [{}]; no other env token set",
                rejected_vars.join(", ")
            )
        };

        Ok(Planned::Skip {
            provider: Self::ID,
            why,
        })
    }

    fn resolve_token(
        &self,
        plan: &Plan,
        env: &AuthEnv,
        _fx: &mut dyn Effects,
    ) -> Result<SecretString, AuthError> {
        if plan.provider != Self::ID {
            return Err(AuthError::WrongCapability {
                provider: plan.provider,
                capability: Capability::TokenResolver,
            });
        }
        let Mechanism::EnvVar { name } = &plan.mechanism else {
            return Err(AuthError::WrongCapability {
                provider: plan.provider,
                capability: Capability::TokenResolver,
            });
        };

        let Some(val) = env.non_empty_var(name) else {
            return Err(AuthError::Empty {
                program: "env".to_owned(),
                what: name.clone(),
            });
        };
        if self.is_rejected(val) {
            return Err(AuthError::Empty {
                program: "env".to_owned(),
                what: format!("{name} (value is in reject-values)"),
            });
        }
        Ok(SecretString::from(val.to_owned()))
    }
}

impl ChildCredentials for EnvPlugin {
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
        // Verify the planned env var still resolves, then leave the inherited environment as-is.
        let _token = self.resolve_token(plan, env, fx)?;
        Ok(EnvDelta::default())
    }
}

impl NixAccessToken for EnvPlugin {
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

impl AuthPreflight for EnvPlugin {
    fn id(&self) -> ProviderId {
        Self::ID
    }

    fn preflight(
        &self,
        needs: &[(Capability, Scope)],
        env: &AuthEnv,
        _probe: &dyn Probe,
    ) -> Vec<Finding> {
        let mut findings = Vec::new();
        for var in &self.config.variables {
            if let Some(val) = env.non_empty_var(var) {
                if self.is_rejected(val) {
                    let capability = needs
                        .first()
                        .map_or(Capability::TokenResolver, |&(cap, _)| cap);
                    findings.push(Finding {
                        severity: Severity::Warning,
                        provider: Self::ID,
                        capability,
                        message: format!(
                            "{var} holds a rejected placeholder value and will be skipped by `env`"
                        ),
                        remedy: Some(
                            "configure `credentinel` or `secretspec` in `capabilities` to handle requests"
                                .to_owned(),
                        ),
                    });
                }
            }
        }
        findings
    }
}
