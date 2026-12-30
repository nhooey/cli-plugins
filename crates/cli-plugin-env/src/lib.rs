//! Scope-limited environment token authentication plugin (`plugins.env`).
//!
//! Reads configured environment variables (default `[GH_TOKEN, GITHUB_TOKEN]`) in order for
//! allowed scopes (default `[standard]`, never `merge`), while rejecting known placeholder values
//! such as `credentinel-placeholder` so they never reach `octocrab` or `NIX_CONFIG`.
#![forbid(unsafe_code)]

use cli_auth_traits::{
    ApiBase, AuthEnv, AuthError, AuthPreflight, AuthRequest, Capability, Effects, EnvDelta,
    Finding, Mechanism, Plan, Planned, Probe, ProviderId, Scope, Severity, TokenChildEnv,
    TokenResolver, TokenTransport,
};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};

/// Shipped YAML defaults fragment for `plugins.env`.
///
/// Loaded at compile time from `config/env.default.yaml` and kept in sync with
/// [`EnvPluginConfig::default`]. Compose into `cli_plugin_config::LoadSpec` via
/// `LoadSpec::with_defaults_fragment` or `LoadSpec::with_defaults_fragments` ahead of an
/// application's shipped defaults file.
pub const DEFAULTS_YAML: &str = include_str!("../config/env.default.yaml");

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

impl TokenChildEnv for EnvPlugin {
    fn env_for_token(&self, _token: SecretString) -> EnvDelta {
        // Inherited env var already resolves; leave the child environment as-is.
        EnvDelta::default()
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use cli_plugin_config::{ConfigError, LoadSpec, NamedYaml, load_from};

    use super::*;

    const USER_OVERRIDE_YAML: &str = include_str!("../tests/fixtures/user_override.yaml");
    const PROJECT_UNTRUSTED_REJECT_VALUES_YAML: &str =
        include_str!("../tests/fixtures/project_untrusted_reject_values.yaml");

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "kebab-case")]
    struct PluginOnlyConfig {
        plugins: PluginsSection,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "kebab-case")]
    struct PluginsSection {
        env: EnvPluginConfig,
    }

    #[test]
    fn exported_defaults_yaml_matches_default_struct_and_supports_sparse_overrides() {
        let env_vars = BTreeMap::new();
        let spec = LoadSpec::new("example-cli", DEFAULTS_YAML, &env_vars, &[]);
        let loaded = load_from::<PluginOnlyConfig>(&spec).unwrap();
        assert_eq!(loaded.value.plugins.env, EnvPluginConfig::default());

        for path in [
            "plugins.env.variables",
            "plugins.env.scopes",
            "plugins.env.reject-values",
        ] {
            assert_eq!(loaded.provenance(path).as_deref(), Some("defaults"));
        }

        let overridden = load_from::<PluginOnlyConfig>(&spec.with_user_yaml(NamedYaml {
            label: "user: ~/.config/example-cli/config.yaml",
            yaml: USER_OVERRIDE_YAML,
        }))
        .unwrap();
        assert_eq!(
            overridden.value.plugins.env.variables,
            vec!["CUSTOM_GH_TOKEN".to_owned()]
        );
        assert_eq!(overridden.value.plugins.env.scopes, vec![Scope::Standard]);
        assert_eq!(
            overridden.value.plugins.env.reject_values,
            vec!["credentinel-placeholder".to_owned()]
        );
        assert_eq!(
            overridden.provenance("plugins.env.variables").as_deref(),
            Some("user: ~/.config/example-cli/config.yaml")
        );
        assert_eq!(
            overridden.provenance("plugins.env.scopes").as_deref(),
            Some("defaults")
        );
        assert_eq!(
            overridden
                .provenance("plugins.env.reject-values")
                .as_deref(),
            Some("defaults")
        );

        let untrusted = LoadSpec::new("example-cli", DEFAULTS_YAML, &env_vars, &[])
            .with_project_yaml(NamedYaml {
                label: "project: .example-cli.yaml",
                yaml: PROJECT_UNTRUSTED_REJECT_VALUES_YAML,
            });
        assert!(matches!(
            load_from::<PluginOnlyConfig>(&untrusted).unwrap_err(),
            ConfigError::TrustBoundaryViolation { .. }
        ));
    }
}
