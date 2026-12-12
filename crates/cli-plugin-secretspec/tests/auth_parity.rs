//! Comprehensive parity test suite covering both `git-marshal` and `nix-flake-bump-cascade`
//! authentication behaviors across `cli-auth-traits`, `cli-plugin-env`, and `cli-plugin-secretspec`.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use cli_auth_traits::{
    ApiBase, AuthEnv, AuthError, AuthPreflight, AuthRequest, Capability, Chain, ChildCredentials,
    CommandElevator, CommandSpec, Effects, EnvDelta, HttpTransport, ManifestSource, Mechanism,
    NixAccess, NixAccessToken, NonePlugin, Plan, Planned, Probe, ProviderId, Reason, Scope,
    Severity, TokenResolver, TransportSpec, nix_env,
};
use cli_plugin_env::{EnvPlugin, EnvPluginConfig};
use cli_plugin_secretspec::{
    ElevationMode, SecretSpecPlugin, SecretSpecPluginConfig, SecretSpecProfiles,
};
use secrecy::{ExposeSecret, SecretString};

#[derive(Debug, Clone, PartialEq, Eq)]
enum Event {
    Notice(String),
    Capture(Vec<String>),
}

struct FakeEffects {
    files: BTreeMap<PathBuf, String>,
    path_commands: BTreeSet<String>,
    capture_response: Result<String, String>,
    cache: BTreeMap<Plan, SecretString>,
    events: Vec<Event>,
}

impl FakeEffects {
    fn new() -> Self {
        let mut path_commands = BTreeSet::new();
        path_commands.insert("secretspec".to_owned());
        Self {
            files: BTreeMap::new(),
            path_commands,
            capture_response: Ok("secret-from-secretspec\n".to_owned()),
            cache: BTreeMap::new(),
            events: Vec::new(),
        }
    }

    fn with_file(mut self, path: impl Into<PathBuf>, contents: impl Into<String>) -> Self {
        self.files.insert(path.into(), contents.into());
        self
    }

    fn capture_count(&self) -> usize {
        self.events
            .iter()
            .filter(|e| matches!(e, Event::Capture(_)))
            .count()
    }
}

impl Probe for FakeEffects {
    fn read_to_string(&self, path: &Path) -> Option<String> {
        self.files.get(path).cloned()
    }

    fn is_file(&self, path: &Path) -> bool {
        self.files.contains_key(path)
    }

    fn is_socket(&self, _path: &Path) -> bool {
        false
    }

    fn command_on_path(&self, program: &str) -> bool {
        self.path_commands.contains(program)
    }
}

impl Effects for FakeEffects {
    fn capture(&mut self, cmd: &CommandSpec) -> Result<SecretString, AuthError> {
        let mut argv = vec![cmd.program.to_string_lossy().into_owned()];
        argv.extend(cmd.args.iter().map(|a| a.to_string_lossy().into_owned()));
        self.events.push(Event::Capture(argv));
        match &self.capture_response {
            Ok(out) => Ok(SecretString::from(out.clone())),
            Err(stderr) => Err(AuthError::Failed {
                program: cmd.program.to_string_lossy().into_owned(),
                exit: "1".to_owned(),
                stderr: stderr.clone(),
            }),
        }
    }

    fn notice(&mut self, line: &str) {
        self.events.push(Event::Notice(line.to_owned()));
    }

    fn cached(&mut self, plan: &Plan) -> Option<SecretString> {
        self.cache.get(plan).cloned()
    }

    fn remember(&mut self, plan: &Plan, secret: &SecretString) {
        self.cache.insert(plan.clone(), secret.clone());
    }
}

fn std_req() -> AuthRequest {
    AuthRequest {
        scope: Scope::Standard,
        reason: Reason::new("sync pull requests").unwrap(),
    }
}

fn merge_req() -> AuthRequest {
    AuthRequest {
        scope: Scope::Merge,
        reason: Reason::new("merge PR #42").unwrap(),
    }
}

fn base_env() -> AuthEnv {
    AuthEnv {
        vars: BTreeMap::new(),
        home: Some(PathBuf::from("/Users/tester")),
        xdg_config_home: Some(PathBuf::from("/Users/tester/.config")),
        project_root: Some(PathBuf::from("/work/repo")),
    }
}

const VALID_MANIFEST: &str = r"
[profiles.default]
GITHUB_TOKEN = { required = true }

[profiles.pull-request-merge]
GITHUB_TOKEN = { required = true }
";

const INLINE_TABLE_MANIFEST: &str = r"
profiles = { default = { GITHUB_TOKEN = { required = true } }, custom-merge = { GITHUB_TOKEN = { required = true } } }
";

// ---------------------------------------------------------------------------
// 1..14: EnvPlugin parity cases
// ---------------------------------------------------------------------------

#[test]
fn case_01_env_gh_token_wins_over_github_token() {
    let plugin = EnvPlugin::default();
    let mut env = base_env();
    env.vars.insert("GH_TOKEN".into(), "tok-gh".into());
    env.vars.insert("GITHUB_TOKEN".into(), "tok-github".into());
    let mut fx = FakeEffects::new();

    let Planned::Ready(plan) = plugin.plan_token(&std_req(), &env, &fx).unwrap() else {
        panic!("expected Ready");
    };
    assert_eq!(
        plan.mechanism,
        Mechanism::EnvVar {
            name: "GH_TOKEN".into()
        }
    );
    let tok = plugin.resolve_token(&plan, &env, &mut fx).unwrap();
    assert_eq!(tok.expose_secret(), "tok-gh");
}

#[test]
fn case_02_env_github_token_used_when_gh_token_unset() {
    let plugin = EnvPlugin::default();
    let mut env = base_env();
    env.vars.insert("GITHUB_TOKEN".into(), "tok-github".into());
    let mut fx = FakeEffects::new();

    let Planned::Ready(plan) = plugin.plan_token(&std_req(), &env, &fx).unwrap() else {
        panic!("expected Ready");
    };
    assert_eq!(
        plan.mechanism,
        Mechanism::EnvVar {
            name: "GITHUB_TOKEN".into()
        }
    );
    assert_eq!(
        plugin
            .resolve_token(&plan, &env, &mut fx)
            .unwrap()
            .expose_secret(),
        "tok-github"
    );
}

#[test]
fn case_03_env_skips_blank_gh_token_and_uses_github_token() {
    let plugin = EnvPlugin::default();
    let mut env = base_env();
    env.vars.insert("GH_TOKEN".into(), "   ".into());
    env.vars.insert("GITHUB_TOKEN".into(), "tok-github".into());
    let fx = FakeEffects::new();

    let Planned::Ready(plan) = plugin.plan_token(&std_req(), &env, &fx).unwrap() else {
        panic!("expected Ready");
    };
    assert_eq!(
        plan.mechanism,
        Mechanism::EnvVar {
            name: "GITHUB_TOKEN".into()
        }
    );
}

#[test]
fn case_04_env_skips_when_all_vars_blank_or_unset() {
    let plugin = EnvPlugin::default();
    let mut env = base_env();
    env.vars.insert("GH_TOKEN".into(), String::new());
    env.vars.insert("GITHUB_TOKEN".into(), "\t".into());
    let fx = FakeEffects::new();

    assert!(matches!(
        plugin.plan_token(&std_req(), &env, &fx).unwrap(),
        Planned::Skip {
            provider: EnvPlugin::ID,
            ..
        }
    ));
}

#[test]
fn case_05_env_skips_credentinel_placeholder_in_gh_token_and_uses_github_token() {
    let plugin = EnvPlugin::default();
    let mut env = base_env();
    env.vars
        .insert("GH_TOKEN".into(), "credentinel-placeholder".into());
    env.vars.insert("GITHUB_TOKEN".into(), "real-tok".into());
    let fx = FakeEffects::new();

    let Planned::Ready(plan) = plugin.plan_token(&std_req(), &env, &fx).unwrap() else {
        panic!("expected Ready");
    };
    assert_eq!(
        plan.mechanism,
        Mechanism::EnvVar {
            name: "GITHUB_TOKEN".into()
        }
    );
}

#[test]
fn case_06_env_skips_credentinel_placeholder_and_falls_back_to_secretspec() {
    let env_plugin = EnvPlugin::default();
    let ss_plugin = SecretSpecPlugin::default();
    let mut env = base_env();
    env.vars
        .insert("GH_TOKEN".into(), "credentinel-placeholder".into());
    let fx = FakeEffects::new().with_file("/work/repo/secretspec.toml", VALID_MANIFEST);

    let chain = Chain::<dyn TokenResolver> {
        capability: Capability::TokenResolver,
        providers: vec![&env_plugin, &ss_plugin],
    };
    let (plan, _) = chain
        .select(Scope::Standard, |p| p.plan_token(&std_req(), &env, &fx))
        .unwrap();
    assert_eq!(plan.provider, SecretSpecPlugin::ID);
}

#[test]
fn case_07_env_skips_when_both_vars_are_placeholders() {
    let plugin = EnvPlugin::default();
    let mut env = base_env();
    env.vars
        .insert("GH_TOKEN".into(), "credentinel-placeholder".into());
    env.vars
        .insert("GITHUB_TOKEN".into(), "credentinel-placeholder".into());
    let fx = FakeEffects::new();

    let Planned::Skip { why, .. } = plugin.plan_token(&std_req(), &env, &fx).unwrap() else {
        panic!("expected Skip");
    };
    assert!(why.contains("placeholder"));
}

#[test]
fn case_08_env_preflight_warns_on_placeholder_value() {
    let plugin = EnvPlugin::default();
    let mut env = base_env();
    env.vars
        .insert("GH_TOKEN".into(), "credentinel-placeholder".into());
    let fx = FakeEffects::new();

    let findings = plugin.preflight(&[(Capability::HttpTransport, Scope::Standard)], &env, &fx);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, Severity::Warning);
    assert!(findings[0].message.contains("GH_TOKEN"));
}

#[test]
fn case_09_env_merge_scope_always_skips_env_tokens() {
    let plugin = EnvPlugin::default();
    let mut env = base_env();
    env.vars.insert("GH_TOKEN".into(), "tok-gh".into());
    env.vars.insert("GITHUB_TOKEN".into(), "tok-github".into());
    let fx = FakeEffects::new();

    let Planned::Skip { why, .. } = plugin.plan_token(&merge_req(), &env, &fx).unwrap() else {
        panic!("expected Skip for Merge scope");
    };
    assert!(why.contains("Merge"));
}

#[test]
fn case_10_env_custom_variable_order_respected() {
    let plugin = EnvPlugin::new(EnvPluginConfig {
        variables: vec!["CUSTOM_TOKEN".into(), "GH_TOKEN".into()],
        ..EnvPluginConfig::default()
    });
    let mut env = base_env();
    env.vars.insert("GH_TOKEN".into(), "gh".into());
    env.vars.insert("CUSTOM_TOKEN".into(), "custom".into());
    let fx = FakeEffects::new();

    let Planned::Ready(plan) = plugin.plan_token(&std_req(), &env, &fx).unwrap() else {
        panic!("expected Ready");
    };
    assert_eq!(
        plan.mechanism,
        Mechanism::EnvVar {
            name: "CUSTOM_TOKEN".into()
        }
    );
}

#[test]
fn case_11_env_custom_reject_values_respected() {
    let plugin = EnvPlugin::new(EnvPluginConfig {
        reject_values: vec!["dummy-placeholder".into()],
        ..EnvPluginConfig::default()
    });
    let mut env = base_env();
    env.vars
        .insert("GH_TOKEN".into(), "dummy-placeholder".into());
    let fx = FakeEffects::new();

    assert!(matches!(
        plugin.plan_token(&std_req(), &env, &fx).unwrap(),
        Planned::Skip { .. }
    ));
}

#[test]
fn case_12_env_child_credentials_leaves_env_as_is() {
    let plugin = EnvPlugin::default();
    let mut env = base_env();
    env.vars.insert("GH_TOKEN".into(), "real-token".into());
    let mut fx = FakeEffects::new();

    let Planned::Ready(plan) = plugin.plan_child(&std_req(), &env, &fx).unwrap() else {
        panic!("expected Ready");
    };
    let delta = plugin.child_env(&plan, &env, &mut fx).unwrap();
    assert!(delta.set.is_empty());
    assert!(delta.remove.is_empty());
}

#[test]
fn case_13_env_nix_access_returns_github_access_token() {
    let plugin = EnvPlugin::default();
    let mut env = base_env();
    env.vars.insert("GITHUB_TOKEN".into(), "nix-tok".into());
    let mut fx = FakeEffects::new();

    let Planned::Ready(plan) = plugin.plan_nix(&std_req(), &env, &fx).unwrap() else {
        panic!("expected Ready");
    };
    let NixAccess::AccessToken { host, token } = plugin.nix_access(&plan, &env, &mut fx).unwrap()
    else {
        panic!("expected AccessToken");
    };
    assert_eq!(host, "github.com");
    assert_eq!(token.expose_secret(), "nix-tok");
}

#[test]
fn case_14_env_http_transport_produces_direct_bearer() {
    let plugin = EnvPlugin::default();
    let transport = plugin.as_http(ApiBase::github_https());
    let mut env = base_env();
    env.vars.insert("GH_TOKEN".into(), "bearer-tok".into());
    let mut fx = FakeEffects::new();

    let Planned::Ready(plan) = transport.plan_transport(&std_req(), &env, &fx).unwrap() else {
        panic!("expected Ready");
    };
    assert_eq!(plan.capability, Capability::HttpTransport);
    let TransportSpec::DirectBearer { api_base, token } =
        transport.open_transport(&plan, &env, &mut fx).unwrap()
    else {
        panic!("expected DirectBearer");
    };
    assert_eq!(api_base.as_str(), "https://api.github.com");
    assert_eq!(token.expose_secret(), "bearer-tok");
}

// ---------------------------------------------------------------------------
// 15..43: SecretSpecPlugin parity cases
// ---------------------------------------------------------------------------

#[test]
fn case_15_secretspec_explicit_file_wins_over_discovery() {
    let plugin = SecretSpecPlugin::new(SecretSpecPluginConfig {
        file: Some("/explicit/manifest.toml".into()),
        ..SecretSpecPluginConfig::default()
    });
    let env = base_env();
    let fx = FakeEffects::new()
        .with_file("/explicit/manifest.toml", VALID_MANIFEST)
        .with_file("/work/repo/secretspec.toml", VALID_MANIFEST);

    let Planned::Ready(plan) = plugin.plan_token(&std_req(), &env, &fx).unwrap() else {
        panic!("expected Ready");
    };
    assert_eq!(
        plan.mechanism,
        Mechanism::SecretSpecGet {
            file: PathBuf::from("/explicit/manifest.toml"),
            profile: "default".into(),
            secret: "GITHUB_TOKEN".into(),
            reason: std_req().reason,
            source: ManifestSource::Configured,
        }
    );
}

#[test]
fn case_16_secretspec_explicit_tilde_path_expands_home() {
    let plugin = SecretSpecPlugin::new(SecretSpecPluginConfig {
        file: Some("~/secrets/custom.toml".into()),
        ..SecretSpecPluginConfig::default()
    });
    let env = base_env();
    let fx = FakeEffects::new().with_file("/Users/tester/secrets/custom.toml", VALID_MANIFEST);

    let Planned::Ready(plan) = plugin.plan_token(&std_req(), &env, &fx).unwrap() else {
        panic!("expected Ready");
    };
    let Mechanism::SecretSpecGet { file, source, .. } = plan.mechanism else {
        panic!("expected SecretSpecGet");
    };
    assert_eq!(file, PathBuf::from("/Users/tester/secrets/custom.toml"));
    assert_eq!(source, ManifestSource::Configured);
}

#[test]
fn case_17_secretspec_empty_file_string_unsets_and_discovers() {
    let plugin = SecretSpecPlugin::new(SecretSpecPluginConfig {
        file: Some(String::new()),
        ..SecretSpecPluginConfig::default()
    });
    let env = base_env();
    let fx = FakeEffects::new().with_file("/work/repo/secretspec.toml", VALID_MANIFEST);

    let Planned::Ready(plan) = plugin.plan_token(&std_req(), &env, &fx).unwrap() else {
        panic!("expected Ready");
    };
    let Mechanism::SecretSpecGet { source, .. } = plan.mechanism else {
        panic!("expected SecretSpecGet");
    };
    assert_eq!(source, ManifestSource::ProjectDiscovery);
}

#[test]
fn case_18_secretspec_whitespace_file_unsets_and_discovers() {
    let plugin = SecretSpecPlugin::new(SecretSpecPluginConfig {
        file: Some("   ".into()),
        ..SecretSpecPluginConfig::default()
    });
    let env = base_env();
    let fx = FakeEffects::new().with_file(
        "/Users/tester/.config/secretspec/github.toml",
        VALID_MANIFEST,
    );

    let Planned::Ready(plan) = plugin.plan_token(&std_req(), &env, &fx).unwrap() else {
        panic!("expected Ready");
    };
    let Mechanism::SecretSpecGet { source, .. } = plan.mechanism else {
        panic!("expected SecretSpecGet");
    };
    assert_eq!(source, ManifestSource::UserDiscovery);
}

#[test]
fn case_19_secretspec_project_discovery_wins_over_user_discovery() {
    let plugin = SecretSpecPlugin::default();
    let env = base_env();
    let fx = FakeEffects::new()
        .with_file("/work/repo/secretspec.toml", VALID_MANIFEST)
        .with_file(
            "/Users/tester/.config/secretspec/github.toml",
            VALID_MANIFEST,
        );

    let Planned::Ready(plan) = plugin.plan_token(&std_req(), &env, &fx).unwrap() else {
        panic!("expected Ready");
    };
    let Mechanism::SecretSpecGet { file, source, .. } = plan.mechanism else {
        panic!("expected SecretSpecGet");
    };
    assert_eq!(file, PathBuf::from("/work/repo/secretspec.toml"));
    assert_eq!(source, ManifestSource::ProjectDiscovery);
}

#[test]
fn case_20_secretspec_project_manifest_missing_secret_falls_back_to_user() {
    let plugin = SecretSpecPlugin::default();
    let env = base_env();
    let fx = FakeEffects::new()
        .with_file(
            "/work/repo/secretspec.toml",
            "[profiles.default]\nOTHER_SECRET = { required = true }\n",
        )
        .with_file(
            "/Users/tester/.config/secretspec/github.toml",
            VALID_MANIFEST,
        );

    let Planned::Ready(plan) = plugin.plan_token(&std_req(), &env, &fx).unwrap() else {
        panic!("expected Ready");
    };
    let Mechanism::SecretSpecGet { file, source, .. } = plan.mechanism else {
        panic!("expected SecretSpecGet");
    };
    assert_eq!(
        file,
        PathBuf::from("/Users/tester/.config/secretspec/github.toml")
    );
    assert_eq!(source, ManifestSource::UserDiscovery);
}

#[test]
fn case_21_secretspec_project_manifest_missing_profile_falls_back_to_user() {
    let plugin = SecretSpecPlugin::default();
    let env = base_env();
    let fx = FakeEffects::new()
        .with_file(
            "/work/repo/secretspec.toml",
            "[profiles.other]\nGITHUB_TOKEN = { required = true }\n",
        )
        .with_file(
            "/Users/tester/.config/secretspec/github.toml",
            VALID_MANIFEST,
        );

    let Planned::Ready(plan) = plugin.plan_token(&std_req(), &env, &fx).unwrap() else {
        panic!("expected Ready");
    };
    let Mechanism::SecretSpecGet { source, .. } = plan.mechanism else {
        panic!("expected SecretSpecGet");
    };
    assert_eq!(source, ManifestSource::UserDiscovery);
}

#[test]
fn case_22_secretspec_user_discovery_respects_xdg_config_home() {
    let plugin = SecretSpecPlugin::default();
    let mut env = base_env();
    env.xdg_config_home = Some(PathBuf::from("/custom/xdg"));
    let fx = FakeEffects::new().with_file("/custom/xdg/secretspec/github.toml", VALID_MANIFEST);

    let Planned::Ready(plan) = plugin.plan_token(&std_req(), &env, &fx).unwrap() else {
        panic!("expected Ready");
    };
    let Mechanism::SecretSpecGet { file, source, .. } = plan.mechanism else {
        panic!("expected SecretSpecGet");
    };
    assert_eq!(file, PathBuf::from("/custom/xdg/secretspec/github.toml"));
    assert_eq!(source, ManifestSource::UserDiscovery);
}

#[test]
fn case_23_secretspec_user_discovery_falls_back_to_home_dot_config() {
    let plugin = SecretSpecPlugin::default();
    let mut env = base_env();
    env.xdg_config_home = None;
    let fx = FakeEffects::new().with_file(
        "/Users/tester/.config/secretspec/github.toml",
        VALID_MANIFEST,
    );

    let Planned::Ready(plan) = plugin.plan_token(&std_req(), &env, &fx).unwrap() else {
        panic!("expected Ready");
    };
    let Mechanism::SecretSpecGet { file, .. } = plan.mechanism else {
        panic!("expected SecretSpecGet");
    };
    assert_eq!(
        file,
        PathBuf::from("/Users/tester/.config/secretspec/github.toml")
    );
}

#[test]
fn case_24_secretspec_toml_probe_handles_inline_tables() {
    let plugin = SecretSpecPlugin::default();
    let env = base_env();
    let fx = FakeEffects::new().with_file("/work/repo/secretspec.toml", INLINE_TABLE_MANIFEST);

    let Planned::Ready(plan) = plugin.plan_token(&std_req(), &env, &fx).unwrap() else {
        panic!("expected Ready for inline-table manifest");
    };
    let Mechanism::SecretSpecGet { source, .. } = plan.mechanism else {
        panic!("expected SecretSpecGet");
    };
    assert_eq!(source, ManifestSource::ProjectDiscovery);
}

#[test]
fn case_25_secretspec_rejects_malformed_project_manifest() {
    let plugin = SecretSpecPlugin::default();
    let env = base_env();
    let fx = FakeEffects::new().with_file("/work/repo/secretspec.toml", "not valid toml = [");

    let err = plugin.plan_token(&std_req(), &env, &fx).unwrap_err();
    assert!(matches!(err, AuthError::InvalidConfig(_)));
}

#[test]
fn case_26_secretspec_rejects_malformed_configured_manifest() {
    let plugin = SecretSpecPlugin::new(SecretSpecPluginConfig {
        file: Some("/bad/manifest.toml".into()),
        ..SecretSpecPluginConfig::default()
    });
    let env = base_env();
    let fx = FakeEffects::new().with_file("/bad/manifest.toml", "[[[broken");

    let err = plugin.plan_token(&std_req(), &env, &fx).unwrap_err();
    assert!(matches!(err, AuthError::InvalidConfig(_)));
}

#[test]
fn case_27_secretspec_profile_env_overrides_merge_profile() {
    let plugin = SecretSpecPlugin::default();
    let mut env = base_env();
    env.vars
        .insert("SECRETSPEC_PROFILE".into(), "custom-merge".into());
    let fx = FakeEffects::new().with_file("/work/repo/secretspec.toml", INLINE_TABLE_MANIFEST);

    let Planned::Ready(plan) = plugin.plan_elevation(&merge_req(), &env, &fx).unwrap() else {
        panic!("expected Ready");
    };
    let Mechanism::SecretSpecGet { profile, .. } = plan.mechanism else {
        panic!("expected SecretSpecGet");
    };
    assert_eq!(profile, "custom-merge");
}

#[test]
fn case_28_secretspec_profile_env_does_not_override_standard_scope() {
    let plugin = SecretSpecPlugin::default();
    let mut env = base_env();
    env.vars
        .insert("SECRETSPEC_PROFILE".into(), "pull-request-merge".into());
    let fx = FakeEffects::new().with_file("/work/repo/secretspec.toml", VALID_MANIFEST);

    let Planned::Ready(plan) = plugin.plan_token(&std_req(), &env, &fx).unwrap() else {
        panic!("expected Ready");
    };
    let Mechanism::SecretSpecGet { profile, .. } = plan.mechanism else {
        panic!("expected SecretSpecGet");
    };
    assert_eq!(profile, "default");
}

#[test]
fn case_29_secretspec_cli_merge_profile_beats_secretspec_profile_env() {
    let plugin = SecretSpecPlugin::new(SecretSpecPluginConfig {
        profiles: SecretSpecProfiles {
            standard: "default".into(),
            merge: "pull-request-merge".into(),
        },
        ..SecretSpecPluginConfig::default()
    })
    .with_merge_profile_from_cli(true);

    let mut env = base_env();
    env.vars
        .insert("SECRETSPEC_PROFILE".into(), "env-merge".into());
    let fx = FakeEffects::new().with_file("/work/repo/secretspec.toml", VALID_MANIFEST);

    let Planned::Ready(plan) = plugin.plan_elevation(&merge_req(), &env, &fx).unwrap() else {
        panic!("expected Ready");
    };
    let Mechanism::SecretSpecGet { profile, .. } = plan.mechanism else {
        panic!("expected SecretSpecGet");
    };
    assert_eq!(profile, "pull-request-merge");
}

#[test]
fn case_30_secretspec_blank_profile_env_ignored() {
    let plugin = SecretSpecPlugin::default();
    let mut env = base_env();
    env.vars.insert("SECRETSPEC_PROFILE".into(), "   ".into());
    let fx = FakeEffects::new().with_file("/work/repo/secretspec.toml", VALID_MANIFEST);

    let Planned::Ready(plan) = plugin.plan_elevation(&merge_req(), &env, &fx).unwrap() else {
        panic!("expected Ready");
    };
    let Mechanism::SecretSpecGet { profile, .. } = plan.mechanism else {
        panic!("expected SecretSpecGet");
    };
    assert_eq!(profile, "pull-request-merge");
}

#[test]
fn case_31_secretspec_reason_env_overrides_request_reason() {
    let plugin = SecretSpecPlugin::default();
    let mut env = base_env();
    env.vars.insert(
        "SECRETSPEC_REASON".into(),
        "explicit operator reason".into(),
    );
    let fx = FakeEffects::new().with_file("/work/repo/secretspec.toml", VALID_MANIFEST);

    let Planned::Ready(plan) = plugin.plan_token(&std_req(), &env, &fx).unwrap() else {
        panic!("expected Ready");
    };
    let Mechanism::SecretSpecGet { reason, .. } = plan.mechanism else {
        panic!("expected SecretSpecGet");
    };
    assert_eq!(reason.as_str(), "explicit operator reason");
}

#[test]
fn case_32_secretspec_blank_reason_env_ignored() {
    let plugin = SecretSpecPlugin::default();
    let mut env = base_env();
    env.vars.insert("SECRETSPEC_REASON".into(), "  ".into());
    let fx = FakeEffects::new().with_file("/work/repo/secretspec.toml", VALID_MANIFEST);

    let Planned::Ready(plan) = plugin.plan_token(&std_req(), &env, &fx).unwrap() else {
        panic!("expected Ready");
    };
    let Mechanism::SecretSpecGet { reason, .. } = plan.mechanism else {
        panic!("expected SecretSpecGet");
    };
    assert_eq!(reason.as_str(), "sync pull requests");
}

#[test]
fn case_33_secretspec_multiline_reason_env_rejected() {
    let plugin = SecretSpecPlugin::default();
    let mut env = base_env();
    env.vars
        .insert("SECRETSPEC_REASON".into(), "line1\nline2".into());
    let fx = FakeEffects::new().with_file("/work/repo/secretspec.toml", VALID_MANIFEST);

    let err = plugin.plan_token(&std_req(), &env, &fx).unwrap_err();
    assert!(matches!(err, AuthError::InvalidReason(_)));
}

#[test]
fn case_34_secretspec_memoizes_equal_plans_across_child_and_nix() {
    let plugin = SecretSpecPlugin::default();
    let env = base_env();
    let mut fx = FakeEffects::new().with_file("/work/repo/secretspec.toml", VALID_MANIFEST);

    let Planned::Ready(child_plan) = plugin.plan_child(&std_req(), &env, &fx).unwrap() else {
        panic!("expected Ready");
    };
    let Planned::Ready(nix_plan) = plugin.plan_nix(&std_req(), &env, &fx).unwrap() else {
        panic!("expected Ready");
    };

    let _delta = plugin.child_env(&child_plan, &env, &mut fx).unwrap();
    let _access = plugin.nix_access(&nix_plan, &env, &mut fx).unwrap();

    assert_eq!(
        fx.capture_count(),
        1,
        "expected memoized single secretspec get"
    );
}

#[test]
fn case_35_secretspec_emits_notice_before_capture() {
    let plugin = SecretSpecPlugin::default();
    let env = base_env();
    let mut fx = FakeEffects::new().with_file(
        "/Users/tester/.config/secretspec/github.toml",
        VALID_MANIFEST,
    );

    let Planned::Ready(plan) = plugin.plan_token(&std_req(), &env, &fx).unwrap() else {
        panic!("expected Ready");
    };
    let _tok = plugin.resolve_token(&plan, &env, &mut fx).unwrap();

    assert_eq!(fx.events.len(), 2);
    assert!(
        matches!(&fx.events[0], Event::Notice(msg) if msg.contains("~/.config/secretspec/github.toml"))
    );
    assert!(matches!(&fx.events[1], Event::Capture(_)));
}

#[test]
fn case_36_secretspec_notice_abbreviates_home() {
    let plan = Plan {
        provider: SecretSpecPlugin::ID,
        capability: Capability::TokenResolver,
        scope: Scope::Standard,
        mechanism: Mechanism::SecretSpecGet {
            file: PathBuf::from("/Users/tester/.config/secretspec/github.toml"),
            profile: "default".into(),
            secret: "GITHUB_TOKEN".into(),
            reason: Reason::new("check status").unwrap(),
            source: ManifestSource::UserDiscovery,
        },
    };
    let line = plan.notice(Some(Path::new("/Users/tester"))).unwrap();
    assert_eq!(
        line,
        "auth: reading GITHUB_TOKEN via secretspec (~/.config/secretspec/github.toml, profile=default, reason=\"check status\")"
    );
}

#[test]
fn case_37_secretspec_child_env_sets_github_token_and_removes_gh_token() {
    let plugin = SecretSpecPlugin::default();
    let env = base_env();
    let mut fx = FakeEffects::new().with_file("/work/repo/secretspec.toml", VALID_MANIFEST);

    let Planned::Ready(plan) = plugin.plan_child(&std_req(), &env, &fx).unwrap() else {
        panic!("expected Ready");
    };
    let delta = plugin.child_env(&plan, &env, &mut fx).unwrap();
    assert_eq!(
        delta.set.get("GITHUB_TOKEN").unwrap().expose(),
        "secret-from-secretspec"
    );
    assert!(delta.remove.contains("GH_TOKEN"));
    assert!(!format!("{delta:?}").contains("secret-from-secretspec"));
}

#[test]
fn case_38_secretspec_command_elevator_skips_standard_scope() {
    let plugin = SecretSpecPlugin::default();
    let env = base_env();
    let fx = FakeEffects::new().with_file("/work/repo/secretspec.toml", VALID_MANIFEST);

    assert!(matches!(
        plugin.plan_elevation(&std_req(), &env, &fx).unwrap(),
        Planned::Skip { .. }
    ));
}

#[test]
fn case_39_secretspec_elevator_get_mode_reads_once_for_batch() {
    let plugin = SecretSpecPlugin::new(SecretSpecPluginConfig {
        elevation: ElevationMode::Get,
        ..SecretSpecPluginConfig::default()
    });
    let env = base_env();
    let mut fx = FakeEffects::new().with_file("/work/repo/secretspec.toml", VALID_MANIFEST);

    let Planned::Ready(plan) = plugin.plan_elevation(&merge_req(), &env, &fx).unwrap() else {
        panic!("expected Ready");
    };
    let session = plugin.open_session(&plan, &env, &mut fx).unwrap();
    assert_eq!(fx.capture_count(), 1);

    let cmd1 = session.wrap(CommandSpec {
        program: OsString::from("gh"),
        args: vec![
            OsString::from("pr"),
            OsString::from("merge"),
            OsString::from("1"),
        ],
        env: EnvDelta::default(),
        cwd: None,
    });
    let cmd2 = session.wrap(CommandSpec {
        program: OsString::from("gh"),
        args: vec![
            OsString::from("pr"),
            OsString::from("merge"),
            OsString::from("2"),
        ],
        env: EnvDelta::default(),
        cwd: None,
    });

    assert_eq!(cmd1.program, "gh");
    assert_eq!(cmd2.program, "gh");
    assert!(cmd1.env.remove.contains("GH_TOKEN"));
    assert_eq!(
        cmd1.env.set.get("GITHUB_TOKEN").unwrap().expose(),
        "secret-from-secretspec"
    );
    assert_eq!(fx.capture_count(), 1);
}

#[test]
fn case_40_secretspec_elevator_run_mode_wraps_command_without_reading_secret() {
    let plugin = SecretSpecPlugin::new(SecretSpecPluginConfig {
        elevation: ElevationMode::Run,
        ..SecretSpecPluginConfig::default()
    });
    let env = base_env();
    let mut fx = FakeEffects::new().with_file("/work/repo/secretspec.toml", VALID_MANIFEST);

    let Planned::Ready(plan) = plugin.plan_elevation(&merge_req(), &env, &fx).unwrap() else {
        panic!("expected Ready");
    };
    assert!(matches!(plan.mechanism, Mechanism::SecretSpecRun { .. }));

    let session = plugin.open_session(&plan, &env, &mut fx).unwrap();
    assert_eq!(fx.capture_count(), 0);
    assert!(matches!(&fx.events[0], Event::Notice(msg) if msg.contains("secretspec run")));

    let wrapped = session.wrap(CommandSpec {
        program: OsString::from("gh"),
        args: vec![
            OsString::from("pr"),
            OsString::from("merge"),
            OsString::from("42"),
        ],
        env: EnvDelta::default(),
        cwd: None,
    });
    assert_eq!(wrapped.program, "secretspec");
    let args: Vec<String> = wrapped
        .args
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        args,
        vec![
            "run",
            "--file",
            "/work/repo/secretspec.toml",
            "--profile",
            "pull-request-merge",
            "--reason",
            "merge PR #42",
            "--",
            "gh",
            "pr",
            "merge",
            "42",
        ]
    );
    assert!(wrapped.env.remove.contains("GH_TOKEN"));
    assert!(wrapped.env.set.is_empty());
}

#[test]
fn case_41_secretspec_get_always_passes_explicit_profile_flag() {
    let plugin = SecretSpecPlugin::default();
    let env = base_env();
    let mut fx = FakeEffects::new().with_file("/work/repo/secretspec.toml", VALID_MANIFEST);

    let Planned::Ready(plan) = plugin.plan_token(&std_req(), &env, &fx).unwrap() else {
        panic!("expected Ready");
    };
    let _tok = plugin.resolve_token(&plan, &env, &mut fx).unwrap();

    let Event::Capture(argv) = &fx.events[1] else {
        panic!("expected Capture");
    };
    assert_eq!(
        argv,
        &vec![
            "secretspec",
            "get",
            "--file",
            "/work/repo/secretspec.toml",
            "--profile",
            "default",
            "--reason",
            "sync pull requests",
            "GITHUB_TOKEN",
        ]
    );
}

#[test]
fn case_42_secretspec_empty_stdout_returns_empty_error() {
    let plugin = SecretSpecPlugin::default();
    let env = base_env();
    let mut fx = FakeEffects::new().with_file("/work/repo/secretspec.toml", VALID_MANIFEST);
    fx.capture_response = Ok("   \n".into());

    let Planned::Ready(plan) = plugin.plan_token(&std_req(), &env, &fx).unwrap() else {
        panic!("expected Ready");
    };
    let err = plugin.resolve_token(&plan, &env, &mut fx).unwrap_err();
    assert!(matches!(err, AuthError::Empty { .. }));
}

#[test]
fn case_43_secretspec_preflight_checks_path_and_manifest_without_capturing() {
    let plugin = SecretSpecPlugin::default();
    let env = base_env();
    let mut fx = FakeEffects::new();
    fx.path_commands.clear();

    let findings = plugin.preflight(&[(Capability::CommandElevator, Scope::Merge)], &env, &fx);
    assert_eq!(fx.capture_count(), 0);
    assert!(
        findings
            .iter()
            .any(|f| f.severity == Severity::Blocking && f.message.contains("PATH"))
    );
    assert!(
        findings
            .iter()
            .any(|f| f.severity == Severity::Blocking
                && f.message.contains("no secretspec manifest"))
    );
}

// ---------------------------------------------------------------------------
// 44..46: Chain, NonePlugin, and nix_env parity cases
// ---------------------------------------------------------------------------

#[test]
fn case_44_chain_returns_no_provider_with_all_skip_reasons() {
    let env_plugin = EnvPlugin::default();
    let ss_plugin = SecretSpecPlugin::default();
    let env = base_env();
    let fx = FakeEffects::new();

    let chain = Chain::<dyn TokenResolver> {
        capability: Capability::TokenResolver,
        providers: vec![&env_plugin, &ss_plugin],
    };
    let err = match chain.select(Scope::Standard, |p| p.plan_token(&std_req(), &env, &fx)) {
        Err(err) => err,
        Ok((plan, _)) => panic!("expected NoProvider, got {plan:?}"),
    };
    let AuthError::NoProvider { skipped, .. } = err else {
        panic!("expected NoProvider");
    };
    assert_eq!(skipped.len(), 2);
    assert_eq!(skipped[0].0, ProviderId("env"));
    assert_eq!(skipped[1].0, ProviderId("secretspec"));
}

#[test]
fn case_45_none_plugin_explicit_anonymous_and_strips_env_tokens() {
    let none = NonePlugin;
    let env = base_env();
    let mut fx = FakeEffects::new();

    let Planned::Ready(child_plan) = none.plan_child(&std_req(), &env, &fx).unwrap() else {
        panic!("expected Ready");
    };
    let delta = none.child_env(&child_plan, &env, &mut fx).unwrap();
    assert!(delta.remove.contains("GH_TOKEN"));
    assert!(delta.remove.contains("GITHUB_TOKEN"));

    let Planned::Ready(nix_plan) = none.plan_nix(&std_req(), &env, &fx).unwrap() else {
        panic!("expected Ready");
    };
    assert!(matches!(
        none.nix_access(&nix_plan, &env, &mut fx).unwrap(),
        NixAccess::Anonymous { .. }
    ));
}

#[test]
fn case_46_nix_env_merges_and_redacts_secret_in_debug() {
    let access = NixAccess::AccessToken {
        host: "github.com".into(),
        token: SecretString::from("ghs_super_secret_nix_tok"),
    };
    let delta = nix_env(
        Some("access-tokens = gitlab.com=gl-1 github.com=old"),
        &access,
    );
    assert_eq!(
        delta.set.get("NIX_CONFIG").unwrap().expose(),
        "access-tokens = gitlab.com=gl-1 github.com=ghs_super_secret_nix_tok"
    );
    assert!(!format!("{delta:?}").contains("ghs_super_secret_nix_tok"));
}
