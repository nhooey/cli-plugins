//! End-to-end defaults composition tests combining exported `DEFAULTS_YAML` fragments from
//! `cli-plugin-credentinel`, `cli-plugin-env`, and `cli-plugin-secretspec` with shipped app
//! defaults through `cli-plugin-config::LoadSpec` and `load_from`.

use std::collections::BTreeMap;

use cli_auth_traits::Scope;
use cli_plugin_config::{ConfigError, EnvKeyCase, LoadSpec, Loaded, NamedYaml, load_from};
use cli_plugin_credentinel::CredentinelPluginConfig;
use cli_plugin_env::EnvPluginConfig;
use cli_plugin_secretspec::{ElevationMode, SecretSpecPluginConfig};
use serde::Deserialize;

const APP_DEFAULTS_YAML: &str = include_str!("fixtures/composed_app_defaults.yaml");
const APP_DEFAULTS_OVERRIDE_YAML: &str =
    include_str!("fixtures/composed_app_defaults_override.yaml");
const SYSTEM_YAML: &str = include_str!("fixtures/composed_system.yaml");
const USER_YAML: &str = include_str!("fixtures/composed_user.yaml");
const PROJECT_SAFE_YAML: &str = include_str!("fixtures/composed_project_safe.yaml");
const PROJECT_UNTRUSTED_CAPABILITIES_YAML: &str =
    include_str!("fixtures/composed_project_untrusted_capabilities.yaml");
const PROJECT_UNTRUSTED_CREDENTINEL_YAML: &str =
    include_str!("fixtures/composed_project_untrusted_credentinel.yaml");
const PROJECT_UNTRUSTED_ENV_REJECT_VALUES_YAML: &str =
    include_str!("fixtures/composed_project_untrusted_env_reject_values.yaml");
const PROJECT_UNTRUSTED_SECRETSPEC_FILE_YAML: &str =
    include_str!("fixtures/project_untrusted_file.yaml");
const SNAKE_APP_DEFAULTS_YAML: &str = include_str!("fixtures/composed_snake_app_defaults.yaml");
const SNAKE_SYSTEM_YAML: &str = include_str!("fixtures/composed_snake_system.yaml");
const SECRET_TEMPLATE_YAML: &str = include_str!("fixtures/composed_secret_template.yaml");

const ALL_PLUGIN_DEFAULTS: [&str; 3] = [
    cli_plugin_credentinel::DEFAULTS_YAML,
    cli_plugin_env::DEFAULTS_YAML,
    cli_plugin_secretspec::DEFAULTS_YAML,
];

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct FullAppConfig {
    app: AppSettings,
    plugins: AllPluginsConfig,
    capabilities: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct AppSettings {
    default_branch: String,
    timeout_seconds: u64,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct AllPluginsConfig {
    credentinel: CredentinelPluginConfig,
    env: EnvPluginConfig,
    secretspec: SecretSpecPluginConfig,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct SnakeAppConfig {
    storage: SnakeStorage,
    plugins: AllPluginsConfig,
    capabilities: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct SnakeStorage {
    db_path: String,
    max_connections: u32,
}

#[test]
fn all_three_plugin_defaults_compose_with_app_defaults_matching_default_structs() {
    let env_vars = BTreeMap::new();
    let spec = LoadSpec::new("example-cli", APP_DEFAULTS_YAML, &env_vars, &[])
        .with_defaults_fragments(ALL_PLUGIN_DEFAULTS);

    let loaded: Loaded<FullAppConfig> = load_from(&spec).unwrap();
    assert_eq!(
        loaded.value.plugins.credentinel,
        CredentinelPluginConfig::default()
    );
    assert_eq!(loaded.value.plugins.env, EnvPluginConfig::default());
    assert_eq!(
        loaded.value.plugins.secretspec,
        SecretSpecPluginConfig::default()
    );
    assert_eq!(loaded.value.app.default_branch, "main");
    assert_eq!(loaded.value.app.timeout_seconds, 30);

    for path in [
        "app.default-branch",
        "app.timeout-seconds",
        "capabilities.http-transport",
        "capabilities.child-credentials",
        "capabilities.command-elevator",
        "capabilities.nix-access-token",
        "plugins.credentinel.socket-dir",
        "plugins.credentinel.gh-socket",
        "plugins.credentinel.git-socket",
        "plugins.credentinel.gh-config-dir",
        "plugins.credentinel.placeholder",
        "plugins.credentinel.api-base",
        "plugins.credentinel.scopes",
        "plugins.env.variables",
        "plugins.env.scopes",
        "plugins.env.reject-values",
        "plugins.secretspec.file",
        "plugins.secretspec.secret",
        "plugins.secretspec.profiles.standard",
        "plugins.secretspec.profiles.merge",
        "plugins.secretspec.elevation",
    ] {
        assert_eq!(
            loaded.provenance(path).as_deref(),
            Some("defaults"),
            "expected defaults provenance for `{path}`"
        );
    }

    let rendered = loaded.render_annotated_yaml().unwrap();
    assert!(rendered.contains("socket-dir: ~/.credentinel/s  # defaults"));
    assert!(rendered.contains("variables: [GH_TOKEN, GITHUB_TOKEN]  # defaults"));
    assert!(rendered.contains("file: null  # defaults"));
    assert!(rendered.contains("merge: pull-request-merge  # defaults"));
}

#[test]
fn app_defaults_can_override_plugin_fragment_keys_under_defaults_provenance() {
    let env_vars = BTreeMap::new();
    let spec = LoadSpec::new("example-cli", APP_DEFAULTS_OVERRIDE_YAML, &env_vars, &[])
        .with_defaults_fragments(ALL_PLUGIN_DEFAULTS);

    let loaded: Loaded<FullAppConfig> = load_from(&spec).unwrap();
    assert_eq!(
        loaded.value.plugins.secretspec.profiles.merge,
        "app-custom-merge"
    );
    assert_eq!(loaded.value.plugins.secretspec.profiles.standard, "default");
    assert_eq!(
        loaded
            .provenance("plugins.secretspec.profiles.merge")
            .as_deref(),
        Some("defaults")
    );
    assert_eq!(
        loaded
            .provenance("plugins.secretspec.profiles.standard")
            .as_deref(),
        Some("defaults")
    );
}

fn assert_six_layer_provenance(loaded: &Loaded<FullAppConfig>) -> Result<(), ConfigError> {
    let expected_provenance = [
        ("plugins.credentinel.gh-socket", "defaults"),
        ("plugins.env.scopes", "defaults"),
        (
            "plugins.credentinel.socket-dir",
            "system: /etc/example-cli/config.yaml",
        ),
        (
            "plugins.secretspec.file",
            "system: /etc/example-cli/config.yaml",
        ),
        (
            "capabilities.http-transport",
            "system: /etc/example-cli/config.yaml",
        ),
        (
            "plugins.credentinel.git-socket",
            "user: ~/.config/example-cli/config.yaml",
        ),
        (
            "plugins.env.variables",
            "user: ~/.config/example-cli/config.yaml",
        ),
        (
            "plugins.secretspec.profiles.merge",
            "user: ~/.config/example-cli/config.yaml",
        ),
        ("app.default-branch", "project: .example-cli.yaml"),
        (
            "plugins.secretspec.profiles.standard",
            "project: .example-cli.yaml",
        ),
        (
            "plugins.env.reject-values",
            "env: EXAMPLE_CLI__PLUGINS__ENV__REJECT_VALUES",
        ),
        (
            "plugins.credentinel.api-base",
            "env: EXAMPLE_CLI__PLUGINS__CREDENTINEL__API_BASE",
        ),
        (
            "plugins.secretspec.elevation",
            "env: EXAMPLE_CLI__PLUGINS__SECRETSPEC__ELEVATION",
        ),
        ("plugins.secretspec.secret", "cli: --set"),
        ("app.timeout-seconds", "cli: --set"),
    ];
    for (path, expected_origin) in expected_provenance {
        assert_eq!(
            loaded.provenance(path).as_deref(),
            Some(expected_origin),
            "unexpected provenance for `{path}`"
        );
    }

    let rendered = loaded.render_annotated_yaml()?;
    for expected_snippet in [
        "git-socket: null  # user: ~/.config/example-cli/config.yaml",
        "gh-socket: gh.sock  # defaults",
        "# system: /etc/example-cli/config.yaml",
        "# project: .example-cli.yaml",
        "# env: EXAMPLE_CLI__PLUGINS__SECRETSPEC__ELEVATION",
        "# cli: --set",
    ] {
        assert!(
            rendered.contains(expected_snippet),
            "missing `{expected_snippet}` in rendered YAML:\n{rendered}"
        );
    }
    Ok(())
}

#[test]
fn full_six_layer_composition_preserves_provenance_and_kebab_env_overrides() {
    let env_vars = BTreeMap::from([
        (
            "EXAMPLE_CLI__PLUGINS__ENV__REJECT_VALUES".to_owned(),
            "[env-placeholder]".to_owned(),
        ),
        (
            "EXAMPLE_CLI__PLUGINS__CREDENTINEL__API_BASE".to_owned(),
            "http://api.enterprise.example".to_owned(),
        ),
        (
            "EXAMPLE_CLI__PLUGINS__SECRETSPEC__ELEVATION".to_owned(),
            "run".to_owned(),
        ),
    ]);
    let cli_sets = vec![
        "plugins.secretspec.secret=CLI_GITHUB_TOKEN".to_owned(),
        "app.timeout-seconds=90".to_owned(),
    ];

    let spec = LoadSpec::new("example-cli", APP_DEFAULTS_YAML, &env_vars, &cli_sets)
        .with_defaults_fragments(ALL_PLUGIN_DEFAULTS)
        .with_system_yaml(NamedYaml {
            label: "system: /etc/example-cli/config.yaml",
            yaml: SYSTEM_YAML,
        })
        .with_user_yaml(NamedYaml {
            label: "user: ~/.config/example-cli/config.yaml",
            yaml: USER_YAML,
        })
        .with_project_yaml(NamedYaml {
            label: "project: .example-cli.yaml",
            yaml: PROJECT_SAFE_YAML,
        })
        .with_env_key_case(EnvKeyCase::KebabCase);

    let loaded: Loaded<FullAppConfig> = load_from(&spec).unwrap();

    assert_eq!(loaded.value.plugins.credentinel.gh_socket, "gh.sock");
    assert_eq!(loaded.value.plugins.env.scopes, vec![Scope::Standard]);
    assert_eq!(
        loaded.value.plugins.credentinel.socket_dir,
        "/run/credentinel"
    );
    assert_eq!(
        loaded.value.plugins.secretspec.file.as_deref(),
        Some("/etc/secretspec/github.toml")
    );
    assert_eq!(
        loaded.value.capabilities.get("http-transport").unwrap(),
        &vec!["credentinel".to_owned(), "secretspec".to_owned()]
    );
    assert_eq!(loaded.value.plugins.credentinel.git_socket, None);
    assert_eq!(
        loaded.value.plugins.env.variables,
        vec!["CUSTOM_GH_TOKEN".to_owned()]
    );
    assert_eq!(loaded.value.plugins.secretspec.profiles.merge, "user-merge");
    assert_eq!(loaded.value.app.default_branch, "trunk");
    assert_eq!(
        loaded.value.plugins.secretspec.profiles.standard,
        "project-standard"
    );
    assert_eq!(
        loaded.value.plugins.env.reject_values,
        vec!["env-placeholder".to_owned()]
    );
    assert_eq!(
        loaded.value.plugins.credentinel.api_base,
        "http://api.enterprise.example"
    );
    assert_eq!(
        loaded.value.plugins.secretspec.elevation,
        ElevationMode::Run
    );
    assert_eq!(loaded.value.plugins.secretspec.secret, "CLI_GITHUB_TOKEN");
    assert_eq!(loaded.value.app.timeout_seconds, 90);

    assert_six_layer_provenance(&loaded).unwrap();
}

#[test]
fn snake_case_env_key_case_composes_with_all_three_plugin_defaults() {
    let env_vars = BTreeMap::from([
        (
            "SNAKE_CLI__STORAGE__MAX_CONNECTIONS".to_owned(),
            "64".to_owned(),
        ),
        (
            "SNAKE_CLI__PLUGINS__SECRETSPEC__SECRET".to_owned(),
            "SNAKE_ENV_TOKEN".to_owned(),
        ),
    ]);
    let cli_sets = vec!["storage.db_path=/var/lib/example/cli.db".to_owned()];

    let spec = LoadSpec::new("snake-cli", SNAKE_APP_DEFAULTS_YAML, &env_vars, &cli_sets)
        .with_defaults_fragments(ALL_PLUGIN_DEFAULTS)
        .with_system_yaml(NamedYaml {
            label: "system: /etc/snake-cli/config.yaml",
            yaml: SNAKE_SYSTEM_YAML,
        })
        .with_env_key_case(EnvKeyCase::SnakeCase);

    let loaded: Loaded<SnakeAppConfig> = load_from(&spec).unwrap();
    assert_eq!(loaded.value.storage.max_connections, 64);
    assert_eq!(loaded.value.storage.db_path, "/var/lib/example/cli.db");
    assert_eq!(
        loaded.value.plugins.secretspec.file.as_deref(),
        Some("/etc/secretspec/github.toml")
    );
    assert_eq!(loaded.value.plugins.secretspec.secret, "SNAKE_ENV_TOKEN");
    assert_eq!(
        loaded.value.plugins.credentinel,
        CredentinelPluginConfig::default()
    );
    assert_eq!(loaded.value.plugins.env, EnvPluginConfig::default());

    assert_eq!(
        loaded.provenance("storage.max_connections").as_deref(),
        Some("env: SNAKE_CLI__STORAGE__MAX_CONNECTIONS")
    );
    assert_eq!(
        loaded.provenance("storage.db_path").as_deref(),
        Some("cli: --set")
    );
    assert_eq!(
        loaded.provenance("plugins.secretspec.file").as_deref(),
        Some("system: /etc/snake-cli/config.yaml")
    );
    assert_eq!(
        loaded.provenance("plugins.secretspec.secret").as_deref(),
        Some("env: SNAKE_CLI__PLUGINS__SECRETSPEC__SECRET")
    );
    assert_eq!(
        loaded
            .provenance("plugins.credentinel.socket-dir")
            .as_deref(),
        Some("defaults")
    );
}

#[test]
fn composed_defaults_enforce_trust_boundaries_and_secret_scanning() {
    let env_vars = BTreeMap::new();

    for (yaml, expected_path) in [
        (PROJECT_UNTRUSTED_CAPABILITIES_YAML, "capabilities"),
        (PROJECT_UNTRUSTED_CREDENTINEL_YAML, "plugins.credentinel"),
        (
            PROJECT_UNTRUSTED_ENV_REJECT_VALUES_YAML,
            "plugins.env.reject-values",
        ),
        (
            PROJECT_UNTRUSTED_SECRETSPEC_FILE_YAML,
            "plugins.secretspec.file",
        ),
    ] {
        let spec = LoadSpec::new("example-cli", APP_DEFAULTS_YAML, &env_vars, &[])
            .with_defaults_fragments(ALL_PLUGIN_DEFAULTS)
            .with_project_yaml(NamedYaml {
                label: "project: .example-cli.yaml",
                yaml,
            });
        let err = load_from::<FullAppConfig>(&spec).unwrap_err();
        assert!(
            matches!(
                err,
                ConfigError::TrustBoundaryViolation { ref path, .. }
                    if path == expected_path || path.starts_with(expected_path)
            ),
            "expected TrustBoundaryViolation for `{expected_path}`, got {err:?}"
        );
    }

    for prefix in ["ghp_", "github_pat_", "ghs_", "gho_"] {
        let secret_yaml =
            SECRET_TEMPLATE_YAML.replace("TOKEN_PLACEHOLDER", &format!("{prefix}redactedtest999"));
        let user_spec = LoadSpec::new("example-cli", APP_DEFAULTS_YAML, &env_vars, &[])
            .with_defaults_fragments(ALL_PLUGIN_DEFAULTS)
            .with_user_yaml(NamedYaml {
                label: "user: ~/.config/example-cli/config.yaml",
                yaml: &secret_yaml,
            });
        let err = load_from::<FullAppConfig>(&user_spec).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::SecretDetected {
                prefix: matched,
                ..
            } if matched == prefix
        ));
        assert!(!err.to_string().contains("redactedtest999"));
    }
}
