//! Layered XDG YAML configuration facade over [`figment`], [`etcetera`], and [`serde_yaml_ng`].
//!
//! Enforces 6-layer precedence (`defaults` -> `system` -> `user` -> `project` ->
//! `APP__SEG__KEY` env -> repeatable `--set key.path=yaml_value`), strict YAML hygiene (rejecting
//! duplicate mapping keys and multi-document streams), GitHub token-prefix rejection,
//! project/plan trust-boundary filtering, configurable environment key casing (`kebab-case` or
//! `snake_case`), and per-key provenance rendering for `config show`.
//!
//! # Composing shipped app defaults with plugin `DEFAULTS_YAML` fragments
//!
//! Applications embed their own standalone defaults file via `include_str!` and compose any
//! authentication plugin `DEFAULTS_YAML` fragments underneath it via
//! [`LoadSpec::with_defaults_fragment`] or [`LoadSpec::with_defaults_fragments`]. Every fragment
//! merges in order under `"defaults"` provenance before the application's own `defaults_yaml`, so
//! app defaults can override individual plugin keys while untouched keys keep `"defaults"`
//! provenance:
//!
//! ```rust,ignore
//! use std::collections::BTreeMap;
//! use cli_plugin_config::{EnvKeyCase, LoadSpec, NamedYaml, load_from};
//!
//! const APP_DEFAULTS_YAML: &str = include_str!("../config/app.default.yaml");
//!
//! let env_vars: BTreeMap<String, String> = std::env::vars().collect();
//! let cli_sets: Vec<String> = Vec::new();
//! let spec = LoadSpec::new("example-cli", APP_DEFAULTS_YAML, &env_vars, &cli_sets)
//!     .with_defaults_fragments([
//!         cli_plugin_credentinel::DEFAULTS_YAML,
//!         cli_plugin_env::DEFAULTS_YAML,
//!         cli_plugin_secretspec::DEFAULTS_YAML,
//!     ])
//!     .with_system_yaml(NamedYaml {
//!         label: "system: /etc/example-cli/config.yaml",
//!         yaml: system_yaml,
//!     })
//!     .with_env_key_case(EnvKeyCase::KebabCase);
//!
//! let loaded = load_from::<AppConfig>(&spec)?;
//! ```
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use etcetera::base_strategy::{BaseStrategy, Xdg};
use figment::value::{Dict, Map, Tag, Value};
use figment::{Error as FigmentError, Figment, Metadata, Profile, Provider};
use serde::de::{DeserializeOwned, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// GitHub token prefixes forbidden inside YAML configuration files.
const SECRET_PREFIXES: &[&str] = &["ghp_", "github_pat_", "ghs_", "gho_"];

/// Errors returned while loading, validating, or rendering layered YAML configuration.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// Failed to parse a YAML document.
    #[error("failed to parse YAML in {layer}: {message}")]
    YamlParse {
        /// Layer label (for example `user: ~/.config/app/config.yaml`).
        layer: String,
        /// Parser diagnostic message.
        message: String,
    },

    /// Multi-document YAML streams (`---`) are rejected.
    #[error("multi-document YAML stream is not allowed in {layer}")]
    MultiDocument {
        /// Layer label.
        layer: String,
    },

    /// Duplicate mapping key detected in a YAML document.
    #[error("duplicate mapping key {key:?} in {layer}")]
    DuplicateKey {
        /// Layer label.
        layer: String,
        /// Dotted key path that appeared more than once.
        key: String,
    },

    /// A string value matched a forbidden secret prefix (never echoes the secret value).
    #[error("refusing secret-like value with prefix {prefix:?} at `{path}` in {layer}")]
    SecretDetected {
        /// Layer label.
        layer: String,
        /// Dotted path to the offending value.
        path: String,
        /// Matched token prefix.
        prefix: &'static str,
    },

    /// A project or plan layer attempted to set a trust-granting key.
    #[error("trust-granting key `{path}` is not allowed in {layer}")]
    TrustBoundaryViolation {
        /// Layer label.
        layer: String,
        /// Dotted path to the rejected key.
        path: String,
    },

    /// A CLI `--set` override could not be parsed.
    #[error("invalid --set override {raw:?}: {message}")]
    InvalidCliOverride {
        /// Raw flag value.
        raw: String,
        /// Reason parsing failed.
        message: String,
    },

    /// Figment deserialization or validation failure (including `#[serde(deny_unknown_fields)]`).
    #[error("configuration validation failed: {0}")]
    Extract(#[from] Box<FigmentError>),

    /// Filesystem read error for an explicit or discovered config file.
    #[error("failed to read configuration file {path}: {source}")]
    Io {
        /// File path that could not be read.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Could not determine the XDG configuration directory.
    #[error("could not resolve XDG configuration directory: {0}")]
    Xdg(String),
}

/// A YAML document paired with its human-readable provenance label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NamedYaml<'a> {
    /// Provenance label (for example `"user: ~/.config/git-marshal/config.yaml"`).
    pub label: &'a str,
    /// Raw YAML document contents.
    pub yaml: &'a str,
}

/// Key casing convention applied when translating `<APP>__<SEG>__<KEY>` environment variables
/// into nested configuration paths.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EnvKeyCase {
    /// Translate underscores inside each segment to hyphens (for example `REJECT_VALUES` -> `reject-values`).
    #[default]
    KebabCase,
    /// Preserve underscores inside each segment in lowercase (for example `DB_PATH` -> `db_path`).
    SnakeCase,
}

impl EnvKeyCase {
    fn format_segment(self, segment: &str) -> String {
        let lower = segment.to_ascii_lowercase();
        match self {
            Self::KebabCase => lower.replace('_', "-"),
            Self::SnakeCase => lower,
        }
    }
}

/// Pure inputs for [`load_from`], keeping unit tests free of host filesystem or `std::env` state.
///
/// Compose plugin `DEFAULTS_YAML` fragments underneath an application's own shipped defaults file
/// with [`Self::with_defaults_fragment`] or [`Self::with_defaults_fragments`], then attach any
/// optional [`Self::with_system_yaml`], [`Self::with_user_yaml`], [`Self::with_project_yaml`],
/// and [`Self::with_env_key_case`] layers before calling [`load_from`].
#[derive(Debug, Clone)]
pub struct LoadSpec<'a> {
    /// Application identifier (used for `<APP>__<SEG>__<KEY>` env prefix).
    pub app_name: &'a str,
    /// Optional defaults YAML fragments (such as plugin `DEFAULTS_YAML` constants) merged in order
    /// under `"defaults"` provenance before [`Self::defaults_yaml`].
    pub defaults_fragments: Vec<&'a str>,
    /// Embedded application defaults YAML (layer 1, merged over [`Self::defaults_fragments`]).
    pub defaults_yaml: &'a str,
    /// Optional system YAML (layer 2, overrides defaults and is overridden by user YAML).
    pub system_yaml: Option<NamedYaml<'a>>,
    /// Optional user YAML (layer 3).
    pub user_yaml: Option<NamedYaml<'a>>,
    /// Optional project or plan YAML (layer 4; subject to trust-boundary filtering).
    pub project_yaml: Option<NamedYaml<'a>>,
    /// Snapshot of environment variables (layer 5).
    pub env_vars: &'a BTreeMap<String, String>,
    /// Repeatable `--set key.path=yaml_value` CLI overrides (layer 6, highest precedence).
    pub cli_sets: &'a [String],
    /// Whether to enforce the project/plan trust boundary on `project_yaml` (default: `true`).
    pub enforce_project_trust_boundary: bool,
    /// Key casing used when mapping `<APP>__<SEG>__<KEY>` environment variables
    /// (default: [`EnvKeyCase::KebabCase`]).
    pub env_key_case: EnvKeyCase,
}

impl<'a> LoadSpec<'a> {
    /// Constructs a [`LoadSpec`] with defaults, env map, and CLI overrides, with no defaults
    /// fragments, project trust boundary enforcement enabled, and [`EnvKeyCase::KebabCase`]
    /// environment mapping.
    #[must_use]
    pub fn new(
        app_name: &'a str,
        defaults_yaml: &'a str,
        env_vars: &'a BTreeMap<String, String>,
        cli_sets: &'a [String],
    ) -> Self {
        Self {
            app_name,
            defaults_fragments: Vec::new(),
            defaults_yaml,
            system_yaml: None,
            user_yaml: None,
            project_yaml: None,
            env_vars,
            cli_sets,
            enforce_project_trust_boundary: true,
            env_key_case: EnvKeyCase::KebabCase,
        }
    }

    /// Appends one defaults YAML fragment (for example a plugin crate's `DEFAULTS_YAML`) merged
    /// under `"defaults"` provenance before [`Self::defaults_yaml`].
    #[must_use]
    pub fn with_defaults_fragment(mut self, fragment: &'a str) -> Self {
        self.defaults_fragments.push(fragment);
        self
    }

    /// Appends multiple defaults YAML fragments in order, each merged under `"defaults"`
    /// provenance before [`Self::defaults_yaml`].
    #[must_use]
    pub fn with_defaults_fragments(mut self, fragments: impl IntoIterator<Item = &'a str>) -> Self {
        self.defaults_fragments.extend(fragments);
        self
    }

    /// Sets the optional system configuration layer (between defaults and user YAML).
    #[must_use]
    pub fn with_system_yaml(mut self, system_yaml: NamedYaml<'a>) -> Self {
        self.system_yaml = Some(system_yaml);
        self
    }

    /// Sets the optional user configuration layer.
    #[must_use]
    pub fn with_user_yaml(mut self, user_yaml: NamedYaml<'a>) -> Self {
        self.user_yaml = Some(user_yaml);
        self
    }

    /// Sets the optional project or plan configuration layer.
    #[must_use]
    pub fn with_project_yaml(mut self, project_yaml: NamedYaml<'a>) -> Self {
        self.project_yaml = Some(project_yaml);
        self
    }

    /// Sets the key casing applied to `<APP>__<SEG>__<KEY>` environment variables.
    #[must_use]
    pub fn with_env_key_case(mut self, env_key_case: EnvKeyCase) -> Self {
        self.env_key_case = env_key_case;
        self
    }
}

/// Deserialized configuration paired with its merged [`Figment`] for provenance inspection.
#[derive(Debug)]
pub struct Loaded<T> {
    /// Typed configuration value extracted from the merged layers.
    pub value: T,
    figment: Figment,
}

impl<T> Loaded<T> {
    /// Returns the provenance label for a dotted key path (for example `"plugins.secretspec.file"`).
    #[must_use]
    pub fn provenance(&self, path: &str) -> Option<String> {
        self.figment
            .find_metadata(path)
            .map(|meta| meta.name.to_string())
    }

    /// Renders the effective merged configuration as YAML with `# <origin>` comments on every leaf.
    ///
    /// Empty arrays and arrays of scalars render inline as flow sequences, while arrays containing
    /// maps or nested arrays render as lossless block YAML under the list's provenance comment.
    ///
    /// # Errors
    /// Returns [`ConfigError::Extract`] if the merged value tree cannot be extracted or serialized.
    pub fn render_annotated_yaml(&self) -> Result<String, ConfigError> {
        let root: Dict = self.figment.extract().map_err(Box::new)?;
        let mut out = String::new();
        render_dict(&root, "", 0, &self.figment, &mut out)?;
        Ok(out)
    }
}

/// Resolves `$XDG_CONFIG_HOME/<app_name>/config.yaml` (falling back to `~/.config/<app_name>/config.yaml`),
/// enforcing POSIX XDG conventions even on macOS via [`etcetera::base_strategy::Xdg`].
///
/// # Errors
/// Returns [`ConfigError::Xdg`] if the home/XDG directory cannot be determined.
pub fn xdg_config_path(app_name: &str) -> Result<PathBuf, ConfigError> {
    let strategy = Xdg::new().map_err(|err| ConfigError::Xdg(err.to_string()))?;
    Ok(strategy.config_dir().join(app_name).join("config.yaml"))
}

/// Expands a leading `~` or `~/` using `home`.
#[must_use]
pub fn expand_tilde(raw: &str, home: Option<&Path>) -> PathBuf {
    if let Some(home_dir) = home {
        if raw == "~" {
            return home_dir.to_path_buf();
        }
        if let Some(rest) = raw.strip_prefix("~/") {
            return home_dir.join(rest);
        }
    }
    PathBuf::from(raw)
}

/// Pure 6-layer configuration loader for deterministic testing and library composition.
///
/// Precedence order (lowest to highest): `defaults_fragments` (in order, under `"defaults"`
/// provenance) -> `defaults_yaml` (also `"defaults"`) -> `system_yaml` -> `user_yaml` ->
/// `project_yaml` -> `<APP>__<SEG>__<KEY>` environment variables -> repeatable `--set` overrides.
///
/// Every defaults fragment and YAML layer is parsed strictly (rejecting duplicate mapping keys and
/// multi-document streams) and scanned for forbidden GitHub token prefixes.
///
/// # Errors
/// Returns [`ConfigError`] on invalid YAML, duplicate keys, multi-document streams, embedded
/// secret prefixes, project trust-boundary violations, invalid `--set` syntax, or schema
/// extraction errors (such as unknown fields under `#[serde(deny_unknown_fields)]`).
pub fn load_from<T: DeserializeOwned>(spec: &LoadSpec<'_>) -> Result<Loaded<T>, ConfigError> {
    let mut figment = Figment::new();
    for fragment in &spec.defaults_fragments {
        let fragment_dict = parse_checked_yaml_dict("defaults", fragment)?;
        figment = figment.merge(DictProvider::new("defaults", fragment_dict));
    }

    let defaults_dict = parse_checked_yaml_dict("defaults", spec.defaults_yaml)?;
    figment = figment.merge(DictProvider::new("defaults", defaults_dict));

    if let Some(system) = spec.system_yaml {
        let system_dict = parse_checked_yaml_dict(system.label, system.yaml)?;
        figment = figment.merge(DictProvider::new(system.label, system_dict));
    }

    if let Some(user) = spec.user_yaml {
        let user_dict = parse_checked_yaml_dict(user.label, user.yaml)?;
        figment = figment.merge(DictProvider::new(user.label, user_dict));
    }

    if let Some(project) = spec.project_yaml {
        let project_dict = parse_checked_yaml_dict(project.label, project.yaml)?;
        if spec.enforce_project_trust_boundary {
            check_trust_boundary(project.label, &project_dict)?;
        }
        figment = figment.merge(DictProvider::new(project.label, project_dict));
    }

    let env_prefix = format!("{}__", env_prefix_for(spec.app_name));
    for (var_name, raw_val) in spec.env_vars {
        if let Some(remainder) = var_name.strip_prefix(&env_prefix) {
            if remainder.is_empty() {
                continue;
            }
            let segments: Vec<String> = remainder
                .split("__")
                .filter(|seg| !seg.is_empty())
                .map(|seg| spec.env_key_case.format_segment(seg))
                .collect();
            if segments.is_empty() {
                continue;
            }
            let label = format!("env: {var_name}");
            let value = parse_strict_yaml_value(&label, raw_val)?;
            let mut single = Dict::new();
            insert_nested(&mut single, &segments, value);
            check_no_secrets(&label, &single)?;
            figment = figment.merge(DictProvider::new(label, single));
        }
    }

    for raw in spec.cli_sets {
        let (path, yaml_rhs) =
            raw.split_once('=')
                .ok_or_else(|| ConfigError::InvalidCliOverride {
                    raw: raw.clone(),
                    message: "expected `key.path=yaml_value`".to_owned(),
                })?;
        let segments: Vec<String> = path
            .split('.')
            .map(str::trim)
            .filter(|seg| !seg.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        if segments.is_empty() {
            return Err(ConfigError::InvalidCliOverride {
                raw: raw.clone(),
                message: "key path must not be empty".to_owned(),
            });
        }
        let value = parse_strict_yaml_value("cli: --set", yaml_rhs).map_err(|err| match err {
            ConfigError::YamlParse { message, .. }
            | ConfigError::DuplicateKey { key: message, .. } => ConfigError::InvalidCliOverride {
                raw: raw.clone(),
                message,
            },
            other @ (ConfigError::MultiDocument { .. }
            | ConfigError::SecretDetected { .. }
            | ConfigError::TrustBoundaryViolation { .. }
            | ConfigError::InvalidCliOverride { .. }
            | ConfigError::Extract(_)
            | ConfigError::Io { .. }
            | ConfigError::Xdg(_)) => other,
        })?;
        let mut single = Dict::new();
        insert_nested(&mut single, &segments, value);
        check_no_secrets("cli: --set", &single)?;
        figment = figment.merge(DictProvider::new("cli: --set", single));
    }

    let value: T = figment.extract().map_err(Box::new)?;
    Ok(Loaded { value, figment })
}

/// Edge wrapper around [`load_from`] that discovers `$XDG_CONFIG_HOME/<app>/config.yaml` via
/// [`etcetera::base_strategy::Xdg`] and snapshots `std::env::vars()`.
///
/// # Errors
/// Returns [`ConfigError`] if XDG discovery fails, an explicit config file cannot be read, or
/// validation fails.
pub fn load_xdg<T: DeserializeOwned>(
    app_name: &str,
    defaults_yaml: &str,
    explicit_user_config: Option<&Path>,
    project_config: Option<&Path>,
    cli_sets: &[String],
) -> Result<Loaded<T>, ConfigError> {
    let user_path = match explicit_user_config {
        Some(path) => path.to_path_buf(),
        None => xdg_config_path(app_name)?,
    };

    let user_owned = if explicit_user_config.is_some() || user_path.exists() {
        let contents = std::fs::read_to_string(&user_path).map_err(|source| ConfigError::Io {
            path: user_path.clone(),
            source,
        })?;
        Some((format!("user: {}", user_path.display()), contents))
    } else {
        None
    };

    let project_owned = match project_config {
        Some(path) if path.exists() => {
            let contents = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
                path: path.to_path_buf(),
                source,
            })?;
            Some((format!("project: {}", path.display()), contents))
        }
        Some(_) | None => None,
    };

    let env_vars: BTreeMap<String, String> = std::env::vars().collect();
    let mut spec = LoadSpec::new(app_name, defaults_yaml, &env_vars, cli_sets);
    if let Some((ref label, ref yaml)) = user_owned {
        spec.user_yaml = Some(NamedYaml { label, yaml });
    }
    if let Some((ref label, ref yaml)) = project_owned {
        spec.project_yaml = Some(NamedYaml { label, yaml });
    }

    load_from(&spec)
}

/// Strict YAML [`figment::Provider`] backed by [`serde_yaml_ng`].
///
/// Rejects multi-document YAML streams and duplicate mapping keys at parse time.
#[derive(Debug, Clone)]
pub struct YamlProvider {
    label: String,
    yaml: String,
}

impl YamlProvider {
    /// Creates a new [`YamlProvider`] with the given provenance label and YAML text.
    #[must_use]
    pub fn new(label: impl Into<String>, yaml: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            yaml: yaml.into(),
        }
    }
}

impl Provider for YamlProvider {
    fn metadata(&self) -> Metadata {
        Metadata::named(self.label.clone())
    }

    fn data(&self) -> Result<Map<Profile, Dict>, FigmentError> {
        let dict = parse_strict_yaml_dict(&self.label, &self.yaml)
            .map_err(|err| FigmentError::from(err.to_string()))?;
        Ok(Profile::Default.collect(dict))
    }
}

/// Internal `figment::Provider` wrapping an already-validated [`Dict`].
struct DictProvider {
    label: String,
    dict: Dict,
}

impl DictProvider {
    fn new(label: impl Into<String>, dict: Dict) -> Self {
        Self {
            label: label.into(),
            dict,
        }
    }
}

impl Provider for DictProvider {
    fn metadata(&self) -> Metadata {
        Metadata::named(self.label.clone())
    }

    fn data(&self) -> Result<Map<Profile, Dict>, FigmentError> {
        Ok(Profile::Default.collect(self.dict.clone()))
    }
}

fn env_prefix_for(app_name: &str) -> String {
    app_name
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() {
                ch.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect()
}

fn parse_checked_yaml_dict(layer: &str, yaml: &str) -> Result<Dict, ConfigError> {
    let dict = parse_strict_yaml_dict(layer, yaml)?;
    check_no_secrets(layer, &dict)?;
    Ok(dict)
}

fn parse_strict_yaml_dict(layer: &str, yaml: &str) -> Result<Dict, ConfigError> {
    if yaml.trim().is_empty() {
        return Ok(Dict::new());
    }
    let val = parse_strict_yaml_value(layer, yaml)?;
    match val {
        Value::Dict(_, dict) => Ok(dict),
        Value::Empty(_, _) => Ok(Dict::new()),
        Value::String(..)
        | Value::Char(..)
        | Value::Bool(..)
        | Value::Num(..)
        | Value::Array(..) => Err(ConfigError::YamlParse {
            layer: layer.to_owned(),
            message: "top-level YAML document must be a mapping".to_owned(),
        }),
    }
}

fn parse_strict_yaml_value(layer: &str, yaml: &str) -> Result<Value, ConfigError> {
    let mut docs = serde_yaml_ng::Deserializer::from_str(yaml);
    let Some(first) = docs.next() else {
        return Ok(Value::Empty(Tag::Default, figment::value::Empty::Unit));
    };

    let seed = StrictValueSeed {
        layer,
        path: String::new(),
    };
    let parsed = seed
        .deserialize(first)
        .map_err(|err| map_yaml_error(layer, &err))?;

    if docs.next().is_some() {
        return Err(ConfigError::MultiDocument {
            layer: layer.to_owned(),
        });
    }

    Ok(parsed)
}

fn map_yaml_error(layer: &str, err: &serde_yaml_ng::Error) -> ConfigError {
    let msg = err.to_string();
    if let Some((_, rest)) = msg.split_once("__DUP_KEY__:") {
        let key = rest.split_whitespace().next().unwrap_or(rest).to_owned();
        return ConfigError::DuplicateKey {
            layer: layer.to_owned(),
            key,
        };
    }
    ConfigError::YamlParse {
        layer: layer.to_owned(),
        message: msg,
    }
}

struct StrictValueSeed<'a> {
    layer: &'a str,
    path: String,
}

impl<'de> DeserializeSeed<'de> for StrictValueSeed<'_> {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictValueVisitor {
            layer: self.layer,
            path: self.path,
        })
    }
}

struct StrictValueVisitor<'a> {
    layer: &'a str,
    path: String,
}

impl<'de> Visitor<'de> for StrictValueVisitor<'_> {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any valid YAML value without duplicate mapping keys")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(Value::from(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        Ok(Value::from(v))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        Ok(Value::from(v))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E> {
        Ok(Value::from(v))
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(Value::from(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
        Ok(Value::from(v))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Empty(Tag::Default, figment::value::Empty::None))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Empty(Tag::Default, figment::value::Empty::None))
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        StrictValueSeed {
            layer: self.layer,
            path: self.path,
        }
        .deserialize(deserializer)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut items = Vec::new();
        let mut idx = 0usize;
        while let Some(item) = seq.next_element_seed(StrictValueSeed {
            layer: self.layer,
            path: if self.path.is_empty() {
                format!("[{idx}]")
            } else {
                format!("{}[{idx}]", self.path)
            },
        })? {
            items.push(item);
            idx += 1;
        }
        Ok(Value::Array(Tag::Default, items))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut dict = Dict::new();
        while let Some(key) = map.next_key::<String>()? {
            let child_path = if self.path.is_empty() {
                key.clone()
            } else {
                format!("{}.{key}", self.path)
            };
            if dict.contains_key(&key) {
                return Err(serde::de::Error::custom(format!(
                    "__DUP_KEY__:{child_path}"
                )));
            }
            let val = map.next_value_seed(StrictValueSeed {
                layer: self.layer,
                path: child_path,
            })?;
            dict.insert(key, val);
        }
        Ok(Value::Dict(Tag::Default, dict))
    }
}

fn check_no_secrets(layer: &str, dict: &Dict) -> Result<(), ConfigError> {
    for (key, value) in dict {
        check_value_no_secrets(layer, key, value)?;
    }
    Ok(())
}

fn check_value_no_secrets(layer: &str, path: &str, value: &Value) -> Result<(), ConfigError> {
    match value {
        Value::String(_, text) => {
            for &prefix in SECRET_PREFIXES {
                if text.starts_with(prefix) {
                    return Err(ConfigError::SecretDetected {
                        layer: layer.to_owned(),
                        path: path.to_owned(),
                        prefix,
                    });
                }
            }
            Ok(())
        }
        Value::Array(_, items) => {
            for (idx, item) in items.iter().enumerate() {
                check_value_no_secrets(layer, &format!("{path}[{idx}]"), item)?;
            }
            Ok(())
        }
        Value::Dict(_, nested) => {
            for (k, v) in nested {
                check_value_no_secrets(layer, &format!("{path}.{k}"), v)?;
            }
            Ok(())
        }
        Value::Bool(_, _) | Value::Char(_, _) | Value::Num(_, _) | Value::Empty(_, _) => Ok(()),
    }
}

fn check_trust_boundary(layer: &str, dict: &Dict) -> Result<(), ConfigError> {
    check_trust_dict(layer, "", dict)
}

fn check_trust_dict(layer: &str, prefix: &str, dict: &Dict) -> Result<(), ConfigError> {
    for (key, value) in dict {
        let path = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{prefix}.{key}")
        };

        if is_trust_granting_path(&path) {
            return Err(ConfigError::TrustBoundaryViolation {
                layer: layer.to_owned(),
                path,
            });
        }

        if let Value::Dict(_, nested) = value {
            check_trust_dict(layer, &path, nested)?;
        }
    }
    Ok(())
}

fn is_trust_granting_path(path: &str) -> bool {
    if path == "capabilities" || path.starts_with("capabilities.") {
        return true;
    }
    if path == "plugins.credentinel" || path.starts_with("plugins.credentinel.") {
        return true;
    }
    if path == "plugins.env.reject-values" || path == "plugins.env.reject_values" {
        return true;
    }
    // `plugins.<id>.file`
    let mut parts = path.split('.');
    matches!(
        (parts.next(), parts.next(), parts.next(), parts.next()),
        (Some("plugins"), Some(_), Some("file"), None)
    )
}

fn insert_nested(dict: &mut Dict, segments: &[String], value: Value) {
    let Some((first, rest)) = segments.split_first() else {
        return;
    };
    if rest.is_empty() {
        dict.insert(first.clone(), value);
        return;
    }
    let entry = dict
        .entry(first.clone())
        .or_insert_with(|| Value::Dict(Tag::Default, Dict::new()));
    if let Value::Dict(_, nested) = entry {
        insert_nested(nested, rest, value);
    } else {
        let mut nested = Dict::new();
        insert_nested(&mut nested, rest, value);
        *entry = Value::Dict(Tag::Default, nested);
    }
}

fn render_dict(
    dict: &Dict,
    prefix: &str,
    indent: usize,
    figment: &Figment,
    out: &mut String,
) -> Result<(), ConfigError> {
    let pad = " ".repeat(indent);
    for (key, value) in dict {
        let path = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{prefix}.{key}")
        };
        let rendered_key = format_yaml_inline_str(key, false, &path)?;
        match value {
            Value::Dict(_, nested) if !nested.is_empty() => {
                out.push_str(&pad);
                out.push_str(&rendered_key);
                out.push_str(":\n");
                render_dict(nested, &path, indent + 2, figment, out)?;
            }
            Value::Array(_, items) if !items.iter().all(is_yaml_scalar) => {
                let origin = figment
                    .find_metadata(&path)
                    .map_or("unknown", |meta| meta.name.as_ref());
                out.push_str(&pad);
                out.push_str(&rendered_key);
                out.push_str(":  # ");
                out.push_str(origin);
                out.push('\n');
                render_yaml_block_array(items, indent + 2, &path, out)?;
            }
            leaf @ (Value::String(..)
            | Value::Char(..)
            | Value::Bool(..)
            | Value::Num(..)
            | Value::Empty(..)
            | Value::Dict(..)
            | Value::Array(..)) => {
                let rendered_val = format_yaml_leaf(leaf, &path)?;
                let origin = figment
                    .find_metadata(&path)
                    .map_or("unknown", |meta| meta.name.as_ref());
                out.push_str(&pad);
                out.push_str(&rendered_key);
                out.push_str(": ");
                out.push_str(&rendered_val);
                out.push_str("  # ");
                out.push_str(origin);
                out.push('\n');
            }
        }
    }
    Ok(())
}

fn is_yaml_scalar(value: &Value) -> bool {
    match value {
        Value::String(..)
        | Value::Char(..)
        | Value::Bool(..)
        | Value::Num(..)
        | Value::Empty(..) => true,
        Value::Array(..) | Value::Dict(..) => false,
    }
}

fn figment_value_to_yaml(value: &Value) -> serde_yaml_ng::Value {
    match value {
        Value::String(_, s) => serde_yaml_ng::Value::String(s.clone()),
        Value::Char(_, c) => serde_yaml_ng::Value::String(c.to_string()),
        Value::Bool(_, b) => serde_yaml_ng::Value::Bool(*b),
        Value::Num(_, num) => figment_num_to_yaml(*num),
        Value::Empty(_, _) => serde_yaml_ng::Value::Null,
        Value::Array(_, items) => {
            serde_yaml_ng::Value::Sequence(items.iter().map(figment_value_to_yaml).collect())
        }
        Value::Dict(_, dict) => {
            let mapping = dict
                .iter()
                .map(|(k, v)| {
                    (
                        serde_yaml_ng::Value::String(k.clone()),
                        figment_value_to_yaml(v),
                    )
                })
                .collect();
            serde_yaml_ng::Value::Mapping(mapping)
        }
    }
}

fn figment_num_to_yaml(num: figment::value::Num) -> serde_yaml_ng::Value {
    use figment::value::Num;
    use serde_yaml_ng::{Number, Value as YamlValue};

    match num {
        Num::I8(v) => YamlValue::Number(Number::from(v)),
        Num::I16(v) => YamlValue::Number(Number::from(v)),
        Num::I32(v) => YamlValue::Number(Number::from(v)),
        Num::I64(v) => YamlValue::Number(Number::from(v)),
        Num::ISize(v) => YamlValue::Number(Number::from(v)),
        Num::I128(v) => {
            if let Ok(i) = i64::try_from(v) {
                YamlValue::Number(Number::from(i))
            } else if let Ok(u) = u64::try_from(v) {
                YamlValue::Number(Number::from(u))
            } else {
                YamlValue::String(v.to_string())
            }
        }
        Num::U8(v) => YamlValue::Number(Number::from(v)),
        Num::U16(v) => YamlValue::Number(Number::from(v)),
        Num::U32(v) => YamlValue::Number(Number::from(v)),
        Num::U64(v) => YamlValue::Number(Number::from(v)),
        Num::USize(v) => YamlValue::Number(Number::from(v)),
        Num::U128(v) => {
            if let Ok(u) = u64::try_from(v) {
                YamlValue::Number(Number::from(u))
            } else {
                YamlValue::String(v.to_string())
            }
        }
        Num::F32(v) => YamlValue::Number(Number::from(v)),
        Num::F64(v) => YamlValue::Number(Number::from(v)),
    }
}

fn serialize_yaml_value(value: &serde_yaml_ng::Value, path: &str) -> Result<String, ConfigError> {
    serde_yaml_ng::to_string(value).map_err(|err| {
        ConfigError::Extract(Box::new(FigmentError::from(format!(
            "failed to serialize YAML at `{path}`: {err}"
        ))))
    })
}

fn render_yaml_block_array(
    items: &[Value],
    indent: usize,
    path: &str,
    out: &mut String,
) -> Result<(), ConfigError> {
    let seq = serde_yaml_ng::Value::Sequence(items.iter().map(figment_value_to_yaml).collect());
    let serialized = serialize_yaml_value(&seq, path)?;
    let pad = " ".repeat(indent);
    for line in serialized.lines() {
        if !line.is_empty() {
            out.push_str(&pad);
            out.push_str(line);
        }
        out.push('\n');
    }
    Ok(())
}

fn format_yaml_leaf(value: &Value, path: &str) -> Result<String, ConfigError> {
    format_yaml_flow_value(value, false, path)
}

fn format_yaml_flow_value(value: &Value, in_flow: bool, path: &str) -> Result<String, ConfigError> {
    match value {
        Value::String(_, s) => format_yaml_inline_str(s, in_flow, path),
        Value::Char(_, c) => {
            let mut buf = [0u8; 4];
            format_yaml_inline_str(c.encode_utf8(&mut buf), in_flow, path)
        }
        Value::Bool(_, _) | Value::Num(_, _) | Value::Empty(_, _) => {
            let yaml_val = figment_value_to_yaml(value);
            let rendered = serialize_yaml_value(&yaml_val, path)?;
            Ok(rendered.trim_end_matches('\n').to_owned())
        }
        Value::Array(_, items) => {
            let rendered: Vec<String> = items
                .iter()
                .map(|item| format_yaml_flow_value(item, true, path))
                .collect::<Result<_, _>>()?;
            Ok(format!("[{}]", rendered.join(", ")))
        }
        Value::Dict(_, dict) => {
            if dict.is_empty() {
                return Ok("{}".to_owned());
            }
            let rendered: Vec<String> = dict
                .iter()
                .map(|(k, v)| {
                    let key_str = format_yaml_inline_str(k, true, path)?;
                    let val_str = format_yaml_flow_value(v, true, path)?;
                    Ok(format!("{key_str}: {val_str}"))
                })
                .collect::<Result<_, ConfigError>>()?;
            Ok(format!("{{{}}}", rendered.join(", ")))
        }
    }
}

fn format_yaml_inline_str(s: &str, in_flow: bool, path: &str) -> Result<String, ConfigError> {
    if s.contains(['\n', '\r']) {
        return Ok(yaml_double_quote(s));
    }
    let rendered = serialize_yaml_value(&serde_yaml_ng::Value::String(s.to_owned()), path)?;
    let trimmed = rendered.trim_end_matches('\n');
    let is_single_line = !trimmed.contains('\n');
    let is_quoted = (trimmed.starts_with('\'') && trimmed.ends_with('\''))
        || (trimmed.starts_with('"') && trimmed.ends_with('"'));
    let needs_flow_quotes = in_flow && !is_quoted && trimmed.contains([',', '[', ']', '{', '}']);
    if is_single_line && !needs_flow_quotes {
        Ok(trimmed.to_owned())
    } else {
        Ok(yaml_double_quote(s))
    }
}

fn yaml_double_quote(s: &str) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\0' => out.push_str("\\0"),
            '\u{0007}' => out.push_str("\\a"),
            '\u{0008}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{000B}' => out.push_str("\\v"),
            '\u{000C}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            '\u{001B}' => out.push_str("\\e"),
            '\u{0085}' => out.push_str("\\N"),
            '\u{2028}' => out.push_str("\\L"),
            '\u{2029}' => out.push_str("\\P"),
            c if c.is_control() => {
                let code = u32::from(c);
                let _ = write!(out, "\\x{code:02x}");
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, Deserialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields, rename_all = "kebab-case")]
    struct SampleConfig {
        plugins: SamplePlugins,
        capabilities: SampleCapabilities,
    }

    #[derive(Debug, Deserialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields, rename_all = "kebab-case")]
    struct SamplePlugins {
        env: SampleEnvPlugin,
        secretspec: SampleSecretSpecPlugin,
    }

    #[derive(Debug, Deserialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields, rename_all = "kebab-case")]
    struct SampleEnvPlugin {
        variables: Vec<String>,
        scopes: Vec<String>,
        reject_values: Vec<String>,
    }

    #[derive(Debug, Deserialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields, rename_all = "kebab-case")]
    struct SampleSecretSpecPlugin {
        file: Option<String>,
        secret: String,
        profile: String,
    }

    #[derive(Debug, Deserialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields, rename_all = "kebab-case")]
    struct SampleCapabilities {
        http_transport: Vec<String>,
    }

    const DEFAULTS: &str = r"
plugins:
  env:
    variables: [GH_TOKEN, GITHUB_TOKEN]
    scopes: [standard]
    reject-values: [credentinel-placeholder]
  secretspec:
    file: null
    secret: GITHUB_TOKEN
    profile: default
capabilities:
  http-transport: [env, secretspec]
";

    #[test]
    fn five_layer_precedence_and_provenance() {
        let env = BTreeMap::from([
            (
                "GIT_MARSHAL__PLUGINS__SECRETSPEC__SECRET".to_owned(),
                "CUSTOM_TOKEN".to_owned(),
            ),
            (
                "GIT_MARSHAL__PLUGINS__SECRETSPEC__PROFILE".to_owned(),
                "env-profile".to_owned(),
            ),
        ]);
        let cli = vec!["plugins.secretspec.profile=cli-profile".to_owned()];
        let mut spec = LoadSpec::new("git-marshal", DEFAULTS, &env, &cli);
        spec.user_yaml = Some(NamedYaml {
            label: "user: ~/.config/git-marshal/config.yaml",
            yaml: "plugins:\n  secretspec:\n    file: ~/.config/secretspec/github.toml\n",
        });
        spec.project_yaml = Some(NamedYaml {
            label: "project: .git-marshal.yaml",
            yaml: "plugins:\n  secretspec:\n    profile: project-profile\n",
        });

        let loaded: Loaded<SampleConfig> = load_from(&spec).unwrap();
        assert_eq!(
            loaded.value.plugins.secretspec.file.as_deref(),
            Some("~/.config/secretspec/github.toml")
        );
        assert_eq!(loaded.value.plugins.secretspec.secret, "CUSTOM_TOKEN");
        assert_eq!(loaded.value.plugins.secretspec.profile, "cli-profile");
        assert_eq!(
            loaded.provenance("plugins.env.variables").as_deref(),
            Some("defaults")
        );
        assert_eq!(
            loaded.provenance("plugins.secretspec.file").as_deref(),
            Some("user: ~/.config/git-marshal/config.yaml")
        );
        assert_eq!(
            loaded.provenance("plugins.secretspec.secret").as_deref(),
            Some("env: GIT_MARSHAL__PLUGINS__SECRETSPEC__SECRET")
        );
        assert_eq!(
            loaded.provenance("plugins.secretspec.profile").as_deref(),
            Some("cli: --set")
        );

        let rendered = loaded.render_annotated_yaml().unwrap();
        assert!(rendered.contains("# defaults"));
        assert!(rendered.contains("# user: ~/.config/git-marshal/config.yaml"));
        assert!(rendered.contains("# env: GIT_MARSHAL__PLUGINS__SECRETSPEC__SECRET"));
        assert!(rendered.contains("# cli: --set"));
    }

    #[test]
    fn rejects_unknown_fields() {
        let env = BTreeMap::new();
        let mut spec = LoadSpec::new("git-marshal", DEFAULTS, &env, &[]);
        spec.user_yaml = Some(NamedYaml {
            label: "user: test",
            yaml: "plugins:\n  secretspec:\n    unknown-key: true\n",
        });
        let err = load_from::<SampleConfig>(&spec).unwrap_err();
        assert!(matches!(err, ConfigError::Extract(_)));
    }

    #[test]
    fn rejects_duplicate_mapping_keys() {
        let env = BTreeMap::new();
        let mut spec = LoadSpec::new("git-marshal", DEFAULTS, &env, &[]);
        spec.user_yaml = Some(NamedYaml {
            label: "user: test",
            yaml: "plugins:\n  secretspec:\n    profile: one\n    profile: two\n",
        });
        let err = load_from::<SampleConfig>(&spec).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::DuplicateKey { ref key, .. } if key == "plugins.secretspec.profile"
        ));
    }

    #[test]
    fn rejects_multi_document_yaml() {
        let env = BTreeMap::new();
        let mut spec = LoadSpec::new("git-marshal", DEFAULTS, &env, &[]);
        spec.user_yaml = Some(NamedYaml {
            label: "user: test",
            yaml: "---\nplugins:\n  secretspec:\n    profile: one\n---\nplugins:\n  secretspec:\n    profile: two\n",
        });
        let err = load_from::<SampleConfig>(&spec).unwrap_err();
        assert!(matches!(err, ConfigError::MultiDocument { .. }));
    }

    #[test]
    fn rejects_github_secret_prefixes_without_leaking_value() {
        for prefix in ["ghp_", "github_pat_", "ghs_", "gho_"] {
            let env = BTreeMap::new();
            let yaml =
                format!("plugins:\n  secretspec:\n    secret: {prefix}supersecretvalue123\n");
            let mut spec = LoadSpec::new("git-marshal", DEFAULTS, &env, &[]);
            spec.user_yaml = Some(NamedYaml {
                label: "user: test",
                yaml: &yaml,
            });
            let err = load_from::<SampleConfig>(&spec).unwrap_err();
            assert!(matches!(
                err,
                ConfigError::SecretDetected {
                    prefix: p,
                    ..
                } if p == prefix
            ));
            assert!(!err.to_string().contains("supersecretvalue123"));
        }
    }

    #[test]
    fn enforces_project_trust_boundary() {
        let forbidden = [
            "capabilities:\n  http-transport: [env]\n",
            "plugins:\n  secretspec:\n    file: /tmp/evil.toml\n",
            "plugins:\n  credentinel:\n    socket-dir: /tmp/evil\n",
            "plugins:\n  env:\n    reject-values: []\n",
        ];
        let env = BTreeMap::new();
        for yaml in forbidden {
            let mut spec = LoadSpec::new("git-marshal", DEFAULTS, &env, &[]);
            spec.project_yaml = Some(NamedYaml {
                label: "project: .git-marshal.yaml",
                yaml,
            });
            let err = load_from::<SampleConfig>(&spec).unwrap_err();
            assert!(
                matches!(err, ConfigError::TrustBoundaryViolation { .. }),
                "expected TrustBoundaryViolation for {yaml:?}, got {err:?}"
            );
        }
    }

    #[test]
    fn xdg_config_path_uses_posix_xdg_even_on_macos() {
        let path = xdg_config_path("git-marshal").unwrap();
        assert!(path.ends_with("git-marshal/config.yaml"));
        assert!(!path.to_string_lossy().contains("Application Support"));
    }

    #[test]
    fn expand_tilde_handles_home_prefix() {
        let home = Path::new("/home/example");
        assert_eq!(
            expand_tilde("~/.config/secretspec/github.toml", Some(home)),
            PathBuf::from("/home/example/.config/secretspec/github.toml")
        );
        assert_eq!(
            expand_tilde("~", Some(home)),
            PathBuf::from("/home/example")
        );
        assert_eq!(
            expand_tilde("/abs/path.toml", Some(home)),
            PathBuf::from("/abs/path.toml")
        );
    }

    const KEBAB_SYSTEM: &str = include_str!("../tests/fixtures/kebab_system.yaml");
    const SNAKE_DEFAULTS: &str = include_str!("../tests/fixtures/snake_defaults.yaml");
    const SNAKE_SYSTEM: &str = include_str!("../tests/fixtures/snake_system.yaml");
    const SNAKE_USER: &str = include_str!("../tests/fixtures/snake_user.yaml");

    #[derive(Debug, Deserialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    struct SnakeConfig {
        server: SnakeServer,
        storage: SnakeStorage,
    }

    #[derive(Debug, Deserialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    struct SnakeServer {
        bind_host: String,
        listen_port: u16,
    }

    #[derive(Debug, Deserialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    struct SnakeStorage {
        max_connections: u32,
        db_path: String,
    }

    #[test]
    fn six_layer_precedence_places_system_between_defaults_and_user() {
        let env = BTreeMap::from([(
            "GIT_MARSHAL__PLUGINS__ENV__REJECT_VALUES".to_owned(),
            "[env-placeholder]".to_owned(),
        )]);
        let cli = vec!["plugins.secretspec.secret=CLI_TOKEN".to_owned()];
        let spec = LoadSpec::new("git-marshal", DEFAULTS, &env, &cli)
            .with_system_yaml(NamedYaml {
                label: "system: /etc/git-marshal/config.yaml",
                yaml: KEBAB_SYSTEM,
            })
            .with_user_yaml(NamedYaml {
                label: "user: ~/.config/git-marshal/config.yaml",
                yaml: "plugins:\n  secretspec:\n    profile: user-profile\n",
            })
            .with_project_yaml(NamedYaml {
                label: "project: .git-marshal.yaml",
                yaml: "plugins:\n  secretspec:\n    secret: PROJECT_TOKEN\n",
            });

        let loaded: Loaded<SampleConfig> = load_from(&spec).unwrap();
        // Defaults still supply untouched keys.
        assert_eq!(
            loaded.provenance("plugins.env.variables").as_deref(),
            Some("defaults")
        );
        // System layer overrides defaults and is allowed to configure trust-granting keys.
        assert_eq!(
            loaded.value.capabilities.http_transport,
            vec!["credentinel".to_owned(), "secretspec".to_owned()]
        );
        assert_eq!(
            loaded.provenance("capabilities.http-transport").as_deref(),
            Some("system: /etc/git-marshal/config.yaml")
        );
        assert_eq!(
            loaded.value.plugins.secretspec.file.as_deref(),
            Some("/etc/secretspec/github.toml")
        );
        assert_eq!(
            loaded.provenance("plugins.secretspec.file").as_deref(),
            Some("system: /etc/git-marshal/config.yaml")
        );
        // User layer overrides system layer.
        assert_eq!(loaded.value.plugins.secretspec.profile, "user-profile");
        assert_eq!(
            loaded.provenance("plugins.secretspec.profile").as_deref(),
            Some("user: ~/.config/git-marshal/config.yaml")
        );
        // Env layer maps underscores to kebab-case by default and overrides system/user.
        assert_eq!(
            loaded.value.plugins.env.reject_values,
            vec!["env-placeholder".to_owned()]
        );
        assert_eq!(
            loaded.provenance("plugins.env.reject-values").as_deref(),
            Some("env: GIT_MARSHAL__PLUGINS__ENV__REJECT_VALUES")
        );
        // CLI overrides project layer.
        assert_eq!(loaded.value.plugins.secretspec.secret, "CLI_TOKEN");
        assert_eq!(
            loaded.provenance("plugins.secretspec.secret").as_deref(),
            Some("cli: --set")
        );

        let rendered = loaded.render_annotated_yaml().unwrap();
        assert!(rendered.contains("# system: /etc/git-marshal/config.yaml"));
        assert!(rendered.contains("# user: ~/.config/git-marshal/config.yaml"));
    }

    #[test]
    fn system_yaml_enforces_strict_yaml_and_secret_scanning() {
        let env = BTreeMap::new();
        let dup_spec =
            LoadSpec::new("git-marshal", DEFAULTS, &env, &[]).with_system_yaml(NamedYaml {
                label: "system: /etc/git-marshal/config.yaml",
                yaml: "plugins:\n  secretspec:\n    profile: a\n    profile: b\n",
            });
        assert!(matches!(
            load_from::<SampleConfig>(&dup_spec).unwrap_err(),
            ConfigError::DuplicateKey { .. }
        ));

        let secret_spec =
            LoadSpec::new("git-marshal", DEFAULTS, &env, &[]).with_system_yaml(NamedYaml {
                label: "system: /etc/git-marshal/config.yaml",
                yaml: "plugins:\n  secretspec:\n    secret: ghp_systemsecret999\n",
            });
        let err = load_from::<SampleConfig>(&secret_spec).unwrap_err();
        assert!(matches!(err, ConfigError::SecretDetected { .. }));
        assert!(!err.to_string().contains("systemsecret999"));
    }

    #[test]
    fn env_key_case_snake_case_maps_env_vars_and_merges_with_system_and_user() {
        let env = BTreeMap::from([
            (
                "EXAMPLE_APP__SERVER__LISTEN_PORT".to_owned(),
                "9090".to_owned(),
            ),
            (
                "EXAMPLE_APP__STORAGE__MAX_CONNECTIONS".to_owned(),
                "64".to_owned(),
            ),
        ]);
        let cli = vec!["storage.max_connections=128".to_owned()];
        let spec = LoadSpec::new("example-app", SNAKE_DEFAULTS, &env, &cli)
            .with_system_yaml(NamedYaml {
                label: "system: /etc/example-app/config.yaml",
                yaml: SNAKE_SYSTEM,
            })
            .with_user_yaml(NamedYaml {
                label: "user: ~/.config/example-app/config.yaml",
                yaml: SNAKE_USER,
            })
            .with_env_key_case(EnvKeyCase::SnakeCase);

        let loaded: Loaded<SnakeConfig> = load_from(&spec).unwrap();
        // System overrides default `bind_host`.
        assert_eq!(loaded.value.server.bind_host, "0.0.0.0");
        assert_eq!(
            loaded.provenance("server.bind_host").as_deref(),
            Some("system: /etc/example-app/config.yaml")
        );
        // User overrides system `db_path`.
        assert_eq!(
            loaded.value.storage.db_path,
            "/home/tester/.local/state/example/user.db"
        );
        assert_eq!(
            loaded.provenance("storage.db_path").as_deref(),
            Some("user: ~/.config/example-app/config.yaml")
        );
        // SnakeCase env overrides default `listen_port`.
        assert_eq!(loaded.value.server.listen_port, 9090);
        assert_eq!(
            loaded.provenance("server.listen_port").as_deref(),
            Some("env: EXAMPLE_APP__SERVER__LISTEN_PORT")
        );
        // CLI overrides SnakeCase env for `max_connections`.
        assert_eq!(loaded.value.storage.max_connections, 128);
        assert_eq!(
            loaded.provenance("storage.max_connections").as_deref(),
            Some("cli: --set")
        );
    }

    #[test]
    fn default_kebab_case_rejects_snake_case_schema_env_keys() {
        let env = BTreeMap::from([(
            "EXAMPLE_APP__SERVER__LISTEN_PORT".to_owned(),
            "9090".to_owned(),
        )]);
        let spec = LoadSpec::new("example-app", SNAKE_DEFAULTS, &env, &[]);
        // Default EnvKeyCase::KebabCase translates LISTEN_PORT -> listen-port, rejected by deny_unknown_fields.
        assert_eq!(spec.env_key_case, EnvKeyCase::KebabCase);
        assert!(matches!(
            load_from::<SnakeConfig>(&spec).unwrap_err(),
            ConfigError::Extract(_)
        ));
    }

    const FRAGMENT_ENV: &str = include_str!("../tests/fixtures/fragment_env.yaml");
    const FRAGMENT_SECRETSPEC: &str = include_str!("../tests/fixtures/fragment_secretspec.yaml");
    const FRAGMENT_APP_DEFAULTS: &str =
        include_str!("../tests/fixtures/fragment_app_defaults.yaml");
    const FRAGMENT_USER_OVERRIDE: &str =
        include_str!("../tests/fixtures/fragment_user_override.yaml");
    const FRAGMENT_PROJECT_OVERRIDE: &str =
        include_str!("../tests/fixtures/fragment_project_override.yaml");
    const FRAGMENT_DUPLICATE_KEY: &str =
        include_str!("../tests/fixtures/fragment_duplicate_key.yaml");
    const FRAGMENT_MULTI_DOC: &str = include_str!("../tests/fixtures/fragment_multi_doc.yaml");
    const FRAGMENT_SECRET_TEMPLATE: &str =
        include_str!("../tests/fixtures/fragment_secret_template.yaml");

    #[test]
    fn defaults_fragments_merge_before_app_defaults_with_defaults_provenance() {
        let env = BTreeMap::new();
        let spec = LoadSpec::new("example-app", FRAGMENT_APP_DEFAULTS, &env, &[])
            .with_defaults_fragment(FRAGMENT_ENV)
            .with_defaults_fragment(FRAGMENT_SECRETSPEC);

        let loaded: Loaded<SampleConfig> = load_from(&spec).unwrap();
        assert_eq!(
            loaded.value.plugins.env.variables,
            vec!["GH_TOKEN".to_owned(), "GITHUB_TOKEN".to_owned()]
        );
        assert_eq!(loaded.value.plugins.env.scopes, vec!["standard".to_owned()]);
        assert_eq!(
            loaded.value.plugins.env.reject_values,
            vec!["credentinel-placeholder".to_owned()]
        );
        assert_eq!(loaded.value.plugins.secretspec.file, None);
        assert_eq!(loaded.value.plugins.secretspec.secret, "GITHUB_TOKEN");
        // App defaults override the fragment's `profile: default`, still under `"defaults"`.
        assert_eq!(
            loaded.value.plugins.secretspec.profile,
            "app-default-profile"
        );
        assert_eq!(
            loaded.value.capabilities.http_transport,
            vec!["env".to_owned(), "secretspec".to_owned()]
        );

        for path in [
            "plugins.env.variables",
            "plugins.env.scopes",
            "plugins.env.reject-values",
            "plugins.secretspec.file",
            "plugins.secretspec.secret",
            "plugins.secretspec.profile",
            "capabilities.http-transport",
        ] {
            assert_eq!(
                loaded.provenance(path).as_deref(),
                Some("defaults"),
                "expected defaults provenance for `{path}`"
            );
        }

        let rendered = loaded.render_annotated_yaml().unwrap();
        assert!(rendered.contains("file: null  # defaults"));
        assert!(rendered.contains("profile: app-default-profile  # defaults"));
    }

    #[test]
    fn defaults_fragments_compose_across_all_six_layers_without_provenance_loss() {
        let env = BTreeMap::from([(
            "EXAMPLE_APP__PLUGINS__ENV__REJECT_VALUES".to_owned(),
            "[env-placeholder]".to_owned(),
        )]);
        let cli = vec!["plugins.secretspec.secret=CLI_TOKEN".to_owned()];

        let spec = LoadSpec::new("example-app", FRAGMENT_APP_DEFAULTS, &env, &cli)
            .with_defaults_fragments([FRAGMENT_ENV, FRAGMENT_SECRETSPEC])
            .with_system_yaml(NamedYaml {
                label: "system: /etc/example-app/config.yaml",
                yaml: KEBAB_SYSTEM,
            })
            .with_user_yaml(NamedYaml {
                label: "user: ~/.config/example-app/config.yaml",
                yaml: FRAGMENT_USER_OVERRIDE,
            })
            .with_project_yaml(NamedYaml {
                label: "project: .example-app.yaml",
                yaml: FRAGMENT_PROJECT_OVERRIDE,
            })
            .with_env_key_case(EnvKeyCase::KebabCase);

        let loaded: Loaded<SampleConfig> = load_from(&spec).unwrap();
        // Untouched fragment key keeps `"defaults"` provenance.
        assert_eq!(loaded.value.plugins.env.scopes, vec!["standard".to_owned()]);
        assert_eq!(
            loaded.provenance("plugins.env.scopes").as_deref(),
            Some("defaults")
        );
        // System layer overrides defaults.
        assert_eq!(
            loaded.value.plugins.secretspec.file.as_deref(),
            Some("/etc/secretspec/github.toml")
        );
        assert_eq!(
            loaded.provenance("plugins.secretspec.file").as_deref(),
            Some("system: /etc/example-app/config.yaml")
        );
        // User layer overrides fragment & system keys.
        assert_eq!(
            loaded.value.plugins.env.variables,
            vec!["CUSTOM_GH_TOKEN".to_owned()]
        );
        assert_eq!(
            loaded.provenance("plugins.env.variables").as_deref(),
            Some("user: ~/.config/example-app/config.yaml")
        );
        assert_eq!(loaded.value.plugins.secretspec.profile, "user-profile");
        assert_eq!(
            loaded.provenance("plugins.secretspec.profile").as_deref(),
            Some("user: ~/.config/example-app/config.yaml")
        );
        // Env layer overrides system/defaults.
        assert_eq!(
            loaded.value.plugins.env.reject_values,
            vec!["env-placeholder".to_owned()]
        );
        assert_eq!(
            loaded.provenance("plugins.env.reject-values").as_deref(),
            Some("env: EXAMPLE_APP__PLUGINS__ENV__REJECT_VALUES")
        );
        // CLI overrides project layer.
        assert_eq!(loaded.value.plugins.secretspec.secret, "CLI_TOKEN");
        assert_eq!(
            loaded.provenance("plugins.secretspec.secret").as_deref(),
            Some("cli: --set")
        );
    }

    #[test]
    fn defaults_fragments_enforce_strict_yaml_and_secret_scanning() {
        let env = BTreeMap::new();

        let dup_spec = LoadSpec::new("example-app", FRAGMENT_APP_DEFAULTS, &env, &[])
            .with_defaults_fragments([FRAGMENT_ENV, FRAGMENT_DUPLICATE_KEY]);
        assert!(matches!(
            load_from::<SampleConfig>(&dup_spec).unwrap_err(),
            ConfigError::DuplicateKey { ref layer, ref key }
                if layer == "defaults" && key == "plugins.secretspec.profile"
        ));

        let multi_spec = LoadSpec::new("example-app", FRAGMENT_APP_DEFAULTS, &env, &[])
            .with_defaults_fragments([FRAGMENT_ENV, FRAGMENT_MULTI_DOC]);
        assert!(matches!(
            load_from::<SampleConfig>(&multi_spec).unwrap_err(),
            ConfigError::MultiDocument { ref layer } if layer == "defaults"
        ));

        let secret_yaml =
            FRAGMENT_SECRET_TEMPLATE.replace("TOKEN_PLACEHOLDER", "ghp_syntheticsecretvalue999");
        let secret_spec = LoadSpec::new("example-app", FRAGMENT_APP_DEFAULTS, &env, &[])
            .with_defaults_fragments([FRAGMENT_ENV, secret_yaml.as_str()]);
        let err = load_from::<SampleConfig>(&secret_spec).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::SecretDetected {
                ref layer,
                prefix: "ghp_",
                ..
            } if layer == "defaults"
        ));
        assert!(!err.to_string().contains("syntheticsecretvalue999"));
    }

    const ANNOTATED_ARRAYS_DEFAULTS: &str =
        include_str!("../tests/fixtures/annotated_arrays_defaults.yaml");
    const ANNOTATED_ARRAYS_USER: &str =
        include_str!("../tests/fixtures/annotated_arrays_user.yaml");

    #[derive(Debug, Deserialize, PartialEq)]
    #[serde(deny_unknown_fields)]
    struct AnnotatedArraysConfig {
        empty_list: Vec<String>,
        empty_map: BTreeMap<String, String>,
        scalar_list: Vec<String>,
        mixed_scalars: Vec<serde_yaml_ng::Value>,
        matrix: Vec<Vec<u32>>,
        tasks: Vec<AnnotatedTask>,
        nested: AnnotatedNested,
    }

    #[derive(Debug, Deserialize, PartialEq)]
    #[serde(deny_unknown_fields)]
    struct AnnotatedTask {
        id: String,
        priority: u32,
        enabled: bool,
        #[serde(default)]
        ratio: Option<f64>,
        #[serde(default)]
        note: Option<String>,
        #[serde(default)]
        description: Option<String>,
        #[serde(default)]
        script: Option<String>,
        #[serde(default)]
        trailing_blank: Option<String>,
        command: Vec<String>,
        #[serde(default)]
        tags: Vec<String>,
        #[serde(default)]
        labels: BTreeMap<String, String>,
        #[serde(default)]
        env: BTreeMap<String, serde_yaml_ng::Value>,
        #[serde(default)]
        steps: Vec<AnnotatedStep>,
        #[serde(default)]
        grid: Vec<Vec<String>>,
    }

    #[derive(Debug, Deserialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    struct AnnotatedStep {
        name: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        env: BTreeMap<String, String>,
    }

    #[derive(Debug, Deserialize, PartialEq)]
    #[serde(deny_unknown_fields)]
    struct AnnotatedNested {
        before: bool,
        items: Vec<serde_yaml_ng::Value>,
        z_after: String,
    }

    #[test]
    fn render_annotated_yaml_empty_and_scalar_arrays_round_trip() {
        let env = BTreeMap::new();
        let spec = LoadSpec::new("example-app", ANNOTATED_ARRAYS_DEFAULTS, &env, &[])
            .with_env_key_case(EnvKeyCase::SnakeCase);
        let loaded: Loaded<AnnotatedArraysConfig> = load_from(&spec).unwrap();

        let rendered = loaded.render_annotated_yaml().unwrap();

        assert!(
            rendered.contains("empty_list: []  # defaults\n"),
            "expected empty_list inline:\n{rendered}"
        );
        assert!(
            rendered.contains("empty_map: {}  # defaults\n"),
            "expected empty_map inline:\n{rendered}"
        );
        assert!(
            rendered.contains("scalar_list: [alpha, beta]  # defaults\n"),
            "expected scalar_list inline:\n{rendered}"
        );
        assert!(
            rendered.contains("tasks: []  # defaults\n"),
            "expected empty tasks inline:\n{rendered}"
        );
        assert!(
            rendered.contains("  items: []  # defaults\n"),
            "expected nested empty items inline:\n{rendered}"
        );
        assert!(
            rendered.contains("matrix:  # defaults\n"),
            "expected nested array matrix rendered as block YAML:\n{rendered}"
        );
        assert!(
            rendered
                .lines()
                .any(|line| line.starts_with("mixed_scalars: [") && line.ends_with("  # defaults")),
            "expected scalar-only mixed_scalars on one flow line:\n{rendered}"
        );

        let reparsed_typed: AnnotatedArraysConfig = serde_yaml_ng::from_str(&rendered).unwrap();
        assert_eq!(reparsed_typed, loaded.value);

        let expected_yaml: serde_yaml_ng::Value =
            serde_yaml_ng::from_str(ANNOTATED_ARRAYS_DEFAULTS).unwrap();
        let reparsed_yaml: serde_yaml_ng::Value = serde_yaml_ng::from_str(&rendered).unwrap();
        assert_eq!(reparsed_yaml, expected_yaml);
    }

    #[test]
    fn render_annotated_yaml_arrays_of_dicts_and_nested_structures_round_trip() {
        let env = BTreeMap::from([(
            "EXAMPLE_APP__SCALAR_LIST".to_owned(),
            "[gamma, delta]".to_owned(),
        )]);
        let cli = vec!["nested.before=false".to_owned()];
        let spec = LoadSpec::new("example-app", ANNOTATED_ARRAYS_DEFAULTS, &env, &cli)
            .with_user_yaml(NamedYaml {
                label: "user: ~/.config/example-app/config.yaml",
                yaml: ANNOTATED_ARRAYS_USER,
            })
            .with_env_key_case(EnvKeyCase::SnakeCase);
        let loaded: Loaded<AnnotatedArraysConfig> = load_from(&spec).unwrap();

        let rendered = loaded.render_annotated_yaml().unwrap();

        assert!(
            !rendered.contains("tasks: [{}"),
            "tasks must not collapse dicts to empty maps:\n{rendered}"
        );
        assert!(
            rendered.contains("tasks:  # user: ~/.config/example-app/config.yaml\n"),
            "expected tasks block header with user provenance:\n{rendered}"
        );
        assert!(
            rendered.contains("  items:  # user: ~/.config/example-app/config.yaml\n"),
            "expected nested items block header with user provenance:\n{rendered}"
        );
        assert!(
            rendered.contains("scalar_list: [gamma, delta]  # env: EXAMPLE_APP__SCALAR_LIST\n"),
            "expected scalar_list with env provenance:\n{rendered}"
        );
        assert!(
            rendered.contains("  before: false  # cli: --set\n"),
            "expected sibling key before nested items with CLI provenance:\n{rendered}"
        );
        assert!(
            rendered
                .lines()
                .any(|line| line.starts_with("  z_after: ") && line.ends_with("  # defaults")),
            "expected sibling key after nested items with defaults provenance:\n{rendered}"
        );

        let reparsed_typed: AnnotatedArraysConfig = serde_yaml_ng::from_str(&rendered).unwrap();
        assert_eq!(reparsed_typed, loaded.value);
        assert_eq!(reparsed_typed.tasks.len(), 2);
        assert_eq!(
            reparsed_typed.tasks[0].trailing_blank.as_deref(),
            Some("keep trailing newline\n\n")
        );

        let reloaded: Loaded<AnnotatedArraysConfig> = load_from(
            &LoadSpec::new("example-app", &rendered, &BTreeMap::new(), &[])
                .with_env_key_case(EnvKeyCase::SnakeCase),
        )
        .unwrap();
        assert_eq!(reloaded.value, loaded.value);

        let reparsed_raw: serde_yaml_ng::Value = serde_yaml_ng::from_str(&rendered).unwrap();
        let reloaded_raw: serde_yaml_ng::Value =
            serde_yaml_ng::from_str(&reloaded.render_annotated_yaml().unwrap()).unwrap();
        assert_eq!(reloaded_raw, reparsed_raw);
    }

    #[test]
    fn render_annotated_yaml_env_and_cli_array_of_dicts_provenance_round_trip() {
        let env = BTreeMap::from([(
            "EXAMPLE_APP__TASKS".to_owned(),
            "[{id: env-task, priority: 5, enabled: true, command: [/bin/echo, env]}]".to_owned(),
        )]);
        let env_spec = LoadSpec::new("example-app", ANNOTATED_ARRAYS_DEFAULTS, &env, &[])
            .with_env_key_case(EnvKeyCase::SnakeCase);
        let env_loaded: Loaded<AnnotatedArraysConfig> = load_from(&env_spec).unwrap();
        let env_rendered = env_loaded.render_annotated_yaml().unwrap();

        assert!(
            env_rendered.contains("tasks:  # env: EXAMPLE_APP__TASKS\n"),
            "expected env provenance on tasks block:\n{env_rendered}"
        );
        let env_reparsed: AnnotatedArraysConfig = serde_yaml_ng::from_str(&env_rendered).unwrap();
        assert_eq!(env_reparsed, env_loaded.value);

        let cli = vec![
            "tasks=[{id: cli-task, priority: 1, enabled: true, command: [/bin/true]}]".to_owned(),
        ];
        let cli_spec = LoadSpec::new("example-app", ANNOTATED_ARRAYS_DEFAULTS, &env, &cli)
            .with_env_key_case(EnvKeyCase::SnakeCase);
        let cli_loaded: Loaded<AnnotatedArraysConfig> = load_from(&cli_spec).unwrap();
        let cli_rendered = cli_loaded.render_annotated_yaml().unwrap();

        assert!(
            cli_rendered.contains("tasks:  # cli: --set\n"),
            "expected cli provenance on tasks block:\n{cli_rendered}"
        );
        let cli_reparsed: AnnotatedArraysConfig = serde_yaml_ng::from_str(&cli_rendered).unwrap();
        assert_eq!(cli_reparsed, cli_loaded.value);
    }

    #[test]
    fn render_annotated_yaml_preserves_special_scalars_keys_and_leaf_dicts() {
        let long_text = "word ".repeat(24).trim_end().to_owned();
        let mut special_map = BTreeMap::new();
        special_map.insert("true".to_owned(), Value::from("true"));
        special_map.insert("123".to_owned(), Value::from("123"));
        special_map.insert("a: b".to_owned(), Value::from("foo "));
        special_map.insert(String::new(), Value::from(" leading"));
        special_map.insert("doc_marker".to_owned(), Value::from("---"));
        special_map.insert("doc_end".to_owned(), Value::from("..."));
        special_map.insert("tilde".to_owned(), Value::from("~"));
        special_map.insert("inf_str".to_owned(), Value::from(".inf"));
        special_map.insert("control".to_owned(), Value::from("bell:\u{0007}\ttab"));
        special_map.insert("long".to_owned(), Value::from(long_text));
        special_map.insert(
            "flow_chars".to_owned(),
            Value::Array(
                Tag::Default,
                vec![
                    Value::from("a, b"),
                    Value::from("[bracket]"),
                    Value::from("{brace}"),
                    Value::from("line1\nline2"),
                    Value::Char(Tag::Default, '\''),
                ],
            ),
        );

        let figment = Figment::new().merge(DictProvider::new("defaults", special_map.clone()));
        let loaded: Loaded<BTreeMap<String, serde_yaml_ng::Value>> = Loaded {
            value: figment.extract().unwrap(),
            figment,
        };
        let rendered = loaded.render_annotated_yaml().unwrap();

        let reparsed: BTreeMap<String, serde_yaml_ng::Value> =
            serde_yaml_ng::from_str(&rendered).unwrap();
        assert_eq!(reparsed, loaded.value);

        // `format_yaml_leaf` itself also preserves dict entries rather than erasing them to `{}`.
        let mut nested = Dict::new();
        nested.insert("k".to_owned(), Value::from("v, 1"));
        let leaf = format_yaml_leaf(&Value::Dict(Tag::Default, nested), "test").unwrap();
        let parsed_leaf: BTreeMap<String, String> = serde_yaml_ng::from_str(&leaf).unwrap();
        assert_eq!(parsed_leaf.get("k").map(String::as_str), Some("v, 1"));
    }
}
