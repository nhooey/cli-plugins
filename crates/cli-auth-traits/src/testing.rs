//! Deterministic in-memory test doubles for [`Probe`] and [`Effects`].
//!
//! Enabled via the `testing` Cargo feature so production binaries never ship test doubles while
//! downstream plugin and CLI test suites share one canonical [`MemoryProbe`] and [`FakeEffects`].

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use secrecy::SecretString;

use crate::{AuthError, CommandSpec, Effects, Plan, Probe};

/// In-memory [`Probe`] for deterministic offline planning and preflight tests.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemoryProbe {
    /// Virtual regular files mapped to their UTF-8 contents.
    pub files: BTreeMap<PathBuf, String>,
    /// Virtual Unix domain socket paths.
    pub sockets: BTreeSet<PathBuf>,
    /// Executables reported as present on `PATH`.
    pub path_commands: BTreeSet<String>,
}

impl MemoryProbe {
    /// Creates an empty [`MemoryProbe`] with no files, sockets, or `PATH` commands.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a readable regular file at `path`.
    #[must_use]
    pub fn with_file(mut self, path: impl Into<PathBuf>, contents: impl Into<String>) -> Self {
        self.files.insert(path.into(), contents.into());
        self
    }

    /// Registers a Unix domain socket at `path`.
    #[must_use]
    pub fn with_socket(mut self, path: impl Into<PathBuf>) -> Self {
        self.sockets.insert(path.into());
        self
    }

    /// Registers `program` as present on `PATH`.
    #[must_use]
    pub fn with_command(mut self, program: impl Into<String>) -> Self {
        self.path_commands.insert(program.into());
        self
    }

    /// Removes `program` from the virtual `PATH`.
    #[must_use]
    pub fn without_command(mut self, program: &str) -> Self {
        self.path_commands.remove(program);
        self
    }
}

impl Probe for MemoryProbe {
    fn read_to_string(&self, path: &Path) -> Option<String> {
        self.files.get(path).cloned()
    }

    fn is_file(&self, path: &Path) -> bool {
        self.files.contains_key(path)
    }

    fn is_socket(&self, path: &Path) -> bool {
        self.sockets.contains(path)
    }

    fn command_on_path(&self, program: &str) -> bool {
        self.path_commands.contains(program)
    }
}

/// Recorded side effect emitted during a [`FakeEffects`] run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EffectEvent {
    /// Transparency notice passed to [`Effects::notice`].
    Notice(String),
    /// Subprocess command (`[program, arg1, ...]`) passed to [`Effects::capture`].
    Capture(Vec<String>),
}

/// Deterministic in-memory [`Probe`] and [`Effects`] double for offline authentication tests.
#[derive(Debug, Clone)]
pub struct FakeEffects {
    /// Backing read-only probe state (files, Unix sockets, and `PATH` commands).
    pub probe: MemoryProbe,
    /// Outcome returned by [`Effects::capture`]: `Ok(stdout)` or `Err(stderr)`.
    pub capture_response: Result<String, String>,
    /// In-memory memoization cache keyed by [`Plan`].
    pub cache: BTreeMap<Plan, SecretString>,
    /// Ordered log of notices and subprocess captures.
    pub events: Vec<EffectEvent>,
}

impl Default for FakeEffects {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeEffects {
    /// Creates an empty [`FakeEffects`] with no files, sockets, commands, or recorded events.
    #[must_use]
    pub fn new() -> Self {
        Self {
            probe: MemoryProbe::new(),
            capture_response: Ok(String::new()),
            cache: BTreeMap::new(),
            events: Vec::new(),
        }
    }

    /// Replaces the backing [`MemoryProbe`].
    #[must_use]
    pub fn with_probe(mut self, probe: MemoryProbe) -> Self {
        self.probe = probe;
        self
    }

    /// Registers a readable regular file at `path`.
    #[must_use]
    pub fn with_file(mut self, path: impl Into<PathBuf>, contents: impl Into<String>) -> Self {
        self.probe = self.probe.with_file(path, contents);
        self
    }

    /// Registers a Unix domain socket at `path`.
    #[must_use]
    pub fn with_socket(mut self, path: impl Into<PathBuf>) -> Self {
        self.probe = self.probe.with_socket(path);
        self
    }

    /// Registers `program` as present on `PATH`.
    #[must_use]
    pub fn with_command(mut self, program: impl Into<String>) -> Self {
        self.probe = self.probe.with_command(program);
        self
    }

    /// Removes `program` from the virtual `PATH`.
    #[must_use]
    pub fn without_command(mut self, program: &str) -> Self {
        self.probe = self.probe.without_command(program);
        self
    }

    /// Configures [`Effects::capture`] to succeed with `stdout`.
    #[must_use]
    pub fn with_capture_ok(mut self, stdout: impl Into<String>) -> Self {
        self.capture_response = Ok(stdout.into());
        self
    }

    /// Configures [`Effects::capture`] to fail with exit code `1` and `stderr`.
    #[must_use]
    pub fn with_capture_err(mut self, stderr: impl Into<String>) -> Self {
        self.capture_response = Err(stderr.into());
        self
    }

    /// Returns the number of recorded [`EffectEvent::Capture`] events.
    #[must_use]
    pub fn capture_count(&self) -> usize {
        self.events
            .iter()
            .filter(|event| matches!(event, EffectEvent::Capture(_)))
            .count()
    }

    /// Returns all recorded transparency notice lines in emission order.
    #[must_use]
    pub fn notices(&self) -> Vec<&str> {
        self.events
            .iter()
            .filter_map(|event| match event {
                EffectEvent::Notice(line) => Some(line.as_str()),
                EffectEvent::Capture(_) => None,
            })
            .collect()
    }

    /// Returns all recorded capture argument vectors in invocation order.
    #[must_use]
    pub fn captures(&self) -> Vec<&[String]> {
        self.events
            .iter()
            .filter_map(|event| match event {
                EffectEvent::Capture(argv) => Some(argv.as_slice()),
                EffectEvent::Notice(_) => None,
            })
            .collect()
    }
}

impl Probe for FakeEffects {
    fn read_to_string(&self, path: &Path) -> Option<String> {
        self.probe.read_to_string(path)
    }

    fn is_file(&self, path: &Path) -> bool {
        self.probe.is_file(path)
    }

    fn is_socket(&self, path: &Path) -> bool {
        self.probe.is_socket(path)
    }

    fn command_on_path(&self, program: &str) -> bool {
        self.probe.command_on_path(program)
    }
}

impl Effects for FakeEffects {
    fn capture(&mut self, cmd: &CommandSpec) -> Result<SecretString, AuthError> {
        let mut argv = vec![cmd.program.to_string_lossy().into_owned()];
        argv.extend(
            cmd.args
                .iter()
                .map(|arg| arg.to_string_lossy().into_owned()),
        );
        self.events.push(EffectEvent::Capture(argv));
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
        self.events.push(EffectEvent::Notice(line.to_owned()));
    }

    fn cached(&mut self, plan: &Plan) -> Option<SecretString> {
        self.cache.get(plan).cloned()
    }

    fn remember(&mut self, plan: &Plan, secret: &SecretString) {
        self.cache.insert(plan.clone(), secret.clone());
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use secrecy::ExposeSecret;

    use super::*;
    use crate::{Capability, EnvDelta, Mechanism, ProviderId, Scope};

    #[test]
    fn memory_probe_tracks_files_sockets_and_commands() {
        let probe = MemoryProbe::new()
            .with_file("/etc/app/manifest.toml", "ok = true")
            .with_socket("/run/credentinel/gh.sock")
            .with_command("secretspec")
            .with_command("gh")
            .without_command("gh");

        assert!(probe.is_file(Path::new("/etc/app/manifest.toml")));
        assert_eq!(
            probe
                .read_to_string(Path::new("/etc/app/manifest.toml"))
                .as_deref(),
            Some("ok = true")
        );
        assert!(!probe.is_socket(Path::new("/etc/app/manifest.toml")));
        assert!(probe.is_socket(Path::new("/run/credentinel/gh.sock")));
        assert!(!probe.is_file(Path::new("/run/credentinel/gh.sock")));
        assert!(probe.command_on_path("secretspec"));
        assert!(!probe.command_on_path("gh"));
    }

    #[test]
    fn fake_effects_records_events_caches_and_redacts_cache_in_debug() {
        let mut fx = FakeEffects::new()
            .with_socket("/run/credentinel/gh.sock")
            .with_capture_ok("secret-tok\n");
        let plan = Plan {
            provider: ProviderId("test"),
            capability: Capability::TokenResolver,
            scope: Scope::Standard,
            mechanism: Mechanism::EnvVar {
                name: "GH_TOKEN".to_owned(),
            },
        };

        assert!(fx.is_socket(Path::new("/run/credentinel/gh.sock")));
        fx.notice("auth: reading token");
        let cmd = CommandSpec {
            program: OsString::from("secretspec"),
            args: vec![OsString::from("get"), OsString::from("GITHUB_TOKEN")],
            env: EnvDelta::default(),
            cwd: None,
        };
        let captured = fx.capture(&cmd).unwrap();
        assert_eq!(captured.expose_secret(), "secret-tok\n");
        fx.remember(&plan, &SecretString::from("super-secret-cached"));

        assert_eq!(fx.capture_count(), 1);
        assert_eq!(fx.notices(), vec!["auth: reading token"]);
        assert_eq!(
            fx.captures(),
            vec![
                &[
                    "secretspec".to_owned(),
                    "get".to_owned(),
                    "GITHUB_TOKEN".to_owned()
                ][..]
            ]
        );
        assert_eq!(
            fx.cached(&plan).unwrap().expose_secret(),
            "super-secret-cached"
        );
        assert!(!format!("{fx:?}").contains("super-secret-cached"));
    }

    #[test]
    fn fake_effects_capture_error_maps_to_auth_error_failed() {
        let mut fx = FakeEffects::new().with_capture_err("permission denied");
        let cmd = CommandSpec {
            program: OsString::from("secretspec"),
            args: vec![OsString::from("get")],
            env: EnvDelta::default(),
            cwd: None,
        };
        let err = fx.capture(&cmd).unwrap_err();
        assert!(matches!(
            err,
            AuthError::Failed {
                ref program,
                ref exit,
                ref stderr,
            } if program == "secretspec" && exit == "1" && stderr == "permission denied"
        ));
    }
}
