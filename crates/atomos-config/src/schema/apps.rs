// SPDX-License-Identifier: Apache-2.0

//! Services the operator runs.
//!
//! [§5b]'s small face. The unit module underneath can express everything the
//! unit format can; this block exposes the coarse decisions and no more,
//! because somebody reading the file should be able to see what the machine
//! will do without knowing what `ProtectKernelTunables` is.
//!
//! What is *not* here is as much of the point as what is. There is no field for
//! a hardening directive, for a capability or for a resource limit, because the
//! answer is the same for every service the operator writes ([§12]).
//!
//! ## The one thing that *can* be chosen about the user
//!
//! A service runs as a user of its own either way. What the `user` field decides
//! is whether that user has a **name**: without it, systemd invents one for the
//! life of the service and takes it away again, which is the right answer for
//! anything that computes and exits. With it, the service runs as a service user
//! declared under `users` — which is what something needs when a file it writes
//! has to be recognisable to anybody else afterwards.
//!
//! It is a reference and never a declaration ([§11c]): the account comes into
//! being in the accounts block, and this names it.
//!
//! [§11c]: ../../../../CONTRIBUTING.md
//!
//! ## `isolated` is one switch over several things
//!
//! It is not "less hardened" — nothing here is, and nothing here could be. It
//! says what the service *needs*: an isolated service reaches no network and
//! keeps nothing between boots, which is the right shape for something that
//! computes and exits. Everything that follows from that is decided
//! underneath rather than listed here.
//!
//! [§5b]: ../../../../CONTRIBUTING.md
//! [§12]: ../../../../CONTRIBUTING.md

use serde::Deserialize;
use serde_saphyr::Spanned;

use super::at;
use super::units::Program;
use crate::error::ConfigError;

/// Where each app's artifact is placed in the image (Q-253).
pub const APPS: &str = "/usr/lib/atomos/apps";

/// Where each runtime atomos fetches is placed in the image, by its name.
pub const RUNTIMES: &str = "/usr/lib/atomos/runtimes";

/// One service the operator runs.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct App {
    /// What it is called, in the unit and in the logs.
    pub name: Spanned<String>,

    /// One line, shown by `systemctl status`.
    ///
    /// Anything printable, `%` included; a line break, another control
    /// character, or a backslash at the end — which systemd reads as "continued
    /// on the next line" — is refused.
    pub description: Spanned<String>,

    /// The program and its arguments, a list as every program to run is
    /// written: no shell reads it. A preset sets it where it is not written
    /// (Q-253); written beside one, it wins.
    #[serde(default)]
    pub command: Option<Spanned<Program>>,

    /// Where the app is built from (Q-167, Q-211, Q-253): a folder beside
    /// the configuration, as its working state is -- the configuration's
    /// own, `.`, where it sits in the app's project.
    #[serde(default)]
    pub source: Option<Spanned<Source>>,

    /// What kind of app it is, which says how it is built and run (Q-166):
    /// `web`, a runtime and the file it starts. Absent: a command and a
    /// service, as written.
    #[serde(default)]
    pub preset: Option<Spanned<Preset>>,

    /// How it is built, in its build environment (Q-252): through a shell,
    /// in the sandbox, in a copy of its source.
    #[serde(default)]
    pub build: Option<Spanned<String>>,

    /// How it is tested (Q-253): through a shell, in its build environment,
    /// after the build, on what it left -- where the build is tested,
    /// `build --test` or `atomos test`, and never otherwise.
    #[serde(default)]
    pub test: Option<Spanned<String>>,

    /// What the build leaves that the image takes (Q-167): a file or a
    /// folder, under the source. Nothing else of the build reaches the image.
    #[serde(default)]
    pub artifact: Option<Spanned<String>>,

    /// What a web app's runtime starts: a file under the artifact.
    #[serde(default)]
    pub start: Option<Spanned<String>>,

    /// Whether it is cut off from the network and from anywhere to write.
    ///
    /// No default, deliberately. A service that reaches the network because
    /// nobody said otherwise is a service nobody decided about, and the two
    /// answers have very different consequences.
    pub isolated: Spanned<bool>,

    /// The port it listens on, for a service something reaches.
    ///
    /// A service on a port speaks HTTP and is a site (Q-161): Caddy serves it
    /// as `<name>.<domain>` on 443, 80 redirecting there, and proxies to this
    /// port on the loopback, which no network reaches itself.
    #[serde(default)]
    pub port: Option<Spanned<u16>>,

    /// `false`: the service does not speak HTTP, and its port is opened as it
    /// is, to the networks that may reach it. Absent means it is a site.
    #[serde(default)]
    pub proxied: Option<Spanned<bool>>,

    /// Whose certificate the site is served with (Q-202). Absent means the
    /// internal CA's.
    #[serde(default)]
    pub certificate: Option<Spanned<Certificate>>,

    /// The app whose client intermediate signs the certificates the site's
    /// clients are to show (Q-180, Q-181): this one, or another under
    /// `apps`, which is given that intermediate's key to issue them with.
    /// Caddy refuses a client without one, and hands the app what it showed.
    /// Absent means no client shows one.
    #[serde(default)]
    pub clients: Option<Spanned<String>>,

    /// The networks that may reach it.
    ///
    /// Internal networks only: whether anything outside reaches this machine
    /// is one decision for the whole machine, not one a service list makes on
    /// the side.
    #[serde(default)]
    pub reachable_from: Vec<Spanned<String>>,

    /// Whether it has somewhere of its own to write.
    ///
    /// Yes gives it a directory of its own under `/var/lib`, made and owned by
    /// systemd, which outlives the service restarting. Whether it outlives a
    /// boot is a question about storage: the writable layer is in memory
    /// (Q-093). There is no field for *where*: a service that wrote somewhere
    /// else would be a service the next one could read. Read it through
    /// [`App::keeps_state`]; kept with where it was written, so that a
    /// claim about it can point there.
    #[serde(default)]
    pub state: Option<Spanned<bool>>,

    /// The service user it runs as, by name.
    ///
    /// Absent means systemd invents one for the life of the service and takes it
    /// away again. Named means the account declared under `users` with
    /// `service: true` — and the check step refuses a name that is not one,
    /// because a service never runs as a person's account (§12b).
    #[serde(default)]
    pub user: Option<Spanned<String>>,

    /// The runtime it is, when it is one that compiles while it runs.
    ///
    /// Named rather than the directive it costs: a Java, Node, Bun or .NET
    /// program writes the code it then runs, which `MemoryDenyWriteExecute`
    /// exists to stop, so such a service has that one directive lifted --
    /// §15.6's named exception -- and nothing else (Q-092). No guess from the
    /// program's path, which fails at the first wrapper script. For a web app
    /// it is also the runtime it is built and run on, which atomos fetches
    /// (Q-206): `bun`.
    #[serde(default)]
    pub runtime: Option<Spanned<Runtime>>,

    /// A subvolume, by name, to keep its state on between boots.
    ///
    /// Only the name: atomos mounts it where the service keeps its state and
    /// lets systemd lay the directory out for whoever the service runs as, so
    /// that nobody works out a mount path (Q-093). The subvolume is declared
    /// under `storage.pools[].subvolumes` with no `mount` of its own, because
    /// the service's name is where it goes. It gives the service its state
    /// directory, so `state: true` beside it says nothing more.
    #[serde(default)]
    pub subvolume: Option<Spanned<String>>,

    /// The databases of the machine's PostgreSQL it uses (Q-214, Q-216,
    /// Q-257): each by its name, read and written unless it says it reads.
    /// It reaches them through the server's socket, as the role of the
    /// account it runs as, and is told where in its environment.
    #[serde(default)]
    pub databases: Vec<UsedDatabase>,
}

/// A database an app uses.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsedDatabase {
    /// The database, as `postgres.databases` names it.
    pub name: Spanned<String>,
    /// What it does with it: `write`, which reads too, unless it says `read`.
    #[serde(default)]
    pub access: Option<Spanned<Access>>,
}

/// What an app does with a database.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Access {
    /// Reads what is there, and what is made there after.
    Read,
    /// Reads and writes, making and changing tables -- working as the role
    /// that owns the database, so that what one writing app makes, another
    /// can change (Q-216).
    Write,
}

impl UsedDatabase {
    /// Whether the app writes it.
    #[must_use]
    pub fn writes(&self) -> bool {
        self.access
            .as_ref()
            .is_none_or(|access| access.value == Access::Write)
    }
}

/// Whose certificate a site is served with (Q-202).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Certificate {
    /// The internal CA's: the vault's root, which every device that reaches
    /// the site has to be told to trust, and which warns.
    Internal,
    /// One every browser trusts, from Let's Encrypt by ACME: the challenge
    /// answered from the internet, which atomos opens the way for itself.
    Public,
}

/// Where an app is built from.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    /// A folder beside the configuration, as the configuration writes a
    /// path: `.` for its own.
    pub path: Spanned<String>,
}

/// What kind of app it is (Q-166, Q-253).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Preset {
    /// A web app: built on its runtime, and run by it from `start` -- always
    /// a site, behind Caddy.
    Web,
    /// A Rust app: built by cargo on the Rust project's toolchain (Q-212),
    /// and run as the program its build leaves -- the artifact, or `start`
    /// under it.
    Rust,
}

impl Preset {
    /// What its build is pinned to, by the name the lock file knows: the
    /// runtime a web app names, Rust's toolchain for a Rust app.
    #[must_use]
    pub fn toolchain(self, runtime: Option<Runtime>) -> Option<&'static str> {
        match self {
            Self::Web => runtime.map(Runtime::word),
            Self::Rust => Some("rust"),
        }
    }
}

/// A runtime that compiles while it runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Runtime {
    /// A Java virtual machine.
    Java,
    /// Node, or anything else on V8 -- which atomos fetches for a web app,
    /// as it does Bun.
    Node,
    /// Bun, on `JavaScriptCore`.
    Bun,
    /// .NET.
    Dotnet,
}

impl Runtime {
    /// The word the configuration writes.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Java => "java",
            Self::Node => "node",
            Self::Bun => "bun",
            Self::Dotnet => "dotnet",
        }
    }

    /// Whether atomos fetches it, for a web app to be built and run on
    /// (Q-206): Bun and Node.
    #[must_use]
    pub fn fetched(self) -> bool {
        matches!(self, Self::Bun | Self::Node)
    }

    /// Where a runtime atomos fetches is in the image: its folder, and its
    /// program under it.
    #[must_use]
    pub fn program(self) -> String {
        format!("{RUNTIMES}/{}/bin/{}", self.word(), self.word())
    }
}

impl App {
    /// Whether it is a site: on a port, and not said otherwise (Q-161).
    #[must_use]
    pub fn site(&self) -> bool {
        self.served().site()
    }

    /// Where `state: true` was written, when it was.
    #[must_use]
    pub fn keeps_state(&self) -> Option<&Spanned<bool>> {
        self.state.as_ref().filter(|state| state.value)
    }

    /// Whether it has a state directory: asked for with `state: true`, or
    /// given with a subvolume to keep it on.
    #[must_use]
    pub fn has_state(&self) -> bool {
        self.keeps_state().is_some() || self.subvolume.is_some()
    }

    /// Where its state directory is. With a named user, `/var/lib/<name>`;
    /// with one systemd makes up, `/var/lib/private/<name>`, which is where
    /// systemd keeps such a user's state, linking `/var/lib/<name>` to it.
    #[must_use]
    pub fn state_path(&self) -> String {
        if self.user.is_some() {
            format!("/var/lib/{}", self.name.value)
        } else {
            format!("/var/lib/private/{}", self.name.value)
        }
    }

    /// The account it runs as: the service user it names, or, where it names
    /// none, the one systemd makes up under its own name -- which is the role
    /// it reaches PostgreSQL as.
    #[must_use]
    pub fn account(&self) -> &str {
        self.user
            .as_ref()
            .map_or(self.name.value.as_str(), |user| user.value.as_str())
    }

    /// The program and its arguments: as written, or as its preset sets
    /// them -- a web app's runtime, starting `start` where its artifact is.
    #[must_use]
    pub fn argv(&self) -> Vec<String> {
        if let Some(command) = &self.command {
            return command.value.words().to_vec();
        }
        match (
            self.preset.as_ref().map(|preset| preset.value),
            &self.runtime,
            &self.start,
        ) {
            (Some(Preset::Web), Some(runtime), Some(start)) => vec![
                runtime.value.program(),
                format!("{}/{}", self.artifact_path(), start.value),
            ],
            // The program the build left: under the artifact where it is a
            // folder, or the artifact itself, by its own name.
            (Some(Preset::Rust), _, Some(start)) => {
                vec![format!("{}/{}", self.artifact_path(), start.value)]
            }
            (Some(Preset::Rust), _, None) => self
                .artifact
                .as_ref()
                .and_then(|artifact| artifact.value.rsplit('/').next())
                .map(|program| vec![format!("{}/{program}", self.artifact_path())])
                .unwrap_or_default(),
            _ => Vec::new(),
        }
    }

    /// Where its artifact is in the image: a folder of its own, root's.
    #[must_use]
    pub fn artifact_path(&self) -> String {
        format!("{APPS}/{}", self.name.value)
    }
}

/// Check every declared service on its own terms.
///
/// # Errors
///
/// Returns the first [`ConfigError::Invalid`] found.
pub(super) fn validate(path: &str, services: &[App]) -> Result<(), ConfigError> {
    for service in services {
        validate_unit_name(path, &service.name, "apps.name")?;
        validate_description(path, &service.description)?;
        if let Some(port) = &service.port {
            validate_port(path, port, "apps.port")?;
        }
        super::once(
            path,
            &service.reachable_from,
            "apps.reachable_from",
            "network",
        )?;
        if let Some(source) = &service.source {
            validate_within(path, &source.value.path, "apps.source.path", true)?;
        }
        if let Some(artifact) = &service.artifact {
            validate_within(path, artifact, "apps.artifact", false)?;
        }
        if let Some(start) = &service.start {
            validate_within(path, start, "apps.start", false)?;
        }
        if let Some(build) = &service.build {
            validate_command(
                path,
                build,
                ("apps.build", "build", "bun install && bun run build"),
            )?;
        }
        if let Some(test) = &service.test {
            validate_command(path, test, ("apps.test", "test", "bun test"))?;
        }
        let databases: Vec<Spanned<String>> = service
            .databases
            .iter()
            .map(|database| database.name.clone())
            .collect();
        super::once(path, &databases, "apps.databases.name", "database")?;
    }
    Ok(())
}

/// The units atomos's own modules enable, by the name a service would take.
///
/// A service called `nftables` is written to
/// `/etc/systemd/system/nftables.service`, which takes precedence over the
/// packaged unit: the firewall would never load, and nothing would say so. A
/// test in the modules crate holds this list to the units the modules enable.
const UNITS_ATOMOS_ENABLES: &[&str] = &[
    "caddy",
    "chrony",
    "dnsmasq",
    "nftables",
    "smartmontools",
    "ssh",
    "sshd-keygen",
];

/// Name prefixes that are somebody else's: systemd's own units, and the ones
/// this project adds itself.
const NAMESPACES: &[&str] = &["systemd-", "atomos-"];

/// A unit name: what systemd will call it, and what a person will type --
/// an app's, a container's or a pod's, each of which runs as a unit of its
/// own name.
/// A path the build reads or leaves, under where it is from: relative,
/// within -- no `..`, no leading `/` -- and without a control character; the
/// folder itself, `.`, only where `itself` may be named.
fn validate_within(
    path: &str,
    written: &Spanned<String>,
    field: &str,
    itself: bool,
) -> Result<(), ConfigError> {
    let value = written.value.as_str();
    let problem = if value.is_empty() {
        Some("empty")
    } else if value.starts_with('/') {
        Some("an absolute path")
    } else if value.split('/').any(|part| part == "..") {
        Some("a path that climbs out with `..`")
    } else if value.chars().any(char::is_control) {
        Some("a path with a control character in it")
    } else if value == "." && !itself {
        Some("the folder itself")
    } else {
        None
    };
    let Some(problem) = problem else {
        return Ok(());
    };
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(written),
        field: field.to_owned(),
        problem: problem.to_owned(),
        expected: if itself {
            "a folder beside the configuration, `.` for its own, written as `shop` or \
             `apps/shop`"
                .to_owned()
        } else {
            "a path under the source, as `dist` or `build/server.js`".to_owned()
        },
        found: format!("{value:?}"),
        remedy: "write the path from where it is found, without `..`: a build that reached \
                 outside would depend on where the configuration was checked out"
            .to_owned(),
    }
    .at())
}

/// A build command: what a shell runs, lines and all, and no other control
/// character.
/// A command a shell runs in the build environment: `field`, what it does,
/// and an example of one.
fn validate_command(
    path: &str,
    build: &Spanned<String>,
    (field, does, example): (&str, &str, &str),
) -> Result<(), ConfigError> {
    let value = build.value.as_str();
    if !value.trim().is_empty()
        && !value
            .chars()
            .any(|character| character.is_control() && character != '\n' && character != '\t')
    {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(build),
        field: field.to_owned(),
        problem: if value.trim().is_empty() {
            "empty".to_owned()
        } else {
            "a control character in it".to_owned()
        },
        expected: format!("what a shell runs to {does} the app: `{example}`"),
        found: format!("{value:?}"),
        remedy: "write the commands as a shell would read them".to_owned(),
    }
    .at())
}

pub(super) fn validate_unit_name(
    path: &str,
    name: &Spanned<String>,
    field: &str,
) -> Result<(), ConfigError> {
    let value = &name.value;
    if UNITS_ATOMOS_ENABLES.contains(&value.as_str())
        || NAMESPACES.iter().any(|prefix| value.starts_with(prefix))
    {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(name),
            field: field.to_owned(),
            problem: "the name of a unit this image already runs".to_owned(),
            expected: "a name of the service's own".to_owned(),
            found: format!("{value:?}"),
            remedy: "a unit of that name in /etc/systemd/system replaces the packaged one, and \
                     the program it started would quietly stop being started; give the service \
                     its own name"
                .to_owned(),
        }
        .at());
    }
    super::units::named(
        path,
        field,
        name,
        super::units::NAME,
        "becomes a unit, a journal identifier and a site's name",
    )
}

/// One line of a unit file, and one that stays one line.
fn validate_description(path: &str, description: &Spanned<String>) -> Result<(), ConfigError> {
    let value = &description.value;
    let problem = if value.chars().any(char::is_control) {
        super::one_line_or_not(value)
    } else if value.ends_with('\\') {
        "a backslash at the end"
    } else {
        return Ok(());
    };
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(description),
        field: "apps.description".to_owned(),
        problem: problem.to_owned(),
        expected: "one line of text, with no control character and no backslash at the end"
            .to_owned(),
        found: format!("{value:?}"),
        remedy: "it becomes the unit's Description= line, and systemd reads a line break as \
                 the end of it and a final backslash as \"continued on the next line\""
            .to_owned(),
    }
    .at())
}

/// A port somebody could reach.
pub(super) fn validate_port(
    path: &str,
    port: &Spanned<u16>,
    field: &str,
) -> Result<(), ConfigError> {
    if port.value != 0 {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(port),
        field: field.to_owned(),
        problem: "port zero".to_owned(),
        expected: "a port between 1 and 65535".to_owned(),
        found: "0".to_owned(),
        remedy: "zero means \"whichever port is free\", which is not something another \
                 machine can be told to connect to"
            .to_owned(),
    }
    .at())
}
