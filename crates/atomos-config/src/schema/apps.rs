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
use crate::error::ConfigError;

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

    /// The program and its arguments, as it would be typed.
    pub command: Spanned<String>,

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
    /// Named rather than the directive it costs: a Java, Node or .NET program
    /// writes the code it then runs, which `MemoryDenyWriteExecute` exists to
    /// stop, so such a service has that one directive lifted -- §15.6's named
    /// exception -- and nothing else (Q-092). No guess from the program's path,
    /// which fails at the first wrapper script.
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

/// A runtime that compiles while it runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Runtime {
    /// A Java virtual machine.
    Java,
    /// Node, or anything else on V8.
    Node,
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
            Self::Dotnet => "dotnet",
        }
    }
}

impl App {
    /// Whether it is a site: on a port, and not said otherwise (Q-161).
    #[must_use]
    pub fn site(&self) -> bool {
        self.port.is_some() && self.proxied.as_ref().is_none_or(|proxied| proxied.value)
    }

    /// The name it is served as under `domain`.
    #[must_use]
    pub fn site_name(&self, domain: &str) -> String {
        format!("{}.{domain}", self.name.value)
    }

    /// Whose certificate it is served with, written or the internal CA's.
    #[must_use]
    pub fn certificate(&self) -> Certificate {
        self.certificate
            .as_ref()
            .map_or(Certificate::Internal, |certificate| certificate.value)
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

    /// The program and its arguments, split the way a shell would split them
    /// on spaces — and no further. There is no quoting, because a command line
    /// that needs quoting is a command line that wants a wrapper script; the
    /// check step refuses a quote or a backslash rather than guess which was
    /// meant.
    #[must_use]
    pub fn argv(&self) -> Vec<&str> {
        self.command.value.split_ascii_whitespace().collect()
    }
}

/// Check every declared service on its own terms.
///
/// # Errors
///
/// Returns the first [`ConfigError::Invalid`] found.
pub(super) fn validate(path: &str, services: &[App]) -> Result<(), ConfigError> {
    for service in services {
        validate_name(path, &service.name)?;
        validate_description(path, &service.description)?;
        validate_command(path, &service.command)?;
        if let Some(port) = &service.port {
            validate_port(path, port)?;
        }
        super::once(
            path,
            &service.reachable_from,
            "apps.reachable_from",
            "network",
        )?;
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
    "ssh",
    "sshd-keygen",
];

/// Name prefixes that are somebody else's: systemd's own units, and the ones
/// this project adds itself.
const NAMESPACES: &[&str] = &["systemd-", "atomos-"];

/// A unit name: what systemd will call it, and what a person will type.
fn validate_name(path: &str, name: &Spanned<String>) -> Result<(), ConfigError> {
    let value = &name.value;
    if UNITS_ATOMOS_ENABLES.contains(&value.as_str())
        || NAMESPACES.iter().any(|prefix| value.starts_with(prefix))
    {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(name),
            field: "apps.name".to_owned(),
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
    let ok = !value.is_empty()
        && value.len() <= 64
        && value.chars().next().is_some_and(|c| c.is_ascii_lowercase())
        && value
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if ok {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(name),
        field: "apps.name".to_owned(),
        problem: "not a usable service name".to_owned(),
        expected: "1 to 64 characters of a-z, 0-9 and hyphen, starting with a letter".to_owned(),
        found: format!("{value:?}"),
        remedy: "the name becomes a unit file and a journal identifier, and both have \
                 opinions about what a name is"
            .to_owned(),
    }
    .at())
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

/// A command: an absolute path and its arguments.
fn validate_command(path: &str, command: &Spanned<String>) -> Result<(), ConfigError> {
    let value = command.value.trim();
    let refuse = |problem: &str, remedy: &str| {
        Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(command),
            field: "apps.command".to_owned(),
            problem: problem.to_owned(),
            expected: "an absolute path, optionally followed by arguments".to_owned(),
            found: format!("{:?}", command.value),
            remedy: remedy.to_owned(),
        }
        .at())
    };

    let Some(program) = value.split_ascii_whitespace().next() else {
        return refuse(
            "an empty command",
            "a service with nothing to run is not a service",
        );
    };
    if !program.starts_with('/') {
        return refuse(
            "a command that is not an absolute path",
            "systemd has no working directory and no PATH to search; write the path the \
             image has",
        );
    }
    if value.contains(['"', '\'', '\\']) {
        return refuse(
            "quoting in a command",
            "a command is split on spaces and nothing else, so a quote or a backslash would \
             reach the program as one -- which is not what a shell would have done with it. \
             A command that needs quoting wants a small script in the image instead",
        );
    }
    if value.chars().any(|c| c.is_control() && c != '\t') {
        return refuse(
            "a control character in a command",
            "a line break ends a command in a shell and in a unit alike; write the command on \
             one line, and anything that is two commands as a small script in the image",
        );
    }
    if value.contains(['|', '>', '<', '&', ';', '$', '`']) {
        return refuse(
            "shell punctuation in a command",
            "there is no shell here: systemd runs the program directly. A command that \
             needs a pipe or a redirection wants a small script in the image instead",
        );
    }
    Ok(())
}

/// A port somebody could reach.
fn validate_port(path: &str, port: &Spanned<u16>) -> Result<(), ConfigError> {
    if port.value != 0 {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(port),
        field: "apps.port".to_owned(),
        problem: "port zero".to_owned(),
        expected: "a port between 1 and 65535".to_owned(),
        found: "0".to_owned(),
        remedy: "zero means \"whichever port is free\", which is not something another \
                 machine can be told to connect to"
            .to_owned(),
    }
    .at())
}
