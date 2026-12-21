// SPDX-License-Identifier: Apache-2.0

//! A service of each person's own service manager: a user unit in
//! `/etc/systemd/user`, which every person's `systemd --user` reads, for
//! what runs in a session as the person -- the Clocks' alarm service
//! (decision 0138).
//!
//! A user manager holds no privilege to sandbox its units as the system's
//! do: of [`super::Service`]'s baseline, what an unprivileged process may
//! lay on itself is laid -- no new privileges, which every filter below
//! needs, and then no other personality, no realtime scheduling, no
//! set-user programs and the native system calls alone. The rest is the
//! person's account: what runs as the person reaches what the person may.

use std::fmt::Write as _;

use atomos_modulekit::effects::Place;
use atomos_modulekit::module::Error;
use atomos_modulekit::rootfs::Rootfs;

use super::{ID, doing};
use crate::systemfile::{self, SystemFile};

/// Where a person's service manager reads the machine's user units.
pub const USER_DIRECTORY: &str = "/etc/systemd/user";

/// What every user unit of atomos's lays on itself: all an unprivileged
/// process may.
const USER_BASELINE: &[(&str, &str)] = &[
    ("NoNewPrivileges", "yes"),
    ("LockPersonality", "yes"),
    ("RestrictRealtime", "yes"),
    ("RestrictSUIDSGID", "yes"),
    ("SystemCallArchitectures", "native"),
];

/// A service of the person's, as a D-Bus service of the session: started
/// by its name on the session bus, and with the target it is part of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserService<'a> {
    /// The unit's name, without `.service`.
    pub name: &'a str,
    /// The one person whose service manager runs it (`ConditionUser=`):
    /// every service manager on the machine reads the directory -- root's
    /// at an SSH login, `nobody`'s for a probe -- and none but the person's
    /// is to start it.
    pub person: &'a str,
    /// What it is, one line.
    pub description: &'a str,
    /// The name it owns on the session bus (`Type=dbus`).
    pub bus_name: &'a str,
    /// The program, with no arguments.
    pub program: &'a str,
    /// The slice of the person's manager it runs in: `session.slice`, the
    /// session's infrastructure.
    pub slice: &'a str,
    /// The target it starts with, and stops with: `graphical-session.target`.
    pub with: &'a str,
    /// Why it runs where it does, a comment line each above `Slice=`.
    pub because: &'a [&'a str],
}

impl UserService<'_> {
    /// The unit's file.
    #[must_use]
    pub fn file(&self) -> String {
        format!("{USER_DIRECTORY}/{}.service", self.name)
    }

    /// Its link into the target it starts with.
    #[must_use]
    pub fn wanted(&self) -> String {
        format!("{USER_DIRECTORY}/{}.wants/{}.service", self.with, self.name)
    }

    /// The places a step that writes it declares.
    #[must_use]
    pub fn written(&self) -> [Place; 2] {
        [Place::path(self.file()), Place::path(self.wanted())]
    }
}

/// The unit's text.
#[must_use]
pub fn rendered(service: &UserService<'_>) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "[Unit]");
    let _ = writeln!(
        out,
        "Description={}",
        service.description.replace('%', "%%")
    );
    let _ = writeln!(out, "ConditionUser={}", service.person);
    let _ = writeln!(out, "PartOf={}", service.with);
    let _ = writeln!(out, "After={}", service.with);
    let _ = writeln!(out, "\n[Service]");
    let _ = writeln!(out, "Type=dbus");
    let _ = writeln!(out, "BusName={}", service.bus_name);
    let _ = writeln!(out, "ExecStart={}", service.program);
    for line in service.because {
        let _ = writeln!(out, "# {line}");
    }
    let _ = writeln!(out, "Slice={}", service.slice);
    let _ = writeln!(out, "Restart=on-failure");
    for (directive, value) in USER_BASELINE {
        let _ = writeln!(out, "{directive}={value}");
    }
    let _ = writeln!(out, "\n[Install]");
    let _ = writeln!(out, "WantedBy={}", service.with);
    out
}

/// Write a person's service, and start it with its target.
///
/// # Errors
///
/// [`Error::Unsupported`] for a name, a program, a slice or a target a
/// unit file cannot say as given; [`Error::Tree`], naming the unit.
pub fn install_user(rootfs: &mut Rootfs, service: &UserService<'_>) -> Result<(), Error> {
    let named = |word: &str| {
        !word.is_empty()
            && word
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.@/".contains(&b))
    };
    if let Some(word) = [
        service.name,
        service.person,
        service.bus_name,
        service.program,
        service.slice,
        service.with,
    ]
    .into_iter()
    .find(|word| !named(word))
    {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "the user service {}: {word:?} is no name a unit says",
                service.name
            ),
        });
    }
    systemfile::install(
        rootfs,
        &SystemFile {
            path: service.file(),
            contents: rendered(service),
            because: format!("the user service {}", service.name),
        },
    )?;
    let file = format!("{}.service", service.name);
    rootfs
        .link(&service.wanted(), &format!("../{file}"))
        .map_err(doing(format!("starting {file} with {}", service.with)))
}
