// SPDX-License-Identifier: Apache-2.0

//! A package's service of each person's own service manager, confined by a
//! drop-in beside it: PipeWire's (decision 0220).
//!
//! A person's service manager holds no capability, so what it lays on a
//! unit is what a process may lay on itself -- and, since systemd gives a
//! user unit's sandbox a user namespace of its own (`PrivateUsers=`, which
//! every mount namespace below implies there), a mount namespace too: the
//! file system read-only but for the service's own state and the
//! directories of the person's runtime directory it makes its sockets and
//! files in -- the lock files beside its socket unit's sockets made by that
//! socket unit as it starts, as the service cannot make them there --, the
//! person's service manager's own socket hidden, the home
//! read-only, the session's kernel keyring out of reach, a temporary
//! directory of its own, the kernel's tunables, modules, logs and control
//! groups out of
//! reach, System V's IPC of its own, the socket families it speaks and
//! nothing else -- and, for a service that speaks unix sockets alone, a
//! network of its own with nothing in it, the sockets being files --, no
//! realtime scheduling, and the privileged system calls refused.
//! What it cannot lay is what needs a privilege the manager lacks: a device
//! list (a BPF program on the control group) and IP filters. Nor does it
//! close the session bus, whose socket is in the runtime directory too:
//! through it the person's service manager still answers a service that
//! asks it to start a unit, until the bus's own policy says otherwise (the
//! broker's, roadmap M22.37). The devices the service opens -- the sound
//! cards, for PipeWire -- are the person's by the session's access lists,
//! as any program of theirs.

use std::fmt::Write as _;

use atomos_config::expectations::HARDENING_DROP_IN;
use atomos_modulekit::module::Error;
use atomos_modulekit::rootfs::Rootfs;

use super::ID;
use super::person;
use crate::systemfile::{self, SystemFile};

/// What every confined user daemon carries, in this order.
const USER_DAEMON_BASELINE: &[(&str, &str)] = &[
    ("NoNewPrivileges", "yes"),
    // Said, though the mount namespace implies it: what the sandbox is.
    ("PrivateUsers", "yes"),
    ("ProtectSystem", "strict"),
    ("ProtectHome", "read-only"),
    ("PrivateTmp", "yes"),
    ("ProtectKernelTunables", "yes"),
    ("ProtectKernelModules", "yes"),
    ("ProtectKernelLogs", "yes"),
    ("ProtectControlGroups", "yes"),
    ("ProtectHostname", "yes"),
    ("RestrictSUIDSGID", "yes"),
    // Realtime scheduling, which a service would otherwise take for itself
    // up to the person's limit, is refused: it is the login daemon's to
    // grant a thread, within R22.47's bounds (M22.100), which this filter on
    // the service's own calls does not stop.
    ("RestrictRealtime", "yes"),
    ("PrivateIPC", "yes"),
    ("RestrictNamespaces", "yes"),
    ("LockPersonality", "yes"),
    ("MemoryDenyWriteExecute", "yes"),
    ("CapabilityBoundingSet", ""),
    ("UMask", "0077"),
    // A user manager's services share the session's kernel keyring unless
    // told otherwise; none of these keeps a key.
    ("KeyringMode", "private"),
    // The person's service manager's private socket: a service that reached
    // it could have the manager start any command as the person, out of
    // this sandbox.
    ("InaccessiblePaths", "-%t/systemd"),
];

/// A package's user unit and what it needs beside the baseline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserDaemon<'a> {
    /// The unit, as its package named it: `pipewire.service`.
    pub unit: &'a str,
    /// Why it runs, and why each grant below: a line each, in the drop-in.
    pub because: &'a [&'a str],
    /// The socket families it opens.
    pub families: &'a [&'a str],
    /// The directory under the person's `$XDG_STATE_HOME` systemd makes for
    /// it and leaves writable, if it keeps state.
    pub state: Option<&'a str>,
    /// The directories of the person's runtime directory it makes its
    /// sockets and files in, each then writable to it alone of that
    /// directory: a service whose sockets its socket unit makes, or that
    /// only connects to others', writes none.
    pub writes: &'a [&'a str],
    /// The files of the person's runtime directory it locks, each beside
    /// one of its socket unit's sockets: made by that socket unit as it
    /// starts, before the service, which cannot make a file in its
    /// read-only runtime directory, and opens one that is there to read,
    /// which a read-only file system admits, to lock it.
    pub locks: &'a [&'a str],
}

impl UserDaemon<'_> {
    /// Its drop-in's path.
    #[must_use]
    pub fn drop_in(&self) -> String {
        format!("{}/{}.d/{HARDENING_DROP_IN}", person::DIRECTORY, self.unit)
    }

    /// Its socket unit's drop-in's path, where it has locks to be made:
    /// the socket unit of the service's own name.
    #[must_use]
    pub fn socket_drop_in(&self) -> Option<String> {
        let name = self.unit.strip_suffix(".service")?;
        (!self.locks.is_empty())
            .then(|| format!("{}/{name}.socket.d/{HARDENING_DROP_IN}", person::DIRECTORY))
    }
}

/// The socket unit's drop-in's text: its service's locks made as it starts.
#[must_use]
fn rendered_socket(daemon: &UserDaemon<'_>) -> String {
    let made: Vec<String> = daemon
        .locks
        .iter()
        .map(|lock| format!("%t/{lock}"))
        .collect();
    format!(
        "[Socket]\n\
         # {} locks each of its sockets by a file beside it,\n\
         # which it cannot make in its read-only runtime directory: made here,\n\
         # by the person's manager, with the sockets (decision 0220).\n\
         ExecStartPre=/usr/bin/touch {}\n",
        daemon.unit,
        made.join(" ")
    )
}

/// The drop-in's text.
#[must_use]
fn rendered(daemon: &UserDaemon<'_>) -> String {
    let mut out = String::from("[Service]\n");
    for line in daemon.because {
        let _ = writeln!(out, "# {line}");
    }
    let _ = writeln!(
        out,
        "#\n# The unit is a package's, run by the person's own service manager; this is\n\
         # what such a manager can lay on it that the service lives with (decision 0220)."
    );
    for (directive, value) in USER_DAEMON_BASELINE {
        let _ = writeln!(out, "{directive}={value}");
    }
    // Where in the person's runtime directory the service writes; the rest
    // of it -- the session bus's socket and every other service's -- stays
    // read-only, so that none is unlinked and taken over.
    for directory in daemon.writes {
        let _ = writeln!(out, "ReadWritePaths=%t/{directory}");
    }
    // Every list reset first: systemd merges a drop-in's list with the
    // unit's, and the package's would otherwise decide the mode.
    let _ = writeln!(
        out,
        "SystemCallArchitectures=\nSystemCallArchitectures=native"
    );
    let _ = writeln!(
        out,
        "SystemCallFilter=\nSystemCallFilter=@system-service\nSystemCallFilter=~@privileged"
    );
    let _ = writeln!(out, "SystemCallErrorNumber=EPERM");
    let _ = writeln!(out, "RestrictAddressFamilies=");
    let _ = writeln!(out, "RestrictAddressFamilies={}", daemon.families.join(" "));
    // A unix socket on a path is reached through the file system, from any
    // network namespace: a service that speaks no other family needs none
    // but an empty one of its own.
    if daemon.families == ["AF_UNIX"] {
        let _ = writeln!(out, "PrivateNetwork=yes");
    }
    if let Some(state) = daemon.state {
        let _ = writeln!(out, "StateDirectory={state}");
    }
    out
}

/// Lay the drop-in over a package's user unit.
///
/// # Errors
///
/// [`Error::Unsupported`] for a unit that is no service's name, a reason
/// that is not one line, a family that is not one, a state directory
/// or runtime directory that is not one name, or a lock that is not one
/// file's name; [`Error::Tree`].
pub fn harden_user(rootfs: &mut Rootfs, daemon: &UserDaemon<'_>) -> Result<(), Error> {
    if let Some(problem) = unsayable(daemon) {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!("the hardening of the user unit {}: {problem}", daemon.unit),
        });
    }
    systemfile::install(
        rootfs,
        &SystemFile {
            path: daemon.drop_in(),
            contents: rendered(daemon),
            because: format!("the hardening of the user unit {}", daemon.unit),
        },
    )?;
    match daemon.socket_drop_in() {
        Some(path) => systemfile::install(
            rootfs,
            &SystemFile {
                path,
                contents: rendered_socket(daemon),
                because: format!("the locks of the user unit {}", daemon.unit),
            },
        ),
        None => Ok(()),
    }
}

/// What in a user daemon's description a drop-in cannot say as given.
fn unsayable(daemon: &UserDaemon<'_>) -> Option<String> {
    let named = |word: &str, more: &[u8]| {
        !word.is_empty()
            && word
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || more.contains(&b))
    };
    if !daemon.unit.ends_with(".service") || !named(daemon.unit, b"-_.@") {
        return Some("not a service's name".to_owned());
    }
    if let Some(line) = daemon
        .because
        .iter()
        .find(|line| line.chars().any(char::is_control))
    {
        return Some(format!("{line:?} is not one line"));
    }
    if let Some(family) = daemon
        .families
        .iter()
        .find(|family| !family.starts_with("AF_") || !named(family, b"_"))
    {
        return Some(format!("{family:?} is not a socket family"));
    }
    // A name of dots alone is the directory itself or its parent.
    let one = |name: &&&str| !named(name, b"-_.") || name.bytes().all(|b| b == b'.');
    if let Some(name) = daemon.state.iter().chain(daemon.writes).find(one) {
        return Some(format!("{name:?} is not a directory's name"));
    }
    daemon
        .locks
        .iter()
        .find(one)
        .map(|name| format!("{name:?} is not a file's name"))
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::module::Error;
    use atomos_modulekit::rootfs::Rootfs;

    use super::{UserDaemon, harden_user, rendered, rendered_socket};

    const PLAIN: UserDaemon<'static> = UserDaemon {
        unit: "pipewire.service",
        because: &["PipeWire serves sound."],
        families: &["AF_UNIX", "AF_NETLINK"],
        state: None,
        writes: &[],
        locks: &[],
    };

    #[test]
    fn the_drop_in_says_why_resets_each_list_and_keeps_state_only_where_asked() {
        let text = rendered(&PLAIN);
        assert!(
            text.starts_with("[Service]\n# PipeWire serves sound.\n#\n"),
            "{text}"
        );
        for line in [
            "PrivateUsers=yes\n",
            "ProtectSystem=strict\n",
            "ProtectHome=read-only\n",
            "RestrictRealtime=yes\n",
            "PrivateIPC=yes\n",
            "CapabilityBoundingSet=\n",
            "InaccessiblePaths=-%t/systemd\n",
            "SystemCallFilter=\nSystemCallFilter=@system-service\nSystemCallFilter=~@privileged\n",
            "RestrictAddressFamilies=\nRestrictAddressFamilies=AF_UNIX AF_NETLINK\n",
        ] {
            assert!(text.contains(line), "{line:?} in:\n{text}");
        }
        assert!(!text.contains("StateDirectory="), "{text}");
        assert!(!text.contains("PrivateNetwork="), "{text}");
        assert!(text.contains("KeyringMode=private\n"), "{text}");
        // Nothing of the runtime directory writable unless named, and then
        // that directory alone.
        assert!(!text.contains("ReadWritePaths="), "{text}");
        let server = rendered(&UserDaemon {
            writes: &["pulse"],
            ..PLAIN
        });
        assert!(server.contains("\nReadWritePaths=%t/pulse\n"), "{server}");
        assert!(!server.contains("ReadWritePaths=%t\n"), "{server}");
        let kept = rendered(&UserDaemon {
            state: Some("wireplumber"),
            ..PLAIN
        });
        assert!(kept.ends_with("StateDirectory=wireplumber\n"), "{kept}");
        let local = rendered(&UserDaemon {
            families: &["AF_UNIX"],
            ..PLAIN
        });
        assert!(
            local.ends_with("RestrictAddressFamilies=AF_UNIX\nPrivateNetwork=yes\n"),
            "{local}"
        );
    }

    #[test]
    fn it_is_laid_beside_the_package_s_unit_for_every_person() {
        let mut image = Rootfs::new();
        harden_user(&mut image, &PLAIN).expect("laid");
        let path = "/etc/systemd/user/pipewire.service.d/90-atomos-hardening.conf";
        assert_eq!(PLAIN.drop_in(), path);
        let laid = String::from_utf8(image.read(path).expect("there").to_vec()).expect("text");
        assert!(laid.ends_with(&rendered(&PLAIN)), "{laid}");
        // No locks, nothing beside its socket unit.
        let socket = "/etc/systemd/user/pipewire.socket.d/90-atomos-hardening.conf";
        assert_eq!(PLAIN.socket_drop_in(), None);
        assert!(!image.exists(socket));
    }

    #[test]
    fn its_locks_are_made_by_its_socket_unit_and_nothing_made_writable() {
        let locking = UserDaemon {
            locks: &["pipewire-0.lock", "pipewire-0-manager.lock"],
            ..PLAIN
        };
        let mut image = Rootfs::new();
        harden_user(&mut image, &locking).expect("laid");
        let socket = "/etc/systemd/user/pipewire.socket.d/90-atomos-hardening.conf";
        assert_eq!(locking.socket_drop_in().as_deref(), Some(socket));
        let laid = String::from_utf8(image.read(socket).expect("there").to_vec()).expect("text");
        assert!(laid.ends_with(&rendered_socket(&locking)), "{laid}");
        let said = rendered_socket(&locking);
        assert!(
            said.starts_with("[Socket]\n# pipewire.service locks"),
            "{said}"
        );
        assert!(
            said.ends_with(
                "\nExecStartPre=/usr/bin/touch %t/pipewire-0.lock %t/pipewire-0-manager.lock\n"
            ),
            "{said}"
        );
        // Opened to read where they are: the runtime directory stays
        // read-only to the service.
        assert!(!rendered(&locking).contains("ReadWritePaths="));
    }

    #[test]
    fn what_a_drop_in_cannot_say_is_refused_by_name() {
        for (daemon, problem) in [
            (
                UserDaemon {
                    unit: "pipewire.socket",
                    ..PLAIN
                },
                "not a service's name",
            ),
            (
                UserDaemon {
                    unit: "pipe wire.service",
                    ..PLAIN
                },
                "not a service's name",
            ),
            (
                UserDaemon {
                    because: &["two\nlines"],
                    ..PLAIN
                },
                "\"two\\nlines\" is not one line",
            ),
            (
                UserDaemon {
                    families: &["AF_UNIX AF_INET"],
                    ..PLAIN
                },
                "\"AF_UNIX AF_INET\" is not a socket family",
            ),
            (
                UserDaemon {
                    families: &["UNIX"],
                    ..PLAIN
                },
                "\"UNIX\" is not a socket family",
            ),
            (
                UserDaemon {
                    state: Some("../home"),
                    ..PLAIN
                },
                "\"../home\" is not a directory's name",
            ),
            (
                UserDaemon {
                    state: Some(".."),
                    ..PLAIN
                },
                "\"..\" is not a directory's name",
            ),
            (
                UserDaemon {
                    writes: &["pulse/../.."],
                    ..PLAIN
                },
                "\"pulse/../..\" is not a directory's name",
            ),
            (
                UserDaemon {
                    locks: &["../bus"],
                    ..PLAIN
                },
                "\"../bus\" is not a file's name",
            ),
            (
                UserDaemon {
                    locks: &["."],
                    ..PLAIN
                },
                "\".\" is not a file's name",
            ),
        ] {
            let refused = harden_user(&mut Rootfs::new(), &daemon).expect_err("refused");
            let Error::Unsupported { problem: said, .. } = refused else {
                panic!("{refused:?}");
            };
            assert_eq!(
                said,
                format!("the hardening of the user unit {}: {problem}", daemon.unit)
            );
        }
    }
}
