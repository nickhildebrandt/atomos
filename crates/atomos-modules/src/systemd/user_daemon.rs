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
//! realtime scheduling, and the privileged system calls refused. Realtime is
//! refused by `RestrictRealtime=yes`, or, for a unit whose threads
//! `atomos-realtime` grants it from outside ([`REALTIME_LIMITED`]), by its
//! realtime limit at 0 in its place, the reason said beside it -- the one
//! or the other, never neither.
//! What it cannot lay is what needs a privilege the manager lacks: a device
//! list (a BPF program on the control group) and IP filters. Nor does it
//! close the session bus, whose socket is in the runtime directory too:
//! through it the person's service manager still answers a service that
//! asks it to start a unit, until the bus's own policy says otherwise (the
//! broker's, roadmap M22.37). The devices the service opens -- the sound
//! cards, for PipeWire -- are the person's by the session's access lists,
//! as any program of theirs.
//!
//! Each serves a person, and no other account: every service manager reads
//! the units of [`person::DIRECTORY`] -- root's at an SSH login, `nobody`'s
//! for a probe that opens a session through `runuser -l` -- so the drop-in holds
//! the service, and its socket unit, to the people's accounts, with a
//! negated `ConditionUser=` for each kind of account that is no person's
//! ([`NO_PERSON`]): a system account's manager skips them, which systemd
//! counts no failure.

use atomos_config::accounts::NO_PERSON;
use atomos_config::expectations::HARDENING_DROP_IN;
use atomos_config::media::{REALTIME_LIMITED, REALTIME_LIMITED_BECAUSE};
use atomos_modulekit::module::Error;
use atomos_modulekit::rootfs::Rootfs;
use atomos_program_manifest::AddressFamily;
use atomos_unit_file::written::{Part, Unit};

use super::person;
use super::{ID, text_or_refusal};
use crate::systemfile::SystemFile;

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
    // up to the person's limit, is refused: it is `atomos-realtime`'s to
    // grant a thread, within R22.47's bounds (decision 0253), which this
    // filter on the service's own calls does not stop. For a unit of
    // `REALTIME_LIMITED`, its realtime limit at 0 in its place
    // ([`realtime_refused`]).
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
    /// The socket families it opens, of the one list of them
    /// ([`AddressFamily`]).
    pub families: &'a [AddressFamily],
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
    /// Whether a socket unit of its own name starts it --
    /// `pipewire.socket` for `pipewire.service` --, held to the people's
    /// accounts as the service is: one that listened for an account its
    /// service never runs for would start it at a client's call, skip it,
    /// and fail once systemd's limit on its triggers is met.
    pub socket: bool,
}

impl UserDaemon<'_> {
    /// Its drop-in's path.
    #[must_use]
    pub fn drop_in(&self) -> String {
        drop_in_of(self.unit)
    }

    /// The socket unit that starts it, where one does: the socket unit of
    /// the service's own name.
    #[must_use]
    pub fn socket_unit(&self) -> Option<String> {
        let name = self.unit.strip_suffix(".service")?;
        self.socket.then(|| format!("{name}.socket"))
    }

    /// Its socket unit's drop-in's path, where a socket unit starts it.
    #[must_use]
    pub fn socket_drop_in(&self) -> Option<String> {
        self.socket_unit().as_deref().map(drop_in_of)
    }
}

/// The path of the drop-in atomos lays over the user unit `unit`.
fn drop_in_of(unit: &str) -> String {
    format!("{}/{unit}.d/{HARDENING_DROP_IN}", person::DIRECTORY)
}

/// The `[Unit]` section that holds a unit to the people's accounts, its
/// reason first.
fn people_only(unit: &str) -> Part {
    let mut part = Part::new("Unit");
    part.comment(format!(
        "{unit} serves a person: no system account's service manager -- root's,"
    ))
    .comment("nobody's -- starts it. A unit skipped for a condition is no failure.");
    for (accounts, _) in NO_PERSON {
        part.directive("ConditionUser", format!("!{accounts}"));
    }
    part
}

/// The socket unit's drop-in: held to the people's accounts as its service
/// is, and its service's locks made as it starts.
#[must_use]
fn socket_hardening(daemon: &UserDaemon<'_>, socket: &str) -> Unit {
    let mut drop_in = Unit::new();
    drop_in.push(people_only(socket));
    if !daemon.locks.is_empty() {
        let made: Vec<String> = daemon
            .locks
            .iter()
            .map(|lock| format!("%t/{lock}"))
            .collect();
        let mut part = Part::new("Socket");
        part.comment(format!(
            "{} locks each of its sockets by a file beside it,",
            daemon.unit
        ))
        .comment("which it cannot make in its read-only runtime directory: made here,")
        .comment("by the person's manager, with the sockets (decision 0220).")
        .directive("ExecStartPre", format!("/usr/bin/touch {}", made.join(" ")));
        drop_in.push(part);
    }
    drop_in
}

/// The drop-in over the service: held to the people's accounts, and
/// confined.
#[must_use]
fn hardening(daemon: &UserDaemon<'_>) -> Unit {
    let mut part = Part::new("Service");
    for line in daemon.because {
        part.comment(*line);
    }
    part.comment("")
        .comment("The unit is a package's, run by the person's own service manager; this is")
        .comment("what such a manager can lay on it that the service lives with (decision 0220).");
    for (directive, value) in USER_DAEMON_BASELINE {
        if *directive == "RestrictRealtime" {
            realtime_refused(&mut part, daemon.unit);
        } else {
            part.directive(*directive, *value);
        }
    }
    // Where in the person's runtime directory the service writes; the rest
    // of it -- the session bus's socket and every other service's -- stays
    // read-only, so that none is unlinked and taken over.
    for directory in daemon.writes {
        part.directive("ReadWritePaths", format!("%t/{directory}"));
    }
    // Every list reset first: systemd merges a drop-in's list with the
    // unit's, and the package's would otherwise decide the mode.
    let families: Vec<&str> = daemon.families.iter().map(|family| family.word()).collect();
    part.directive("SystemCallArchitectures", "")
        .directive("SystemCallArchitectures", "native")
        .directive("SystemCallFilter", "")
        .directive("SystemCallFilter", "@system-service")
        .directive("SystemCallFilter", "~@privileged")
        .directive("SystemCallErrorNumber", "EPERM")
        .directive("RestrictAddressFamilies", "")
        .directive("RestrictAddressFamilies", families.join(" "));
    // A unix socket on a path is reached through the file system, from any
    // network namespace: a service that speaks no other family needs none
    // but an empty one of its own.
    if daemon.families == [AddressFamily::Unix] {
        part.directive("PrivateNetwork", "yes");
    }
    if let Some(state) = daemon.state {
        part.directive("StateDirectory", state);
    }
    let mut drop_in = Unit::new();
    drop_in.push(people_only(daemon.unit)).push(part);
    drop_in
}

/// Realtime scheduling refused to `unit`, into `part`: by
/// `RestrictRealtime=yes`, or, for a unit of [`REALTIME_LIMITED`], by its
/// realtime limit at 0, soft and hard, with [`REALTIME_LIMITED_BECAUSE`].
fn realtime_refused(part: &mut Part, unit: &str) {
    if REALTIME_LIMITED.contains(&unit) {
        for line in REALTIME_LIMITED_BECAUSE {
            part.comment(line);
        }
        part.directive("LimitRTPRIO", "0");
    } else {
        part.directive("RestrictRealtime", "yes");
    }
}

/// Lay the drop-in over a package's user unit.
///
/// # Errors
///
/// [`Error::Unsupported`] for a unit that is no service's name, a reason
/// that is not one line, a state directory
/// or runtime directory that is not one name, a lock that is not one
/// file's name, or locks with no socket unit to make them; [`Error::Tree`].
pub fn harden_user(rootfs: &mut Rootfs, daemon: &UserDaemon<'_>) -> Result<(), Error> {
    if let Some(problem) = unsayable(daemon) {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!("the hardening of the user unit {}: {problem}", daemon.unit),
        });
    }
    // Both texts said before either is written.
    let contents = text_or_refusal(
        &hardening(daemon),
        &format!("the hardening of the user unit {}", daemon.unit),
    )?;
    let socket = match daemon.socket_unit() {
        Some(socket) => {
            let contents = text_or_refusal(
                &socket_hardening(daemon, &socket),
                &format!("the hardening of the user unit {socket}"),
            )?;
            Some((socket, contents))
        }
        None => None,
    };
    super::write_unit(
        rootfs,
        &SystemFile {
            path: daemon.drop_in(),
            contents,
            because: format!("the hardening of the user unit {}", daemon.unit),
        },
    )?;
    match socket {
        Some((socket, contents)) => super::write_unit(
            rootfs,
            &SystemFile {
                path: drop_in_of(&socket),
                contents,
                because: format!("the hardening of the user unit {socket}"),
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
    // A name of dots alone is the directory itself or its parent.
    let one = |name: &&&str| !named(name, b"-_.") || name.bytes().all(|b| b == b'.');
    if let Some(name) = daemon.state.iter().chain(daemon.writes).find(one) {
        return Some(format!("{name:?} is not a directory's name"));
    }
    if let Some(name) = daemon.locks.iter().find(one) {
        return Some(format!("{name:?} is not a file's name"));
    }
    (!daemon.locks.is_empty() && !daemon.socket)
        .then(|| "locks, and no socket unit to make them".to_owned())
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::module::Error;
    use atomos_modulekit::rootfs::Rootfs;
    use atomos_program_manifest::AddressFamily;

    use super::{UserDaemon, harden_user};

    /// The text of the drop-in over `daemon`'s service.
    fn rendered(daemon: &UserDaemon<'_>) -> String {
        super::hardening(daemon)
            .text()
            .expect("the drop-in says itself")
    }

    /// The text of the drop-in over `daemon`'s socket unit `socket`.
    fn rendered_socket(daemon: &UserDaemon<'_>, socket: &str) -> String {
        super::socket_hardening(daemon, socket)
            .text()
            .expect("the drop-in says itself")
    }

    const PLAIN: UserDaemon<'static> = UserDaemon {
        unit: "pipewire.service",
        because: &["PipeWire serves sound."],
        families: &[AddressFamily::Unix, AddressFamily::Netlink],
        state: None,
        writes: &[],
        locks: &[],
        socket: false,
    };

    #[test]
    fn the_drop_in_says_why_resets_each_list_and_keeps_state_only_where_asked() {
        let text = rendered(&PLAIN);
        assert!(
            text.contains("\n\n[Service]\n# PipeWire serves sound.\n#\n"),
            "{text}"
        );
        for line in [
            "PrivateUsers=yes\n",
            "ProtectSystem=strict\n",
            "ProtectHome=read-only\n",
            "LimitRTPRIO=0\n",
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
            families: &[AddressFamily::Unix],
            ..PLAIN
        });
        assert!(
            local.ends_with("RestrictAddressFamilies=AF_UNIX\nPrivateNetwork=yes\n"),
            "{local}"
        );
    }

    /// Verifies: decision 0253 (realtime refused to every confined user
    /// daemon, by its realtime limit where it is granted from outside).
    /// Technique: partition (each unit of `REALTIME_LIMITED`; a unit of no
    /// such list). Oracle: the coordinator's ruling of 2026-12-30 -- the
    /// one form or the other, never both, never neither.
    #[test]
    fn realtime_is_refused_by_the_limit_where_it_is_granted_from_outside_and_else_by_the_filter() {
        use atomos_config::media::{REALTIME_LIMITED, REALTIME_LIMITED_BECAUSE};
        for unit in REALTIME_LIMITED {
            let text = rendered(&UserDaemon { unit, ..PLAIN });
            assert!(text.contains("\nLimitRTPRIO=0\n"), "{text}");
            // Said in the reason, never as a directive.
            assert!(
                !text
                    .lines()
                    .any(|line| line.starts_with("RestrictRealtime=")),
                "{text}"
            );
            let because: Vec<String> = REALTIME_LIMITED_BECAUSE
                .iter()
                .map(|line| format!("# {line}\n"))
                .collect();
            assert!(
                text.contains(&format!("{}LimitRTPRIO=0\n", because.concat())),
                "{text}"
            );
        }
        let other = rendered(&UserDaemon {
            unit: "speech-dispatcher.service",
            ..PLAIN
        });
        assert!(other.contains("\nRestrictRealtime=yes\n"), "{other}");
        assert!(!other.contains("LimitRTPRIO="), "{other}");
    }

    #[test]
    fn no_system_account_s_manager_starts_it_nor_its_socket() {
        // Root's and every service account's (`@system`, ids to 999), and
        // nobody's, 65534, which systemd counts no system account: each
        // condition a line of its own, which systemd joins with "and".
        let held = "[Unit]\n\
                    # pipewire.service serves a person: no system account's service manager -- root's,\n\
                    # nobody's -- starts it. A unit skipped for a condition is no failure.\n\
                    ConditionUser=!@system\n\
                    ConditionUser=!nobody\n";
        let service = rendered(&PLAIN);
        assert!(
            service.starts_with(&format!("{held}\n[Service]\n")),
            "{service}"
        );
        assert_eq!(service.matches("[Unit]").count(), 1, "{service}");
        // Its socket unit's, where one starts it, held the same way --
        // with nothing else to say where it locks nothing.
        let socketed = UserDaemon {
            socket: true,
            ..PLAIN
        };
        assert_eq!(
            rendered_socket(&socketed, "pipewire.socket"),
            held.replace("# pipewire.service serves", "# pipewire.socket serves")
        );
        let locking = UserDaemon {
            locks: &["pipewire-0.lock"],
            ..socketed
        };
        let said = rendered_socket(&locking, "pipewire.socket");
        assert!(
            said.contains("ConditionUser=!nobody\n\n[Socket]\n"),
            "{said}"
        );
    }

    #[test]
    fn it_is_laid_beside_the_package_s_unit_for_every_person() {
        let mut image = Rootfs::new();
        harden_user(&mut image, &PLAIN).expect("laid");
        let path = "/usr/lib/systemd/user/pipewire.service.d/90-atomos-hardening.conf";
        assert_eq!(PLAIN.drop_in(), path);
        let laid = String::from_utf8(image.read(path).expect("there").to_vec()).expect("text");
        assert!(laid.ends_with(&rendered(&PLAIN)), "{laid}");
        // No socket unit, nothing beside one.
        let socket = "/usr/lib/systemd/user/pipewire.socket.d/90-atomos-hardening.conf";
        assert_eq!(PLAIN.socket_drop_in(), None);
        assert!(!image.exists(socket));
        // A socket unit that starts it, held as its service is.
        let socketed = UserDaemon {
            socket: true,
            ..PLAIN
        };
        let mut image = Rootfs::new();
        harden_user(&mut image, &socketed).expect("laid");
        assert_eq!(socketed.socket_drop_in().as_deref(), Some(socket));
        let laid = String::from_utf8(image.read(socket).expect("there").to_vec()).expect("text");
        assert_eq!(socketed.socket_unit().as_deref(), Some("pipewire.socket"));
        assert!(
            laid.ends_with(&rendered_socket(&socketed, "pipewire.socket")),
            "{laid}"
        );
        assert!(!laid.contains("[Socket]"), "{laid}");
    }

    #[test]
    fn its_locks_are_made_by_its_socket_unit_and_nothing_made_writable() {
        let locking = UserDaemon {
            locks: &["pipewire-0.lock", "pipewire-0-manager.lock"],
            socket: true,
            ..PLAIN
        };
        let mut image = Rootfs::new();
        harden_user(&mut image, &locking).expect("laid");
        let socket = "/usr/lib/systemd/user/pipewire.socket.d/90-atomos-hardening.conf";
        assert_eq!(locking.socket_drop_in().as_deref(), Some(socket));
        let laid = String::from_utf8(image.read(socket).expect("there").to_vec()).expect("text");
        let said = rendered_socket(&locking, "pipewire.socket");
        assert!(laid.ends_with(&said), "{laid}");
        assert!(
            said.contains("\n\n[Socket]\n# pipewire.service locks"),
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
            (
                UserDaemon {
                    locks: &["pipewire-0.lock"],
                    ..PLAIN
                },
                "locks, and no socket unit to make them",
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
