// SPDX-License-Identifier: Apache-2.0

//! A socket systemd accepts connections on for a service, an instance of
//! the service started for each (`Accept=yes`): the connection its standard
//! input, and its answer, where it answers over it, its standard output --
//! or, for a service that knows its connection by number, the connection
//! the one descriptor systemd hands it and none of its standard streams.
//!
//! **A port is listened on named interfaces alone** (roadmap M9.61): a
//! socket unit of its own on each, `<name>@<interface>.socket`, bound to
//! the interface (`BindToDevice=`), which the kernel delivers nothing to
//! that arrived on another -- a card the person joined a cafe's network on,
//! a tunnel nobody named. systemd binds such a socket only while its
//! interface is there (the dependency on the device's unit `BindToDevice=`
//! adds), and the device's unit upholds it (`Upholds=`), so that it is
//! listening whenever the interface is, however late or often it appears
//! -- a VLAN's device made once its parent is up, a tunnel brought up by
//! its peer. Every instance of each is of the one template, `<name>@.service`:
//! systemd names an accepted connection's service by its socket's prefix
//! (systemd.socket(5)). A socket on every interface cannot be written.

use atomos_programs::unit_name::{self, Mode};
use atomos_unit_file::written::{Part, Unit, literal};

/// The connections systemd accepts for a service ([`super::Service::accepting`]):
/// a stream socket it listens on, and an instance of the service's template
/// -- `<name>@.service` -- for each connection, which it alone serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accepting {
    /// Where it listens.
    pub at: Address,
    /// How many connections it serves at once, each an instance: past it,
    /// systemd refuses the next.
    pub connections: u32,
    /// Where what the service says goes.
    pub answers: Answers,
    /// What all its instances hold at once, whichever of its sockets
    /// accepted them; none for no bound beyond each instance's own. A port
    /// on more than one interface needs one: `connections` at once on each
    /// would otherwise let as many more instances run as it has interfaces.
    pub together: Option<Together>,
}

/// The ceiling on all of a service's instances at once: a slice of their
/// own below the one the service would run in -- its layer's (decision
/// 0152), which still holds them -- named in the template's `Slice=`, so
/// that every instance runs in it (`instances_slice`), and bounded by a
/// drop-in (systemd.resource-control(5)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Together {
    /// The memory they hold together, in mebibytes (`MemoryMax=`).
    pub mebibytes: u32,
    /// The tasks they run together (`TasksMax=`).
    pub tasks: u32,
}

/// Where a socket that accepts connections listens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Address {
    /// A TCP port, on each of `interfaces` alone -- a socket of its own on
    /// each, as many connections at once on each, and the firewall says
    /// from where besides -- each connection without Nagle's delay and kept
    /// alive: `per_source` connections at most from one address, so that
    /// no address holds the service for everybody else (§12, a limit
    /// counted per source).
    Port {
        /// The port.
        port: u16,
        /// The most connections from one address.
        per_source: u32,
        /// The interfaces it is listened on, by the kernel's names: one at
        /// least, each once.
        interfaces: Vec<String>,
    },
    /// A path under `/run`, the account `account`'s alone to connect to
    /// (`0600`), in a directory everybody may enter.
    Path {
        /// Where.
        path: String,
        /// Whose it is.
        account: String,
    },
    /// A path under `/run` every account may connect to (`0666`), in a
    /// directory everybody may enter -- for a service that judges who
    /// connected itself, by the kernel's `SO_PEERCRED` -- with `per_account`
    /// connections at most from one account at once, so that no account
    /// holds the service for everybody else (§12, a limit counted per
    /// source: for a local socket systemd counts the connecting process's
    /// user, as `SO_PEERCRED` names it, since its version 256).
    Shared {
        /// Where.
        path: String,
        /// The most connections from one account.
        per_account: u32,
    },
}

/// Where what a service started for a connection says goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answers {
    /// Its standard output back over the connection, its errors to the
    /// journal: a service that answers whoever connected.
    OverTheConnection,
    /// Both to the journal: a service that speaks over the connection
    /// itself.
    InTheJournal,
    /// Both to the journal, and the connection no standard stream at all:
    /// the first descriptor systemd hands a service (3, `LISTEN_FDS=1`)
    /// alone -- for a service whose own seccomp filter lets it speak over
    /// that number and no other, a link's engine of the atomos Network
    /// Manager.
    ByItsDescriptor,
}

/// What is wrong with `path` as the path a socket unit listens on, if
/// anything: one outside `/run`, one that climbs out of it, and one a unit
/// file would read otherwise -- white space, a control character, a
/// specifier's `%` or an escape's `\`.
fn unlistenable(path: &str) -> Option<String> {
    (!path.starts_with("/run/")
        || path.split('/').any(|part| part == "..")
        || path
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '%' || c == '\\'))
    .then(|| format!("{path:?} is not a path under /run a socket unit can listen on"))
}

impl Accepting {
    /// What a unit cannot say of it as it was given, if anything. Of a
    /// port: on no interface, an interface's name a reader of it cannot
    /// say, one twice, and several without [`Together`] -- REQ-UPDATE-223
    /// and REQ-UPDATE-135, class C (construction): a socket on every
    /// interface, or a bound raised by the count of interfaces, cannot be
    /// written.
    pub(super) fn unsayable(&self) -> Option<String> {
        if self.connections == 0 {
            return Some("a socket that accepts no connection at all".to_owned());
        }
        if let Some(together) = self.together
            && (together.mebibytes == 0 || together.tasks == 0)
        {
            return Some(format!(
                "instances held together to {} MiB and {} tasks, which none could run in",
                together.mebibytes, together.tasks
            ));
        }
        match &self.at {
            Address::Port {
                port,
                per_source,
                interfaces,
            } => {
                if *port == 0 {
                    return Some("port 0 is no port a socket listens on".to_owned());
                }
                if let Some(problem) = self.unkept(*per_source, "address") {
                    return Some(problem);
                }
                if interfaces.is_empty() {
                    return Some(
                        "a port on no interface, which would be a port on every interface"
                            .to_owned(),
                    );
                }
                if let Some(interface) = interfaces.iter().find(|name| !interface_name(name)) {
                    return Some(format!(
                        "{interface:?} is not an interface's name: 1 to 15 letters, digits, \
                         `-` and `_`"
                    ));
                }
                if let Some(interface) = interfaces
                    .iter()
                    .enumerate()
                    .find_map(|(at, name)| interfaces[..at].contains(name).then_some(name))
                {
                    return Some(format!("{interface:?} is listened on twice"));
                }
                if interfaces.len() > 1 && self.together.is_none() {
                    return Some(format!(
                        "{} connections at once on each of {} interfaces, and nothing that \
                         bounds their instances together",
                        self.connections,
                        interfaces.len()
                    ));
                }
                None
            }
            Address::Path { path, account } => {
                if let Some(problem) = unlistenable(path) {
                    return Some(problem);
                }
                if account.is_empty()
                    || !account
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                {
                    return Some(format!("{account:?} is not an account's name"));
                }
                None
            }
            Address::Shared { path, per_account } => {
                unlistenable(path).or_else(|| self.unkept(*per_account, "account"))
            }
        }
    }

    /// What is wrong with `per_source` connections at most from one
    /// `source` -- an address, an account -- if anything: none at all, or
    /// more than the socket serves at once.
    fn unkept(&self, per_source: u32, source: &str) -> Option<String> {
        (per_source == 0 || per_source > self.connections).then(|| {
            format!(
                "{per_source} connections from one {source}, of {} at once, is no limit a \
                 socket keeps",
                self.connections
            )
        })
    }

    /// The streams of the instance's `[Service]`: the connection in, unless
    /// it is known by its descriptor alone, and what it says where
    /// [`Answers`] puts it -- its errors to the journal unless `to_console`
    /// already said where.
    pub(super) fn streams(&self, part: &mut Part, to_console: bool) {
        if self.answers != Answers::ByItsDescriptor {
            part.directive("StandardInput", "socket");
        }
        let output = match self.answers {
            Answers::OverTheConnection => "socket",
            Answers::InTheJournal | Answers::ByItsDescriptor => "journal",
        };
        part.directive("StandardOutput", output);
        if !to_console {
            part.directive("StandardError", "journal");
        }
    }

    /// The drop-in on `slice`, the slice the service's instances run in
    /// ([`instances_slice`]), that holds them all together ([`Together`]),
    /// where it has one: its path under the units' directory, and what it
    /// says.
    pub(super) fn together(&self, slice: &str) -> Option<(String, Unit)> {
        self.together.map(|together| {
            let mut bound = Part::new("Slice");
            bound
                .directive("MemoryMax", format!("{}M", together.mebibytes))
                .directive("TasksMax", together.tasks.to_string());
            let mut drop_in = Unit::new();
            drop_in.push(bound);
            (format!("{slice}.d/10-atomos-together.conf"), drop_in)
        })
    }

    /// The `.socket` units of the service `name`, described as
    /// `description`: at a path, `<name>.socket`, which `sockets.target`
    /// wants; at a port, `<name>@<interface>.socket` on each interface,
    /// which its interface's device upholds ([`super::SocketUnit::upheld_by`]).
    ///
    /// A port's socket is ordered before no target: systemd's default
    /// dependencies, written out but for `Before=sockets.target`
    /// (`DefaultDependencies=no`, systemd.socket(5)). Where its card is not
    /// there, the device's start job at boot -- which a unit bound to the
    /// device asks, the ingress program's -- pulls the socket in, which waits
    /// for the device until that job times out; ordered before
    /// `sockets.target`, it held `basic.target`, and the whole boot, those 90
    /// seconds (the booted tests of 2026-12-26). Nothing waits for it there:
    /// a connection starts each instance, and the device starts the socket.
    /// It starts after the firewall's rule set is loaded
    /// ([`atomos_config::schema::firewall::RULESET_UNIT`]), by an order of its own:
    /// that unit is wanted by `sysinit.target` without being ordered before
    /// it, so following `sysinit.target` never promised it.
    pub(super) fn units(&self, name: &str, description: &str) -> Vec<super::SocketUnit> {
        let described = literal(description);
        let connections = self.connections.to_string();
        let what = |on: Option<&str>| {
            let mut what = Part::new("Unit");
            what.directive(
                "Description",
                on.map_or_else(
                    || format!("The socket of: {described}"),
                    |interface| format!("The socket of: {described}, on {interface}"),
                ),
            );
            what
        };
        let wanted = |socket: Part| {
            let mut install = Part::new("Install");
            install.directive("WantedBy", "sockets.target");
            let mut unit = Unit::new();
            unit.push(what(None)).push(socket).push(install);
            vec![super::SocketUnit {
                name: format!("{name}.socket"),
                contents: unit,
                upheld_by: None,
            }]
        };
        match &self.at {
            Address::Port {
                port,
                per_source,
                interfaces,
            } => interfaces
                .iter()
                .map(|interface| {
                    let mut socket = Part::new("Socket");
                    socket
                        .directive("ListenStream", port.to_string())
                        .directive("BindToDevice", interface)
                        .directive("Accept", "yes")
                        .directive("MaxConnections", connections.clone())
                        .directive("MaxConnectionsPerSource", per_source.to_string())
                        .directive("NoDelay", "yes")
                        .directive("KeepAlive", "yes");
                    let mut ordered = what(Some(interface));
                    ordered
                        .directive("DefaultDependencies", "no")
                        .directive("Requires", "sysinit.target")
                        .directive(
                            "After",
                            format!(
                                "sysinit.target {}",
                                atomos_config::schema::firewall::RULESET_UNIT
                            ),
                        )
                        .directive("Conflicts", "shutdown.target")
                        .directive("Before", "shutdown.target");
                    let mut unit = Unit::new();
                    unit.push(ordered).push(socket);
                    super::SocketUnit {
                        name: format!("{name}@{interface}.socket"),
                        contents: unit,
                        upheld_by: Some(atomos_ingress_definition::units::device(interface)),
                    }
                })
                .collect(),
            Address::Path { path, account } => {
                let mut socket = Part::new("Socket");
                socket
                    .directive("ListenStream", path)
                    .directive("Accept", "yes")
                    .directive("SocketUser", account)
                    .directive("SocketGroup", account)
                    .directive("SocketMode", "0600")
                    .directive("DirectoryMode", "0755")
                    .directive("MaxConnections", connections);
                wanted(socket)
            }
            Address::Shared { path, per_account } => {
                let mut socket = Part::new("Socket");
                socket
                    .directive("ListenStream", path)
                    .directive("Accept", "yes")
                    .directive("SocketMode", "0666")
                    .directive("DirectoryMode", "0755")
                    .directive("MaxConnections", connections)
                    .directive("MaxConnectionsPerSource", per_account.to_string());
                wanted(socket)
            }
        }
    }
}

/// The slice of their own the instances of the template `name@.service`
/// run in where they are held together ([`Together`]): below `within`, the
/// slice the service would run in, as systemd reads a dash in a slice's
/// name as a step down its tree (systemd.slice(5)) -- `within`'s name
/// without `.slice`, a dash, and the name as systemd escapes a text into a
/// unit's name ([`unit_name::escaped`], `systemd-escape`), as
/// `system-serial\x2dgetty.slice` is the serial console's below
/// `system.slice`.
pub(super) fn instances_slice(within: &str, name: &str) -> String {
    // A text always has an escape; only a path is ever refused one.
    let escaped = unit_name::escaped(name, Mode::Text).unwrap_or_default();
    let within = within.strip_suffix(".slice").unwrap_or(within);
    format!("{within}-{escaped}.slice")
}

/// Whether `name` is an interface's name that every reader of it can say as
/// it is -- the one rule, which the check step lets a network be called
/// by: the kernel (1 to 15 bytes, `IFNAMSIZ` less its NUL, netdevice(7)),
/// Kea, a unit's condition, a socket's instance and its device's unit,
/// whose name escapes `-` alone ([`atomos_ingress_definition::units::device`]).
/// Of letters, digits, `-` and `_` alone: no `.`, which systemd escapes
/// where it leads (`\x2e`, systemd.unit(5)), so that a drop-in written on
/// the device's unit as it was spelled would be on a unit that never
/// appears; no slash, colon, space or `%` (a unit's specifiers).
pub(crate) fn interface_name(name: &str) -> bool {
    (1..=15).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[cfg(test)]
mod tests {
    //! A socket that accepts connections, held to systemd.socket(5) and
    //! systemd.exec(5): what of it a socket unit says, what it refuses, and
    //! the template and socket `install` writes for a service that has one
    //! (section 12: each service in a sandbox of its own, one instance per
    //! connection).

    use atomos_modulekit::effects::Place;
    use atomos_modulekit::rootfs::{Content, Rootfs};
    use atomos_program_manifest::{Output, ProgramManifest};
    use atomos_unit_file::written::{Part, Unit};

    use super::{Accepting, Address, Answers, Together};
    use crate::systemd::{Framing, Listening, Service, SocketUnit, install, written_by};

    /// The streams `accepting` says in an instance's `[Service]`, its
    /// errors already said where `to_console`, as a unit's text says them.
    fn streams(accepting: &Accepting, to_console: bool) -> String {
        let mut part = Part::new("Service");
        accepting.streams(&mut part, to_console);
        let mut unit = Unit::new();
        unit.push(part);
        let text = unit.text().expect("a unit's text");
        text.strip_prefix("[Service]\n")
            .expect("its header first")
            .to_owned()
    }

    /// Each socket unit as its name, its text and the device that upholds
    /// it.
    fn said(units: Vec<SocketUnit>) -> Vec<(String, String, Option<String>)> {
        units
            .into_iter()
            .map(|unit| {
                (
                    unit.name,
                    unit.contents.text().expect("a unit's text"),
                    unit.upheld_by,
                )
            })
            .collect()
    }

    /// A port of the machine's on the interfaces `lan` and `lan-wg`, four
    /// connections at once on each, two from one address.
    fn at_a_port() -> Accepting {
        Accepting {
            at: Address::Port {
                port: 9999,
                per_source: 2,
                interfaces: vec!["lan".to_owned(), "lan-wg".to_owned()],
            },
            connections: 4,
            answers: Answers::OverTheConnection,
            together: Some(Together {
                mebibytes: 64,
                tasks: 16,
            }),
        }
    }

    /// A path under `/run`, the account `thing`'s.
    fn at_a_path() -> Accepting {
        Accepting {
            at: Address::Path {
                path: "/run/thing/socket".to_owned(),
                account: "thing".to_owned(),
            },
            connections: 3,
            answers: Answers::InTheJournal,
            together: None,
        }
    }

    /// A path under `/run` every account may connect to, eight connections
    /// at once, two from one account.
    fn at_a_shared_path() -> Accepting {
        Accepting {
            at: Address::Shared {
                path: "/run/thing/shared".to_owned(),
                per_account: 2,
            },
            connections: 8,
            answers: Answers::InTheJournal,
            together: None,
        }
    }

    /// The path's socket, its connection known by its descriptor alone.
    fn by_its_descriptor() -> Accepting {
        Accepting {
            answers: Answers::ByItsDescriptor,
            ..at_a_path()
        }
    }

    /// A service its socket starts an instance of for each connection.
    fn accepting(accepting: Accepting) -> Service {
        Service {
            accepting: Some(accepting),
            ..Service::declared(
                ProgramManifest::new("thing", "A thing at 100%")
                    .running(&["/usr/bin/thing"])
                    .bounded(atomos_program_manifest::Limits::throttled(1 << 20, 4)),
            )
        }
    }

    /// The text of `path` in `rootfs`, past the two lines that say who wrote
    /// it.
    fn body(rootfs: &Rootfs, path: &str) -> String {
        let text = String::from_utf8(rootfs.read(path).expect("written").to_vec()).expect("text");
        text.splitn(3, '\n').nth(2).expect("a body").to_owned()
    }

    /// Requirement: a socket unit says what it was given or nothing at all
    /// (section 12). Technique: equivalence partitioning of each part, with
    /// boundary values at nought, at the limit per source -- an address's,
    /// an account's -- equal to the whole and one past it, and a path that
    /// climbs out of `/run`. Oracle: systemd.socket(5) -- `MaxConnections=`
    /// and `MaxConnectionsPerSource=` are positive, the second no more than
    /// the first; `ListenStream=` takes a path as it stands, and a unit file
    /// reads `%` and `\` as specifiers and escapes; passwd(5)'s account
    /// names.
    #[test]
    fn a_socket_a_unit_cannot_say_as_it_was_given_is_named_and_one_it_can_is_not() {
        let port = |port: u16, per_source: u32, connections: u32| Accepting {
            at: Address::Port {
                port,
                per_source,
                interfaces: vec!["lan".to_owned()],
            },
            connections,
            answers: Answers::OverTheConnection,
            together: None,
        };
        let on = |interfaces: &[&str]| Accepting {
            at: Address::Port {
                port: 80,
                per_source: 1,
                interfaces: interfaces.iter().map(|name| (*name).to_owned()).collect(),
            },
            connections: 1,
            answers: Answers::OverTheConnection,
            together: Some(Together {
                mebibytes: 8,
                tasks: 2,
            }),
        };
        let held = |mebibytes: u32, tasks: u32| Accepting {
            together: Some(Together { mebibytes, tasks }),
            ..at_a_port()
        };
        let path = |path: &str, account: &str| Accepting {
            at: Address::Path {
                path: path.to_owned(),
                account: account.to_owned(),
            },
            ..at_a_path()
        };
        for (refused, named) in [
            (port(80, 1, 0), "no connection at all"),
            (port(0, 1, 1), "port 0"),
            (port(80, 0, 4), "0 connections from one address, of 4"),
            (port(80, 5, 4), "5 connections from one address, of 4"),
            (on(&[]), "a port on no interface"),
            (on(&[""]), "\"\" is not an interface's name"),
            (on(&["sixteen-letters1"]), "\"sixteen-letters1\" is not"),
            (on(&["a/b"]), "\"a/b\" is not"),
            (on(&["a:b"]), "\"a:b\" is not"),
            (on(&["a%i"]), "\"a%i\" is not"),
            (on(&["a b"]), "\"a b\" is not"),
            (on(&["."]), "\".\" is not"),
            (on(&[".."]), "\"..\" is not"),
            // A leading dot, which systemd escapes in the device's unit's
            // name, and one within, which no network's name carries.
            (on(&[".x"]), "\".x\" is not"),
            (on(&["..a"]), "\"..a\" is not"),
            (on(&["a.b"]), "\"a.b\" is not"),
            (on(&["lan", "wan", "lan"]), "\"lan\" is listened on twice"),
            // Two interfaces, each its own connections at once, and
            // nothing holding all their instances together: twice the
            // instances one socket would run.
            (
                Accepting {
                    together: None,
                    ..at_a_port()
                },
                "4 connections at once on each of 2 interfaces, and nothing that bounds",
            ),
            (held(0, 16), "held together to 0 MiB and 16 tasks"),
            (held(64, 0), "held together to 64 MiB and 0 tasks"),
            (path("/var/run/thing", "thing"), "\"/var/run/thing\""),
            (path("/run", "thing"), "\"/run\""),
            (path("/run/a b", "thing"), "\"/run/a b\""),
            (path("/run/a\tb", "thing"), "\"/run/a\\tb\""),
            (path("/run/../etc/thing", "thing"), "\"/run/../etc/thing\""),
            (path("/run/a%b", "thing"), "\"/run/a%b\""),
            (path("/run/a\\b", "thing"), "\"/run/a\\\\b\""),
            (path("/run/a", ""), "\"\" is not an account's name"),
            (path("/run/a", "Thing"), "\"Thing\" is not"),
            (path("/run/a", "a_b"), "\"a_b\" is not"),
        ] {
            let said = refused.unsayable().expect("refused");
            assert!(said.contains(named), "{named}: {said}");
        }
        for sayable in [
            port(80, 4, 4),
            port(u16::MAX, 1, 1),
            on(&["fifteen-letters", "a", "a_b-c", "lan-wg"]),
            path("/run/a", "atomos-2"),
            at_a_port(),
            at_a_path(),
        ] {
            assert_eq!(sayable.unsayable(), None, "{sayable:?}");
        }
    }

    /// Requirement: a socket every account may connect to says what it was
    /// given or nothing at all (section 12). Technique: equivalence
    /// partitioning, with boundary values at nought, at the limit per
    /// account equal to the whole and one past it, and a path that climbs
    /// out of `/run`. Oracle: systemd.socket(5) -- `MaxConnections=` and
    /// `MaxConnectionsPerSource=` are positive, the second no more than the
    /// first, counted per user for a local socket; `ListenStream=` takes a
    /// path as it stands, and a unit file reads `%` and `\` as specifiers
    /// and escapes.
    #[test]
    fn a_shared_socket_a_unit_cannot_say_as_it_was_given_is_named_and_one_it_can_is_not() {
        let shared = |path: &str, per_account: u32, connections: u32| Accepting {
            at: Address::Shared {
                path: path.to_owned(),
                per_account,
            },
            connections,
            answers: Answers::InTheJournal,
            together: None,
        };
        for (refused, named) in [
            (shared("/run/a/b", 1, 0), "no connection at all"),
            (
                shared("/run/a", 0, 4),
                "0 connections from one account, of 4",
            ),
            (
                shared("/run/a", 5, 4),
                "5 connections from one account, of 4",
            ),
            (
                shared("/var/run/a", 1, 4),
                "\"/var/run/a\" is not a path under /run",
            ),
            (shared("/run/../a", 1, 4), "\"/run/../a\""),
            (shared("/run/a b", 1, 4), "\"/run/a b\""),
            (shared("/run/a%b", 1, 4), "\"/run/a%b\""),
            (shared("/run/a\\b", 1, 4), "\"/run/a\\\\b\""),
        ] {
            let said = refused.unsayable().expect("refused");
            assert!(said.contains(named), "{named}: {said}");
        }
        for sayable in [
            shared("/run/a/b", 4, 4),
            shared("/run/a", 1, 1),
            at_a_shared_path(),
        ] {
            assert_eq!(sayable.unsayable(), None, "{sayable:?}");
        }
    }

    /// Requirement: an instance reads its connection and says its answer
    /// where the service was described to. Technique: equivalence
    /// partitioning over where it answers and whether its errors go to the
    /// console already. Oracle: systemd.exec(5) -- `StandardInput=socket`
    /// for an instance of an `Accept=yes` socket, none (the default,
    /// `null`) for one that knows its connection as descriptor 3 alone,
    /// `StandardOutput=` and `StandardError=` `socket` or `journal`, one
    /// `StandardError=` alone.
    #[test]
    fn an_instance_reads_its_connection_and_answers_where_it_was_described_to() {
        assert_eq!(
            streams(&at_a_port(), false),
            "StandardInput=socket\nStandardOutput=socket\nStandardError=journal\n"
        );
        assert_eq!(
            streams(&at_a_path(), true),
            "StandardInput=socket\nStandardOutput=journal\n"
        );
        assert_eq!(
            streams(&by_its_descriptor(), false),
            "StandardOutput=journal\nStandardError=journal\n"
        );
    }

    /// Requirement: a socket that accepts connections at a port is a socket
    /// unit of its own on each interface named, bound to it, and one at a
    /// path a socket unit `sockets.target` wants, each description
    /// escaped (section 12; roadmap M9.61); one every account may connect
    /// to bounds each account's connections. Technique: one case per
    /// address, the port's on two interfaces. Oracle: systemd.socket(5)'s
    /// directives -- `BindToDevice=`, `Accept=yes`, `SocketUser=`,
    /// `SocketGroup=`, `SocketMode=`, `DirectoryMode=`, `NoDelay=`,
    /// `KeepAlive=`, and `MaxConnectionsPerSource=`, counted for `AF_UNIX`
    /// per source UID -- systemd.unit(5)'s `%%` for a percent sign,
    /// systemd.device(5)'s escaping of a path's `-` in a device's unit, and
    /// systemd.socket(5)'s default dependencies, a port's written out but
    /// for `Before=sockets.target`, and after the firewall's unit.
    #[test]
    fn the_socket_unit_says_where_it_listens_whose_it_is_and_how_many_it_serves() {
        let on = |interface: &str, device: &str| {
            (
                format!("thing@{interface}.socket"),
                format!(
                    "[Unit]\nDescription=The socket of: A thing at 100%%, on {interface}\n\
                     DefaultDependencies=no\nRequires=sysinit.target\n\
                     After=sysinit.target nftables.service\nConflicts=shutdown.target\n\
                     Before=shutdown.target\n\n\
                     [Socket]\nListenStream=9999\nBindToDevice={interface}\nAccept=yes\n\
                     MaxConnections=4\nMaxConnectionsPerSource=2\nNoDelay=yes\nKeepAlive=yes\n"
                ),
                Some(device.to_owned()),
            )
        };
        assert_eq!(
            said(at_a_port().units("thing", "A thing at 100%")),
            [
                on("lan", "sys-subsystem-net-devices-lan.device"),
                on("lan-wg", "sys-subsystem-net-devices-lan\\x2dwg.device"),
            ]
        );
        assert_eq!(
            said(at_a_path().units("thing", "A thing")),
            [(
                "thing.socket".to_owned(),
                "[Unit]\nDescription=The socket of: A thing\n\n[Socket]\n\
                 ListenStream=/run/thing/socket\nAccept=yes\nSocketUser=thing\n\
                 SocketGroup=thing\nSocketMode=0600\nDirectoryMode=0755\n\
                 MaxConnections=3\n\n[Install]\nWantedBy=sockets.target\n"
                    .to_owned(),
                None,
            )]
        );
        // Root's socket, every account's to connect to: no SocketUser=.
        assert_eq!(
            said(at_a_shared_path().units("thing", "A shared thing")),
            [(
                "thing.socket".to_owned(),
                "[Unit]\nDescription=The socket of: A shared thing\n\n[Socket]\n\
                 ListenStream=/run/thing/shared\nAccept=yes\nSocketMode=0666\n\
                 DirectoryMode=0755\nMaxConnections=8\nMaxConnectionsPerSource=2\n\n\
                 [Install]\nWantedBy=sockets.target\n"
                    .to_owned(),
                None,
            )]
        );
    }

    /// Each of `sockets` in `rootfs` -- the socket, and where it is started:
    /// a `.wants` link or its device's `Upholds=` drop-in -- held to accept
    /// connections and to be started there; the places of both.
    fn started(rootfs: &Rootfs, sockets: &[(&str, String)]) -> Vec<Place> {
        const DIRECTORY: &str = "/etc/systemd/system";
        let mut places = Vec::new();
        for (socket, started) in sockets {
            let text = body(rootfs, &format!("{DIRECTORY}/{socket}"));
            assert!(text.contains("\nAccept=yes\n"), "{text}");
            let started_at = format!("{DIRECTORY}/{started}");
            if started.starts_with("sockets.target.wants/") {
                assert_eq!(
                    rootfs.entry(&started_at).map(|entry| entry.content.clone()),
                    Some(Content::Symlink(format!("../{socket}")))
                );
            } else {
                assert_eq!(
                    body(rootfs, &started_at),
                    format!("[Unit]\nUpholds={socket}\n")
                );
            }
            places.push(Place::path(format!("{DIRECTORY}/{socket}")));
            places.push(Place::path(started_at));
        }
        places
    }

    /// Requirement: a service that accepts connections is a template, an
    /// instance per connection, beside its sockets -- at a path one
    /// `sockets.target` wants, at a port one on each interface named,
    /// upheld by its interface's device beside what else the device
    /// upholds -- and what a step says it writes is what is written.
    /// Technique: one case per address, and the places compared with the
    /// tree. Oracle: systemd.socket(5) -- "for each incoming connection an
    /// instance of the service is spawned", from `<name>@.service`, named
    /// by the socket's prefix -- systemd.unit(5)'s `.wants/` links and
    /// `Upholds=`, a list each drop-in adds to -- and, where its instances
    /// are held together, the template's `Slice=` a slice of their own below
    /// its layer's (systemd.slice(5): a dash is a step down the tree,
    /// [`super::instances_slice`]), bounded by systemd.resource-control(5)'s
    /// `MemoryMax=` and `TasksMax=`.
    #[test]
    fn a_service_that_accepts_connections_is_a_template_beside_its_started_sockets() {
        const DIRECTORY: &str = "/etc/systemd/system";
        let lan = "sys-subsystem-net-devices-lan.device";
        let tunnel = "sys-subsystem-net-devices-lan\\x2dwg.device";
        let slice = format!("{DIRECTORY}/workload-thing.slice.d/10-atomos-together.conf");
        for (service, answers, input, together, sockets) in [
            (
                accepting(at_a_port()),
                "StandardOutput=socket\n",
                true,
                Some("[Slice]\nMemoryMax=64M\nTasksMax=16\n"),
                vec![
                    (
                        "thing@lan.socket",
                        format!("{lan}.d/10-atomos-upholds-thing.conf"),
                    ),
                    (
                        "thing@lan-wg.socket",
                        format!("{tunnel}.d/10-atomos-upholds-thing.conf"),
                    ),
                ],
            ),
            (
                accepting(at_a_path()),
                "StandardOutput=journal\n",
                true,
                None,
                vec![(
                    "thing.socket",
                    "sockets.target.wants/thing.socket".to_owned(),
                )],
            ),
            (
                accepting(at_a_shared_path()),
                "StandardOutput=journal\n",
                true,
                None,
                vec![(
                    "thing.socket",
                    "sockets.target.wants/thing.socket".to_owned(),
                )],
            ),
            (
                accepting(by_its_descriptor()),
                "StandardOutput=journal\n",
                false,
                None,
                vec![(
                    "thing.socket",
                    "sockets.target.wants/thing.socket".to_owned(),
                )],
            ),
        ] {
            let mut rootfs = Rootfs::new();
            // What the ingress program has its device uphold stays.
            crate::systemd::upheld(&mut rootfs, lan, "atomos-ingress@lan.service", "why")
                .expect("upheld");
            install(&mut rootfs, crate::systemd::ID, &service).expect("installed");
            assert!(!rootfs.exists(&format!("{DIRECTORY}/thing.service")));
            let unit = body(&rootfs, &format!("{DIRECTORY}/thing@.service"));
            assert_eq!(unit.contains("\nStandardInput=socket\n"), input, "{unit}");
            assert!(unit.contains(answers), "{unit}");
            // Its socket's own, not a socket it requires: an instance is
            // started by a connection.
            assert!(!unit.contains("Requires=thing"), "{unit}");
            let mut places = vec![Place::path(format!("{DIRECTORY}/thing@.service"))];
            // All its instances held together, where they are, in the
            // slice they share.
            assert_eq!(
                together.map(|_| body(&rootfs, &slice)),
                together.map(str::to_owned)
            );
            assert_eq!(rootfs.exists(&slice), together.is_some());
            // Every instance runs in the slice the bound is on, below its
            // layer's; without a bound, in its layer's itself.
            let runs_in = together.map_or("workload.slice", |_| "workload-thing.slice");
            assert!(unit.contains(&format!("\nSlice={runs_in}\n")), "{unit}");
            places.extend(together.map(|_| Place::path(slice.clone())));
            places.push(Place::path("/etc/apparmor.d/thing"));
            places.extend(started(&rootfs, &sockets));
            assert_eq!(
                body(
                    &rootfs,
                    &format!("{DIRECTORY}/{lan}.d/10-atomos-upholds.conf")
                ),
                "[Unit]\nUpholds=atomos-ingress@lan.service\n"
            );
            // Enabled in the preset where a target wants a socket; a
            // socket its device upholds is started by its interface.
            if sockets
                .iter()
                .any(|(_, started)| started.starts_with("sockets.target.wants/"))
            {
                places.push(Place::path(crate::systemd::presets::PRESET));
            }
            assert_eq!(written_by(&service), places);
        }
        // A service of none says its own unit alone.
        let plain = Service::declared(
            ProgramManifest::new("thing", "A thing").running(&["/usr/bin/thing"]),
        );
        assert_eq!(
            written_by(&plain),
            [
                Place::path("/etc/systemd/system/thing.service"),
                Place::path("/etc/apparmor.d/thing"),
            ]
        );
    }

    /// Requirement: the bound on all of a template's instances is on a
    /// slice of their own below the one the service would run in (roadmap
    /// M9.61, decision 0098's total; its layer's, decision 0152). Technique:
    /// equivalence partitioning of a name's bytes -- kept as they are, `-`
    /// and any other escaped -- and of the slice above: systemd's own and a
    /// layer's, itself below another. Oracle: systemd.slice(5)'s dash as a
    /// step down the tree and systemd.unit(5)'s escaping, as
    /// `systemd-escape` writes it: `system-serial\x2dgetty.slice` for
    /// `serial-getty@.service` below `system.slice`.
    #[test]
    fn a_template_s_instances_are_in_a_slice_of_their_own_below_the_service_s() {
        for (within, name, slice) in [
            ("system.slice", "thing", "system-thing.slice"),
            (
                "system.slice",
                "serial-getty",
                "system-serial\\x2dgetty.slice",
            ),
            (
                "base-agent.slice",
                "atomos-update-receive",
                "base-agent-atomos\\x2dupdate\\x2dreceive.slice",
            ),
            ("workload.slice", "a.b_c:D9", "workload-a.b_c:D9.slice"),
            ("workload.slice", "a b", "workload-a\\x20b.slice"),
            // systemd's rules past a byte's: a `.` that begins the name,
            // and a slash, a step down as `systemd-escape` writes it.
            ("workload.slice", ".hidden", "workload-\\x2ehidden.slice"),
            ("workload.slice", "a/b", "workload-a-b.slice"),
            ("workload.slice", "\u{e4}", "workload-\\xc3\\xa4.slice"),
        ] {
            assert_eq!(super::instances_slice(within, name), slice, "{name}");
        }
    }

    /// Requirement: the independent review of realuse-r4-1, finding 8 --
    /// one standard input: a service that reads the console a person
    /// answers on is never handed a socket as its standard input, which
    /// systemd would take in its place without a word. Technique: error
    /// guessing at the pairs -- the console beside a socket of records, and
    /// beside connections accepted. Oracle: systemd.exec(5), the last
    /// `StandardInput=` read is the one taken.
    #[test]
    fn a_service_that_reads_the_console_and_is_handed_a_socket_is_refused() {
        // The program reads the console a person answers on.
        let console = || ProgramManifest {
            standard_input: atomos_program_manifest::Input::Console,
            ..ProgramManifest::new("thing", "A thing").running(&["/usr/bin/thing"])
        };
        let listening = Service {
            listening: Some(Listening {
                path: "/run/thing/records".to_owned(),
                mode: 0o600,
                owner: None,
                framing: Framing::Records,
            }),
            ..Service::declared(console())
        };
        let accepted = Service {
            accepting: Some(at_a_path()),
            ..Service::declared(console())
        };
        for service in [listening, accepted] {
            let mut rootfs = Rootfs::new();
            let said = install(&mut rootfs, crate::systemd::ID, &service)
                .expect_err("refused")
                .to_string();
            assert!(
                said.contains("the thing service") && said.contains("one standard input, one way"),
                "{said}"
            );
            assert!(!rootfs.exists("/etc/systemd/system/thing.service"));
            assert!(!rootfs.exists("/etc/systemd/system/thing@.service"));
        }
    }

    /// Requirement: one socket, one way (section 12). Technique: error
    /// guessing at the pair of fields that both give a service a socket, a
    /// refused address passed through, and a target wanting the template.
    /// Oracle: systemd.socket(5) -- `Accept=yes` and `Accept=no` are one
    /// socket unit's alternatives, a service has one socket unit of its
    /// name, and with `Accept=yes` the service is a template the socket
    /// starts an instance of, which a link without an instance cannot
    /// start (systemd.unit(5)).
    #[test]
    fn a_service_that_listens_and_accepts_at_once_or_at_no_port_is_refused() {
        let both = Service {
            listening: Some(Listening {
                path: "/run/thing/records".to_owned(),
                mode: 0o600,
                owner: None,
                framing: Framing::Records,
            }),
            ..accepting(at_a_path())
        };
        let nowhere = accepting(Accepting {
            at: Address::Port {
                port: 0,
                per_source: 1,
                interfaces: vec!["lan".to_owned()],
            },
            ..at_a_port()
        });
        let at_boot = accepting(at_a_port()).at_boot(super::super::Stage::MultiUser, "a reason");
        let with = accepting(at_a_port()).with("other.service", "a part");
        for (service, named) in [
            (both, "one socket, one way"),
            (nowhere, "port 0"),
            (at_boot, "no other unit can want it"),
            (with, "no other unit can want it"),
        ] {
            let mut rootfs = Rootfs::new();
            let said = install(&mut rootfs, crate::systemd::ID, &service)
                .expect_err("refused")
                .to_string();
            assert!(
                said.contains("the thing service") && said.contains(named),
                "{said}"
            );
            assert!(!rootfs.exists("/etc/systemd/system/thing@.service"));
            assert!(!rootfs.exists("/etc/systemd/system/thing.socket"));
            assert!(!rootfs.exists("/etc/systemd/system/thing@lan.socket"));
        }
    }

    /// Requirement: a word for the console is not lost to the socket.
    /// Technique: the one partition where errors already go to the console.
    /// Oracle: systemd.exec(5) -- a second `StandardError=` replaces the
    /// first.
    #[test]
    fn an_instance_whose_errors_reach_the_console_keeps_them_there() {
        let service = Service {
            accepting: Some(at_a_port()),
            ..Service::declared(ProgramManifest {
                standard_error: Output::JournalAndConsole,
                ..ProgramManifest::new("thing", "A thing at 100%")
                    .running(&["/usr/bin/thing"])
                    .bounded(atomos_program_manifest::Limits::throttled(1 << 20, 4))
            })
        };
        let mut rootfs = Rootfs::new();
        install(&mut rootfs, crate::systemd::ID, &service).expect("installed");
        let unit = body(&rootfs, "/etc/systemd/system/thing@.service");
        assert_eq!(unit.matches("StandardError=").count(), 1, "{unit}");
        assert!(unit.contains("StandardError=journal+console\n"), "{unit}");
    }
}
