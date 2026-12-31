// SPDX-License-Identifier: Apache-2.0

//! A socket systemd accepts connections on for a service, an instance of
//! the service started for each (`Accept=yes`): the connection its standard
//! input, and its answer, where it answers over it, its standard output --
//! or, for a service that knows its connection by number, the connection
//! the one descriptor systemd hands it and none of its standard streams.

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
}

/// Where a socket that accepts connections listens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Address {
    /// A TCP port, on every address of the machine's -- the firewall says
    /// from where -- each connection without Nagle's delay and kept alive:
    /// `per_source` connections at most from one address, so that no
    /// address holds the service for everybody else (§12, a limit counted
    /// per source).
    Port {
        /// The port.
        port: u16,
        /// The most connections from one address.
        per_source: u32,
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
    ///
    /// And no trigger limit (`TriggerLimitIntervalSec=0`): systemd counts
    /// every connection against it before it counts one per source, and a
    /// socket past it fails for good -- 200 connections in 2 s by default
    /// for `Accept=yes`, which one account's loop of connections reaches in
    /// a moment, and so stops the service for every other account. A flood
    /// is paused instead by systemd's poll limit (`PollLimitIntervalSec=`,
    /// `PollLimitBurst=`, at their defaults), which the socket recovers
    /// from once the interval is over, and its instances bounded by the two
    /// limits above (systemd.socket(5)).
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
    /// What a unit cannot say of it as it was given, if anything.
    pub(super) fn unsayable(&self) -> Option<String> {
        if self.connections == 0 {
            return Some("a socket that accepts no connection at all".to_owned());
        }
        match &self.at {
            Address::Port { port, per_source } => {
                if *port == 0 {
                    return Some("port 0 is no port a socket listens on".to_owned());
                }
                self.unkept(*per_source, "address")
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

    /// The `.socket` unit, described as `description`.
    pub(super) fn unit(&self, description: &str) -> Unit {
        let mut what = Part::new("Unit");
        what.directive(
            "Description",
            format!("The socket of: {}", literal(description)),
        );
        let mut socket = Part::new("Socket");
        let connections = self.connections.to_string();
        match &self.at {
            Address::Port { port, per_source } => {
                socket
                    .directive("ListenStream", port.to_string())
                    .directive("Accept", "yes")
                    .directive("MaxConnections", connections)
                    .directive("MaxConnectionsPerSource", per_source.to_string())
                    .directive("NoDelay", "yes")
                    .directive("KeepAlive", "yes");
            }
            Address::Path { path, account } => {
                socket
                    .directive("ListenStream", path)
                    .directive("Accept", "yes")
                    .directive("SocketUser", account)
                    .directive("SocketGroup", account)
                    .directive("SocketMode", "0600")
                    .directive("DirectoryMode", "0755")
                    .directive("MaxConnections", connections);
            }
            Address::Shared { path, per_account } => {
                socket
                    .directive("ListenStream", path)
                    .directive("Accept", "yes")
                    .directive("SocketMode", "0666")
                    .directive("DirectoryMode", "0755")
                    .directive("MaxConnections", connections)
                    .directive("MaxConnectionsPerSource", per_account.to_string())
                    .directive("TriggerLimitIntervalSec", "0");
            }
        }
        let mut install = Part::new("Install");
        install.directive("WantedBy", "sockets.target");
        let mut unit = Unit::new();
        unit.push(what).push(socket).push(install);
        unit
    }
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

    use super::{Accepting, Address, Answers};
    use crate::systemd::{Framing, Listening, Service, install, written_by};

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

    /// A port of the machine's, four connections at once, two from one
    /// address.
    fn at_a_port() -> Accepting {
        Accepting {
            at: Address::Port {
                port: 9999,
                per_source: 2,
            },
            connections: 4,
            answers: Answers::OverTheConnection,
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
                ProgramManifest::new("thing", "A thing at 100%").running(&["/usr/bin/thing"]),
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
            at: Address::Port { port, per_source },
            connections,
            answers: Answers::OverTheConnection,
        };
        let path = |path: &str, account: &str| Accepting {
            at: Address::Path {
                path: path.to_owned(),
                account: account.to_owned(),
            },
            ..at_a_path()
        };
        let shared = |path: &str, per_account: u32, connections: u32| Accepting {
            at: Address::Shared {
                path: path.to_owned(),
                per_account,
            },
            connections,
            answers: Answers::InTheJournal,
        };
        for (refused, named) in [
            (port(80, 1, 0), "no connection at all"),
            (shared("/run/a/b", 1, 0), "no connection at all"),
            (port(0, 1, 1), "port 0"),
            (port(80, 0, 4), "0 connections from one address, of 4"),
            (port(80, 5, 4), "5 connections from one address, of 4"),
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
            port(80, 4, 4),
            port(u16::MAX, 1, 1),
            path("/run/a", "atomos-2"),
            shared("/run/a/b", 4, 4),
            shared("/run/a", 1, 1),
            at_a_port(),
            at_a_path(),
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

    /// Requirement: a socket that accepts connections is a socket unit of
    /// its own, its description escaped (section 12); one every account may
    /// connect to bounds each account's connections. Technique: one case
    /// per address. Oracle: systemd.socket(5)'s directives -- `Accept=yes`,
    /// `SocketUser=`, `SocketGroup=`, `SocketMode=`, `DirectoryMode=`,
    /// `NoDelay=`, `KeepAlive=`, and `MaxConnectionsPerSource=`, counted for
    /// `AF_UNIX` per source UID, and `TriggerLimitIntervalSec=0`, which
    /// disables the limit whose hit fails the socket -- and systemd.unit(5)'s
    /// `%%` for a percent sign.
    #[test]
    fn the_socket_unit_says_where_it_listens_whose_it_is_and_how_many_it_serves() {
        assert_eq!(
            at_a_port()
                .unit("A thing at 100%")
                .text()
                .expect("a unit's text"),
            "[Unit]\nDescription=The socket of: A thing at 100%%\n\n[Socket]\n\
             ListenStream=9999\nAccept=yes\nMaxConnections=4\nMaxConnectionsPerSource=2\n\
             NoDelay=yes\nKeepAlive=yes\n\n[Install]\nWantedBy=sockets.target\n"
        );
        assert_eq!(
            at_a_path().unit("A thing").text().expect("a unit's text"),
            "[Unit]\nDescription=The socket of: A thing\n\n[Socket]\n\
             ListenStream=/run/thing/socket\nAccept=yes\nSocketUser=thing\nSocketGroup=thing\n\
             SocketMode=0600\nDirectoryMode=0755\nMaxConnections=3\n\n\
             [Install]\nWantedBy=sockets.target\n"
        );
        // Root's socket, every account's to connect to: no SocketUser=.
        assert_eq!(
            at_a_shared_path()
                .unit("A shared thing")
                .text()
                .expect("a unit's text"),
            "[Unit]\nDescription=The socket of: A shared thing\n\n[Socket]\n\
             ListenStream=/run/thing/shared\nAccept=yes\nSocketMode=0666\nDirectoryMode=0755\n\
             MaxConnections=8\nMaxConnectionsPerSource=2\nTriggerLimitIntervalSec=0\n\n\
             [Install]\nWantedBy=sockets.target\n"
        );
    }

    /// Requirement: a service that accepts connections is a template, an
    /// instance per connection, beside its socket, which `sockets.target`
    /// wants -- and what a step says it writes is what is written.
    /// Technique: one case per address, and the places compared with the
    /// tree. Oracle: systemd.socket(5) -- "for each incoming connection an
    /// instance of the service is spawned", from `<name>@.service` --
    /// and systemd.unit(5)'s `.wants/` links.
    #[test]
    fn a_service_that_accepts_connections_is_a_template_beside_its_enabled_socket() {
        for (service, answers, input) in [
            (accepting(at_a_port()), "StandardOutput=socket\n", true),
            (accepting(at_a_path()), "StandardOutput=journal\n", true),
            (
                accepting(at_a_shared_path()),
                "StandardOutput=journal\n",
                true,
            ),
            (
                accepting(by_its_descriptor()),
                "StandardOutput=journal\n",
                false,
            ),
        ] {
            let mut rootfs = Rootfs::new();
            install(&mut rootfs, crate::systemd::ID, &service).expect("installed");
            assert!(!rootfs.exists("/etc/systemd/system/thing.service"));
            let unit = body(&rootfs, "/etc/systemd/system/thing@.service");
            assert_eq!(unit.contains("\nStandardInput=socket\n"), input, "{unit}");
            assert!(unit.contains(answers), "{unit}");
            // Its socket's own, not a socket it requires: an instance is
            // started by a connection.
            assert!(!unit.contains("Requires=thing.socket"), "{unit}");
            let socket = body(&rootfs, "/etc/systemd/system/thing.socket");
            assert!(socket.contains("\nAccept=yes\n"), "{socket}");
            assert_eq!(
                rootfs
                    .entry("/etc/systemd/system/sockets.target.wants/thing.socket")
                    .map(|entry| entry.content.clone()),
                Some(Content::Symlink("../thing.socket".to_owned()))
            );
            assert_eq!(
                written_by(&service),
                [
                    Place::path("/etc/systemd/system/thing@.service"),
                    Place::path("/etc/systemd/system/thing.socket"),
                    Place::path("/etc/systemd/system/sockets.target.wants/thing.socket"),
                    Place::path("/etc/apparmor.d/thing"),
                    Place::path(crate::systemd::presets::PRESET),
                ]
            );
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
                ..ProgramManifest::new("thing", "A thing at 100%").running(&["/usr/bin/thing"])
            })
        };
        let mut rootfs = Rootfs::new();
        install(&mut rootfs, crate::systemd::ID, &service).expect("installed");
        let unit = body(&rootfs, "/etc/systemd/system/thing@.service");
        assert_eq!(unit.matches("StandardError=").count(), 1, "{unit}");
        assert!(unit.contains("StandardError=journal+console\n"), "{unit}");
    }
}
