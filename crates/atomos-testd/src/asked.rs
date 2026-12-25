// SPDX-License-Identifier: Apache-2.0

//! Asked on its line (docs/boot/testd.md, "Asked on its line"): where whoever
//! runs the machine has a line to the daemon -- a port of QEMU's virtio
//! console -- what is asked there is done once the daemon has said
//! everything else: a round of every claim again, the breaking run, one claim
//! broken or mended, one claim asked. What it is for is the machine after
//! something was done to it, and two machines taking turns: the prober asks
//! what the machine broke. The same port carries what the daemon says back,
//! a record a line ([`crate::said`]).

use std::io::BufRead as _;
use std::path::Path;
use std::time::Duration;

/// The port the harness asks on: QEMU's `virtserialport` of this name, which
/// udev links here.
pub(crate) const PORT: &str = concat!(
    "/dev/virtio-ports/",
    atomos_namespace::reverse_domain!("testd")
);

/// How many times the port is tried before the daemon goes on without it: a
/// minute, by [`AGAIN`] -- a port not set up by then is never going to be.
pub(crate) const ATTEMPTS: u32 = 300;

/// How long to wait before reading again where the harness's end is not
/// there: nobody connected yet, or gone and coming back.
const AGAIN: Duration = Duration::from_millis(200);

/// What a line on the port asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Command {
    /// `ask`: every claim answered again, a round of its own.
    Round,
    /// `break`: the breaking run, on a boot that asks for one.
    Breaking,
    /// `break <id>`: one claim broken.
    Break(String),
    /// `mend <id>`: one claim mended.
    Mend(String),
    /// `ask <id>`: one claim asked, once.
    Ask(String),
    /// `beyond <id>`: to the prober, a certificate's horizon asked one
    /// second past the last instant it lasts -- the breaking run's.
    Beyond(String),
    /// `reboot`: the machine started again, cleanly -- what a disturbance
    /// asks of it before a round (Q-187).
    Reboot,
    /// `quorum`: whether the other voters of this server's etcd keep the
    /// cluster's quorum without it, waited for as long as a claim that takes
    /// the voter waits, and whole whatever a wait before it came to
    /// (decision 0148, amended 2026-12-26) -- what the disturbance that
    /// stops another member asks once it goes on.
    Quorum,
    /// `at <network> <address>`: the machine is at another address on that
    /// network from now on -- told the prober after a disturbance, as a
    /// session dialled again is handed the next address (Q-187).
    At(String, std::net::Ipv4Addr),
    /// `gone <service>`: what the prober serves of the world, taken away --
    /// a disturbance (Q-187).
    Gone(Service),
    /// `back <service>`: and given back.
    Back(Service),
    /// `full`: each place the machine writes to filled until a write is
    /// refused, held a moment, and emptied -- a disturbance (Q-265).
    Full,
    /// `air off`, `air on`: the access points the machine's own daemon
    /// stands for, taken off the air and put back -- a disturbance of a
    /// machine that joins a WLAN.
    Aired(bool),
    /// `way <address>`: which of the machine's ways out a packet to
    /// `address` leaves by, and whether the world answers there -- asked
    /// while one way out fails and is back (Q-272, multi-WAN).
    Way(std::net::Ipv4Addr),
    /// What the machine holds, read out.
    ReadOut(ReadOut),
    /// `coverage <unit>`, and after a tab each place of the project's files:
    /// the code coverage of a service of the machine's own of its scripts
    /// there, in a coverage run -- the service stopped, what its runtime
    /// wrote converted and answered (decision 0277 §9).
    Coverage(atomos_test_world::coverage::Ask),
}

/// What the machine holds that a line asks it to read out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadOut {
    /// `tracked`: how many connections the kernel's table holds, and how
    /// many it may -- asked before and after the prober floods the machine
    /// (measurement 0097).
    Tracked,
    /// `memory`: what each part of the machine held at most -- each unit's
    /// peak, the ARC's counters, the kernel's account -- read once a test
    /// asked everything of it (decision 0099).
    Memory,
    /// `network`: what the network holds at a moment -- the connection
    /// table's counts, the firewall's ruleset with its counters and its
    /// sets' elements, the neighbours -- read as the prober says a claim it
    /// asked across the machine failed.
    Network,
}

/// What of the world the prober serves that a disturbance takes away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Service {
    /// `dhcp`: the servers that hand the machine its address where it joins
    /// a network by DHCP.
    Dhcp,
    /// `dns`: the world's resolvers, and the one each such network names.
    Dns,
}

impl Service {
    /// Its word on the line.
    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::Dhcp => "dhcp",
            Self::Dns => "dns",
        }
    }
}

/// What the daemon prints for `asked` where its answer is one call that
/// needs nothing of the round -- what the machine holds, read out from
/// `from` (its network and its parts, as `crate::read_out` reads them), a
/// service's code coverage -- each line ended. Nothing for every command
/// the daemon answers itself -- a round, a claim broken, mended or asked,
/// the machine rebooted, its cluster's quorum asked, filled or taken off
/// the air, a way out asked -- or the prober's alone.
pub(crate) fn answered(
    asked: &Command,
    from: (
        &crate::network_state::Network<'_>,
        &crate::memory::Machine<'_>,
    ),
) -> String {
    match asked {
        Command::ReadOut(readout) => format!("{}\n", crate::read_out(*readout, from)),
        // At the end of a coverage run: the service stopped, and what its
        // runtime wrote answered (decision 0277 §9), a line of the answer
        // each.
        Command::Coverage(ask) => format!("{}\n", crate::coverage::answer(ask)),
        Command::Round
        | Command::Breaking
        | Command::Break(_)
        | Command::Mend(_)
        | Command::Ask(_)
        | Command::Beyond(_)
        | Command::Reboot
        | Command::Quorum
        | Command::At(..)
        | Command::Gone(_)
        | Command::Back(_)
        | Command::Full
        | Command::Aired(_)
        | Command::Way(_) => String::new(),
    }
}

/// What `line` asks for, if anything: a word, and an id after it where the
/// word takes one.
pub(crate) fn command(line: &str) -> Option<Command> {
    let line = line.trim_end_matches('\r');
    match line.split_once(' ') {
        None => match line {
            "ask" => Some(Command::Round),
            "break" => Some(Command::Breaking),
            "reboot" => Some(Command::Reboot),
            "quorum" => Some(Command::Quorum),
            "full" => Some(Command::Full),
            "tracked" => Some(Command::ReadOut(ReadOut::Tracked)),
            "memory" => Some(Command::ReadOut(ReadOut::Memory)),
            "network" => Some(Command::ReadOut(ReadOut::Network)),
            _ => None,
        },
        Some(("way", address)) => Some(Command::Way(address.parse().ok()?)),
        Some(("at", rest)) => {
            let (network, address) = rest.split_once(' ')?;
            if network.is_empty() || network.contains(char::is_whitespace) {
                return None;
            }
            Some(Command::At(network.to_owned(), address.parse().ok()?))
        }
        Some(("air", "off")) => Some(Command::Aired(false)),
        Some(("air", "on")) => Some(Command::Aired(true)),
        Some((word @ ("gone" | "back"), service)) => {
            let service = match service {
                "dhcp" => Service::Dhcp,
                "dns" => Service::Dns,
                _ => return None,
            };
            Some(if word == "gone" {
                Command::Gone(service)
            } else {
                Command::Back(service)
            })
        }
        Some((atomos_test_world::coverage::WORD, _)) => {
            atomos_test_world::coverage::read_ask(line).map(Command::Coverage)
        }
        Some((word, id)) if !id.is_empty() && !id.contains(char::is_whitespace) => {
            let id = id.to_owned();
            match word {
                "break" => Some(Command::Break(id)),
                "mend" => Some(Command::Mend(id)),
                "ask" => Some(Command::Ask(id)),
                "beyond" => Some(Command::Beyond(id)),
                _ => None,
            }
        }
        Some(_) => None,
    }
}

/// Whether whoever runs the machine gave the daemon a line.
pub(crate) fn present() -> bool {
    std::fs::metadata(PORT).is_ok()
}

/// The port at `path`, opened once for reading what the daemon is asked and
/// for writing what it says ([`crate::said`]); none where there is no port.
/// Tried `attempts` times, [`AGAIN`] apart: `virtio_console` refuses a port
/// another opener holds or one not yet set up.
///
/// Opened once and kept open: the port has one opener at a time, closing
/// the guest's end throws away what arrived in it meanwhile, and a harness
/// that connects while it is closed would lose its first line -- a breaking
/// run waiting for an answer to a line nobody read.
///
/// # Errors
///
/// Why the port did not open, `attempts` times tried.
pub(crate) fn opened(path: &Path, attempts: u32) -> Result<Option<std::fs::File>, String> {
    if std::fs::metadata(path).is_err() {
        return Ok(None);
    }
    let mut refused = String::new();
    for _ in 0..attempts {
        match std::fs::File::options().read(true).write(true).open(path) {
            Ok(port) => return Ok(Some(port)),
            Err(error) => refused = atomos_error::said(&error),
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "the port opened again after a refused open: virtio_console refuses a port \
                      another opener holds or one not yet set up, and says nothing when it may \
                      be opened"
        )]
        std::thread::sleep(AGAIN);
    }
    Err(format!("{} did not open: {refused}", path.display()))
}

/// Hand every command read from the daemon's `line` ([`crate::said::port`]) to
/// `handle`, for as long as the machine runs; at once, where it has none.
pub(crate) fn serve(line: Option<&std::fs::File>, mut handle: impl FnMut(Command)) {
    let Some(line) = line else {
        return;
    };
    let mut port = std::io::BufReader::new(line);
    let mut line = String::new();
    loop {
        match port.read_line(&mut line) {
            // A port with nobody on the other end reads as ended: read again
            // once the harness's end is back, a line begun kept.
            Ok(0) | Err(_) => {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "debt (ci/polls.tsv): a poll of the harness's end of the port coming back; the event \
                              would be the SIGIO virtio_console sends when the host opens its \
                              end (F_SETOWN, O_ASYNC)"
                )]
                std::thread::sleep(AGAIN);
            }
            Ok(_) if line.ends_with('\n') => {
                if let Some(asked) = command(line.trim_end_matches('\n')) {
                    handle(asked);
                }
                line.clear();
            }
            Ok(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Command, ReadOut, Service, command};

    /// The lines the specification shows, read from it.
    fn documented() -> Vec<String> {
        include_str!("../../../docs/boot/testd.md")
            .lines()
            .skip_while(|line| *line != "### Asked on its line")
            .skip_while(|line| *line != "```")
            .skip(1)
            .take_while(|line| *line != "```")
            .map(|line| line.replace("<TAB>", "\t"))
            .collect()
    }

    #[test]
    fn the_lines_the_specification_shows_are_read_as_what_it_says_they_ask() {
        assert_eq!(
            documented()
                .iter()
                .map(|line| command(line))
                .collect::<Vec<_>>(),
            [
                Some(Command::Round),
                Some(Command::Breaking),
                Some(Command::Break("networks:up/private".to_owned())),
                Some(Command::Mend("networks:up/private".to_owned())),
                Some(Command::Ask("ssh:reachable/private".to_owned())),
                Some(Command::Beyond("tests:the-clock-lasts-a-day".to_owned())),
                Some(Command::Reboot),
                Some(Command::Quorum),
                Some(Command::At(
                    "external".to_owned(),
                    std::net::Ipv4Addr::new(203, 0, 113, 3)
                )),
                Some(Command::Gone(Service::Dhcp)),
                Some(Command::Back(Service::Dhcp)),
                Some(Command::Gone(Service::Dns)),
                Some(Command::Back(Service::Dns)),
                Some(Command::Aired(false)),
                Some(Command::Aired(true)),
                Some(Command::Full),
                Some(Command::Way(std::net::Ipv4Addr::new(9, 9, 9, 9))),
                Some(Command::ReadOut(ReadOut::Tracked)),
                Some(Command::ReadOut(ReadOut::Memory)),
                Some(Command::ReadOut(ReadOut::Network)),
                Some(Command::Coverage(atomos_test_world::coverage::Ask {
                    unit: "greeter.service".to_owned(),
                    places: vec!["/srv/greeter".to_owned()],
                })),
            ]
        );
    }

    /// Verifies: REQ-TEST-2. Technique: partition. Oracle: specification (no port, a port, one that does not open).
    #[test]
    fn the_port_is_opened_for_both_ways_none_where_there_is_none_and_why_where_it_does_not_open() {
        let directory = tempfile::tempdir().expect("a directory");
        assert_eq!(
            super::opened(&directory.path().join("absent"), 2).map(|port| port.is_some()),
            Ok(false)
        );
        let path = directory.path().join("port");
        std::fs::write(&path, b"ask\n").expect("a file standing for the port");
        let port = super::opened(&path, 2).expect("opened").expect("a port");
        // Opened for reading and for writing, one descriptor.
        std::io::Write::write_all(&mut &port, b"x").expect("written");
        // A directory opens for no writing, each time tried.
        let why = super::opened(directory.path(), 2).expect_err("refused");
        assert!(
            why.starts_with(&format!("{} did not open: ", directory.path().display())),
            "{why}"
        );
    }

    #[test]
    fn the_read_outs_and_a_service_s_coverage_are_answered_by_one_call() {
        // Technique: partition of the commands, every line the
        // specification shows. Oracle: docs/boot/testd.md -- `tracked` is
        // answered with one line, the table's two counts or why the kernel
        // does not say them, and `memory` with its lines ended by `TESTD
        // memory done`, `network` with its lines ended by `TESTD network
        // done`; `coverage` of a service that never ran here, that none was
        // recorded; every other line is the daemon's own to answer, and
        // nothing is printed for it here. The machine read is one of no
        // files and of commands that print nothing, so that nothing of the
        // host is read.
        let absent = "/nonexistent/atomos-testd";
        let network = crate::network_state::Network {
            netfilter: absent,
            ruleset: &["printf", ""],
            neighbours: &["printf", ""],
        };
        let machine = crate::memory::Machine {
            showing: &["printf", ""],
            arcstats: absent,
            meminfo: absent,
            slabinfo: absent,
            root: absent,
            groups: absent,
        };
        for line in documented() {
            let asked = command(&line).expect("a command");
            let said = super::answered(&asked, (&network, &machine));
            match asked {
                Command::ReadOut(ReadOut::Tracked) => assert!(
                    said.starts_with("TESTD tracked ") && said.lines().count() == 1,
                    "{said:?}"
                ),
                Command::ReadOut(ReadOut::Memory) => assert!(
                    said.starts_with("TESTD memory ") && said.ends_with("TESTD memory done\n"),
                    "{said:?}"
                ),
                Command::ReadOut(ReadOut::Network) => assert!(
                    said.starts_with("TESTD network tracked failed\t")
                        && said.ends_with("TESTD network done\n"),
                    "{said:?}"
                ),
                Command::Coverage(ask) => assert!(
                    said.starts_with(&atomos_test_world::coverage::unrecorded(&ask.unit, ""))
                        && said.lines().count() == 1,
                    "{said:?}"
                ),
                _ => assert_eq!(said, "", "{line}"),
            }
            assert!(said.is_empty() || said.ends_with('\n'), "{said:?}");
        }
    }

    #[test]
    fn nothing_else_asks_for_anything() {
        assert_eq!(
            command("ask\r"),
            Some(Command::Round),
            "ended as a terminal ends it"
        );
        for other in [
            "",
            "ASK",
            " ask",
            "asks",
            "break ",
            "mend",
            "ask a b",
            "mend\ta",
            "touch a",
            "reboot now",
            "tracked now",
            "coverage",
            "coverage a.service now",
            "coverage a.service\tsrv/greeter",
            "at external",
            "at external nowhere",
            "at  203.0.113.3",
            "at external 203.0.113.3 now",
            "gone",
            "gone ntp",
            "back dns now",
            "gone DHCP",
        ] {
            assert_eq!(command(other), None, "{other:?}");
        }
    }
}
