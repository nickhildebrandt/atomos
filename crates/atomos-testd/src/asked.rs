// SPDX-License-Identifier: Apache-2.0

//! Asked on its line (docs/boot/testd.md, "Asked on its line"): where whoever
//! runs the machine has a line to the daemon -- a port of QEMU's virtio
//! console -- what is asked there is done once the daemon has said
//! everything else: a round of every claim again, the breaking run, one claim
//! broken or mended, one claim asked. What it is for is the machine after
//! something was done to it, and two machines taking turns: the prober asks
//! what the machine broke.

use std::io::BufRead;
use std::ops::ControlFlow;
use std::path::Path;
use std::time::Duration;

/// The port the harness asks on: QEMU's `virtserialport` of this name, which
/// udev links here.
pub(crate) const PORT: &str = concat!(
    "/dev/virtio-ports/",
    atomos_namespace::reverse_domain!("testd")
);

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
/// `from` (its connection table and its parts, as `crate::read_out` reads
/// them), a service's code coverage -- each line ended. Nothing for every
/// command the daemon answers itself -- a round, a claim broken, mended or
/// asked, the machine rebooted, its cluster's quorum asked, filled or taken
/// off the air, a way out asked -- or the prober's alone.
pub(crate) fn answered(asked: &Command, from: (&str, &crate::memory::Machine<'_>)) -> String {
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

/// Whether whoever runs the machine gave the daemon a line, at `port`.
pub(crate) fn present(port: &Path) -> bool {
    std::fs::metadata(port).is_ok()
}

/// Hand every command read from the port to `handle`, for as long as the
/// machine runs; at once, where there is no port.
///
/// The port is opened once and kept open: closing the guest's end throws
/// away what arrived in it meanwhile, and a harness that connects while it
/// is closed again would lose its first line -- a breaking run waiting for
/// an answer to a line nobody read.
pub(crate) fn serve(mut handle: impl FnMut(Command)) {
    // The same pause waits after a refused open: virtio_console refuses a
    // port another opener holds or one not yet set up, and says nothing when
    // it may be opened.
    #[expect(
        clippy::disallowed_methods,
        reason = "debt (ci/polls.tsv): a poll of the harness's end of the port coming back; the event \
                  would be the SIGIO virtio_console sends when the host opens its \
                  end (F_SETOWN, O_ASYNC)"
    )]
    let pause = std::thread::sleep;
    serve_at(Path::new(PORT), pause, |asked| {
        handle(asked);
        ControlFlow::Continue(())
    });
}

/// [`serve`], of the port at `port`, paused by `pause` while it cannot be
/// opened and while nobody is on its other end, until `handle` says it is
/// done.
fn serve_at(
    port: &Path,
    mut pause: impl FnMut(Duration),
    handle: impl FnMut(Command) -> ControlFlow<()>,
) {
    if !present(port) {
        return;
    }
    let file = opened(|| std::fs::File::open(port), &mut pause);
    served(std::io::BufReader::new(file), pause, handle);
}

/// What `open` opens, asked again [`AGAIN`] later, paused by `pause`, until
/// it does: the port's other end not there yet, or gone and coming back.
fn opened<T>(
    mut open: impl FnMut() -> Result<T, std::io::Error>,
    mut pause: impl FnMut(Duration),
) -> T {
    loop {
        if let Ok(port) = open() {
            return port;
        }
        pause(AGAIN);
    }
}

/// Every command read from `port` handed to `handle`, a line at a time,
/// until `handle` says it is done: a port with nobody on its other end
/// reads as ended, and is read again [`AGAIN`] later, paused by `pause`,
/// once the harness's end is back, a line begun kept.
fn served(
    mut port: impl BufRead,
    mut pause: impl FnMut(Duration),
    mut handle: impl FnMut(Command) -> ControlFlow<()>,
) {
    let mut line = String::new();
    loop {
        match port.read_line(&mut line) {
            // A port with nobody on the other end reads as ended: read again
            // once the harness's end is back, a line begun kept.
            Ok(0) | Err(_) => pause(AGAIN),
            Ok(_) if line.ends_with('\n') => {
                if let Some(asked) = command(line.trim_end_matches('\n'))
                    && handle(asked).is_break()
                {
                    return;
                }
                line.clear();
            }
            Ok(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io::Read;
    use std::ops::ControlFlow;

    use super::{AGAIN, Command, ReadOut, Service, command, opened, present, serve_at, served};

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
                Some(Command::Coverage(atomos_test_world::coverage::Ask {
                    unit: "greeter.service".to_owned(),
                    places: vec!["/srv/greeter".to_owned()],
                })),
            ]
        );
    }

    #[test]
    fn the_read_outs_and_a_service_s_coverage_are_answered_by_one_call() {
        // Technique: partition of the commands, every line the
        // specification shows. Oracle: docs/boot/testd.md -- `tracked` is
        // answered with one line, the table's two counts or why the kernel
        // does not say them, and `memory` with its lines ended by `TESTD
        // memory done`; `coverage` of a service that never ran here, that
        // none was recorded; every other line is the daemon's own to answer,
        // and nothing is printed for it here. The machine read is one of no
        // files, so that nothing of the host is read.
        let absent = "/nonexistent/atomos-testd";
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
            let said = super::answered(&asked, (absent, &machine));
            match asked {
                Command::ReadOut(ReadOut::Tracked) => assert!(
                    said.starts_with("TESTD tracked ") && said.lines().count() == 1,
                    "{said:?}"
                ),
                Command::ReadOut(ReadOut::Memory) => assert!(
                    said.starts_with("TESTD memory ") && said.ends_with("TESTD memory done\n"),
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

    /// Technique: partition. Oracle: relation.
    ///
    /// docs/boot/testd.md, "Asked on its line": `gone` and `back` name a service by its word.
    ///
    /// The cases: every service.
    ///
    /// Decided by: the line read back -- a word said is the service it names.
    #[test]
    fn a_service_s_word_is_read_back_as_that_service() {
        for service in [Service::Dhcp, Service::Dns] {
            assert_eq!(
                command(&format!("gone {}", service.word())),
                Some(Command::Gone(service))
            );
            assert_eq!(
                command(&format!("back {}", service.word())),
                Some(Command::Back(service))
            );
        }
        assert_eq!(Service::Dhcp.word(), "dhcp");
        assert_eq!(Service::Dns.word(), "dns");
    }

    /// Technique: partition. Oracle: observation.
    ///
    /// The daemon is asked on its line only where it has one.
    ///
    /// The cases: a port that is there and one that is not.
    ///
    /// Decided by: the file system's word on the path.
    #[test]
    fn a_line_is_present_where_its_port_is() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-testd-port-")
            .tempdir()
            .expect("a directory of the test's own");
        let port = temporary.path().join("org.atomos.testd");
        assert!(!present(&port));
        std::fs::write(&port, "").expect("written");
        assert!(present(&port));
    }

    /// Technique: state-transition. Oracle: specification.
    ///
    /// The port is opened once its other end is there, however long that takes.
    ///
    /// The cases: refused, refused, opened.
    ///
    /// Decided by: the opening asked again until it opens, and not after, a
    /// pause of [`AGAIN`] after each refusal.
    #[test]
    fn a_port_not_there_yet_is_opened_once_it_is() {
        let mut asked = 0;
        let mut paused = Vec::new();
        let port = opened(
            || {
                asked += 1;
                if asked < 3 {
                    Err(std::io::Error::from(std::io::ErrorKind::NotFound))
                } else {
                    Ok("the port")
                }
            },
            |pause| paused.push(pause),
        );
        assert_eq!((port, asked), ("the port", 3));
        assert_eq!(paused, [AGAIN, AGAIN]);
    }

    /// A port that hands its reader each read in turn: some bytes, nothing
    /// (its other end gone), or a failure.
    struct Scripted(VecDeque<Option<&'static str>>);

    impl Read for Scripted {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            match self.0.pop_front() {
                Some(Some(bytes)) => {
                    buffer[..bytes.len()].copy_from_slice(bytes.as_bytes());
                    Ok(bytes.len())
                }
                Some(None) => Err(std::io::Error::other("the harness's end is gone")),
                None => Ok(0),
            }
        }
    }

    /// Technique: state-transition. Oracle: specification.
    ///
    /// docs/boot/testd.md, "Asked on its line": each whole line is a command, a line begun
    /// before the harness's end went is finished when it is back, and a line that asks nothing
    /// is passed over.
    ///
    /// The cases: a line, the end gone with nothing begun, a line begun, the end gone, the line
    /// finished, a line of nothing, the last.
    ///
    /// Decided by: the commands the specification's lines ask, in order.
    #[test]
    fn whole_lines_are_commands_and_a_line_begun_is_finished_after_a_gap() {
        let port = Scripted(VecDeque::from([
            Some("ask\n"),
            Some(""),
            Some("mend networks:up"),
            Some(""),
            None,
            Some("/private\n"),
            Some("touch a\n"),
            Some("break b\n"),
        ]));
        let mut handed = Vec::new();
        let mut paused = 0;
        served(
            std::io::BufReader::new(port),
            |_| paused += 1,
            |asked| {
                let last = asked == Command::Break("b".to_owned());
                handed.push(asked);
                if last {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            },
        );
        assert_eq!(
            handed,
            [
                Command::Round,
                Command::Mend("networks:up/private".to_owned()),
                Command::Break("b".to_owned()),
            ]
        );
        // Paused where a read ended with nothing new: the end gone with
        // nothing begun, and the failure. The end gone after a line begun
        // ends that read with what was begun, kept for the next.
        assert_eq!(paused, 2);
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// docs/boot/testd.md, "Asked on its line": where there is no line nothing is asked and the
    /// daemon goes on at once; where there is one, what is asked on it is done.
    ///
    /// The cases: a port that is not there and one that holds two lines.
    ///
    /// Decided by: the commands the lines ask, and none where there is no port.
    #[test]
    fn a_port_is_served_where_it_is_and_nothing_is_asked_where_it_is_not() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-testd-serve-")
            .tempdir()
            .expect("a directory of the test's own");
        let port = temporary.path().join("org.atomos.testd");
        serve_at(
            &port,
            |_| panic!("paused where there is no line"),
            |asked| panic!("{asked:?} asked where there is no line"),
        );
        std::fs::write(&port, "ask\nbreak b\n").expect("written");
        let mut handed = Vec::new();
        serve_at(
            &port,
            |_| {},
            |asked| {
                handed.push(asked);
                if handed.len() == 2 {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            },
        );
        assert_eq!(handed, [Command::Round, Command::Break("b".to_owned())]);
    }
}
