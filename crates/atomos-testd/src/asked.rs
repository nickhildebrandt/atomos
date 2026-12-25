// SPDX-License-Identifier: Apache-2.0

//! Asked on its line (docs/boot/testd.md, "Asked on its line"): where whoever
//! runs the machine has a line to the daemon -- a port of QEMU's virtio
//! console -- what is asked there is done once the daemon has said
//! everything else: a round of every claim again, the breaking run, one claim
//! broken or mended, one claim asked. What it is for is the machine after
//! something was done to it, and two machines taking turns: the prober asks
//! what the machine broke.

use std::io::BufRead as _;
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
    /// `said`: the last round's lines said again, on the line itself -- what
    /// a console threw away of them, whole.
    Said,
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
/// off the air, a way out asked, the last round said again on the line --
/// or the prober's alone.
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
        | Command::Way(_)
        | Command::Said => String::new(),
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
            atomos_test_world::round::SAID => Some(Command::Said),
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

/// The daemon's end of its line, where what it is asked to say again is
/// said: a virtio port, which loses nothing written to it -- no terminal
/// that a reset flushes -- and which the harness that asked holds open.
pub(crate) struct Line<'a>(&'a mut dyn std::io::Write);

impl Line<'_> {
    /// `lines` said on the line, each ended, and handed on at once; where
    /// that fails, why, on the console.
    #[expect(
        clippy::print_stdout,
        reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
    )]
    pub(crate) fn say(&mut self, lines: &[String]) {
        if let Some(why) = self.said(lines) {
            println!("{why}");
        }
    }

    /// `lines` said on the line, and the console's line saying why not,
    /// where they could not be: `TESTD said failed`, a tab and why.
    fn said(&mut self, lines: &[String]) -> Option<String> {
        let mut text = String::new();
        for line in lines {
            text.push_str(line);
            text.push('\n');
        }
        self.0
            .write_all(text.as_bytes())
            .and_then(|()| self.0.flush())
            .err()
            .map(|why| format!("TESTD said failed\t{}", atomos_error::said(&why)))
    }
}

/// Hand every command read from the port to `handle`, with the port to say
/// what it is asked to say again on, for as long as the machine runs; at
/// once, where there is no port.
///
/// The port is opened once, for reading and writing, and kept open: closing
/// the guest's end throws away what arrived in it meanwhile, and a harness
/// that connects while it is closed again would lose its first line -- a
/// breaking run waiting for an answer to a line nobody read.
pub(crate) fn serve(mut handle: impl FnMut(Command, &mut Line<'_>)) {
    if !present() {
        return;
    }
    let port = loop {
        if let Ok(port) = opened(Path::new(PORT)) {
            break port;
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "the port opened again after a refused open: virtio_console refuses a port \
                      another opener holds or one not yet set up, and says nothing when it may \
                      be opened"
        )]
        std::thread::sleep(AGAIN);
    };
    let mut port = std::io::BufReader::new(port);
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
                    handle(asked, &mut Line(port.get_mut()));
                }
                line.clear();
            }
            Ok(_) => {}
        }
    }
}

/// The port at `path`, opened for reading what it is asked and writing
/// what it says again (`said`).
fn opened(path: &Path) -> Result<std::fs::File, std::io::Error> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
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
                Some(Command::Coverage(atomos_test_world::coverage::Ask {
                    unit: "greeter.service".to_owned(),
                    places: vec!["/srv/greeter".to_owned()],
                })),
                Some(Command::Said),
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
    fn what_it_is_asked_to_say_again_is_said_on_the_line_a_line_each() {
        // Technique: example-based, the port a buffer. Oracle: the lines,
        // each ended, in order.
        let mut port = Vec::new();
        super::Line(&mut port).say(&[
            "TESTD ok a:one [a:1]".to_owned(),
            "TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt".to_owned(),
        ]);
        assert_eq!(
            String::from_utf8(port).expect("text"),
            "TESTD ok a:one [a:1]\nTESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt\n"
        );
    }

    /// A port whose harness went away while it was written to: what was
    /// written taken, and handing it on refused.
    struct Gone;

    impl std::io::Write for Gone {
        fn write(&mut self, written: &[u8]) -> std::io::Result<usize> {
            Ok(written.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
    }

    #[test]
    fn the_port_is_opened_to_be_read_and_written_and_one_not_there_is_not() {
        // Technique: example-based over a file standing for the port.
        // Oracle: a line written through it is in the file, and a port not
        // there is refused.
        use std::io::Write as _;
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let port = temporary.path().join("port");
        std::fs::write(&port, "").expect("a port");
        let mut opened = super::opened(&port).expect("opened");
        opened.write_all(b"said\n").expect("written");
        assert_eq!(std::fs::read_to_string(&port).expect("read"), "said\n");
        assert!(super::opened(&temporary.path().join("gone")).is_err());
    }

    #[test]
    fn a_line_that_refuses_what_is_said_again_says_why_on_the_console() {
        // Technique: fault injection, the port refusing every write. Oracle:
        // the console's line, as the specification words it.
        assert_eq!(
            super::Line(&mut Gone).said(&["TESTD ok a:one [a:1]".to_owned()]),
            Some("TESTD said failed\tbroken pipe".to_owned())
        );
        // And the console told so, where the daemon is asked on its line.
        super::Line(&mut Gone).say(&["TESTD ok a:one [a:1]".to_owned()]);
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
