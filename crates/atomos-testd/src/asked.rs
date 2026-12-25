// SPDX-License-Identifier: Apache-2.0

//! Asked on its line (docs/boot/testd.md, "Asked on its line"): where whoever
//! runs the machine has a line to the daemon -- a port of QEMU's virtio
//! console -- what is asked there is done once the daemon has said
//! everything else: a round of every claim again, the breaking run, one claim
//! broken or mended, one claim asked. What it is for is the machine after
//! something was done to it, and two machines taking turns: the prober asks
//! what the machine broke.

use std::io::BufRead as _;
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
    /// `tracked` and `woken <unit> <seconds>`: what the machine counts,
    /// read where only it sees it.
    Counted(Count),
    /// A test's step's: [`Stepping`] answers it.
    Step(StepCommand),
}

/// What the machine counts, asked on its line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Count {
    /// `tracked`: how many connections the kernel's table holds, and how
    /// many it may -- asked before and after the prober floods the machine
    /// (measurement 0097).
    Tracked,
    /// `woken <unit> <seconds>`: what the unit's processes were woken for
    /// over that span of the machine's own time -- asked of the health watch
    /// on an idle router (measurement 0373).
    Woken(String, u64),
}

impl Count {
    /// The count read where the machine keeps it, as the line that says it.
    pub(crate) fn said(&self) -> String {
        match self {
            Self::Tracked => crate::tracked::said(crate::tracked::read(crate::tracked::NETFILTER)),
            Self::Woken(unit, seconds) => crate::woken::said(
                unit,
                crate::woken::measured(
                    std::path::Path::new(crate::woken::UNITS),
                    std::path::Path::new(crate::woken::PROCESSES),
                    unit,
                    *seconds,
                    crate::woken::paused,
                ),
            ),
        }
    }
}

/// What a line asks for among a test's steps (decision 0277 §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StepCommand {
    /// `mark`: where the journal ends now, kept -- taken just before an act
    /// among a test's steps, so that a step's `journal` asked after it
    /// reads the lines logged since.
    Mark,
    /// `restart <unit>`: the unit restarted, as `systemctl restart` restarts
    /// it -- an act among a test's steps.
    Restart(String),
}

/// What the daemon keeps of a test's steps between the lines that ask them
/// (decision 0277 §3): where the journal ended at the last mark.
#[derive(Debug, Default)]
pub(crate) struct Stepping {
    marked: Option<String>,
}

impl Stepping {
    /// Where the journal ended at the last mark that found its end: what a
    /// step's `journal` asked after it reads from. None before the first.
    pub(crate) fn marked(&self) -> Option<&str> {
        self.marked.as_deref()
    }

    /// The line that answers `command`: the journal's end read by
    /// `journalctl` and kept, `TESTD marked`; the unit restarted by
    /// `restart`, `TESTD restarted <unit>` -- each with why not after a tab,
    /// where it was not. A mark that could not be read keeps the one before.
    pub(crate) fn answered(
        &mut self,
        command: StepCommand,
        journalctl: &str,
        restart: &dyn Fn(&str) -> Result<(), String>,
    ) -> String {
        let (said, came) = match command {
            StepCommand::Mark => (
                "TESTD marked".to_owned(),
                crate::journal::cursor(journalctl, crate::answer::PATIENCE)
                    .map(|cursor| self.marked = Some(cursor)),
            ),
            StepCommand::Restart(unit) => {
                let came = restart(&unit);
                (format!("TESTD restarted {unit}"), came)
            }
        };
        match came {
            Ok(()) => said,
            Err(why) => format!("{said}\t{why}"),
        }
    }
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

/// What `line` asks for, if anything: a word, and an id after it where the
/// word takes one.
pub(crate) fn command(line: &str) -> Option<Command> {
    let line = line.trim_end_matches('\r');
    match line.split_once(' ') {
        None => match line {
            "ask" => Some(Command::Round),
            "break" => Some(Command::Breaking),
            "reboot" => Some(Command::Reboot),
            "full" => Some(Command::Full),
            "tracked" => Some(Command::Counted(Count::Tracked)),
            "mark" => Some(Command::Step(StepCommand::Mark)),
            _ => None,
        },
        Some(("way", address)) => Some(Command::Way(address.parse().ok()?)),
        Some(("woken", rest)) => {
            let (unit, seconds) = rest.split_once(' ')?;
            if !crate::woken::named(unit) {
                return None;
            }
            Some(Command::Counted(Count::Woken(
                unit.to_owned(),
                crate::woken::span(seconds)?,
            )))
        }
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
        Some((word, id)) if !id.is_empty() && !id.contains(char::is_whitespace) => {
            let id = id.to_owned();
            match word {
                "break" => Some(Command::Break(id)),
                "mend" => Some(Command::Mend(id)),
                "ask" => Some(Command::Ask(id)),
                "beyond" => Some(Command::Beyond(id)),
                "restart" => Some(Command::Step(StepCommand::Restart(id))),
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

/// Hand every command read from the port to `handle`, for as long as the
/// machine runs; at once, where there is no port.
///
/// The port is opened once and kept open: closing the guest's end throws
/// away what arrived in it meanwhile, and a harness that connects while it
/// is closed again would lose its first line -- a breaking run waiting for
/// an answer to a line nobody read.
pub(crate) fn serve(mut handle: impl FnMut(Command)) {
    if !present() {
        return;
    }
    let port = loop {
        if let Ok(port) = std::fs::File::open(PORT) {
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
    use super::{Command, Count, Service, StepCommand, Stepping, command};

    /// The lines the specification shows, read from it.
    fn documented() -> Vec<&'static str> {
        include_str!("../../../docs/boot/testd.md")
            .lines()
            .skip_while(|line| *line != "### Asked on its line")
            .skip_while(|line| *line != "```")
            .skip(1)
            .take_while(|line| *line != "```")
            .collect()
    }

    #[test]
    fn the_lines_the_specification_shows_are_read_as_what_it_says_they_ask() {
        assert_eq!(
            documented().into_iter().map(command).collect::<Vec<_>>(),
            [
                Some(Command::Round),
                Some(Command::Breaking),
                Some(Command::Break("networks:up/private".to_owned())),
                Some(Command::Mend("networks:up/private".to_owned())),
                Some(Command::Ask("ssh:reachable/private".to_owned())),
                Some(Command::Beyond("tests:the-clock-lasts-a-day".to_owned())),
                Some(Command::Reboot),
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
                Some(Command::Counted(Count::Tracked)),
                Some(Command::Counted(Count::Woken(
                    "atomos-node-health.service".to_owned(),
                    600
                ))),
                Some(Command::Step(StepCommand::Mark)),
                Some(Command::Step(StepCommand::Restart(
                    "readings.service".to_owned()
                ))),
            ]
        );
    }

    /// A count asked is read by its reader and said as its line: the
    /// table's whatever the machine's kernel says of it, and a unit with no
    /// control group as why it cannot be counted.
    #[test]
    fn a_count_asked_is_said_by_its_reader() {
        assert!(Count::Tracked.said().starts_with("TESTD tracked "));
        let woken = Count::Woken("atomos-no-such-unit.service".to_owned(), 1).said();
        assert!(
            woken.starts_with("TESTD woken failed\t")
                && woken.contains("atomos-no-such-unit.service/cgroup.threads"),
            "{woken}"
        );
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
            "woken",
            "woken atomos-node-health.service",
            "woken atomos-node-health.service 0",
            "woken a/b 600",
            "woken .. 600",
            "woken atomos-node-health.service 600 now",
            "at external",
            "at external nowhere",
            "at  203.0.113.3",
            "at external 203.0.113.3 now",
            "gone",
            "gone ntp",
            "back dns now",
            "gone DHCP",
            "mark now",
            "restart",
            "restart ",
            "restart a b",
        ] {
            assert_eq!(command(other), None, "{other:?}");
        }
    }

    /// Requirement Q-187 (asked on its line, where whoever runs the machine
    /// has one): without a line -- a harness that gave the daemon none --
    /// nothing is asked, and the daemon goes on at once. Oracle:
    /// docs/boot/testd.md, "Asked on its line".
    #[test]
    fn without_a_line_nothing_is_asked_and_the_daemon_goes_on() {
        assert!(
            !super::present(),
            "no machine the tests run on has the daemon's line"
        );
        super::serve(|command| panic!("{command:?} asked on no line"));
    }

    /// Requirement decision 0277 §3: state transition of the daemon's
    /// steps -- marked, a mark that could not be read keeping the one
    /// before, a unit restarted and one not. Oracle: the line format of
    /// docs/boot/testd.md.
    #[test]
    fn a_mark_keeps_the_journal_s_end_and_a_restart_says_whether_it_was_done() {
        let mut stepping = Stepping::default();
        assert_eq!(stepping.marked(), None);
        let never = |_: &str| -> Result<(), String> { panic!("nothing is restarted") };
        let (_directory, journalctl) = crate::journal::tests::counting(
            "journalctl",
            "case $n in 1) echo '-- cursor: s=1;i=2' ;; *) echo 'no cursor' ;; esac",
        );
        assert_eq!(
            stepping.answered(StepCommand::Mark, &journalctl, &never),
            "TESTD marked"
        );
        assert_eq!(stepping.marked(), Some("s=1;i=2"));
        let refused = stepping.answered(StepCommand::Mark, &journalctl, &never);
        assert!(refused.starts_with("TESTD marked\t"), "{refused}");
        assert!(refused.contains("said no cursor"), "{refused}");
        assert_eq!(stepping.marked(), Some("s=1;i=2"));
        let restart = |unit: &str| -> Result<(), String> {
            if unit == "readings.service" {
                Ok(())
            } else {
                Err(format!("{unit} not loaded"))
            }
        };
        let none = "/nonexistent/journalctl";
        assert_eq!(
            stepping.answered(
                StepCommand::Restart("readings.service".to_owned()),
                none,
                &restart
            ),
            "TESTD restarted readings.service"
        );
        assert_eq!(
            stepping.answered(StepCommand::Restart("x.service".to_owned()), none, &restart),
            "TESTD restarted x.service\tx.service not loaded"
        );
        assert_eq!(stepping.marked(), Some("s=1;i=2"));
    }
}
