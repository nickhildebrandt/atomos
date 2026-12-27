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
    /// `alone`: the machine started again as [`Command::Reboot`] does, its
    /// next start marked as one whose cluster's other members are gone, so
    /// that it asks none of the cluster's claims (decision 0148, amended
    /// 2026-12-27; `crate::alone`).
    Alone,
    /// `state <unit>`: the unit's state as systemd says it, `ActiveState` --
    /// what the harness reads of k3s while its cluster's other members are
    /// gone, and once one is back.
    State(String),
    /// `ready <unit>`: the unit's start waited for, systemd's word that it
    /// started, as long as a claim that takes the voter waits -- what the
    /// harness waits for of k3s once a member of its cluster is back.
    Ready(String),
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
    /// `woken <unit> <seconds>`: what the unit's processes were woken for
    /// over that span of the machine's own time -- asked of the health watch
    /// on an idle router (measurement 0373) -- which the daemon answers
    /// itself once the span is out.
    Woken(String, u64),
    /// A test's step's: [`Stepping`] answers it.
    Step(StepCommand),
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
        | Command::Alone
        | Command::State(_)
        | Command::Ready(_)
        | Command::Quorum
        | Command::At(..)
        | Command::Gone(_)
        | Command::Back(_)
        | Command::Full
        | Command::Aired(_)
        | Command::Way(_)
        | Command::Woken(..)
        | Command::Step(_) => String::new(),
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
            atomos_test_world::answer::ALONE => Some(Command::Alone),
            "quorum" => Some(Command::Quorum),
            "full" => Some(Command::Full),
            "tracked" => Some(Command::ReadOut(ReadOut::Tracked)),
            "memory" => Some(Command::ReadOut(ReadOut::Memory)),
            "network" => Some(Command::ReadOut(ReadOut::Network)),
            "mark" => Some(Command::Step(StepCommand::Mark)),
            _ => None,
        },
        Some(("way", address)) => Some(Command::Way(address.parse().ok()?)),
        Some(("woken", rest)) => {
            let (unit, seconds) = rest.split_once(' ')?;
            if !crate::woken::named(unit) {
                return None;
            }
            Some(Command::Woken(
                unit.to_owned(),
                crate::woken::span(seconds)?,
            ))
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
                "restart" => Some(Command::Step(StepCommand::Restart(id))),
                atomos_test_world::answer::STATE => Some(Command::State(id)),
                atomos_test_world::answer::READY => Some(Command::Ready(id)),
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
    use super::{Command, ReadOut, Service, StepCommand, Stepping, command};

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
                Some(Command::Alone),
                Some(Command::Quorum),
                Some(Command::State("k3s.service".to_owned())),
                Some(Command::Ready("k3s.service".to_owned())),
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
                Some(Command::Woken("atomos-node-health.service".to_owned(), 600)),
                Some(Command::Step(StepCommand::Mark)),
                Some(Command::Step(StepCommand::Restart(
                    "readings.service".to_owned()
                ))),
            ]
        );
    }

    /// A count asked is read by its reader and said as its line: a unit
    /// with no control group as why it cannot be counted.
    #[test]
    fn a_count_asked_is_said_by_its_reader() {
        let unit = "atomos-no-such-unit.service";
        let woken = crate::woken::said(
            unit,
            crate::woken::measured(
                std::path::Path::new(crate::woken::UNITS),
                std::path::Path::new(crate::woken::PROCESSES),
                unit,
                1,
                crate::woken::paused,
            ),
        );
        assert!(
            woken.starts_with("TESTD woken failed\t")
                && woken.contains("atomos-no-such-unit.service/cgroup.threads"),
            "{woken}"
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
            "alone now",
            "state",
            "state a.service b.service",
            "ready",
            "ready a.service b.service",
            "tracked now",
            "coverage",
            "coverage a.service now",
            "coverage a.service\tsrv/greeter",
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
        // Each mark syncs the journal first (`--sync`, the first and the
        // third run), then reads its end: a cursor the first time, none the
        // second.
        let (_directory, journalctl) = crate::journal::tests::counting(
            "journalctl",
            "case $1 in --sync) ;; *) case $n in 2) echo '-- cursor: s=1;i=2' ;; *) echo 'no \
             cursor' ;; esac ;; esac",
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
