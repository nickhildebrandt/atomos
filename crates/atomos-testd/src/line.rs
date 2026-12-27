// SPDX-License-Identifier: Apache-2.0

//! The daemon's line from whoever runs the machine: each command it is
//! asked there dispatched ([`on_the_line`]) to what does it ([`Line`]) --
//! the machine itself ([`Machine`]), or a test's stand-in -- and answered
//! by its line. A module of the program's own, beside the library its fuzz
//! target links: what the machine answers on its line is text, as the
//! harness reads it.

use atomos_test_world::claim;

use crate::settling::Monotonic;
use crate::{answer, asked, breaking, fixtures, full, quorum, radios, systemd, way};

/// How long `systemctl reboot` is given to hand the reboot to systemd, which
/// is all it does before it returns.
const REBOOTING: std::time::Duration = std::time::Duration::from_secs(30);

/// Where this machine is read out: its connection table, and what each of
/// its parts held at most.
const READ_FROM: (&str, &crate::memory::Machine<'static>) =
    (crate::tracked::NETFILTER, &crate::memory::MACHINE);

/// What the daemon does for a command on its line: on the machine
/// ([`Machine`]), or a test's stand-in.
pub(crate) trait Line {
    /// Every claim asked again, a round of its own, the `rounds`th: said
    /// as it goes, its number first.
    fn round(&mut self, rounds: usize);
    /// Whether this boot asks for the breaking run.
    fn breaking_asked(&self) -> bool;
    /// The breaking run, said as it goes.
    fn breaking(&mut self);
    /// The claim `id` broken, or why not.
    fn broke(&mut self, id: &str) -> Result<(), String>;
    /// The claim `id` mended, or why not.
    fn mended(&mut self, id: &str) -> Result<(), String>;
    /// The machine started again, said first, as nothing is after -- or
    /// why it could not be.
    fn reboot(&mut self) -> Result<(), String>;
    /// Whether the other voters keep the quorum without this one, or why
    /// not.
    fn quorum(&mut self) -> Result<(), String>;
    /// The machine's access points on the air, `on`, or off it -- or why
    /// not.
    fn aired(&mut self, on: bool) -> Result<(), String>;
    /// Each place the machine writes to filled and emptied, said as it
    /// goes.
    fn full(&mut self);
    /// The way out `address` is reached by: its line.
    fn way(&mut self, address: std::net::Ipv4Addr) -> String;
    /// The claim `id` asked once: its line.
    fn asked_once(&mut self, id: &str) -> String;
    /// What any other command answers -- what the machine holds, read
    /// out; nothing, for the prober's -- whole.
    fn answered(&mut self, asked: &asked::Command) -> String;
}

/// What the daemon says on its line to `command`, done by `line`, rounds
/// counted in `rounds`: each line whole, ending in a newline -- nothing,
/// where what was done said its own as it went, or nothing is after.
pub(crate) fn on_the_line(
    command: asked::Command,
    rounds: &mut usize,
    line: &mut impl Line,
) -> String {
    let spoken = match command {
        // A round on the line is no start: its attacks are not made again.
        asked::Command::Round => {
            *rounds += 1;
            line.round(*rounds);
            return String::new();
        }
        asked::Command::Breaking if line.breaking_asked() => {
            line.breaking();
            return String::new();
        }
        asked::Command::Break(id) => said("broke", &id, line.broke(&id)),
        asked::Command::Mend(id) => said("mended", &id, line.mended(&id)),
        // Started again cleanly, as an operator would: the daemon answers
        // on the way up as at the first boot.
        asked::Command::Reboot => match line.reboot() {
            Ok(()) => return String::new(),
            Err(why) => format!("TESTD rebooting failed\t{why}"),
        },
        // Whether the other voters keep the quorum without this one, once
        // another member that was stopped goes on, waited for whole
        // (decision 0148, amended 2026-12-26).
        asked::Command::Quorum => said("quorum", "whole", line.quorum()),
        // Its access points, on a machine that joins a WLAN: off the air,
        // and on it again.
        asked::Command::Aired(on) => said("air", if on { "on" } else { "off" }, line.aired(on)),
        // Each place it writes to full, and emptied again (Q-265).
        asked::Command::Full => {
            line.full();
            return String::new();
        }
        // Which way out the world is reached by now (Q-272).
        asked::Command::Way(address) => line.way(address),
        // One claim asked once, as the round asks it: what a link carries
        // while a way out is gone (Q-274).
        asked::Command::Ask(id) => line.asked_once(&id),
        // What one call answers -- what the machine holds, read out: how
        // full its connection table is, around a flood (measurement 0097),
        // and what each part held at most, once a test asked everything of it
        // (decision 0099) -- said; the prober's commands, and the breaking
        // run on a boot that asks for none, nothing.
        asked => return line.answered(&asked),
    };
    format!("{spoken}\n")
}

/// The machine's own [`Line`]: its claims, those that held at the start,
/// the breakers the build wrote, the operator tests that fail on purpose,
/// and the claims broken one by one.
pub(crate) struct Machine<'a> {
    pub(crate) claims: &'a [claim::Claim],
    pub(crate) held: &'a [bool],
    pub(crate) breakers: &'a str,
    pub(crate) failing: &'a str,
    pub(crate) one_by_one: breaking::OneByOne,
}

#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
impl Line for Machine<'_> {
    fn round(&mut self, rounds: usize) {
        println!("TESTD round {rounds}");
        let _ = crate::round(
            self.claims,
            (&[], self.failing, false),
            &Monotonic,
            fixtures::ask,
        );
    }

    fn breaking_asked(&self) -> bool {
        breaking::asked(std::path::Path::new(breaking::CMDLINE))
    }

    fn breaking(&mut self) {
        let _ = breaking::run_over(self.claims, self.held, self.breakers, systemd::MACHINE);
    }

    fn broke(&mut self, id: &str) -> Result<(), String> {
        self.one_by_one.broke(self.claims, id)
    }

    fn mended(&mut self, id: &str) -> Result<(), String> {
        self.one_by_one.mended(id)
    }

    fn reboot(&mut self) -> Result<(), String> {
        println!("TESTD rebooting");
        rebooted(answer::output_within(&["systemctl", "reboot"], REBOOTING))
    }

    fn quorum(&mut self) -> Result<(), String> {
        quorum::whole()
    }

    fn aired(&mut self, on: bool) -> Result<(), String> {
        radios::aired(on)
    }

    fn full(&mut self) {
        full::fill_each();
    }

    fn way(&mut self, address: std::net::Ipv4Addr) -> String {
        way::told(address)
    }

    fn asked_once(&mut self, id: &str) -> String {
        crate::asked_once(self.claims, id)
    }

    fn answered(&mut self, asked: &asked::Command) -> String {
        asked::answered(asked, READ_FROM)
    }
}

/// What came of breaking or mending the claim `id`, as the daemon says it:
/// `TESTD <word> <id>`, and after a tab why nothing was, where nothing was.
fn said(word: &str, id: &str, came: Result<(), String>) -> String {
    match came {
        Ok(()) => format!("TESTD {word} {id}"),
        Err(why) => format!("TESTD {word} {id}\t{why}"),
    }
}

/// Whether `systemctl reboot` handed the reboot to systemd, as it `ran`:
/// what it complained of where it did not, or why it could not be run.
fn rebooted(ran: Result<answer::Ran, String>) -> Result<(), String> {
    match ran {
        Ok(ran) if ran.worked => Ok(()),
        Ok(ran) => Err(ran.said.trim().to_owned()),
        Err(why) => Err(why),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn what_came_of_a_break_is_said_with_why_nothing_was() {
        assert_eq!(super::said("broke", "dns:x", Ok(())), "TESTD broke dns:x");
        assert_eq!(
            super::said("mended", "dns:x", Err("no such claim".to_owned())),
            "TESTD mended dns:x\tno such claim"
        );
    }

    /// What a stand-in for the machine was asked to do on the daemon's
    /// line, a word each, and what it answers.
    #[derive(Default)]
    struct OnTheLine {
        done: Vec<String>,
        breaking: bool,
        refusing: bool,
    }

    impl OnTheLine {
        /// `what` done: refused, where the stand-in refuses.
        fn done(&mut self, what: String) -> Result<(), String> {
            self.done.push(what);
            if self.refusing {
                Err("refused".to_owned())
            } else {
                Ok(())
            }
        }
    }

    impl super::Line for OnTheLine {
        fn round(&mut self, rounds: usize) {
            let _ = self.done(format!("round {rounds}"));
        }
        fn breaking_asked(&self) -> bool {
            self.breaking
        }
        fn breaking(&mut self) {
            let _ = self.done("breaking".to_owned());
        }
        fn broke(&mut self, id: &str) -> Result<(), String> {
            self.done(format!("broke {id}"))
        }
        fn mended(&mut self, id: &str) -> Result<(), String> {
            self.done(format!("mended {id}"))
        }
        fn reboot(&mut self) -> Result<(), String> {
            self.done("reboot".to_owned())
        }
        fn quorum(&mut self) -> Result<(), String> {
            self.done("quorum".to_owned())
        }
        fn aired(&mut self, on: bool) -> Result<(), String> {
            self.done(format!("aired {on}"))
        }
        fn full(&mut self) {
            let _ = self.done("full".to_owned());
        }
        fn way(&mut self, address: std::net::Ipv4Addr) -> String {
            let _ = self.done(format!("way {address}"));
            format!("TESTD way {address} wire")
        }
        fn asked_once(&mut self, id: &str) -> String {
            let _ = self.done(format!("asked {id}"));
            format!("TESTD ok {id}")
        }
        fn answered(&mut self, asked: &crate::asked::Command) -> String {
            let _ = self.done(format!("answered {asked:?}"));
            "read out\n".to_owned()
        }
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// The machine's own line, where nothing of a machine is: a round of
    /// no claims, no breaking run asked for, nothing to break or mend, no
    /// quorum, no WLAN, the way to the loopback and a claim not there --
    /// each said as the daemon says it, and nothing answered for a command
    /// another answers. A reboot is said handed over only where systemctl
    /// worked; else what it complained of, or why it could not be run.
    ///
    /// The cases: each command the machine does -- the breaking run of no
    /// claims among them -- but the reboot and filling, which act on the
    /// machine itself; a reboot handed over, refused, and not run.
    ///
    /// Decided by: `Machine`'s `Line` and `rebooted`.
    #[test]
    fn the_machine_s_own_line_says_what_it_did_and_why_not() {
        use super::Line as _;
        use crate::answer::Ran;
        let mut machine = super::Machine {
            claims: &[],
            held: &[],
            breakers: "",
            failing: "",
            one_by_one: crate::breaking::OneByOne::new("", crate::systemd::MACHINE),
        };
        machine.round(2);
        machine.breaking();
        assert!(!machine.breaking_asked(), "no breaking run asked of a host");
        assert_eq!(machine.broke("dns:x"), Err("no such claim".to_owned()));
        assert_eq!(machine.mended("dns:x"), Err("it is not broken".to_owned()));
        let why = machine.quorum().expect_err("no etcd here");
        assert!(why.contains("could not be read"), "{why}");
        assert_eq!(
            machine.aired(false),
            Err("the machine joins no WLAN the test stands for".to_owned())
        );
        let way = machine.way(std::net::Ipv4Addr::LOCALHOST);
        assert!(way.starts_with("TESTD way 127.0.0.1 "), "{way}");
        assert_eq!(
            machine.asked_once("dns:x"),
            "TESTD failed dns:x [-]\tnot asked: no such claim"
        );
        assert_eq!(machine.answered(&crate::asked::Command::Round), "");
        assert_eq!(super::rebooted(Ok(Ran::stood_in(true, "", ""))), Ok(()));
        assert_eq!(
            super::rebooted(Ok(Ran::stood_in(false, "", "Access denied\n"))),
            Err("Access denied".to_owned())
        );
        assert_eq!(
            super::rebooted(Err("systemctl could not be started".to_owned())),
            Err("systemctl could not be started".to_owned())
        );
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// Each command on the daemon's line is done by what it names and
    /// answered by its line (docs/boot/testd.md): a round counted on; a
    /// break, a mend, the quorum and the air said with why where refused;
    /// a reboot said only where it could not be; the breaking run only
    /// where the boot asks for it, and answered as any other command where
    /// not; what says its own lines -- a round, the breaking run, filling
    /// -- answered by nothing more.
    ///
    /// The cases: every command, done; each that can be refused, refused;
    /// the breaking run not asked for.
    ///
    /// Decided by: `on_the_line`'s arms.
    #[test]
    fn each_command_on_the_line_is_done_by_what_it_names_and_answered_by_its_line() {
        use crate::asked::Command;
        let wire = std::net::Ipv4Addr::new(192, 0, 2, 1);
        let commands = || {
            [
                Command::Round,
                Command::Breaking,
                Command::Break("dns:x".to_owned()),
                Command::Mend("dns:x".to_owned()),
                Command::Reboot,
                Command::Quorum,
                Command::Aired(false),
                Command::Full,
                Command::Way(wire),
                Command::Ask("dns:x".to_owned()),
                Command::Round,
            ]
        };
        let answered = |line: &mut OnTheLine| {
            let mut rounds = 1;
            commands()
                .into_iter()
                .map(|command| super::on_the_line(command, &mut rounds, &mut *line))
                .collect::<Vec<_>>()
        };
        let mut done = OnTheLine {
            breaking: true,
            ..OnTheLine::default()
        };
        assert_eq!(
            answered(&mut done),
            [
                "",
                "",
                "TESTD broke dns:x\n",
                "TESTD mended dns:x\n",
                "",
                "TESTD quorum whole\n",
                "TESTD air off\n",
                "",
                "TESTD way 192.0.2.1 wire\n",
                "TESTD ok dns:x\n",
                "",
            ]
        );
        assert_eq!(
            done.done,
            [
                "round 2",
                "breaking",
                "broke dns:x",
                "mended dns:x",
                "reboot",
                "quorum",
                "aired false",
                "full",
                "way 192.0.2.1",
                "asked dns:x",
                "round 3",
            ]
        );
        let mut refused = OnTheLine {
            refusing: true,
            ..OnTheLine::default()
        };
        let lines = answered(&mut refused);
        assert_eq!(
            lines[1..7],
            [
                "read out\n",
                "TESTD broke dns:x\trefused\n",
                "TESTD mended dns:x\trefused\n",
                "TESTD rebooting failed\trefused\n",
                "TESTD quorum whole\trefused\n",
                "TESTD air off\trefused\n",
            ]
        );
        assert_eq!(refused.done[1], "answered Breaking", "not run, answered");
    }
}
