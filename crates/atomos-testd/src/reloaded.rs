// SPDX-License-Identifier: Apache-2.0

//! A lease's name still answered once the resolver was reloaded
//! (`reloaded <name>` on the daemon's line, docs/boot/testd.md): the
//! machine's half of `networks:lease_names_reloaded`, which `atomos test`
//! asks once the prober's client holds the name (decision 0076).
//!
//! Unbound forgets every name it was told when it reloads; systemd hands
//! the reload on to the service that names the leases once Unbound's own is
//! done (`ReloadPropagatedFrom=`), as a job of its own, which
//! `systemctl reload` does not wait for. The name is asked once that job
//! is done too: a transient unit ordered after the service is started and
//! waited for, and systemd starts it only once no job of the service's is
//! left in its queue -- systemd's own word, and no clock.

use std::net::Ipv4Addr;
use std::time::Duration;

use crate::answer::output_within;
use crate::asked;
use crate::transcript::Transcript;

/// The resolver's unit.
const RESOLVER: &str = "unbound.service";

/// The unit of the service that names the leases, whose reload systemd
/// queues once the resolver's is done.
const NAMING: &str = "atomos-lease-names.service";

/// Where the resolver answers the machine itself.
const LOOPBACK: &str = "@127.0.0.1";

/// How long the resolver's reload may take: Unbound reads its whole
/// configuration again, a validator's trust anchors among it, and says it
/// is ready again; a loaded host's minute.
const RELOADING: Duration = Duration::from_mins(1);

/// How long the service that names the leases may take to finish the
/// reload systemd queued for it -- every name told again -- and the
/// transient unit ordered after it to run: as long as a reload may.
const PROPAGATED: Duration = RELOADING;

/// How long the resolver has to answer a question: `dig`'s two tries of
/// two seconds, and room.
const ANSWERING: Duration = Duration::from_secs(10);

/// What runs a command within a time and hears what it printed, or why it
/// failed: [`run`], or a test's stand-in.
type Runner<'a> = &'a dyn Fn(&[&str], Duration) -> Result<String, String>;

/// `argv` run within `within`: what it printed, where it ended well, and
/// otherwise how it ended and what it said.
fn run(argv: &[&str], within: Duration) -> Result<String, String> {
    let ran = output_within(argv, within)?;
    if ran.worked {
        Ok(ran.printed)
    } else {
        Err(format!(
            "{} exited with {}: {}",
            argv.join(" "),
            ran.status(),
            ran.said.trim()
        ))
    }
}

/// What the daemon serves its line by: `reloaded <name>` answered here,
/// its line said into `transcript` as the daemon says every line
/// ([`Transcript::say`]), of the machine's own resolver and systemd; every
/// other command handed to `answer`.
pub(crate) fn serving(
    transcript: &Transcript,
    answer: impl FnMut(asked::Command),
) -> impl FnMut(asked::Command) {
    served(&run, |line| transcript.say(line), answer)
}

/// [`serving`]: the machine asked by `runner`, each line said by `say`.
fn served(
    runner: Runner<'_>,
    mut say: impl FnMut(&str),
    mut answer: impl FnMut(asked::Command),
) -> impl FnMut(asked::Command) {
    move |command| match command {
        asked::Command::Reloaded(name) => say(&said(&name, runner)),
        other => answer(other),
    }
}

/// The line that answers `reloaded <name>`: `TESTD reloaded <name>` where
/// the name is answered after the reload as before it, and otherwise the
/// same and, after a tab, why not -- the daemon's one reply
/// ([`atomos_test_world::said::Reply`]).
fn said(name: &str, runner: Runner<'_>) -> String {
    atomos_test_world::said::Reply::new(
        atomos_test_world::said::Act::Reloaded,
        name,
        reloaded(name, runner),
    )
    .written()
}

/// Whether the resolver, reloaded, answers `name` once systemd's reload of
/// the service that names the leases is done, with what it answered it
/// before: none of it where it answered nothing before -- there was no
/// lease's name to see reloaded.
fn reloaded(name: &str, runner: Runner<'_>) -> Result<(), String> {
    let before = answered(name, runner)?;
    if before.is_empty() {
        return Err(format!(
            "{name} is answered with nothing before the resolver is reloaded: no lease holds \
             it, and nothing is asked"
        ));
    }
    runner(&["systemctl", "reload", RESOLVER], RELOADING)?;
    let after = format!("After={NAMING}");
    runner(
        &[
            "systemd-run",
            "--wait",
            "--quiet",
            "--collect",
            "--property",
            &after,
            "/usr/bin/true",
        ],
        PROPAGATED,
    )?;
    let again = answered(name, runner)?;
    if again == before {
        return Ok(());
    }
    Err(format!(
        "{name} is answered with {} once {RESOLVER} was reloaded and systemd's reload of \
         {NAMING} was done, and with {} before",
        listed(&again),
        listed(&before)
    ))
}

/// The addresses the machine's resolver answers `name` with, in order:
/// none, where it says the name is nobody's.
fn answered(name: &str, runner: Runner<'_>) -> Result<Vec<Ipv4Addr>, String> {
    let printed = runner(
        &["dig", "+time=2", "+tries=2", LOOPBACK, name, "A"],
        ANSWERING,
    )?;
    let mut addresses = crate::probe::lookup::dug(&printed)
        .ok_or_else(|| format!("the resolver at 127.0.0.1 did not answer {name}"))?
        .addresses;
    addresses.sort_unstable();
    Ok(addresses)
}

/// Addresses, as a person reads them.
fn listed(addresses: &[Ipv4Addr]) -> String {
    if addresses.is_empty() {
        return "nothing".to_owned();
    }
    addresses
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::fmt::Write as _;
    use std::time::Duration;

    use atomos_testkit::timeout::Timeout;

    use super::{ANSWERING, PROPAGATED, RELOADING, run, said};
    use crate::asked::{Command, ReadOut, command};

    const NAME: &str = "atomos-reloaded.lan.example.org";

    /// What `dig` prints of an answer of `addresses` for [`NAME`]: none,
    /// and the name is nobody's.
    fn dug(addresses: &[&str]) -> String {
        let status = if addresses.is_empty() {
            "NXDOMAIN"
        } else {
            "NOERROR"
        };
        let mut out = format!(";; ->>HEADER<<- opcode: QUERY, status: {status}, id: 1\n");
        if !addresses.is_empty() {
            out.push_str(";; ANSWER SECTION:\n");
            for address in addresses {
                let _ = writeln!(out, "{NAME}.\t0\tIN\tA\t{address}");
            }
        }
        out
    }

    /// A machine whose resolver answers each question by `answers`, in
    /// turn, and whose systemd does what it is asked -- what it was asked,
    /// and within how long, kept.
    struct Machine {
        answers: RefCell<Vec<Result<String, String>>>,
        asked: RefCell<Vec<(String, Duration)>>,
        refusing: Option<&'static str>,
    }

    impl Machine {
        fn new(answers: Vec<Result<String, String>>) -> Self {
            Self {
                answers: RefCell::new(answers),
                asked: RefCell::new(Vec::new()),
                refusing: None,
            }
        }

        fn run(&self, argv: &[&str], within: Duration) -> Result<String, String> {
            let line = argv.join(" ");
            self.asked.borrow_mut().push((line.clone(), within));
            if self
                .refusing
                .is_some_and(|refused| line.starts_with(refused))
            {
                return Err(format!("{line} exited with exit status: 1: refused"));
            }
            if argv.first() == Some(&"dig") {
                return self.answers.borrow_mut().remove(0);
            }
            Ok(String::new())
        }

        fn said(&self) -> String {
            said(NAME, &|argv, within| self.run(argv, within))
        }
    }

    #[test]
    fn a_name_answered_after_the_reload_as_before_it_is_said_reloaded() {
        // Requirement: networks:lease_names_reloaded (decision 0076) -- the
        // name a lease holds is answered as before once the resolver was
        // reloaded and systemd's propagated reload of the service that
        // names the leases is done.
        // Technique: a stand-in machine whose resolver answers alike before
        // and after, in another order. Oracle: docs/boot/testd.md,
        // `reloaded <name>`, and systemd.unit(5)'s ordering of jobs.
        let machine = Machine::new(vec![
            Ok(dug(&["192.0.2.155", "192.0.2.150"])),
            Ok(dug(&["192.0.2.150", "192.0.2.155"])),
        ]);
        assert_eq!(machine.said(), format!("TESTD reloaded {NAME}"));
        assert_eq!(
            *machine.asked.borrow(),
            [
                (
                    format!("dig +time=2 +tries=2 @127.0.0.1 {NAME} A"),
                    ANSWERING
                ),
                ("systemctl reload unbound.service".to_owned(), RELOADING),
                (
                    "systemd-run --wait --quiet --collect --property \
                     After=atomos-lease-names.service /usr/bin/true"
                        .to_owned(),
                    PROPAGATED
                ),
                (
                    format!("dig +time=2 +tries=2 @127.0.0.1 {NAME} A"),
                    ANSWERING
                ),
            ]
        );
    }

    #[test]
    fn a_name_lost_with_the_reload_or_never_there_is_said_with_why() {
        // Requirement: networks:lease_names_reloaded -- a name the reload
        // took away fails, said with both answers; one nobody held before
        // is no reload to judge, and says so; a resolver that answers
        // nothing, and a reload systemd refuses, say why.
        // Technique: equivalence partitioning of the resolver's answers and
        // of systemd's. Oracle: docs/boot/testd.md, `reloaded <name>`.
        let lost = Machine::new(vec![Ok(dug(&["192.0.2.155"])), Ok(dug(&[]))]);
        assert_eq!(
            lost.said(),
            format!(
                "TESTD reloaded {NAME}\t{NAME} is answered with nothing once unbound.service was \
                 reloaded and systemd's reload of atomos-lease-names.service was done, and with \
                 192.0.2.155 before"
            )
        );
        let never = Machine::new(vec![Ok(dug(&[]))]);
        assert_eq!(
            never.said(),
            format!(
                "TESTD reloaded {NAME}\t{NAME} is answered with nothing before the resolver is \
                 reloaded: no lease holds it, and nothing is asked"
            )
        );
        assert_eq!(never.asked.borrow().len(), 1);
        let silent = Machine::new(vec![Ok(";; connection timed out\n".to_owned())]);
        assert_eq!(
            silent.said(),
            format!("TESTD reloaded {NAME}\tthe resolver at 127.0.0.1 did not answer {NAME}")
        );
        let mut refused = Machine::new(vec![Ok(dug(&["192.0.2.155"]))]);
        refused.refusing = Some("systemctl reload");
        assert_eq!(
            refused.said(),
            format!(
                "TESTD reloaded {NAME}\tsystemctl reload unbound.service exited with exit \
                 status: 1: refused"
            )
        );
    }

    #[test]
    fn reloaded_on_the_line_is_answered_here_and_every_other_command_handed_on() {
        // Requirement: networks:lease_names_reloaded -- the daemon answers
        // `reloaded <name>` on its line, read by the line's own parser, and
        // hands on what is not its. Technique: state transition over two
        // lines of the harness's. Oracle: docs/boot/testd.md, "Asked on its
        // line".
        let machine = Machine::new(vec![Ok(dug(&["192.0.2.155"])), Ok(dug(&["192.0.2.155"]))]);
        let mut told = Vec::new();
        let mut handed = Vec::new();
        let runner = |argv: &[&str], within| machine.run(argv, within);
        {
            let mut serve = super::served(
                &runner,
                |line| told.push(line.to_owned()),
                |command| handed.push(command),
            );
            for line in [format!("reloaded {NAME}"), "tracked".to_owned()] {
                serve(command(&line).expect("a command of the line"));
            }
        }
        assert_eq!(told, [format!("TESTD reloaded {NAME}")]);
        assert_eq!(handed, [Command::ReadOut(ReadOut::Tracked)]);
        assert_eq!(machine.asked.borrow().len(), 4);
        // And as the daemon serves its line: every other command handed on
        // untouched.
        let mut handed = Vec::new();
        {
            let transcript = crate::transcript::Transcript::default();
            let mut serve = super::serving(&transcript, |command| handed.push(command));
            serve(Command::Round);
        }
        assert_eq!(handed, [Command::Round]);
    }

    #[test]
    fn a_command_is_heard_where_it_ends_well_and_said_with_how_it_ended_where_not() {
        // Requirement: what the machine's half runs is judged by how it
        // ends. Technique: two real programs, one that ends well and one
        // that does not. Oracle: POSIX `true(1)` and `false(1)`.
        let within = Timeout::Start.duration();
        assert_eq!(run(&["echo", "said"], within), Ok("said\n".to_owned()));
        let why = run(&["false"], within).expect_err("false fails");
        assert!(why.starts_with("false exited with exit status: 1"), "{why}");
    }
}
