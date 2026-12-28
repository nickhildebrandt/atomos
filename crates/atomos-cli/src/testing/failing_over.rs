// SPDX-License-Identifier: Apache-2.0

//! A machine's ways out failed and mended (Q-272, multi-WAN): the first's
//! cable pulled out until the machine's traffic leaves by the next -- and
//! each link between sites it ends carries again by it (Q-274) -- and
//! plugged back until it leaves by the first again, each within its bound,
//! how long each took said. What is asked, waited for and judged is here;
//! the machine it is asked of is a [`Wire`], which a machine under QEMU is
//! and a test's stand-in is too, with the clock the time it is given is
//! counted on: the machine's own, or a test's that only the test moves.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::Duration;

use anyhow::Error;
use atomos_monotonic::Clock;
use atomos_test_world::answer::Speaker;
use atomos_test_world::said::{Act, Reply};

use super::plan::Failover;
use super::qemu::Asked;
use super::report;

/// How long a machine with several ways out is given to go out by the next
/// once the first's cable is out: the kernel leaves a route whose link is
/// down aside at once where the address is fixed, and NetworkManager takes
/// one it was handed away some six seconds after the carrier goes -- the
/// rest is room for a loaded host.
pub(crate) const FAILING_OVER: Duration = Duration::from_secs(30);

/// And to go out by the first again once its cable is back: at once where
/// its address is fixed, and once its address is handed again where it is
/// not -- a lease asked for anew.
pub(crate) const FAILING_BACK: Duration = Duration::from_mins(1);

/// And each link between sites it ends to carry again by the next: the
/// other end takes the address the link arrives from at the first packet,
/// which the machine sends at once -- or within its keepalive, 25 seconds,
/// where nothing else goes through the tunnel -- with room for a handshake
/// retried.
pub(crate) const LINKED_AGAIN: Duration = Duration::from_mins(1);

/// How long the machine is left between two askings.
pub(crate) const ASKED_AGAIN: Duration = Duration::from_secs(1);

/// How long its daemon has to answer one asking: its handshake with the
/// world waits two seconds for the answer, a claim is asked once.
pub(crate) const SAYING: Duration = Duration::from_secs(15);

/// How long its cables stay out where every one is pulled: long enough that
/// every link is seen down and what runs over it lets go.
pub(crate) const PULLED: Duration = Duration::from_secs(10);

/// The id every link's claim that it carries begins with.
const CARRIES: &str = "links:carries/";

/// What the disturbance does to a machine and asks of it: its cables, its
/// daemon's line -- as any round asks it -- and the time it is given.
pub(crate) trait Wire: Asked {
    /// Pull the cable of its card `card` out, or plug it back in.
    ///
    /// # Errors
    ///
    /// When it cannot be.
    fn cable(&mut self, card: usize, plugged: bool) -> Result<(), Error>;

    /// The clock the time it is given is counted on, and its pauses
    /// taken through: what it takes is measured by its reading.
    fn clock(&self) -> &dyn Clock;
}

/// Every cable of the machine's `cards` pulled out, [`PULLED`] waited, and
/// each plugged back -- and every claim asked again.
///
/// # Errors
///
/// A cable that could not be pulled or plugged, or the asking not said.
pub(crate) fn unplugged(wire: &mut impl Wire, cards: usize) -> Result<(), Error> {
    for card in 0..cards {
        wire.cable(card, false)?;
    }
    // The while the scenario lets pass: the cables kept out, so that every
    // link is seen down -- no event of the guest's says when it was.
    wire.clock().pause(PULLED);
    for card in 0..cards {
        wire.cable(card, true)?;
    }
    wire.tell("ask")
}

/// The first of several ways out failed and mended: what [`Self`]'s module
/// says, every claim asked again after it, and what it took said -- `held`
/// the claims that held before, of which a link's is asked again by the
/// next way out.
///
/// # Errors
///
/// No ways out to fail one of; a bound passed; a cable or the daemon's line
/// that could not be had.
pub(crate) fn failed_over(
    wire: &mut impl Wire,
    failover: Option<&Failover>,
    held: &BTreeMap<String, String>,
) -> Result<String, Error> {
    let failover = failover.ok_or_else(|| anyhow::anyhow!("no ways out to fail one of"))?;
    wire.cable(failover.card, false)?;
    let over = gone_by(wire, &failover.next, failover.world, FAILING_OVER)
        .and_then(|over| Ok((over, carried_again(wire, held)?)));
    // Plugged back whatever came of it: the round after asks the machine
    // whole.
    wire.cable(failover.card, true)?;
    let (over, linked) = over?;
    let back = gone_by(wire, &failover.first, failover.world, FAILING_BACK)?;
    wire.tell("ask")?;
    Ok(took(failover, over, linked, back))
}

/// What a failover took, as the summary's row says it beside what was done.
fn took(failover: &Failover, over: Duration, linked: Option<Duration>, back: Duration) -> String {
    let linked = linked.map_or_else(String::new, |linked| {
        format!(
            ", its links carrying again {} after",
            atomos_output::duration(linked)
        )
    });
    format!(
        "out by {} in {}{linked}, back by {} in {}",
        failover.next,
        atomos_output::duration(over),
        failover.first,
        atomos_output::duration(back)
    )
}

/// How long each link between sites the machine is an end of took to carry
/// again by the next way out: its claim that the other end answers through
/// it, which held before, asked until it holds again -- the tunnel follows
/// the way out, the other end taking the new address from what arrives from
/// it -- or [`LINKED_AGAIN`] passed. None where the machine ends no link.
fn carried_again(
    wire: &mut impl Wire,
    held: &BTreeMap<String, String>,
) -> Result<Option<Duration>, Error> {
    let links: Vec<&String> = held.keys().filter(|id| id.starts_with(CARRIES)).collect();
    if links.is_empty() {
        return Ok(None);
    }
    let started = wire.clock().now();
    for id in links {
        loop {
            let line = wire.told(&format!("ask {id}"), SAYING, &|line| {
                report::answered(line, Speaker::Machine).is_some_and(|claim| claim.id == *id)
            })?;
            let Err(why) = holds(&line) else {
                break;
            };
            if wire.clock().now() - started >= LINKED_AGAIN {
                anyhow::bail!(
                    "{id} did not hold again by the next way out within {}: {why}",
                    atomos_output::duration(LINKED_AGAIN)
                );
            }
            // A second between two questions to a guest that says nothing
            // when its links change.
            wire.clock().pause(ASKED_AGAIN);
        }
    }
    Ok(Some(wire.clock().now() - started))
}

/// Whether the claim the daemon's `line` answers holds, and why not.
fn holds(line: &str) -> Result<(), String> {
    match report::answered(line, Speaker::Machine).map(|claim| claim.given) {
        Some(report::Given::Held) => Ok(()),
        Some(
            report::Given::Failed(why) | report::Given::Unbuilt(why) | report::Given::Unjudged(why),
        ) => Err(why),
        None => Err(format!("{line:?} is no answer")),
    }
}

/// How long the machine took to reach the world at `world` by the way out
/// `expected`, asked again and again until it did, or `bound` passed.
fn gone_by(
    wire: &mut impl Wire,
    expected: &str,
    world: Ipv4Addr,
    bound: Duration,
) -> Result<Duration, Error> {
    let started = wire.clock().now();
    let mut last = String::new();
    while wire.clock().now() - started < bound {
        let line = wire.told(&format!("way {world}"), SAYING, &|line| {
            way(line, world).is_some()
        })?;
        let said = way(&line, world).unwrap_or_default();
        if said == expected {
            return Ok(wire.clock().now() - started);
        }
        last = said;
        // A second between two questions to a guest that says nothing when
        // its way out changes.
        wire.clock().pause(ASKED_AGAIN);
    }
    anyhow::bail!(
        "the world was not reached by {expected} within {}: the machine said {:?} last",
        atomos_output::duration(bound),
        last.replace('\t', ": ")
    )
}

/// What the daemon's `line` says of the way to `world` (docs/boot/testd.md,
/// `way`): the way out where the world answered by it, and the way, a tab
/// and why where it did not. None where the line says nothing of it.
fn way(line: &str, world: Ipv4Addr) -> Option<String> {
    let reply = Reply::read(line).filter(|reply| reply.act == Act::Way)?;
    let by = reply
        .subject
        .strip_prefix(&world.to_string())?
        .strip_prefix(' ')?;
    Some(match reply.why {
        Some(why) => format!("{by}\t{why}"),
        None => by.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, VecDeque};
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use anyhow::Error;
    use atomos_monotonic::{Clock, Moved};

    use super::{
        ASKED_AGAIN, FAILING_BACK, FAILING_OVER, LINKED_AGAIN, PULLED, SAYING, Wire, failed_over,
        unplugged,
    };
    use crate::testing::plan::Failover;
    use crate::testing::qemu::Asked;

    /// A machine that answers what it is told from a script, in order, on a
    /// clock whose time passes only as it answers and is left.
    struct Scripted {
        answers: VecDeque<&'static str>,
        done: Vec<String>,
        clock: Moved,
    }

    impl Scripted {
        fn new(answers: &[&'static str]) -> Self {
            Self {
                answers: answers.iter().copied().collect(),
                done: Vec::new(),
                clock: Moved::new(),
            }
        }
    }

    impl Wire for Scripted {
        fn cable(&mut self, card: usize, plugged: bool) -> Result<(), Error> {
            self.done
                .push(format!("card{card} {}", if plugged { "in" } else { "out" }));
            Ok(())
        }

        fn clock(&self) -> &dyn Clock {
            &self.clock
        }
    }

    impl Asked for Scripted {
        fn said(&self) -> Result<String, Error> {
            Ok(self.done.join("\n"))
        }

        fn tell(&mut self, line: &str) -> Result<(), Error> {
            self.done.push(line.to_owned());
            Ok(())
        }

        fn until(
            &mut self,
            waiting_for: &str,
            _: Duration,
            _: &dyn Fn(&str) -> bool,
        ) -> Result<String, Error> {
            anyhow::bail!("{waiting_for}: a machine's ways out wait for no console")
        }

        fn told(
            &mut self,
            line: &str,
            patience: Duration,
            answered: &dyn Fn(&str) -> bool,
        ) -> Result<String, Error> {
            assert_eq!(patience, SAYING, "{line}");
            self.done.push(line.to_owned());
            let answer = self
                .answers
                .pop_front()
                .ok_or_else(|| anyhow::anyhow!("nothing answered {line:?}"))?;
            assert!(answered(answer), "{answer:?} is no answer to {line:?}");
            // Each answer takes a second of the machine's.
            self.clock.advance(ASKED_AGAIN);
            Ok(answer.to_owned())
        }
    }

    fn fibre_then_lte() -> Failover {
        Failover {
            card: 1,
            first: "fibre".to_owned(),
            next: "lte".to_owned(),
            world: Ipv4Addr::new(9, 9, 9, 9),
        }
    }

    /// The claims that held before, a link's among them where `linked`.
    fn held(linked: bool) -> BTreeMap<String, String> {
        let mut held = BTreeMap::from([("networks:way_out/fibre".to_owned(), "-".to_owned())]);
        if linked {
            held.insert(
                "links:carries/ber-ham".to_owned(),
                "links.between:3".to_owned(),
            );
        }
        held
    }

    #[test]
    fn the_first_way_out_is_pulled_until_the_next_answers_and_plugged_until_it_does_again() {
        let mut machine = Scripted::new(&[
            "TESTD way 9.9.9.9 fibre\t9.9.9.9:53 did not answer",
            "[ 12.5] atomos-testd[1]: TESTD way 9.9.9.9 lte\r",
            "TESTD way 9.9.9.9 lte",
            "TESTD way 9.9.9.9 fibre",
        ]);
        let took =
            failed_over(&mut machine, Some(&fibre_then_lte()), &held(false)).expect("failed over");
        assert_eq!(
            took, "out by lte in 3.0 s, back by fibre in 3.0 s",
            "{:?}",
            machine.done
        );
        assert_eq!(
            machine.done,
            [
                "card1 out",
                "way 9.9.9.9",
                "way 9.9.9.9",
                "card1 in",
                "way 9.9.9.9",
                "way 9.9.9.9",
                "ask"
            ]
        );
    }

    #[test]
    fn a_link_it_ends_is_asked_until_it_carries_again_by_the_next() {
        let mut machine = Scripted::new(&[
            "TESTD way 9.9.9.9 lte",
            "TESTD failed links:carries/ber-ham [links.between:3]\tno answer through it",
            "TESTD ok links:carries/ber-ham [links.between:3]",
            "TESTD way 9.9.9.9 fibre",
        ]);
        let took =
            failed_over(&mut machine, Some(&fibre_then_lte()), &held(true)).expect("failed over");
        assert_eq!(
            took,
            "out by lte in 1.0 s, its links carrying again 3.0 s after, back by fibre in 1.0 s"
        );
        assert_eq!(
            machine.done[2..4],
            ["ask links:carries/ber-ham", "ask links:carries/ber-ham"]
        );
    }

    #[test]
    fn a_way_out_not_taken_within_its_bound_is_said_and_the_cable_is_plugged_back() {
        // The machine keeps going out by the fibre whose cable is out.
        let answers = vec!["TESTD way 9.9.9.9 fibre\t9.9.9.9:53 did not answer"; 20];
        let mut machine = Scripted::new(&answers);
        let why = failed_over(&mut machine, Some(&fibre_then_lte()), &held(true))
            .expect_err("never out by lte");
        assert_eq!(
            why.to_string(),
            format!(
                "the world was not reached by lte within {}: the machine said \"fibre: \
                 9.9.9.9:53 did not answer\" last",
                atomos_output::duration(FAILING_OVER)
            )
        );
        assert_eq!(machine.done.last().map(String::as_str), Some("card1 in"));
        // Asked once each two seconds of the machine's -- an answer and a
        // pause -- until the bound passed.
        let asked = machine
            .done
            .iter()
            .filter(|done| done.starts_with("way"))
            .count();
        assert_eq!(
            Duration::from_secs(u64::try_from(asked * 2).expect("a count")),
            FAILING_OVER
        );
        // And the first not taken again once back.
        let mut machine = Scripted::new(&["TESTD way 9.9.9.9 lte"; 40]);
        let why = failed_over(&mut machine, Some(&fibre_then_lte()), &held(false))
            .expect_err("never back by fibre");
        assert!(
            why.to_string().contains(&format!(
                "by fibre within {}",
                atomos_output::duration(FAILING_BACK)
            )),
            "{why}"
        );
    }

    #[test]
    fn a_link_that_does_not_carry_again_within_its_bound_is_said() {
        let mut answers = vec!["TESTD way 9.9.9.9 lte"];
        answers.extend(vec![
            "TESTD failed links:carries/ber-ham [links.between:3]\tno answer through it";
            40
        ]);
        let mut machine = Scripted::new(&answers);
        let why = failed_over(&mut machine, Some(&fibre_then_lte()), &held(true))
            .expect_err("the link never carries again");
        assert_eq!(
            why.to_string(),
            format!(
                "links:carries/ber-ham did not hold again by the next way out within {}: no \
                 answer through it",
                atomos_output::duration(LINKED_AGAIN)
            )
        );
        assert_eq!(machine.done.last().map(String::as_str), Some("card1 in"));
    }

    #[test]
    fn nothing_is_failed_over_where_there_are_no_ways_out_or_the_machine_is_silent() {
        let mut machine = Scripted::new(&[]);
        let why = failed_over(&mut machine, None, &held(false)).expect_err("no ways out");
        assert_eq!(why.to_string(), "no ways out to fail one of");
        assert!(machine.done.is_empty(), "{:?}", machine.done);
        // A machine that answers nothing fails it, its cable plugged back.
        let why = failed_over(&mut machine, Some(&fibre_then_lte()), &held(false))
            .expect_err("nothing answered");
        assert_eq!(why.to_string(), "nothing answered \"way 9.9.9.9\"");
        assert_eq!(machine.done, ["card1 out", "way 9.9.9.9", "card1 in"]);
    }

    #[test]
    fn an_answer_is_a_claim_s_or_the_way_s_and_nothing_else() {
        assert_eq!(super::holds("TESTD ok links:carries/a [x:1]"), Ok(()));
        assert_eq!(
            super::holds("TESTD unbuilt links:carries/a [x:1]\tno tunnel"),
            Err("no tunnel".to_owned())
        );
        assert_eq!(
            super::holds("TESTD unjudged links:carries/a [x:1]\tnot made"),
            Err("not made".to_owned())
        );
        assert_eq!(
            super::holds("TESTD way 9.9.9.9 lte"),
            Err("\"TESTD way 9.9.9.9 lte\" is no answer".to_owned())
        );
        let world = Ipv4Addr::new(9, 9, 9, 9);
        assert_eq!(
            super::way("TESTD way 9.9.9.9 lte\r", world),
            Some("lte".to_owned())
        );
        assert_eq!(
            super::way("TESTD way 9.9.9.9 fibre\t9.9.9.9:53 did not answer", world),
            Some("fibre\t9.9.9.9:53 did not answer".to_owned())
        );
        assert_eq!(super::way("TESTD way 9.9.9.99 lte", world), None);
        assert_eq!(super::way("TESTD broke 9.9.9.9 lte", world), None);
    }

    #[test]
    fn every_cable_is_pulled_out_left_and_plugged_back() {
        let mut machine = Scripted::new(&[]);
        unplugged(&mut machine, 2).expect("unplugged");
        assert_eq!(
            machine.done,
            ["card0 out", "card1 out", "card0 in", "card1 in", "ask"]
        );
        assert_eq!(machine.clock.passed(), PULLED);
    }
}
