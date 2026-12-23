// SPDX-License-Identifier: Apache-2.0

//! What a flood leaves in the machine's connection table (measurement
//! 0097): each claim that the SYN proxy answers a flood, which the prober
//! held, asked of the prober once more between two counts of the machine's
//! table -- the rise held to a [`FLOOD_SHARE`]th of the table, what the
//! proxy's thresholds keep a flood below every one of them to. The prober
//! sees what answers a flood; only the machine sees what it kept. Each
//! daemon is asked through what tells it a line and waits for its answer
//! ([`Told`]), which a machine under QEMU does and a test's stand-in does
//! too.

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{Error, bail};
use atomos_config::filtering::FLOOD_SHARE;
use atomos_test_world::answer::{Answer, Speaker, Verdict};
use atomos_test_world::claim::{Check, Claim};

/// What tells a daemon a line and waits, as long as it is patient, for the
/// first line it says after that the third recognises -- that line, or why
/// none came.
pub(crate) type Told<'a> =
    &'a mut dyn FnMut(&str, Duration, &dyn Fn(&str) -> bool) -> Result<String, Error>;

/// How long the machine's daemon has to say how full its table is.
pub(crate) const COUNTING: Duration = Duration::from_secs(15);

/// How long the prober has to ask one flood: five seconds of it, the
/// connections made meanwhile and what answers after, and room for a
/// loaded host -- a port scan's patience, as any claim it asks once.
pub(crate) const FLOODING: Duration = Duration::from_mins(1);

/// The ids of the claims of `claims` -- the image's -- that a flood is
/// asked by: those of the SYN proxy, in their order.
pub(crate) fn flooded(claims: &[Claim]) -> Vec<String> {
    claims
        .iter()
        .filter(|claim| matches!(claim.check, Check::Synproxied { .. }))
        .map(|claim| claim.id.clone())
        .collect()
}

/// How full the table was and how large, read from the daemon's `tracked`
/// line -- or why it is none.
fn tracked(line: &str) -> Result<(u64, u64), Error> {
    let said = line
        .find("TESTD tracked ")
        .map(|at| line[at + "TESTD tracked ".len()..].trim_end_matches('\r'))
        .ok_or_else(|| anyhow::anyhow!("the machine said {line:?}, not how full its table is"))?;
    match said.split_whitespace().collect::<Vec<_>>()[..] {
        [count, most] => match (count.parse(), most.parse()) {
            (Ok(count), Ok(most)) => Ok((count, most)),
            _ => bail!("the machine said {said:?}, which is no count of its table"),
        },
        _ => bail!("the machine could not say how full its table is: {said}"),
    }
}

/// Each claim of `ids` the prober `held` -- by id, with its origin --
/// asked of `prober` again, between two counts of `image`'s table: the
/// prober's line for each that no longer held, and one of the prober's
/// kind, failed, for each whose flood left more in the table than it may.
/// The lines are the prober's answers from then on, as a claim is answered
/// by its last line.
///
/// # Errors
///
/// A daemon that could not be told, or said nothing in time.
pub(crate) fn counted(
    (image, prober): (Told<'_>, Told<'_>),
    ids: &[String],
    held: &BTreeMap<String, String>,
) -> Result<String, Error> {
    let mut out = String::new();
    for id in ids {
        let Some(origin) = held.get(id) else {
            continue;
        };
        let before = tracked(&image("tracked", COUNTING, &said_tracked)?)?;
        let asked = prober(&format!("ask {id}"), FLOODING, &|line: &str| {
            super::report::answered(line, Speaker::Prober).is_some_and(|claim| claim.id == *id)
        })?;
        let after = tracked(&image("tracked", COUNTING, &said_tracked)?)?;
        if super::report::answered(&asked, Speaker::Prober)
            .is_some_and(|claim| claim.given != super::report::Given::Held)
        {
            out.push_str(asked.trim_end_matches('\r'));
            out.push('\n');
        } else if let Some(why) = overfilled(before, after) {
            let answer = Answer {
                reason: why,
                ..Answer::new(Speaker::Prober, Verdict::Failed, id, origin)
            };
            out.push_str(&answer.written());
            out.push('\n');
        }
    }
    Ok(out)
}

/// Whether `line` is the daemon's answer to `tracked`.
fn said_tracked(line: &str) -> bool {
    line.contains("TESTD tracked ")
}

/// Why a flood that took the table from `before` to `after` -- each its
/// count and its size -- left more in it than a [`FLOOD_SHARE`]th of it,
/// or nothing where it did not.
fn overfilled((before, _): (u64, u64), (after, most): (u64, u64)) -> Option<String> {
    let rise = after.saturating_sub(before);
    let bound = most / FLOOD_SHARE;
    (rise > bound).then(|| {
        format!(
            "the flood left {rise} more entries in the connection table, from {before} to \
             {after}, where the SYN proxy's thresholds keep a flood to {bound}, a \
             {FLOOD_SHARE}th of its {most}"
        )
    })
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::{BTreeMap, VecDeque};
    use std::time::Duration;

    use anyhow::Error;
    use atomos_port::Port;
    use atomos_test_world::claim::{Argv, Check, Claim, WindowScale};

    use super::super::tests::claimed;
    use super::{COUNTING, FLOODING, counted, flooded, overfilled, tracked};

    /// A daemon that answers what it is told from a script, in order, and
    /// keeps what it was told.
    struct Scripted {
        answers: RefCell<VecDeque<&'static str>>,
        told: RefCell<Vec<String>>,
    }

    impl Scripted {
        fn new(answers: &[&'static str]) -> Self {
            Self {
                answers: RefCell::new(answers.iter().copied().collect()),
                told: RefCell::new(Vec::new()),
            }
        }

        /// Told `line`: the next answer of the script, which `answered`
        /// recognises -- the machine's count at once, the prober's flood
        /// within its own patience.
        fn told(
            &self,
            line: &str,
            patience: Duration,
            answered: &dyn Fn(&str) -> bool,
        ) -> Result<String, Error> {
            let wanted = if line == "tracked" {
                COUNTING
            } else {
                FLOODING
            };
            assert_eq!(patience, wanted, "{line}");
            self.told.borrow_mut().push(line.to_owned());
            let answer = self
                .answers
                .borrow_mut()
                .pop_front()
                .ok_or_else(|| anyhow::anyhow!("nothing answered {line:?}"))?;
            assert!(answered(answer), "{answer:?} is no answer to {line:?}");
            Ok(answer.to_owned())
        }
    }

    /// The claims of a machine with two ways out the internet reaches
    /// into: the SYN proxy's on each, and another of the firewall's
    /// between them -- whose kind's word is a field of a claim of another
    /// kind as well.
    fn claims() -> Vec<Claim> {
        let synproxied = |network: &str| Check::Synproxied {
            network: network.to_owned(),
            port: Port::tcp(22),
            scale: WindowScale::of(7),
        };
        vec![
            claimed(
                "firewall:synproxy/fibre/22",
                "networks.internet:9",
                synproxied("fibre"),
            ),
            claimed(
                "firewall:bogons/fibre",
                "networks.address:12",
                Check::BogonRefused {
                    network: "fibre".to_owned(),
                    port: Port::tcp(22),
                },
            ),
            claimed(
                "firewall:synproxied/said",
                "networks.internet:10",
                Check::CommandOutputContains {
                    argv: Argv::new(
                        "nft".to_owned(),
                        vec!["list".to_owned(), "ruleset".to_owned()],
                    ),
                    needle: "synproxied".to_owned(),
                },
            ),
            claimed(
                "firewall:synproxy/lte/22",
                "networks.internet:14",
                synproxied("lte"),
            ),
        ]
    }

    fn held(ids: &[&str]) -> BTreeMap<String, String> {
        ids.iter()
            .map(|id| ((*id).to_owned(), "networks.internet:9".to_owned()))
            .collect()
    }

    /// What `counted` says of `held`, the machine and the prober answering
    /// from their scripts.
    fn asked(
        image: &Scripted,
        prober: &Scripted,
        held: &BTreeMap<String, String>,
    ) -> Result<String, Error> {
        counted(
            (
                &mut |line, patience, answered| image.told(line, patience, answered),
                &mut |line, patience, answered| prober.told(line, patience, answered),
            ),
            &flooded(&claims()),
            held,
        )
    }

    #[test]
    fn the_floods_are_the_claims_of_the_syn_proxy_in_their_order() {
        // Partition of the kinds: the SYN proxy's, another of the firewall's,
        // and a command's whose needle is the proxy's kind's word -- which a
        // reader of fields rather than of kinds took for one. Oracle: the
        // kind each claim was made with.
        assert_eq!(
            flooded(&claims()),
            ["firewall:synproxy/fibre/22", "firewall:synproxy/lte/22"]
        );
        assert_eq!(flooded(&[]), Vec::<String>::new());
    }

    #[test]
    fn a_flood_the_table_held_says_nothing_more() {
        let image = Scripted::new(&[
            "[ 30.1] atomos-testd[1]: TESTD tracked 212 167772\r",
            "TESTD tracked 1200 167772",
        ]);
        let prober =
            Scripted::new(&["TESTD probed ok firewall:synproxy/fibre/22 [networks.internet:9]"]);
        let said = asked(&image, &prober, &held(&["firewall:synproxy/fibre/22"])).expect("asked");
        assert_eq!(said, "");
        assert_eq!(*image.told.borrow(), ["tracked", "tracked"]);
        // The claim the prober did not hold is not asked again.
        assert_eq!(*prober.told.borrow(), ["ask firewall:synproxy/fibre/22"]);
    }

    #[test]
    fn a_flood_that_filled_the_table_fails_its_claim_saying_how_much() {
        let image = Scripted::new(&["TESTD tracked 212 167772", "TESTD tracked 31000 167772"]);
        let prober =
            Scripted::new(&["TESTD probed ok firewall:synproxy/fibre/22 [networks.internet:9]"]);
        let said = asked(&image, &prober, &held(&["firewall:synproxy/fibre/22"])).expect("asked");
        assert_eq!(
            said,
            "TESTD probed failed firewall:synproxy/fibre/22 [networks.internet:9]\tthe flood \
             left 30788 more entries in the connection table, from 212 to 31000, where the SYN \
             proxy's thresholds keep a flood to 10485, a 16th of its 167772\n"
        );
    }

    #[test]
    fn a_flood_the_prober_no_longer_holds_is_said_as_it_said_it() {
        let image = Scripted::new(&["TESTD tracked 212 167772", "TESTD tracked 300 167772"]);
        let prober = Scripted::new(&[
            "TESTD probed failed firewall:synproxy/lte/22 [networks.internet:14]\tno SYN-ACK\r",
        ]);
        let said = asked(&image, &prober, &held(&["firewall:synproxy/lte/22"])).expect("asked");
        assert_eq!(
            said,
            "TESTD probed failed firewall:synproxy/lte/22 [networks.internet:14]\tno SYN-ACK\n"
        );
    }

    #[test]
    fn a_table_the_machine_cannot_say_is_an_error() {
        let image = Scripted::new(&["TESTD tracked failed\tno such file"]);
        let prober = Scripted::new(&[]);
        let error =
            asked(&image, &prober, &held(&["firewall:synproxy/fibre/22"])).expect_err("no count");
        let said = atomos_error::said(error.as_ref());
        assert!(
            said.contains("could not say how full its table is"),
            "{said}"
        );
    }

    #[test]
    fn what_is_no_count_is_said_as_such() {
        assert_eq!(tracked("TESTD tracked 1 2").ok(), Some((1, 2)));
        for line in ["TESTD tracked many 2", "TESTD tracked 1 most"] {
            let said = atomos_error::said(tracked(line).expect_err("no count").as_ref());
            assert!(said.contains("no count of its table"), "{said}");
        }
        let said = atomos_error::said(
            tracked("TESTD way 9.9.9.9 lte")
                .expect_err("another line")
                .as_ref(),
        );
        assert!(said.contains("not how full"), "{said}");
    }

    #[test]
    fn a_table_is_overfilled_only_past_its_sixteenth() {
        assert_eq!(overfilled((100, 131_072), (8_292, 131_072)), None);
        assert!(overfilled((100, 131_072), (8_293, 131_072)).is_some());
        // A table that emptied meanwhile rose by nothing.
        assert_eq!(overfilled((9_000, 131_072), (100, 131_072)), None);
    }
}
