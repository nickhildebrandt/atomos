// SPDX-License-Identifier: Apache-2.0

//! A lease's name answered still once the machine's resolver was reloaded
//! (`networks:lease_names_reloaded`, decision 0076): asked of both machines
//! in turn. The prober's client takes the lease and keeps it, and holds the
//! claim once the machine's resolver answers its name; then the machine is
//! told `reloaded <name>` on its line, reloads its resolver, waits until
//! systemd's queue holds no job of the service that names the leases, and
//! asks the name again. A lease is a client's, which only the prober is; a
//! reload is the machine's. Each daemon is asked through what tells it a
//! line and waits for its answer ([`Told`]), as [`super::flooding`] asks.

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::Error;
use atomos_config::expectations::NAMES_RELOADED;
use atomos_test_world::answer::{Answer, Speaker, Verdict};

use super::flooding::Told;

/// How long the machine's daemon has to answer `reloaded`: a minute for
/// its resolver's reload, a minute for systemd's queue, its questions, and
/// room.
pub(crate) const RELOADING: Duration = Duration::from_mins(3);

/// The claims of `claims` -- the claims file -- whose name is asked again
/// once the machine's resolver was reloaded: by id, the name.
pub(crate) fn reloaded(claims: &str) -> BTreeMap<String, String> {
    claims
        .lines()
        .filter_map(|line| match line.split('\t').collect::<Vec<_>>()[..] {
            [id, _, _, kind, _, name, _] if kind == NAMES_RELOADED => {
                Some((id.to_owned(), name.to_owned()))
            }
            _ => None,
        })
        .collect()
}

/// The machine told `reloaded <name>`: nothing where it answers the name
/// after the reload as before, and otherwise why not.
///
/// # Errors
///
/// The machine could not be told, or said nothing in time.
pub(crate) fn asked(image: Told<'_>, name: &str) -> Result<Option<String>, Error> {
    let line = image(&format!("reloaded {name}"), RELOADING, &|line: &str| {
        super::report::done(line, "reloaded", name).is_some()
    })?;
    Ok(match super::report::done(&line, "reloaded", name) {
        Some(Ok(())) => None,
        Some(Err(why)) => Some(format!(
            "the name is not answered as before once the machine reloaded its resolver: {why}"
        )),
        None => Some(format!("the machine said {line:?}")),
    })
}

/// Each claim of `reloaded` the prober `held` -- by id, with its origin --
/// asked of `image` once more: a line of the prober's kind, failed, for
/// each whose name the machine lost with its reload. The lines are the
/// prober's answers from then on, as a claim is answered by its last line.
///
/// # Errors
///
/// The machine could not be told, or said nothing in time.
pub(crate) fn checked(
    image: Told<'_>,
    reloaded: &BTreeMap<String, String>,
    held: &BTreeMap<String, String>,
) -> Result<String, Error> {
    let mut out = String::new();
    for (id, name) in reloaded {
        let Some(origin) = held.get(id) else {
            continue;
        };
        if let Some(why) = asked(&mut *image, name)? {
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

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::{BTreeMap, VecDeque};
    use std::time::Duration;

    use anyhow::Error;

    use super::{RELOADING, asked, checked, reloaded};

    const NAME: &str = "atomos-reloaded.lan.office.example.com";

    const CLAIMS: &str = "networks:lease_names_reloaded/lan\t3\tnetworks.dhcp.range:14\t\
                          names-reloaded\tlan\tatomos-reloaded.lan.office.example.com\t\
                          02:00:00:00:4e:06\n\
                          networks:lease_name_never_given/lan\t3\tnetworks.dhcp.range:14\t\
                          name-refused\tlan\twpad.lan.office.example.com\t02:00:00:00:4e:04\n";

    /// A machine that answers what it is told from a script, in order, and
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

        fn told(
            &self,
            line: &str,
            patience: Duration,
            answered: &dyn Fn(&str) -> bool,
        ) -> Result<String, Error> {
            assert_eq!(patience, RELOADING, "{line}");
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

    fn held() -> BTreeMap<String, String> {
        BTreeMap::from([(
            "networks:lease_names_reloaded/lan".to_owned(),
            "networks.dhcp.range:14".to_owned(),
        )])
    }

    #[test]
    fn the_names_asked_after_a_reload_are_the_claims_of_their_kind() {
        // Requirement: networks:lease_names_reloaded -- the machine is
        // told the name of each claim of the kind, and of no other.
        // Technique: a claims file of that kind and another name's.
        // Oracle: docs/boot/testd.md, `names-reloaded`.
        assert_eq!(
            reloaded(CLAIMS),
            BTreeMap::from([(
                "networks:lease_names_reloaded/lan".to_owned(),
                NAME.to_owned()
            )])
        );
    }

    #[test]
    fn a_name_the_machine_answers_after_its_reload_says_nothing_more() {
        // Requirement: networks:lease_names_reloaded (decision 0076) -- the
        // prober's held line stands where the machine's resolver answers
        // the name as before once reloaded. Technique: a scripted machine.
        // Oracle: docs/boot/testd.md, `reloaded <name>`.
        let image = Scripted::new(&["[ 41.2] atomos-testd[1]: TESTD reloaded \
             atomos-reloaded.lan.office.example.com\r"]);
        let said = checked(
            &mut |line, patience, answered| image.told(line, patience, answered),
            &reloaded(CLAIMS),
            &held(),
        )
        .expect("asked");
        assert_eq!(said, "");
        assert_eq!(*image.told.borrow(), [format!("reloaded {NAME}")]);
    }

    #[test]
    fn a_name_the_machine_lost_with_its_reload_fails_its_claim_as_the_prober_s() {
        // Requirement: networks:lease_names_reloaded -- the claim fails,
        // said as the prober's, with the machine's why; a claim the prober
        // did not hold is not asked of the machine at all. Technique: a
        // scripted machine that lost the name. Oracle: docs/boot/testd.md.
        let image = Scripted::new(&["TESTD reloaded atomos-reloaded.lan.office.example.com\t\
             answered with nothing"]);
        let said = checked(
            &mut |line, patience, answered| image.told(line, patience, answered),
            &reloaded(CLAIMS),
            &held(),
        )
        .expect("asked");
        assert_eq!(
            said,
            "TESTD probed failed networks:lease_names_reloaded/lan [networks.dhcp.range:14]\tthe \
             name is not answered as before once the machine reloaded its resolver: answered \
             with nothing\n"
        );
        let unasked = Scripted::new(&[]);
        let said = checked(
            &mut |line, patience, answered| unasked.told(line, patience, answered),
            &reloaded(CLAIMS),
            &BTreeMap::new(),
        )
        .expect("nothing asked");
        assert_eq!(said, "");
        assert_eq!(unasked.told.borrow().len(), 0);
    }

    #[test]
    fn a_machine_that_says_another_line_is_said_with_what_it_said() {
        // Requirement: an answer that is no answer to `reloaded` is no
        // pass. Technique: a told stand-in that hands back another line.
        // Oracle: docs/boot/testd.md, `reloaded <name>`.
        let why = asked(
            &mut |_: &str, _, _: &dyn Fn(&str) -> bool| Ok("TESTD tracked 1 2".to_owned()),
            NAME,
        )
        .expect("asked");
        assert_eq!(
            why,
            Some("the machine said \"TESTD tracked 1 2\"".to_owned())
        );
    }
}
