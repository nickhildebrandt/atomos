// SPDX-License-Identifier: Apache-2.0

//! A lease's name answered still once the machine's resolver was reloaded
//! (`networks:lease_names_reloaded`, decision 0076): asked of both machines
//! in turn. The prober's client takes the lease and keeps it, and holds the
//! claim once the machine's resolver answers its name; then the machine is
//! told `reloaded <name>` on its line, reloads its resolver, waits until
//! systemd's queue holds no job of the service that names the leases, and
//! asks the name again. A lease is a client's, which only the prober is; a
//! reload is the machine's.
//!
//! Every decision of it is here: which claims are asked so, which the
//! prober held, and what the machine's answer makes of each. The round, a
//! disturbance's round and the breaking run ask it in a line each, of a
//! machine that is [`Asked`] -- one under QEMU, or a test's scripted one.

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::Error;
use atomos_config::expectations::NAMES_RELOADED;
use atomos_test_world::answer::{Answer, Speaker, Verdict};
use atomos_test_world::said::Act;

use super::qemu::Asked;

/// How long the machine's daemon has to answer `reloaded`: a minute for
/// its resolver's reload, a minute for systemd's queue, its questions, and
/// room.
pub(crate) const RELOADING: Duration = Duration::from_mins(3);

/// The claims of `claims` -- the claims file -- whose name is asked again
/// once the machine's resolver was reloaded: by id, the name.
///
/// # Errors
///
/// A claim of the kind is not of its seven fields.
pub(crate) fn names_reloaded(claims: &str) -> Result<BTreeMap<String, String>, Error> {
    let mut names = BTreeMap::new();
    for line in claims.lines() {
        let fields = line.split('\t').collect::<Vec<_>>();
        if fields.get(3) != Some(&NAMES_RELOADED) {
            continue;
        }
        let [id, _, _, _, _, name, _] = fields[..] else {
            anyhow::bail!(
                "a claim of the kind {NAMES_RELOADED} is not of its seven fields: {line:?}"
            );
        };
        names.insert(id.to_owned(), name.to_owned());
    }
    Ok(names)
}

/// The machine told `reloaded <name>`, where a claim the prober held names
/// a lease's name that is asked again once the resolver was reloaded --
/// `name`: nothing where there is none, or where the machine answers
/// the name after the reload as before, and otherwise why not.
///
/// # Errors
///
/// The machine could not be told, or said nothing in time.
pub(crate) fn asked(image: &mut dyn Asked, name: Option<&str>) -> Result<Option<String>, Error> {
    let Some(name) = name else {
        return Ok(None);
    };
    let line = image.told(&format!("reloaded {name}"), RELOADING, &|line: &str| {
        super::report::done(line, Act::Reloaded, name).is_some()
    })?;
    // The line `told` answers is one the daemon said of the name, done or
    // with why not: none else is its answer.
    Ok(match super::report::done(&line, Act::Reloaded, name) {
        Some(Err(why)) => Some(format!(
            "the name is not answered as before once the machine reloaded its resolver: {why}"
        )),
        _ => None,
    })
}

/// What the prober said of a round, `prober_said`, and after it, for each
/// claim of `claims` -- the claims file -- whose name is asked again once
/// the resolver was reloaded and which the prober held, a line of the
/// prober's kind, failed, where `image` lost the name with its reload: the
/// prober's lines from then on, as a claim is answered by its last line.
/// Where no prober asked, it held nothing, and the machine is asked
/// nothing.
///
/// # Errors
///
/// A claim of the kind is not of its seven fields, the machine could not
/// be told, or it said nothing in time.
pub(crate) fn checked(
    image: &mut dyn Asked,
    claims: &str,
    mut prober_said: String,
) -> Result<String, Error> {
    let held = super::report::held(&prober_said, Speaker::Prober);
    for (id, name) in names_reloaded(claims)? {
        let Some(origin) = held.get(&id) else {
            continue;
        };
        if let Some(why) = asked(image, Some(&name))? {
            let answer = Answer {
                reason: why,
                ..Answer::new(Speaker::Prober, Verdict::Failed, &id, origin)
            };
            prober_said.push_str(&answer.written());
            prober_said.push('\n');
        }
    }
    Ok(prober_said)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{RELOADING, asked, checked, names_reloaded};
    use crate::testing::tests::scripted::Scripted;

    const NAME: &str = "atomos-reloaded.lan.office.example.com";

    const CLAIMS: &str = "networks:lease_names_reloaded/lan\t3\tnetworks.dhcp.range:14\t\
                          names-reloaded\tlan\tatomos-reloaded.lan.office.example.com\t\
                          02:00:00:00:4e:06\n\
                          networks:lease_name_never_given/lan\t3\tnetworks.dhcp.range:14\t\
                          name-refused\tlan\twpad.lan.office.example.com\t02:00:00:00:4e:04\n";

    /// What the prober said of its round where it held the name kept, and
    /// the name refused.
    const HELD: &str = "TESTD probed ok networks:lease_names_reloaded/lan \
                        [networks.dhcp.range:14]\n\
                        TESTD probed ok networks:lease_name_never_given/lan \
                        [networks.dhcp.range:14]\n";

    /// A machine whose daemon answers `answers`, each line told it waited
    /// for as long as a reload may take.
    fn machine(answers: &[&str]) -> Scripted {
        Scripted::saying(answers).within(|_| RELOADING)
    }

    #[test]
    fn the_names_asked_after_a_reload_are_the_claims_of_their_kind() {
        // Requirement: networks:lease_names_reloaded -- the machine is
        // told the name of each claim of the kind, and of no other.
        // Technique: a claims file of that kind and another name's.
        // Oracle: docs/boot/testd.md, `names-reloaded`.
        assert_eq!(
            names_reloaded(CLAIMS).expect("each of its fields"),
            BTreeMap::from([(
                "networks:lease_names_reloaded/lan".to_owned(),
                NAME.to_owned()
            )])
        );
    }

    #[test]
    fn a_claim_of_the_kind_short_of_its_fields_is_refused_never_left_unasked() {
        // Requirement: networks:lease_names_reloaded -- a claim of the kind
        // whose line names no name is an error of the claims file, not a
        // claim the machine is never asked. Technique: error guessing --
        // a field short, one more. Oracle: docs/boot/testd.md,
        // `names-reloaded`'s seven fields.
        for line in [
            "networks:lease_names_reloaded/lan\t3\tnetworks.dhcp.range:14\tnames-reloaded\tlan\t\
             02:00:00:00:4e:06",
            "networks:lease_names_reloaded/lan\t3\tnetworks.dhcp.range:14\tnames-reloaded\tlan\t\
             atomos-reloaded.lan.office.example.com\t02:00:00:00:4e:06\tmore",
        ] {
            let refused = names_reloaded(&format!("{CLAIMS}{line}\n")).expect_err("refused");
            assert_eq!(
                atomos_error::said(refused.as_ref()),
                format!("a claim of the kind names-reloaded is not of its seven fields: {line:?}")
            );
            let mut image = machine(&[]);
            let refused = checked(&mut image, line, HELD.to_owned()).expect_err("refused");
            let said = atomos_error::said(refused.as_ref());
            assert!(said.starts_with("a claim of the kind "), "{said}");
            assert!(image.done.is_empty(), "{:?}", image.done);
        }
    }

    #[test]
    fn a_name_the_machine_answers_after_its_reload_leaves_what_the_prober_said() {
        // Requirement: networks:lease_names_reloaded (decision 0076) -- the
        // prober's held line stands where the machine's resolver answers
        // the name as before once reloaded, and only the claim of the kind
        // is asked of it. Technique: a scripted machine. Oracle:
        // docs/boot/testd.md, `reloaded <name>`.
        let mut image = machine(&["[ 41.2] atomos-testd[1]: TESTD reloaded \
             atomos-reloaded.lan.office.example.com\r"]);
        let said = checked(&mut image, CLAIMS, HELD.to_owned()).expect("asked");
        assert_eq!(said, HELD);
        assert_eq!(image.done, [format!("reloaded {NAME}")]);
    }

    #[test]
    fn a_name_the_machine_lost_with_its_reload_fails_its_claim_as_the_prober_s() {
        // Requirement: networks:lease_names_reloaded -- the claim fails,
        // said as the prober's after what it said, with the machine's why;
        // a claim the prober did not hold, or that no prober asked, is not
        // asked of the machine at all. Technique: a scripted machine that
        // lost the name; a round the prober failed, and none. Oracle:
        // docs/boot/testd.md.
        let mut image = machine(&["TESTD reloaded atomos-reloaded.lan.office.example.com\t\
             answered with nothing"]);
        let said = checked(&mut image, CLAIMS, HELD.to_owned()).expect("asked");
        assert_eq!(
            said,
            format!(
                "{HELD}TESTD probed failed networks:lease_names_reloaded/lan \
                 [networks.dhcp.range:14]\tthe name is not answered as before once the machine \
                 reloaded its resolver: answered with nothing\n"
            )
        );
        for unheld in [
            "TESTD probed failed networks:lease_names_reloaded/lan [networks.dhcp.range:14]\t\
             not given\n",
            "",
        ] {
            let mut unasked = machine(&[]);
            let said = checked(&mut unasked, CLAIMS, unheld.to_owned()).expect("nothing asked");
            assert_eq!(said, unheld);
            assert!(unasked.done.is_empty(), "{:?}", unasked.done);
        }
    }

    #[test]
    fn a_claim_without_a_reloaded_name_asks_the_machine_nothing() {
        // Requirement: the breaking run asks the machine only of a claim
        // whose name is asked again once reloaded. Technique: partition --
        // a name, none. Oracle: docs/boot/testd.md, `names-reloaded`.
        let mut image = machine(&[]);
        assert_eq!(asked(&mut image, None).expect("nothing asked"), None);
        assert!(image.done.is_empty(), "{:?}", image.done);
    }

    #[test]
    fn a_machine_that_answers_another_name_has_not_answered() {
        // Requirement: an answer that is no answer to `reloaded <name>` is
        // no pass: the wait for it ends in an error. Technique: error
        // guessing -- the machine says a line of another name, one the
        // name begins. Oracle: docs/boot/testd.md, `reloaded <name>`; the
        // wait's words.
        let mut other = machine(&[&format!("TESTD reloaded {NAME}x")]);
        let silent = asked(&mut other, Some(NAME)).expect_err("no answer");
        assert_eq!(
            silent.to_string(),
            format!("nothing answered \"reloaded {NAME}\"")
        );
        let mut answering = machine(&[&format!("TESTD reloaded {NAME}")]);
        assert_eq!(asked(&mut answering, Some(NAME)).expect("asked"), None);
    }
}
