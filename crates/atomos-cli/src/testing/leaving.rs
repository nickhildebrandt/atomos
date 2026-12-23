// SPDX-License-Identifier: Apache-2.0

//! What a run is told to leave out (Q-187): a disturbance, or every one of
//! them -- and claims, one by its id or a kind or a family of them at once,
//! which neither machine asks and the report lists as not asked.

use std::collections::BTreeMap;

use atomos_test_world::claim::Claim;

use crate::command_line::arguments::{LeftOut, Unbroken};

/// The claims `left_out` leaves out of `claims` -- the image's -- each by
/// its id, with why it is not asked: the `--leave-out` that left it out.
///
/// # Errors
///
/// A `--leave-out` of claims that leaves out none of them: a mistyped id
/// would leave out nothing, and the run would ask what was meant to be left.
pub(crate) fn left_claims(
    left_out: &[LeftOut],
    claims: &[Claim],
) -> Result<BTreeMap<String, String>, String> {
    selected(
        left_out.iter().filter_map(|left_out| match left_out {
            LeftOut::Claims(selector) => Some(selector.as_str()),
            _ => None,
        }),
        claims,
        ("--leave-out", "leaves out"),
    )
    .map(|left| {
        left.into_iter()
            .map(|(id, selector)| (id, format!("left out: --leave-out {selector}")))
            .collect()
    })
}

/// The claims `unbroken` says, of `claims`, each by its id with the
/// `--unbroken` that said it.
///
/// # Errors
///
/// As [`left_claims`], for an `--unbroken` that says none.
pub(crate) fn unbroken_claims(
    unbroken: &[Unbroken],
    claims: &[Claim],
) -> Result<BTreeMap<String, String>, String> {
    selected(
        unbroken.iter().map(|unbroken| unbroken.0.as_str()),
        claims,
        ("--unbroken", "says"),
    )
}

/// The claims of `claims` each of `selectors` names, by id, with the
/// selector -- `flag`'s, which `does` -- that named it first.
fn selected<'a>(
    selectors: impl Iterator<Item = &'a str>,
    claims: &[Claim],
    (flag, does): (&str, &str),
) -> Result<BTreeMap<String, String>, String> {
    let ids: Vec<&str> = claims.iter().map(|claim| claim.id.as_str()).collect();
    let mut left = BTreeMap::new();
    for selector in selectors {
        let family = atomos_test_world::selection::begins_ids(selector);
        let matched: Vec<&str> = ids
            .iter()
            .copied()
            .filter(|id| atomos_test_world::selection::names(selector, id))
            .collect();
        if matched.is_empty() {
            return Err(format!(
                "{flag} {selector} {does} none of the claims the image makes{}",
                if family {
                    ""
                } else {
                    ": one id, or with `:` or `/` at its end every claim it begins"
                }
            ));
        }
        for id in matched {
            left.entry(id.to_owned())
                .or_insert_with(|| selector.to_owned());
        }
    }
    Ok(left)
}

#[cfg(test)]
mod tests {
    use atomos_test_world::claim::{Check, Claim};

    use super::super::tests::claimed;
    use super::{LeftOut, Unbroken, left_claims, unbroken_claims};

    /// Claims of `ids` from `origin`, whatever each asks.
    fn of(ids: &[&str], origin: &str) -> Vec<Claim> {
        ids.iter()
            .map(|id| claimed(id, origin, Check::MachineIdKept))
            .collect()
    }

    #[test]
    fn a_word_is_a_disturbance_and_anything_with_a_colon_claims() {
        assert_eq!("breaking".parse(), Ok(LeftOut::Breaking));
        assert_eq!("disturbing".parse(), Ok(LeftOut::Disturbing));
        assert_eq!("dhcp".parse(), Ok(LeftOut::Dhcp));
        assert_eq!("air".parse(), Ok(LeftOut::Air));
        assert_eq!("uplink".parse(), Ok(LeftOut::Uplink));
        assert_eq!("delay".parse(), Ok(LeftOut::Delay));
        assert_eq!("loss".parse(), Ok(LeftOut::Loss));
        assert_eq!("member".parse(), Ok(LeftOut::Member));
        assert_eq!("alone".parse(), Ok(LeftOut::Alone));
        assert_eq!(
            "time:nts_audited/".parse(),
            Ok(LeftOut::Claims("time:nts_audited/".to_owned()))
        );
        assert_eq!(
            "tests:the-page".parse(),
            Ok(LeftOut::Claims("tests:the-page".to_owned()))
        );
        for refused in ["cable", "", "sites", "a: b"] {
            let why = refused.parse::<LeftOut>().expect_err("refused");
            assert!(
                why.contains("time, delay, loss, cables, provider, air, uplink, dhcp"),
                "{why}"
            );
        }
    }

    #[test]
    fn claims_are_left_out_by_their_id_or_by_how_their_id_begins_and_none_left_is_refused() {
        let claims = &of(
            &[
                "time:nts_audited/office",
                "time:nts_audited/lan",
                "time:nts/lan",
                "tests:the-page",
                "tests:the-page-two",
            ],
            "networks.role:56",
        );
        let left = left_claims(
            &[
                LeftOut::Cables,
                LeftOut::Claims("time:nts_audited/".to_owned()),
                LeftOut::Claims("tests:the-page".to_owned()),
            ],
            claims,
        )
        .expect("left out");
        assert_eq!(
            left.into_iter().collect::<Vec<_>>(),
            [
                (
                    "tests:the-page".to_owned(),
                    "left out: --leave-out tests:the-page".to_owned()
                ),
                (
                    "time:nts_audited/lan".to_owned(),
                    "left out: --leave-out time:nts_audited/".to_owned()
                ),
                (
                    "time:nts_audited/office".to_owned(),
                    "left out: --leave-out time:nts_audited/".to_owned()
                ),
            ],
            "an id is that claim and no other that begins with it"
        );
        let why = left_claims(&[LeftOut::Claims("tests:the-pag".to_owned())], claims)
            .expect_err("refused");
        assert!(why.contains("tests:the-pag"), "{why}");
        assert!(left_claims(&[LeftOut::Claims("ssh:".to_owned())], claims).is_err());
        assert_eq!(
            left_claims(&[LeftOut::Reboot], claims),
            Ok(std::collections::BTreeMap::default())
        );
    }

    #[test]
    fn claims_left_unbroken_are_named_as_claims_left_out_are() {
        assert_eq!(
            "firewall:answers/".parse(),
            Ok(Unbroken("firewall:answers/".to_owned()))
        );
        for refused in ["firewall", "", "a: b"] {
            assert!(refused.parse::<Unbroken>().is_err(), "{refused}");
        }
        let claims = &of(
            &[
                "firewall:answers/office",
                "firewall:answers/lab",
                "time:nts/office",
            ],
            "networks.name:4",
        );
        let unbroken =
            unbroken_claims(&[Unbroken("firewall:answers/".to_owned())], claims).expect("said");
        assert_eq!(
            unbroken.keys().map(String::as_str).collect::<Vec<_>>(),
            ["firewall:answers/lab", "firewall:answers/office"]
        );
        let why = unbroken_claims(&[Unbroken("ssh:".to_owned())], claims).expect_err("none");
        assert!(why.starts_with("--unbroken ssh: says none"), "{why}");
    }
}
