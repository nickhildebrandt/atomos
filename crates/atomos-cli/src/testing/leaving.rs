// SPDX-License-Identifier: Apache-2.0

//! What a run is told to leave out (Q-187): a disturbance, or every one of
//! them -- and claims, one by its id or a kind or a family of them at once,
//! which neither machine asks and the report lists as not asked.

use std::collections::BTreeMap;

/// One `--leave-out`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LeftOut {
    /// The breaking run (Q-239): the image not booted again to break what
    /// it claims.
    Breaking,
    /// Every disturbance.
    Disturbing,
    /// A day and a half of its own passing, on the virtual clock (Q-266).
    Time,
    /// Its cables pulled out and plugged back.
    Cables,
    /// Its provider hanging up, its line dead.
    Provider,
    /// Its access points off the air.
    Air,
    /// The first of its several ways out gone and back (Q-272).
    Uplink,
    /// DHCP gone.
    Dhcp,
    /// The world's resolvers gone.
    Dns,
    /// Its writable layer and each pool full (Q-265).
    Disk,
    /// Its reset button.
    Reset,
    /// A clean reboot.
    Reboot,
    /// Claims: the one of this id, or -- ending in `:` or `/` -- every one
    /// whose id begins so, a kind (`time:`) or a family (`time:nts_audited/`).
    Claims(String),
}

/// The words that leave out the breaking run or a disturbance, and what
/// each leaves out.
const DISTURBANCES: [(&str, LeftOut); 12] = [
    ("breaking", LeftOut::Breaking),
    ("disturbing", LeftOut::Disturbing),
    ("time", LeftOut::Time),
    ("cables", LeftOut::Cables),
    ("provider", LeftOut::Provider),
    ("air", LeftOut::Air),
    ("uplink", LeftOut::Uplink),
    ("dhcp", LeftOut::Dhcp),
    ("dns", LeftOut::Dns),
    ("disk", LeftOut::Disk),
    ("reset", LeftOut::Reset),
    ("reboot", LeftOut::Reboot),
];

impl std::str::FromStr for LeftOut {
    type Err = String;

    /// A disturbance's word, or -- with a colon, as every claim's id has
    /// one -- claims.
    fn from_str(word: &str) -> Result<Self, String> {
        if let Some((_, left_out)) = DISTURBANCES.iter().find(|(known, _)| *known == word) {
            return Ok(left_out.clone());
        }
        if word.contains(':') && !word.contains(char::is_whitespace) {
            return Ok(Self::Claims(word.to_owned()));
        }
        Err(format!(
            "{word:?} is neither the breaking run nor a disturbance -- {} -- nor claims, which \
             have a colon: an id as \
             `tests:<name>`, or every claim of a kind or a family as `time:` or \
             `time:nts_audited/`",
            DISTURBANCES
                .iter()
                .map(|(known, _)| *known)
                .collect::<Vec<_>>()
                .join(", ")
        ))
    }
}

/// The claims `left_out` leaves out of `claims` -- the claims file, a line
/// each with its id first -- each by its id, with why it is not asked: the
/// `--leave-out` that left it out.
///
/// # Errors
///
/// A `--leave-out` of claims that leaves out none of them: a mistyped id
/// would leave out nothing, and the run would ask what was meant to be left.
pub(crate) fn left_claims(
    left_out: &[LeftOut],
    claims: &str,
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

/// Claims answered, and not broken again (measurement 0073): an id, or --
/// ending in `:` or `/` -- every claim whose id begins so, as `--leave-out`
/// names them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Unbroken(pub(crate) String);

impl std::str::FromStr for Unbroken {
    type Err = String;

    fn from_str(word: &str) -> Result<Self, String> {
        if word.contains(':') && !word.contains(char::is_whitespace) {
            return Ok(Self(word.to_owned()));
        }
        Err(format!(
            "{word:?} is no claims: an id as `firewall:answers/office`, or every claim of a kind \
             or a family as `time:` or `firewall:answers/`"
        ))
    }
}

/// The claims `unbroken` says, of `claims`, each by its id with the
/// `--unbroken` that said it.
///
/// # Errors
///
/// As [`left_claims`], for an `--unbroken` that says none.
pub(crate) fn unbroken_claims(
    unbroken: &[Unbroken],
    claims: &str,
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
    claims: &str,
    (flag, does): (&str, &str),
) -> Result<BTreeMap<String, String>, String> {
    let ids: Vec<&str> = claims
        .lines()
        .filter_map(|line| line.split('\t').next())
        .filter(|id| !id.is_empty())
        .collect();
    let mut left = BTreeMap::new();
    for selector in selectors {
        let family = selector.ends_with(':') || selector.ends_with('/');
        let matched: Vec<&str> = ids
            .iter()
            .copied()
            .filter(|id| {
                if family {
                    id.starts_with(selector)
                } else {
                    *id == selector
                }
            })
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
    use super::{LeftOut, Unbroken, left_claims, unbroken_claims};

    #[test]
    fn a_word_is_a_disturbance_and_anything_with_a_colon_claims() {
        assert_eq!("breaking".parse(), Ok(LeftOut::Breaking));
        assert_eq!("disturbing".parse(), Ok(LeftOut::Disturbing));
        assert_eq!("dhcp".parse(), Ok(LeftOut::Dhcp));
        assert_eq!("air".parse(), Ok(LeftOut::Air));
        assert_eq!("uplink".parse(), Ok(LeftOut::Uplink));
        assert_eq!(
            "time:nts_audited/".parse(),
            Ok(LeftOut::Claims("time:nts_audited/".to_owned()))
        );
        assert_eq!(
            "tests:the-page".parse(),
            Ok(LeftOut::Claims("tests:the-page".to_owned()))
        );
        for refused in ["cable", "", "sites", "a: b"] {
            let said = refused.parse::<LeftOut>().expect_err("refused");
            assert!(
                said.contains("cables, provider, air, uplink, dhcp"),
                "{said}"
            );
        }
    }

    #[test]
    fn claims_are_left_out_by_their_id_or_by_how_their_id_begins_and_none_left_is_refused() {
        let claims = "time:nts_audited/office\tL4\tnetworks.role:56\n\
                      time:nts_audited/lan\tL4\tnetworks.role:82\n\
                      time:nts/lan\tL4\tnetworks.role:82\n\
                      tests:the-page\tL4\ttests.http:91\n\
                      tests:the-page-two\tL4\ttests.http:95\n";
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
        let refused = left_claims(&[LeftOut::Claims("tests:the-pag".to_owned())], claims)
            .expect_err("refused");
        assert!(refused.contains("tests:the-pag"), "{refused}");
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
        let claims = "firewall:answers/office\tL4\tnetworks.name:4\n\
                      firewall:answers/lab\tL4\tnetworks.name:9\n\
                      time:nts/office\tL4\ttime:-\n";
        let unbroken =
            unbroken_claims(&[Unbroken("firewall:answers/".to_owned())], claims).expect("said");
        assert_eq!(
            unbroken.keys().map(String::as_str).collect::<Vec<_>>(),
            ["firewall:answers/lab", "firewall:answers/office"]
        );
        let said = unbroken_claims(&[Unbroken("ssh:".to_owned())], claims).expect_err("none");
        assert!(said.starts_with("--unbroken ssh: says none"), "{said}");
    }
}
