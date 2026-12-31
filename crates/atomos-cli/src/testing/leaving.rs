// SPDX-License-Identifier: Apache-2.0

//! What a run is told to leave out (Q-187): a disturbance, or every one of
//! them -- and claims, one by its id or a kind or a family of them at once,
//! which neither machine asks and the report lists as not asked; and what
//! the image's daemon is handed of it and of the run, as system
//! credentials ([`credentials`]).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::Error;

use crate::command_line::arguments::{LeftOut, Unbroken};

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

/// The system credentials the image's daemon is handed, each a file of its
/// own in `at`: the attack round asked, which a run makes of every attack it
/// does not leave out (decision 0152) -- an ordinary start of a test machine
/// makes none --; the claims `keys` leaves out, which the daemon reads
/// before it asks anything; on a boot that breaks, the claims the run leaves
/// `unbroken`, where it leaves any, by their ids, a line each, which the
/// daemon answers and does not break (REQ-TEST-783; the run's own breaking
/// from the networks reads them itself); on a boot the main world's record
/// holds, `held`, the round left unasked (docs/boot/testd.md); and the line
/// `keys` warns with (`--warn`), which the daemon says at `warning` as it
/// begins.
///
/// # Errors
///
/// Where a credential's file cannot be written.
pub(super) fn credentials(
    at: &Path,
    keys: &super::Beside<'_>,
    unbroken: Option<&BTreeMap<String, String>>,
    held: bool,
) -> Result<Vec<PathBuf>, Error> {
    let credential = |name: &str, value: &str| super::credential(at, name, value);
    let mut credentials = vec![credential("attacks", "asked")?];
    if let Some(left) = keys.left_out {
        credentials.push(credential("left-out", left)?);
    }
    if let Some(unbroken) = unbroken.filter(|unbroken| !unbroken.is_empty()) {
        let ids: String = unbroken.keys().flat_map(|id| [id.as_str(), "\n"]).collect();
        credentials.push(credential("unbroken", &ids)?);
    }
    if held {
        credentials.push(credential("unasked", "main")?);
    }
    if let Some(line) = keys.warn {
        credentials.push(credential("warned", line)?);
    }
    Ok(credentials)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{LeftOut, Unbroken, left_claims, unbroken_claims};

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
        let claims = "firewall:answers/office\tL4\tnetworks.name:4\n\
                      firewall:answers/lab\tL4\tnetworks.name:9\n\
                      time:nts/office\tL4\ttime:-\n";
        let unbroken =
            unbroken_claims(&[Unbroken("firewall:answers/".to_owned())], claims).expect("said");
        assert_eq!(
            unbroken.keys().map(String::as_str).collect::<Vec<_>>(),
            ["firewall:answers/lab", "firewall:answers/office"]
        );
        let why = unbroken_claims(&[Unbroken("ssh:".to_owned())], claims).expect_err("none");
        assert!(why.starts_with("--unbroken ssh: says none"), "{why}");
    }

    /// Verifies: REQ-CLI-298 (`--warn`). Requirement decision 0152 (the
    /// attack round asked of a test's machine), Q-187 (the claims left out,
    /// handed to the daemon), decision 0277 §3 with the coordinator's ruling
    /// of 2026-12-26 (a step's world held to the main world's record leaves
    /// its daemon's round unasked), and REQ-TEST-783 (the claims a run
    /// leaves unbroken, handed to the daemon of a boot that breaks): the
    /// attack round always, the claims left out, those left unbroken on a
    /// boot that breaks where the run leaves any, the round left unasked on
    /// a boot the record holds and the line to warn with each only where it
    /// is, in that order. Technique: decision table over the conditions,
    /// and a directory nothing can be written in. Oracle: systemd's
    /// credential of SMBIOS type 11, `io.systemd.credential:<name>=<value>`
    /// (smbios-type-11(7)), and docs/boot/testd.md (`atomos.unasked`,
    /// `atomos.warned`).
    #[test]
    fn the_daemon_is_handed_the_attack_round_and_what_is_left_out_or_unasked_only_where_it_is() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = directory.path();
        let handed = |left_out: Option<&str>,
                      unbroken: Option<&BTreeMap<String, String>>,
                      held: bool,
                      warn: Option<&str>| {
            let keys = super::super::Beside {
                left_out,
                warn,
                ..Default::default()
            };
            let files = super::credentials(at, &keys, unbroken, held).expect("written");
            assert!(files.iter().all(|file| file.parent() == Some(at)));
            files
                .iter()
                .map(|file| std::fs::read_to_string(file).expect("written"))
                .collect::<Vec<_>>()
        };
        let attacks = "io.systemd.credential:atomos.attacks=asked";
        let left = "io.systemd.credential:atomos.left-out=base:hostname\n";
        let unasked = "io.systemd.credential:atomos.unasked=main";
        let warned = "io.systemd.credential:atomos.warned=x";
        let base = Some("base:hostname\n");
        assert_eq!(handed(None, None, false, None), [attacks]);
        assert_eq!(handed(base, None, false, None), [attacks, left]);
        assert_eq!(handed(None, None, true, None), [attacks, unasked]);
        assert_eq!(handed(base, None, true, None), [attacks, left, unasked]);
        assert_eq!(handed(None, None, false, Some("x")), [attacks, warned]);
        // On a boot that breaks, the claims the run leaves unbroken, by
        // their ids, after those left out: none where it leaves none.
        let unbroken = BTreeMap::from([
            (
                "firewall:answers/lan".to_owned(),
                "firewall:answers/".to_owned(),
            ),
            (
                "layers:lower_layers_serve".to_owned(),
                "layers:lower_layers_serve".to_owned(),
            ),
        ]);
        assert_eq!(
            handed(base, Some(&unbroken), false, Some("x")),
            [
                attacks,
                left,
                "io.systemd.credential:atomos.unbroken=firewall:answers/lan\n\
                 layers:lower_layers_serve\n",
                warned
            ]
        );
        assert_eq!(
            handed(base, Some(&BTreeMap::new()), false, None),
            [attacks, left]
        );
        let nowhere = at.join("not made");
        let nothing = super::super::Beside::default();
        let refused =
            super::credentials(&nowhere, &nothing, None, true).expect_err("nowhere to write");
        assert!(
            atomos_error::said(refused.as_ref()).starts_with(&format!(
                "writing {}: ",
                nowhere.join("attacks.credential").display()
            )),
            "{}",
            atomos_error::said(refused.as_ref())
        );
    }
}
