// SPDX-License-Identifier: Apache-2.0

//! A key vouched for before anything is signed with it in view
//! (REQ-IDENTITY-22, REQ-IDENTITY-336).
//!
//! A key reaches an admission two ways: the one the project's file lists
//! for a person who asked, which is anyone's who can write to the
//! repository, and the one given with `--key`, which is anyone's who
//! handled it on its way. Either may be another than the one its holder
//! has. [`Verdict`] is what the fingerprints given decide of a list of
//! keys; [`Vouched`] is the entry `admittee` hands an admission, which a
//! vouching alone makes -- so that neither way to name the person to be
//! admitted, `atomos admin add` and `atomos admin add --recovery` alike,
//! hands on a key nobody vouched for.

use atomos_error::Error;
use atomos_output::Output;
use atomos_vault::administrator::Administrator;

use super::Recipient;
use crate::vault::Asking;

/// An administrator's entry whose key the person at the keyboard vouched
/// for ([`vouched`]): what `admittee` hands an admission to sign, made by
/// [`Vouched::for_admission`] alone.
pub(crate) struct Vouched(Administrator);

impl Vouched {
    /// `entry`, its key vouched for before `act` by the `fingerprints`
    /// given, or on the terminal `asking` and `output` ask on.
    ///
    /// # Errors
    ///
    /// A key not vouched for, as [`vouched`] refuses it.
    pub(crate) fn for_admission(
        act: &str,
        entry: Administrator,
        fingerprints: &[String],
        asking: &Asking,
        output: &Output,
    ) -> Result<Self, Error> {
        vouched(
            act,
            &[Recipient::from(&entry)],
            fingerprints,
            asking,
            output,
        )?;
        Ok(Self(entry))
    }

    /// The entry, its key vouched for.
    pub(crate) fn entry(&self) -> &Administrator {
        &self.0
    }
}

/// The administrators `listed` vouched for by the person at the keyboard
/// before `act`: each said by name and fingerprint, and every fingerprint
/// given with `--fingerprint` -- which a run nobody watches, or one under
/// `--yes`, has to give, each of them and no other -- or, where none is
/// given, `yes` typed on the terminal, as [`verdict`] decides. A key the
/// project's file says is anyone's who can write to the repository, and
/// one given with `--key` anyone's who handled it on its way: this is
/// where a key swapped in is found.
///
/// # Errors
///
/// What [`verdict`] refuses, or no confirmation.
pub(crate) fn vouched(
    act: &str,
    listed: &[Recipient],
    fingerprints: &[String],
    asking: &Asking,
    output: &Output,
) -> Result<(), Error> {
    match verdict(act, listed, fingerprints, asking.yes())? {
        Verdict::Given => Ok(()),
        Verdict::Asked {
            question,
            unattended,
        } => {
            let asked = output.suspended(|| atomos_tui::confirm(&question, "yes"));
            super::confirmation(asked, unattended)
        }
    }
}

/// What the fingerprints given decide of the keys of a list
/// ([`verdict`]).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Every key's fingerprint given, and no other: vouched for.
    Given,
    /// None given, and a person there to ask: `question` asked on the
    /// terminal, and `unattended` said where nobody answers it.
    Asked {
        /// The question, each key said by name and fingerprint.
        question: String,
        /// What a run nobody answers says: which option vouches instead.
        unattended: String,
    },
}

/// What vouching for `listed` before `act` comes to: every fingerprint
/// given with `--fingerprint`, `fingerprints`, held to the keys -- each
/// key's among them, and none that is nobody's -- or, none given, a
/// question for the person at the keyboard, where `yes` does not say
/// nobody is there. Decided from what was given alone; asking is
/// [`vouched`]'s.
///
/// # Errors
///
/// A key whose fingerprint is none of those given, said with its own and
/// those given; a fingerprint given that is nobody's of the list; or none
/// given under `--yes`, naming `--fingerprint`.
pub(crate) fn verdict(
    act: &str,
    listed: &[Recipient],
    fingerprints: &[String],
    yes: bool,
) -> Result<Verdict, Error> {
    let said: Vec<String> = listed
        .iter()
        .map(|each| format!("{} ({})", each.name, each.key.fingerprint()))
        .collect();
    let said = said.join(", ");
    if fingerprints.is_empty() {
        let unattended = format!(
            "{act} {said}: give each fingerprint with --fingerprint, as its holder read it to \
             you from their own computer, where nobody is asked on a terminal"
        );
        if yes {
            return Err(Error::message(unattended));
        }
        return Ok(Verdict::Asked {
            question: format!("{act} {said}. Is each fingerprint the one its holder has?"),
            unattended,
        });
    }
    let given = fingerprints.join(", ");
    for each in listed {
        let fingerprint = each.key.fingerprint();
        let missing = format!(
            "{act} {}, whose fingerprint {fingerprint} is none of those given, {given}: nothing \
             was changed -- a key that is not the one its holder has may have been put in its \
             place. Have its holder read their fingerprint to you again, by another way than the \
             key came, and use only the key whose fingerprint it is",
            each.name
        );
        if !fingerprints.contains(&fingerprint) {
            return Err(Error::message(missing));
        }
    }
    for given in fingerprints {
        let stray = format!(
            "{given} was given, and is nobody's of {said}: nothing was changed -- a key that is \
             not the one its holder has may have been put in its place. Have each holder read \
             their fingerprint to you again, by another way than the key came, and give those \
             alone"
        );
        if !listed.iter().any(|each| each.key.fingerprint() == *given) {
            return Err(Error::message(stray));
        }
    }
    Ok(Verdict::Given)
}

#[cfg(test)]
mod tests {
    use atomos_testkit::decision_table::{Condition, judge};
    use atomos_vault::administrator::PrivateKey;

    use super::{Recipient, Verdict, verdict};

    /// A key of its own for `name`, as the list says it.
    fn recipient(name: &str) -> Recipient {
        Recipient {
            name: name.to_owned(),
            key: PrivateKey::generate()
                .and_then(|key| key.public())
                .expect("a key"),
        }
    }

    /// What a vouching came to, as the requirement tells its outcomes.
    #[derive(Debug, PartialEq, Eq)]
    enum Outcome {
        /// Vouched for by the fingerprints given.
        Vouched,
        /// A question for the person at the keyboard.
        Asked,
        /// Refused: nothing signed or written.
        Refused,
    }

    /// Verifies: REQ-IDENTITY-336. Technique: decision-table. Oracle:
    /// specification. Escape: ESC-63.
    /// Every rule of the vouching's table -- the key's own fingerprint
    /// given or not, another given or not, and a person there or nobody
    /// (`--yes`) --: the key is vouched for by the fingerprints given only
    /// where its own is among them and no other is, with a person there or
    /// not; with none given a person is asked, and nobody is refused; any
    /// other is refused. The outcomes are the requirements', told by the
    /// rule's levels; each condition turns a pair of rules.
    #[test]
    fn a_key_is_vouched_for_by_its_own_fingerprint_alone_or_by_a_person_asked() {
        let bert = recipient("bert");
        let other = recipient("mallory").key.fingerprint();
        let conditions = [
            Condition {
                name: "the key's own fingerprint",
                levels: &["not given", "given"],
            },
            Condition {
                name: "another fingerprint",
                levels: &["not given", "given"],
            },
            Condition {
                name: "nobody there (--yes)",
                levels: &["a person", "nobody"],
            },
        ];
        let judged = judge(
            &conditions,
            |rule| {
                let mut given = Vec::new();
                if rule[0] == 1 {
                    given.push(bert.key.fingerprint());
                }
                if rule[1] == 1 {
                    given.push(other.clone());
                }
                match verdict(
                    "bert will be admitted with",
                    std::slice::from_ref(&bert),
                    &given,
                    rule[2] == 1,
                ) {
                    Ok(Verdict::Given) => Outcome::Vouched,
                    Ok(Verdict::Asked { .. }) => Outcome::Asked,
                    Err(_) => Outcome::Refused,
                }
            },
            |rule| match (rule[0] == 1, rule[1] == 1, rule[2] == 1) {
                (true, false, _) => Outcome::Vouched,
                (false, false, false) => Outcome::Asked,
                _ => Outcome::Refused,
            },
        )
        .unwrap_or_else(|disagreement| panic!("{}", atomos_error::said(&disagreement)));
        assert_eq!(judged.rules(), 8);
        let pairs = judged
            .pairs()
            .unwrap_or_else(|undecided| panic!("{}", atomos_error::said(&undecided)));
        assert_eq!(pairs.len(), 3, "{pairs:?}");
    }

    /// Verifies: REQ-IDENTITY-336. Technique: partition. Oracle:
    /// specification. Escape: ESC-63.
    /// A key swapped on its way, held to the fingerprint its holder read:
    /// the refusal says the key's fingerprint and the one given, so that
    /// the person sees which key came; a question says the key by name and
    /// fingerprint, and what a run nobody answers says names
    /// `--fingerprint`.
    #[test]
    fn a_refusal_says_the_key_s_fingerprint_and_the_one_given() {
        let swapped = recipient("bert");
        let read = recipient("bert").key.fingerprint();
        let act = "bert will be listed and admitted with";
        let refused = verdict(
            act,
            std::slice::from_ref(&swapped),
            std::slice::from_ref(&read),
            false,
        )
        .expect_err("refused");
        let said = atomos_error::said(refused.as_ref());
        assert!(
            said.contains(&swapped.key.fingerprint())
                && said.contains(&read)
                && said.contains("nothing was changed"),
            "{said}"
        );
        let Verdict::Asked {
            question,
            unattended,
        } = verdict(act, std::slice::from_ref(&swapped), &[], false).expect("a question")
        else {
            panic!("no question, though no fingerprint was given");
        };
        assert_eq!(
            question,
            format!(
                "{act} bert ({}). Is each fingerprint the one its holder has?",
                swapped.key.fingerprint()
            )
        );
        assert!(unattended.contains("--fingerprint"), "{unattended}");
        let refused = verdict(act, std::slice::from_ref(&swapped), &[], true).expect_err("--yes");
        assert_eq!(atomos_error::said(refused.as_ref()), unattended);
    }

    /// Verifies: REQ-IDENTITY-22, REQ-IDENTITY-336. Technique: partition.
    /// Oracle: specification.
    /// The verdict serves every vouching -- an admission by the key the
    /// file lists, one by the key given with `--key`, and the vault made
    /// for the owners -- and its advice holds for each: where a key's
    /// fingerprint is none of those given, the person is told to have it
    /// read again from the holder's own computer and to use only the key
    /// whose fingerprint it is, never to admit anyone; where none is given
    /// and nobody is asked, to give each as its holder read it from their
    /// own computer.
    #[test]
    fn a_refusal_s_advice_holds_for_every_act_that_vouches() {
        let anna = recipient("anna");
        let stale = recipient("anna").key.fingerprint();
        for act in [
            "bert will be admitted with",
            "bert will be listed and admitted with",
            "atomos.project.vault will be encrypted to",
        ] {
            let refused = verdict(
                act,
                std::slice::from_ref(&anna),
                std::slice::from_ref(&stale),
                false,
            )
            .expect_err("refused");
            let said = atomos_error::said(refused.as_ref());
            assert!(
                said.starts_with(act)
                    && said.contains("read their fingerprint to you again")
                    && said.ends_with("use only the key whose fingerprint it is"),
                "{said}"
            );
            let unattended =
                verdict(act, std::slice::from_ref(&anna), &[], true).expect_err("nobody asked");
            let said = atomos_error::said(unattended.as_ref());
            assert!(
                said.contains("as its holder read it to you from their own computer"),
                "{said}"
            );
        }
    }
}
