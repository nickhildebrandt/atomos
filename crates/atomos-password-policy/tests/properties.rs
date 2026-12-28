// SPDX-License-Identifier: Apache-2.0

//! The policy's properties over any input (§7): the normal form is a fixed
//! point, a password taken keeps every rule the policy states, the list
//! holds every password it was built from that a policy can take and reads
//! any file or refuses it, and the attempts' file reads back what is
//! written.

use atomos_password_policy::blocklist::{self, Blocklist};
use atomos_password_policy::normalisation::{length, normalised};
use atomos_password_policy::policy::Context;
use atomos_password_policy::policy::{
    FLOOR, HIGHEST_MINIMUM, LONGEST, Policy, Refusal, STANDARD_MINIMUM,
};
use atomos_password_policy::throttle::{self, Run};
use proptest::prelude::*;

/// The cases the second property below draws since its suffix's class
/// reaches beyond ASCII, pinned: beside an account's name, a feminine
/// ordinal folds to a letter of it and a superscript two and an
/// ideographic space to no letter, so the password is made of the name
/// alone; a Roman numeral twelve folds to letters of its own, and the
/// password is taken. Technique: equivalence partition (what folds to a
/// letter and what does not). Oracle: specification -- a password whose
/// letters, in the one folding, are a word of the context and nothing
/// else is refused.
#[test]
fn what_folds_to_a_letter_counts_as_one_and_what_does_not_is_left_out() {
    let bytes = blocklist::build(["correct horse battery staple"], FLOOR).expect("a list");
    let list = Blocklist::read(&bytes).expect("a list");
    let policy = Policy::default();
    let context = Context::of(&["ada"]);
    assert_eq!(
        policy
            .judge("ada\u{aa}daADA\u{b2}\u{3000}2026!!", &context, &list)
            .err(),
        Some(Refusal::Context {
            word: "ada".to_owned()
        })
    );
    assert!(
        policy
            .judge("adaADA\u{216b}\u{b2}\u{3000}2026!!", &context, &list)
            .is_ok()
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-LOGIN-2. Technique: property. Oracle: relation (idempotence).
    #[test]
    fn the_normal_form_is_its_own_normal_form(password in any::<String>()) {
        let once = normalised(&password);
        let twice = normalised(once.expose_secret());
        prop_assert_eq!(twice.expose_secret(), once.expose_secret());
    }

    /// Verifies: REQ-LOGIN-3, REQ-LOGIN-4, REQ-LOGIN-2. Technique: property. Oracle: invariant.
    #[test]
    fn a_password_taken_keeps_every_rule(
        typed in any::<String>(),
        shape in 0_u8..5,
        // What is no letter beside ASCII's, and what folds to a letter: a
        // feminine ordinal, a superscript two, a Roman numeral twelve and
        // an ideographic space.
        suffix in "[0-9!?. \u{aa}\u{b2}\u{216b}\u{3000}]{0,8}",
        minimum in FLOOR..=HIGHEST_MINIMUM,
        account in "[a-z]{3,8}",
    ) {
        // Any text, and the shapes each refusal is for, which any text
        // alone would seldom reach: the account's name repeated, atomos's
        // own, a listed password, a control character.
        let password = match shape {
            0 => typed,
            1 => format!("{account}{}{suffix}", account.to_uppercase()),
            2 => format!("AtomOS{suffix}atomos"),
            3 => "correct horse battery staple".to_owned(),
            _ => format!("{typed}\u{7}{suffix}"),
        };
        let bytes = blocklist::build(["correct horse battery staple"], FLOOR).expect("a list");
        let list = Blocklist::read(&bytes).expect("a list");
        let policy = Policy::of(minimum).expect("a minimum in range");
        let context = Context::of(&[&account]);
        match policy.judge(&password, &context, &list) {
            Ok(taken) => {
                let normal = taken.expose_secret();
                let length = length(normal);
                prop_assert!(length >= usize::from(minimum) && length <= LONGEST);
                prop_assert!(!normal.chars().any(char::is_control));
                prop_assert!(!list.contains(normal));
                let again = normalised(&password);
                prop_assert_eq!(normal, again.expose_secret());
            }
            Err(Refusal::Short { length, minimum: needed }) => {
                prop_assert!(length < usize::from(needed));
            }
            Err(Refusal::Long { length }) => prop_assert!(length > LONGEST),
            Err(Refusal::Control) => {
                prop_assert!(normalised(&password).expose_secret().chars().any(char::is_control));
            }
            Err(Refusal::Context { word }) => {
                // A word of the context, and every letter of the password
                // that word's, in the one folding.
                prop_assert!(word == account || word == "atomos", "{}", word);
                let letters = |text: &str| -> String {
                    atomos_matching::folded(text).chars().filter(|c| c.is_alphabetic()).collect()
                };
                let (all, of_word) = (letters(&password), letters(&word));
                prop_assert!(!all.is_empty() && all == of_word.repeat(all.len() / of_word.len()));
            }
            Err(Refusal::Unjudged { length, shortest }) => {
                prop_assert!(length < usize::from(shortest));
            }
            Err(Refusal::Compromised) => {
                prop_assert!(list.contains(normalised(&password).expose_secret()));
            }
        }
    }

    /// Verifies: REQ-LOGIN-11. Technique: property. Oracle: relation (built, then read back).
    #[test]
    fn the_list_holds_every_password_it_was_built_from(
        passwords in proptest::collection::vec(any::<String>(), 0..40),
        shortest in FLOOR..=STANDARD_MINIMUM,
    ) {
        let bytes = blocklist::build(passwords.iter().map(String::as_str), shortest).expect("a list");
        let list = Blocklist::read(&bytes).expect("a list built reads");
        for password in &passwords {
            let kept = normalised(password);
            let normal = kept.expose_secret();
            let length = length(normal);
            let takeable = length >= usize::from(shortest)
                && length <= LONGEST
                && !normal.chars().any(char::is_control);
            // On the list exactly when it can be held: a shorter one is on
            // it by no fingerprint.
            if takeable {
                prop_assert!(list.contains(normal));
            } else {
                prop_assert!(!list.contains(normal));
            }
        }
        prop_assert!(list.len() <= passwords.len());
        prop_assert_eq!(list.shortest(), shortest);
        // The same passwords in another order: the same bytes.
        prop_assert_eq!(blocklist::build(passwords.iter().rev().map(String::as_str), shortest), Ok(bytes));
    }

    /// Verifies: REQ-LOGIN-10. Technique: property. Oracle: invariant (no panic, a bound).
    #[test]
    fn any_file_is_read_as_a_list_or_refused(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
        // The magic with any tail, sealed by its SHA-256 so that its shape
        // is judged: never a panic.
        let mut file = blocklist::MAGIC.to_vec();
        file.extend_from_slice(&[0; 32]);
        file.extend_from_slice(&bytes);
        let digest = atomos_cryptography::digest::content(&file[40..]);
        file[8..40].copy_from_slice(&digest);
        for input in [&file, &bytes] {
            if let Ok(list) = Blocklist::read(input) {
                // A fingerprint takes a bit at the least.
                prop_assert!(list.len() <= 8 * input.len());
                // An empty list holds nothing.
                prop_assert!(!list.is_empty() || !list.contains("correct horse battery staple"));
            }
        }
    }

    /// Verifies: REQ-LOGIN-10. Technique: property, fault-injection.
    /// Oracle: invariant (no panic, a bound).
    #[test]
    fn a_list_is_built_exactly_for_a_shortest_a_list_holds(shortest in any::<u16>()) {
        // FLOOR to STANDARD_MINIMUM built, every other refused for itself.
        let built = blocklist::build(["correct horse battery staple"], shortest);
        if (FLOOR..=STANDARD_MINIMUM).contains(&shortest) {
            prop_assert_eq!(
                built.map(|bytes| Blocklist::read(&bytes).map(|list| list.shortest())),
                Ok(Ok(shortest))
            );
        } else {
            prop_assert_eq!(built, Err(blocklist::ShortestOutOfRange { shortest }));
        }
    }

    #[test]
    fn a_list_changed_anywhere_is_refused_by_its_seal(
        passwords in proptest::collection::vec("[a-z]{8,12}", 0..16),
        (at, by) in (any::<usize>(), 1_u8..),
    ) {
        // A byte of the list after its magic changed, the SHA-256's own
        // among them: the SHA-256 refuses it.
        let mut file = blocklist::build(passwords.iter().map(String::as_str), FLOOR).expect("a list");
        let place = blocklist::MAGIC.len() + at % (file.len() - blocklist::MAGIC.len());
        file[place] ^= by;
        prop_assert_eq!(Blocklist::read(&file), Err(blocklist::Unreadable::Changed));
    }

    /// Verifies: REQ-LOGIN-15. Technique: property. Oracle: relation (a round trip).
    #[test]
    fn the_attempts_read_back_what_is_written(
        runs in proptest::collection::btree_map("[a-z][a-z0-9_-]{0,31}", (any::<u32>(), any::<u64>()), 0..8),
    ) {
        let runs: Vec<(String, Run)> = runs
            .into_iter()
            .map(|(name, (failures, last))| (name, Run { failures, last }))
            .collect();
        prop_assert_eq!(throttle::read(&throttle::written(&runs)), Some(runs));
    }

    /// Verifies: REQ-LOGIN-12, REQ-LOGIN-13. Technique: property. Oracle: invariant.
    #[test]
    fn the_wait_never_shrinks_as_failures_grow(failures in any::<u32>()) {
        prop_assert!(throttle::wait(failures.saturating_add(1)) >= throttle::wait(failures));
        prop_assert!(throttle::wait(failures) <= throttle::LONGEST_WAIT);
    }
}
