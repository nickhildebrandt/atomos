// SPDX-License-Identifier: Apache-2.0

//! The verdict held to its order, to its refusal of every error and to its
//! question asked only with presence.

use atomos_access::presence::{Channel, Facts, Focus, Requester, Screen, Session, USER, presence};
use atomos_access::verdict::{Answer, Grade, Unknown, Verdict};
use proptest::prelude::*;

atomos_error::error! {
    /// A failure with a cause, as a decision meets one.
    #[error("the caller's process ended")]
    #[derive(Debug)]
    struct Ended(#[source] std::io::Error);
}

/// The proof of presence, from facts where every clause holds.
fn proof() -> atomos_access::presence::Present {
    presence(&Facts {
        requester: Requester {
            process: 1u64,
            uid: 1000,
            session: 2,
            group: 2,
        },
        session: Some(Session {
            uid: 1000,
            class: USER,
            service: "atomos-desktop",
            remote: false,
            seated: true,
            active: true,
        }),
        screen: Some(Screen {
            locked: false,
            switched_away: false,
            remote_input: false,
        }),
        focus: Some(Focus::Client(1)),
        channel: Some(Channel::Dialog),
        dialog: Some(true),
    })
    .expect("present")
}

/// Every verdict, one of each grade, the question in form `form`.
fn each(form: u8) -> [Verdict<u8>; 4] {
    [
        Verdict::refuse("r"),
        Verdict::ask(form, proof(), "a"),
        Verdict::once("o"),
        Verdict::allow("l"),
    ]
}

/// Verifies: REQ-SEC-4. The grades are ordered from the least granted, and
/// each verdict has its grade and keeps its reason. Technique: the four
/// grades, each against each. Oracle: the order 0297 point 6 names, Refuse
/// < Ask < Once < Allow.
#[test]
fn the_grades_go_from_refusal_to_grant_and_each_verdict_has_its_own() {
    assert_eq!(
        Grade::ALL,
        [Grade::Refuse, Grade::Ask, Grade::Once, Grade::Allow]
    );
    assert!(Grade::ALL.windows(2).all(|pair| pair[0] < pair[1]));
    for (verdict, grade) in each(1).into_iter().zip(Grade::ALL) {
        assert_eq!(verdict.grade(), grade);
    }
    let [refuse, ask, once, allow] = each(9);
    assert_eq!(refuse.reason(), "r");
    assert_eq!(refuse.answer(), &Answer::Refuse);
    assert!(matches!(ask.answer(), Answer::Ask { form: 9, .. }));
    assert_eq!(ask.reason(), "a");
    assert_eq!(once.answer(), &Answer::Once);
    assert_eq!(allow.answer(), &Answer::Allow);
    assert_eq!(allow.reason(), "l");
}

/// Verifies: REQ-SEC-4. A decision that failed is a refusal naming the
/// failure with its cause, and one that did not is its own verdict.
/// Technique: both arms of the one conversion. Oracle: the CVE-2021-3560
/// class -- an error must never grant.
#[test]
fn a_failed_decision_is_a_refusal_that_names_the_failure_whole() {
    let failed: Result<Verdict<u8>, Ended> = Err(Ended(std::io::Error::from_raw_os_error(3)));
    let verdict = Verdict::of(failed);
    assert_eq!(verdict.grade(), Grade::Refuse);
    assert_eq!(
        verdict.reason(),
        "the caller's process ended: No such process (os error 3)"
    );
    let reached: Result<Verdict<u8>, Ended> = Ok(Verdict::allow("granted"));
    assert_eq!(Verdict::of(reached), Verdict::allow("granted"));
    // A verdict nobody gave refuses.
    let none = Verdict::<u8>::default();
    assert_eq!(none.grade(), Grade::Refuse);
    assert_eq!(none.reason(), "no decision was reached");
}

#[test]
fn a_grade_is_read_back_from_its_word_and_no_other() {
    for grade in Grade::ALL {
        assert_eq!(grade.word().parse(), Ok(grade));
    }
    assert_eq!(
        [Grade::Refuse, Grade::Ask, Grade::Once, Grade::Allow].map(Grade::word),
        ["refuse", "ask", "once", "allow"]
    );
    assert_eq!("Allow".parse::<Grade>(), Err(Unknown));
    assert_eq!(
        Unknown.to_string(),
        "no verdict is called so: refuse, ask, once and allow are"
    );
}

/// Verifies: REQ-SEC-4. Of two verdicts the lesser stands, whichever
/// comes first, and the first where both grant as much. Technique: each
/// grade against the one above it, both ways round, and a grade against
/// itself. Oracle: the grades' order.
#[test]
fn the_lesser_of_two_verdicts_stands_either_way_round() {
    let pick = |index: usize, form: u8| each(form).into_iter().nth(index).expect("a verdict");
    for index in 0..3 {
        let grade = Grade::ALL[index];
        assert_eq!(pick(index, 1).least(pick(index + 1, 2)).grade(), grade);
        assert_eq!(pick(index + 1, 2).least(pick(index, 1)).grade(), grade);
    }
    for index in 0..4 {
        assert_eq!(pick(index, 1).least(pick(index, 2)), pick(index, 1));
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-SEC-4. Every error a decision meets ends in a refusal.
    /// Technique: property over any error number and any verdict the
    /// decision would have reached. Oracle: an error never grants.
    #[test]
    fn every_error_ends_in_a_refusal(errno in 1i32..4096, grade in 0usize..4) {
        let failed: Result<Verdict<u8>, Ended> =
            Err(Ended(std::io::Error::from_raw_os_error(errno)));
        prop_assert_eq!(Verdict::of(failed).grade(), Grade::Refuse);
        let [first, ..] = [each(0).into_iter().nth(grade).expect("a verdict")];
        let reached: Result<Verdict<u8>, Ended> = Ok(first);
        prop_assert_eq!(Verdict::of(reached).grade(), Grade::ALL[grade]);
    }

    /// Verifies: REQ-SEC-4. The least of two verdicts grants no more than
    /// either, keeps the first where both grant as much, and is the same
    /// either way round. Technique: property over every pair. Oracle: the
    /// grades' order; a narrowing never grants more.
    #[test]
    fn the_least_of_two_grants_no_more_than_either(left in 0usize..4, right in 0usize..4) {
        let pick = |index: usize, form: u8| each(form).into_iter().nth(index).expect("a verdict");
        let least = pick(left, 1).least(pick(right, 2));
        prop_assert!(least.grade() <= Grade::ALL[left]);
        prop_assert!(least.grade() <= Grade::ALL[right]);
        prop_assert_eq!(least.grade(), Grade::ALL[left].min(Grade::ALL[right]));
        prop_assert_eq!(
            pick(right, 2).least(pick(left, 1)).grade(),
            least.grade()
        );
        if left <= right {
            prop_assert_eq!(least, pick(left, 1));
        }
    }
}
