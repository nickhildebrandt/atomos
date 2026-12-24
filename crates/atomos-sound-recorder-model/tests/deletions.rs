// SPDX-License-Identifier: GPL-3.0-or-later

//! The pending deletions: each undone or confirmed by its own number, the
//! rest handed over whole when the window closes.

use atomos_sound_recorder_model::deletions::Deletions;
use proptest::prelude::*;

#[test]
fn each_toast_takes_back_its_own_deletion() {
    let mut deletions = Deletions::new();
    assert!(deletions.is_empty());
    let first = deletions.defer("Interview");
    let second = deletions.defer("Interview");
    let lecture = deletions.defer("Lecture");
    assert_eq!(
        deletions.pending().collect::<Vec<_>>(),
        [&"Interview", &"Interview", &"Lecture"]
    );
    assert_eq!(deletions.undo(lecture), Some("Lecture"));
    assert_ne!(
        first, second,
        "two recordings of one name are two deletions"
    );
    assert_eq!(deletions.len(), 2);
    // Upstream's undo of the first toast restored the second recording.
    assert_eq!(deletions.undo(first), Some("Interview"));
    assert_eq!(deletions.undo(first), None);
    assert_eq!(deletions.confirm(second), Some("Interview"));
    assert_eq!(deletions.confirm(second), None);
    assert!(deletions.is_empty());
}

#[test]
fn closing_hands_over_every_pending_deletion() {
    let mut deletions = Deletions::default();
    let kept = deletions.defer(1);
    deletions.defer(2);
    deletions.defer(3);
    assert_eq!(deletions.undo(kept), Some(1));
    assert_eq!(deletions.drain(), [2, 3]);
    assert_eq!(deletions.drain(), Vec::<i32>::new());
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_deletion_ends_once(operations in proptest::collection::vec((any::<bool>(), 0_u64..20), 0..60)) {
        let mut deletions = Deletions::new();
        let mut open = std::collections::BTreeSet::new();
        for (index, (undo, number)) in operations.into_iter().enumerate() {
            let number = number % 10;
            if index % 3 == 0 {
                open.insert(deletions.defer(index));
            } else if undo {
                prop_assert_eq!(deletions.undo(number).is_some(), open.remove(&number));
            } else {
                prop_assert_eq!(deletions.confirm(number).is_some(), open.remove(&number));
            }
            prop_assert_eq!(deletions.len(), open.len());
            prop_assert_eq!(deletions.pending().count(), open.len());
        }
    }
}
