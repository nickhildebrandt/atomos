// SPDX-License-Identifier: Apache-2.0

//! The serial form over generated scenes: every scene written reads back
//! as itself; every cut of a writing is refused where it is cut; and any
//! bytes -- a writing changed, grown or shrunk anywhere -- are refused at
//! a byte within them, or read as a scene within the bounds that is
//! written back as the very same bytes.

mod common;

use atomos_scene::{
    Error, Fault, MOST_DEPTH, MOST_FRAGMENTS, MOST_ITEMS, MOST_MASKS, Scene, read, write,
};
use proptest::prelude::{Strategy, any, prop_assert, prop_assert_eq, prop_oneof, proptest};

use common::{recount, scene};

/// A change of a writing at a place, scaled onto its length when made.
#[derive(Debug, Clone, Copy)]
enum Change {
    /// A byte set to another.
    Set(u16, u8),
    /// A byte's bits flipped by a mask.
    Flip(u16, u8),
    /// A byte put in before a place.
    Insert(u16, u8),
    /// A byte taken out.
    Remove(u16),
}

/// Any change.
fn change() -> impl Strategy<Value = Change> {
    prop_oneof![
        (any::<u16>(), any::<u8>()).prop_map(|(at, byte)| Change::Set(at, byte)),
        (any::<u16>(), 1..=u8::MAX).prop_map(|(at, mask)| Change::Flip(at, mask)),
        (any::<u16>(), any::<u8>()).prop_map(|(at, byte)| Change::Insert(at, byte)),
        any::<u16>().prop_map(Change::Remove),
    ]
}

/// `writing` with `changes` made, each place scaled onto the length it
/// has then.
fn changed(mut writing: Vec<u8>, changes: &[Change]) -> Vec<u8> {
    for &change in changes {
        let place = |at: u16, length: usize| usize::from(at) * length / (usize::from(u16::MAX) + 1);
        match change {
            Change::Set(at, byte) if !writing.is_empty() => {
                let at = place(at, writing.len());
                writing[at] = byte;
            }
            Change::Flip(at, mask) if !writing.is_empty() => {
                let at = place(at, writing.len());
                writing[at] ^= mask;
            }
            Change::Insert(at, byte) => {
                let at = place(at, writing.len() + 1);
                writing.insert(at, byte);
            }
            Change::Remove(at) if !writing.is_empty() => {
                let at = place(at, writing.len());
                writing.remove(at);
            }
            Change::Set(..) | Change::Flip(..) | Change::Remove(_) => {}
        }
    }
    writing
}

/// Whether `scene` lies within every bound, by its totals counted again.
fn within_bounds(scene: &Scene) -> bool {
    let totals = recount(scene);
    totals == scene.totals()
        && totals.fragments <= MOST_FRAGMENTS
        && totals.items <= MOST_ITEMS
        && totals.masks <= MOST_MASKS
        && totals.depth <= MOST_DEPTH
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// A scene written reads back as the same scene, its totals the ones
    /// its fragments count.
    ///
    /// Verifies: REQ-SCENE-6. Technique: property. Oracle: relation.
    #[test]
    fn a_scene_written_reads_back_as_itself(scene in scene()) {
        let writing = write(&scene);
        let decoded = read(&writing);
        prop_assert_eq!(decoded.as_ref(), Ok(&scene));
        prop_assert!(within_bounds(&scene));
    }

    /// Every cut of a writing, the empty one among them, is refused as
    /// cut short at the byte it is cut at: the form is a prefix code.
    ///
    /// Verifies: REQ-SCENE-8. Technique: property, boundary. Oracle: specification.
    #[test]
    fn every_cut_of_a_writing_is_refused_where_it_is_cut(scene in scene()) {
        let writing = write(&scene);
        for cut in 0..writing.len() {
            prop_assert_eq!(read(&writing[..cut]), Err(Error::new(cut, Fault::CutShort)));
        }
    }

    /// Bytes changed anywhere in a writing are refused at a byte within
    /// them, or read as a scene within the bounds that the writer writes
    /// as those very bytes.
    ///
    /// Verifies: REQ-SCENE-7, REQ-SCENE-8. Technique: property. Oracle: invariant, relation.
    #[test]
    fn changed_bytes_are_refused_within_them_or_read_as_their_own_writing(
        scene in scene(),
        changes in proptest::collection::vec(change(), 1..4),
    ) {
        let input = changed(write(&scene), &changes);
        match read(&input) {
            Ok(decoded) => {
                prop_assert_eq!(write(&decoded), input);
                prop_assert!(within_bounds(&decoded));
            }
            Err(error) => prop_assert!(error.at <= input.len()),
        }
    }

    /// Any bytes at all are refused at a byte within them, or read as a
    /// scene within the bounds that the writer writes as those very
    /// bytes.
    ///
    /// Verifies: REQ-SCENE-7, REQ-SCENE-8. Technique: property. Oracle: invariant, relation.
    #[test]
    fn any_bytes_are_refused_within_them_or_read_as_their_own_writing(
        input in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        match read(&input) {
            Ok(decoded) => {
                prop_assert_eq!(write(&decoded), input);
                prop_assert!(within_bounds(&decoded));
            }
            Err(error) => prop_assert!(error.at <= input.len()),
        }
    }
}
