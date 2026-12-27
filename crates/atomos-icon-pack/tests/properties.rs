// SPDX-License-Identifier: GPL-3.0-or-later AND LGPL-3.0-only

//! What holds for every pack, not just the chosen ones: a pack written and
//! read back is the same pack; a pack read from any bytes is read again as
//! itself once written; and any bytes, a pack cut short or with a byte
//! changed, are read or refused -- never a panic.

use std::collections::BTreeMap;

use atomos_icon_pack::{
    FARTHEST_COORDINATE, FillRule, Icon, IconPack, Layer, Picture, Point, Role, Segment, Symbolic,
    read, write,
};
use proptest::prelude::*;

/// A name an icon may have.
fn name() -> impl Strategy<Value = String> {
    "[a-zA-Z0-9._+-]{1,40}"
}

/// A point within the bound, near the design or as far as a coordinate
/// may lie.
fn point() -> impl Strategy<Value = Point> {
    let coordinate = prop_oneof![
        -20_000..20_000i32,
        Just(FARTHEST_COORDINATE),
        Just(-FARTHEST_COORDINATE),
    ];
    (coordinate.clone(), coordinate).prop_map(|(x, y)| Point { x, y })
}

/// A segment of any kind.
fn segment() -> impl Strategy<Value = Segment> {
    prop_oneof![
        point().prop_map(Segment::Move),
        point().prop_map(Segment::Line),
        (point(), point()).prop_map(|(control, end)| Segment::Quad(control, end)),
        (point(), point(), point())
            .prop_map(|(first, second, end)| Segment::Cubic(first, second, end)),
        Just(Segment::Close),
    ]
}

/// A layer: a move, then any segments.
fn layer() -> impl Strategy<Value = Layer> {
    (
        prop::sample::select(Role::ALL.to_vec()),
        any::<u8>(),
        prop::sample::select(FillRule::ALL.to_vec()),
        point(),
        prop::collection::vec(segment(), 0..12),
    )
        .prop_map(|(role, alpha, fill_rule, start, rest)| Layer {
            role,
            alpha,
            fill_rule,
            segments: std::iter::once(Segment::Move(start)).chain(rest).collect(),
        })
}

/// A symbolic icon.
fn any_symbolic() -> impl Strategy<Value = Icon> {
    (1..=64u16, 1..=64u16, prop::collection::vec(layer(), 0..4)).prop_map(
        |(width, height, layers)| {
            Icon::Symbolic(Symbolic {
                width,
                height,
                layers,
            })
        },
    )
}

/// A full-colour icon: one to three pictures of growing sizes, each of
/// any pixels.
fn any_colour() -> impl Strategy<Value = Icon> {
    prop::collection::btree_set(1..=8u16, 1..=3).prop_flat_map(|sides| {
        sides
            .into_iter()
            .map(|side| {
                prop::collection::vec(any::<u8>(), usize::from(side) * usize::from(side) * 4)
                    .prop_map(move |pixels| Picture {
                        width: side,
                        height: side,
                        pixels,
                    })
            })
            .collect::<Vec<_>>()
            .prop_map(Icon::Colour)
    })
}

/// A pack of a few icons of either kind.
fn any_pack() -> impl Strategy<Value = IconPack> {
    prop::collection::btree_map(name(), prop_oneof![any_symbolic(), any_colour()], 0..6)
        .prop_map(|icons: BTreeMap<String, Icon>| IconPack { icons })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    #[test]
    fn a_pack_written_is_read_back_as_itself(pack in any_pack()) {
        let bytes = write(&pack).expect("a pack within its bounds");
        let read = read(&bytes).expect("a pack its writer wrote");
        prop_assert_eq!(read.len(), pack.icons.len());
        prop_assert_eq!(read.owned().expect("pixels its writer deflated"), pack);
    }

    #[test]
    fn a_pack_cut_anywhere_is_refused(pack in any_pack(), cut in any::<prop::sample::Index>()) {
        let bytes = write(&pack).expect("a pack within its bounds");
        let short = &bytes[..cut.index(bytes.len())];
        prop_assert!(read(short).is_err());
    }

    #[test]
    fn a_pack_with_a_byte_changed_is_read_as_a_pack_or_refused(
        pack in any_pack(),
        place in any::<prop::sample::Index>(),
        byte in any::<u8>(),
    ) {
        let mut bytes = write(&pack).expect("a pack within its bounds");
        let place = place.index(bytes.len());
        bytes[place] = byte;
        again_as_itself(&bytes)?;
    }

    #[test]
    fn any_bytes_are_read_as_a_pack_or_refused(
        tail in prop::collection::vec(any::<u8>(), 0..256),
    ) {
        let bytes: Vec<u8> = atomos_icon_pack::MAGIC.iter().copied().chain(tail).collect();
        again_as_itself(&bytes)?;
    }
}

/// That `bytes`, where they read as a pack whose pictures inflate, are
/// that pack again once written and read.
fn again_as_itself(bytes: &[u8]) -> Result<(), TestCaseError> {
    let Ok(read) = read(bytes) else {
        return Ok(());
    };
    for name in read.names() {
        prop_assert!(!name.is_empty());
    }
    let Ok(owned) = read.owned() else {
        return Ok(());
    };
    let written = write(&owned).expect("a pack its reader took is within its bounds");
    let again = atomos_icon_pack::read(&written).expect("a pack its writer wrote");
    prop_assert_eq!(again.owned().expect("pixels its writer deflated"), owned);
    Ok(())
}
