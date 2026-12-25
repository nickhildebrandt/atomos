// SPDX-License-Identifier: Apache-2.0

//! Which AV1 decoder a player makes, from what a registry offers: the
//! graphics card's where it takes the stream, atomos's own registered by
//! the program otherwise, libaom's and every other never (R22.18).

use atomos_av1_decoder::SOFTWARE;
use atomos_av1_decoder::choice::{HARDWARE_PLUGIN, Kind, Offered, chosen, kind};
use proptest::prelude::*;

/// A graphics card's decoder of `GStreamer`'s VA plugin.
fn card(factory: &'static str, rank: i32, takes: bool) -> Offered<'static> {
    Offered {
        factory,
        plugin: Some(HARDWARE_PLUGIN),
        hardware: true,
        rank,
        takes,
    }
}

/// atomos's decoder, registered by the program (`None`) or by a plugin.
fn atomos(plugin: Option<&'static str>, takes: bool) -> Offered<'static> {
    Offered {
        factory: SOFTWARE,
        plugin,
        hardware: false,
        rank: 0,
        takes,
    }
}

/// libaom's decoder, of the bad set's `aom` plugin.
const LIBAOM: Offered<'static> = Offered {
    factory: "av1dec",
    plugin: Some("aom"),
    hardware: false,
    rank: 128,
    takes: true,
};

/// Verifies: R22.18. Technique: partition. Oracle: specification.
#[test]
fn a_decoder_is_the_card_s_or_atomos_s_registered_by_the_program_and_never_another() {
    assert_eq!(kind(&card("vaav1dec", 256, true)), Some(Kind::Hardware));
    assert_eq!(kind(&atomos(None, true)), Some(Kind::Software));
    // An element of atomos's name that a plugin registered is not
    // atomos's own.
    assert_eq!(kind(&atomos(Some("atomos"), true)), None);
    assert_eq!(kind(&LIBAOM), None);
    // A decoder of the VA plugin whose class does not say hardware, a
    // hardware decoder of another plugin, and another element the program
    // registered.
    let mut software_of_va = card("vaav1dec", 256, true);
    software_of_va.hardware = false;
    assert_eq!(kind(&software_of_va), None);
    let mut another_plugin = card("nvav1dec", 256, true);
    another_plugin.plugin = Some("nvcodec");
    assert_eq!(kind(&another_plugin), None);
    let mut another_element = atomos(None, true);
    another_element.factory = "dav1ddec";
    assert_eq!(kind(&another_element), None);
    assert_eq!(
        [Kind::Hardware.word(), Kind::Software.word()],
        ["hardware", "software"]
    );
}

/// Verifies: R22.18. Technique: decision-table. Oracle: specification.
#[test]
fn the_card_s_decoder_comes_first_where_it_takes_the_stream_and_atomos_s_otherwise() {
    let both = [LIBAOM, atomos(None, true), card("vaav1dec", 256, true)];
    assert_eq!(chosen(&both, true), Some((2, Kind::Hardware)));
    // A card whose decoder does not take the stream: its profile, depth
    // or size.
    let untaking = [card("vaav1dec", 256, false), atomos(None, true), LIBAOM];
    assert_eq!(chosen(&untaking, true), Some((1, Kind::Software)));
    // No card at all.
    assert_eq!(
        chosen(&[LIBAOM, atomos(None, true)], true),
        Some((1, Kind::Software))
    );
    // Neither takes it. libaom's taking it chooses nothing.
    assert_eq!(chosen(&[LIBAOM, atomos(None, false)], true), None);
    assert_eq!(chosen(&[], true), None);
    // A stream of another codec, which a card's decoder of that codec
    // takes: no AV1 decoder is chosen for it.
    assert_eq!(chosen(&[card("vavp9dec", 256, true)], false), None);
}

/// Verifies: R22.18. Technique: decision-table. Oracle: specification.
#[test]
fn of_several_cards_the_highest_rank_and_then_the_first_name_is_chosen() {
    let cards = [
        card("varenderD129av1dec", 256, true),
        card("vaav1dec", 256, true),
        card("varenderD130av1dec", 257, true),
    ];
    assert_eq!(chosen(&cards, true), Some((2, Kind::Hardware)));
    assert_eq!(chosen(&cards[..2], true), Some((1, Kind::Hardware)));
}

/// One decoder of those a registry may offer.
fn offered() -> impl Strategy<Value = Offered<'static>> {
    (
        prop::sample::select(vec![
            ("vaav1dec", Some(HARDWARE_PLUGIN)),
            ("varenderD129av1dec", Some(HARDWARE_PLUGIN)),
            (SOFTWARE, None),
            (SOFTWARE, Some("atomos")),
            ("av1dec", Some("aom")),
            ("nvav1dec", Some("nvcodec")),
            ("avdec_av1", Some("libav")),
        ]),
        any::<bool>(),
        0..512_i32,
        any::<bool>(),
    )
        .prop_map(|((factory, plugin), hardware, rank, takes)| Offered {
            factory,
            plugin,
            hardware,
            rank,
            takes,
        })
}

proptest! {
    /// Verifies: R22.18. Technique: property. Oracle: invariant.
    #[test]
    fn a_choice_takes_the_stream_names_a_kind_and_prefers_every_card_that_takes_it(
        offered in prop::collection::vec(offered(), 0..8),
        av1 in any::<bool>(),
    ) {
        let choice = chosen(&offered, av1);
        let cards: Vec<&Offered<'_>> = offered
            .iter()
            .filter(|one| one.takes && kind(one) == Some(Kind::Hardware))
            .collect();
        let own = offered
            .iter()
            .any(|one| one.takes && kind(one) == Some(Kind::Software));
        match choice {
            Some((place, chosen_kind)) => {
                let one = &offered[place];
                prop_assert!(av1);
                prop_assert!(one.takes);
                prop_assert_eq!(kind(one), Some(chosen_kind));
                if chosen_kind == Kind::Software {
                    prop_assert!(cards.is_empty());
                } else {
                    prop_assert!(cards.iter().all(|card| card.rank <= one.rank));
                }
            }
            None => prop_assert!(!av1 || (cards.is_empty() && !own)),
        }
        // The choice does not depend on the registry's order.
        let mut reversed = offered.clone();
        reversed.reverse();
        let again = chosen(&reversed, av1).map(|(place, kind)| {
            (reversed[place].factory, reversed[place].rank, kind)
        });
        prop_assert_eq!(
            again,
            choice.map(|(place, kind)| (offered[place].factory, offered[place].rank, kind))
        );
    }
}
