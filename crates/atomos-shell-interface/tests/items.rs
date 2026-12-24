// SPDX-License-Identifier: GPL-3.0-or-later

//! A provider's items as `GVariant`s: any item the engine reads is written
//! and read back the same; a list or a description of another shape is
//! refused; a description reads its keys.

use atomos_label_colour::Colour;
use atomos_shell_interface::items;
use atomos_shell_model::provided::{Action, Button, Item, Malformed, Meta, Time};
use glib::prelude::*;
use proptest::prelude::*;

fn action() -> impl Strategy<Value = Action> {
    (
        "[a-z][a-z0-9.-]{0,12}",
        proptest::option::of("[^\\x00]{0,8}"),
    )
        .prop_map(|(name, target)| Action { name, target })
}

fn time() -> impl Strategy<Value = Time> {
    prop_oneof![
        (0_i64..i64::MAX).prop_map(Time::CountsDownTo),
        (i64::MIN..i64::MAX).prop_map(Time::CountsUpFrom),
        (0_i64..i64::MAX).prop_map(Time::StandsAt),
        (-377_705_023_201_i64..253_402_207_200).prop_map(Time::At),
        prop_oneof![Just("UTC"), Just("Europe/Berlin"), Just("Etc/GMT+5")]
            .prop_map(|zone| Time::Zone(zone.to_owned())),
    ]
}

fn item() -> impl Strategy<Value = Item> {
    (
        "[a-z0-9]{1,8}",
        "[^\\x00]{0,12}",
        proptest::option::of("[^\\x00]{0,12}"),
        proptest::option::of("[a-z-]{1,12}"),
        proptest::option::of(time()),
        proptest::option::of(proptest::sample::select(Colour::ALL.to_vec())),
        any::<bool>(),
        proptest::option::of(action()),
        proptest::collection::vec(("[^\\x00]{0,8}", action()), 0..4),
    )
        .prop_map(
            |(id, title, subtitle, icon, time, colour, urgent, action, buttons)| Item {
                id,
                title,
                subtitle,
                icon,
                time,
                colour,
                urgent,
                action,
                buttons: buttons
                    .into_iter()
                    .map(|(label, action)| Button { label, action })
                    .collect(),
            },
        )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn any_item_written_reads_back_the_same(written in proptest::collection::vec(item(), 0..4)) {
        let mut unique = written.clone();
        unique.dedup_by(|one, other| one.id == other.id);
        let named: std::collections::BTreeSet<&str> = written.iter().map(|item| item.id.as_str()).collect();
        prop_assume!(named.len() == written.len());
        prop_assert_eq!(items::read(&items::written(&written)), Ok(written.clone()));
        for item in &written {
            let one = items::dictionary(item);
            prop_assert_eq!(one.type_(), glib::VariantTy::VARDICT);
        }
    }
}

#[test]
fn a_list_of_another_shape_is_refused() {
    assert_eq!(items::read(&"a".to_variant()), Err(Malformed::Shape));
    assert_eq!(items::metas(&vec!["a"].to_variant()), Err(Malformed::Shape));
}

#[test]
fn a_value_of_a_type_no_key_has_reads_as_other() {
    let dictionary = glib::VariantDict::new(None);
    dictionary.insert("id", "a");
    dictionary.insert("urgent", 1.5_f64);
    let list =
        glib::Variant::array_from_iter_with_type(glib::VariantTy::VARDICT, [dictionary.end()]);
    assert_eq!(items::read(&list), Err(Malformed::Type { key: "urgent" }));
}

#[test]
fn a_description_is_read_from_its_dictionary() {
    let dictionary = glib::VariantDict::new(None);
    dictionary.insert("id", "file:///home/ada/a.txt");
    dictionary.insert("name", "a.txt");
    dictionary.insert("description", "~");
    dictionary.insert("gicon", ". GThemedIcon text-x-generic");
    dictionary.insert("clipboardText", "a");
    let metas =
        glib::Variant::array_from_iter_with_type(glib::VariantTy::VARDICT, [dictionary.end()]);
    assert_eq!(
        items::metas(&metas),
        Ok(vec![Meta {
            id: "file:///home/ada/a.txt".to_owned(),
            name: "a.txt".to_owned(),
            description: Some("~".to_owned()),
            icon: Some(". GThemedIcon text-x-generic".to_owned()),
        }])
    );
}
