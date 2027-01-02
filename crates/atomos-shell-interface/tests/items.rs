// SPDX-License-Identifier: GPL-3.0-or-later

//! A provider's items as D-Bus values: any item the engine reads is
//! written and read back the same; a list or a description of another
//! shape is refused; a description reads its keys.

use atomos_dbus::value::{Array, Value};
use atomos_palette::Accent;
use atomos_shell_interface::items;
use atomos_shell_model::provided::{Action, Button, ITEMS, Item, Malformed, Meta, RESULTS, Time};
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
        proptest::option::of(proptest::sample::select(Accent::ALL.to_vec())),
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
            prop_assert_eq!(one.type_of().to_string(), "a{sv}");
        }
    }
}

#[test]
fn a_list_of_another_shape_is_refused() {
    assert_eq!(items::read(&Value::from("a")), Err(Malformed::Shape));
    assert_eq!(
        items::metas(&Value::from(Array::of_strings(vec!["a".to_owned()]))),
        Err(Malformed::Shape)
    );
}

#[test]
fn a_value_of_a_type_no_key_has_reads_as_other() {
    let list = |value: Value| {
        Value::from(Array::of_variant_dictionaries([vec![
            ("id".to_owned(), Value::from("a")),
            ("urgent".to_owned(), value),
        ]]))
    };
    assert_eq!(
        items::read(&list(Value::Double(1.5))),
        Err(Malformed::Type { key: "urgent" })
    );
    assert_eq!(
        items::read(&list(Value::from(Array::of_strings(Vec::new())))),
        Err(Malformed::Type { key: "urgent" }),
        "an array of another type than a(ss)"
    );
}

/// Verifies: R12.4. Technique: boundary (as many descriptions as the shell
/// asks at most, and more; a list of one item past the bound). Oracle:
/// specification (decision 0262 point 7's bounds, kept as the answer is
/// read).
#[test]
fn a_long_answer_is_read_to_its_bound_alone() {
    let described = |count: usize| {
        Value::from(Array::of_variant_dictionaries((0..count).map(|index| {
            vec![
                ("id".to_owned(), Value::from(format!("id-{index}"))),
                ("name".to_owned(), Value::from("a")),
            ]
        })))
    };
    let read = items::metas(&described(RESULTS + 3))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(read.len(), RESULTS, "the first the shell asks for");
    assert_eq!(read.last().map(|meta| meta.id.as_str()), Some("id-63"));
    assert_eq!(
        items::read(&Value::from(Array::of_variant_dictionaries(
            (0..=ITEMS * 4).map(|index| vec![
                ("id".to_owned(), Value::from(format!("item-{index}"))),
                ("title".to_owned(), Value::from("a")),
            ])
        ))),
        Err(Malformed::Full)
    );
}

#[test]
fn a_description_is_read_from_its_dictionary() {
    let metas = Value::from(Array::of_variant_dictionaries([vec![
        ("id".to_owned(), Value::from("file:///home/ada/a.txt")),
        ("name".to_owned(), Value::from("a.txt")),
        ("description".to_owned(), Value::from("~")),
        (
            "gicon".to_owned(),
            Value::from(". GThemedIcon text-x-generic"),
        ),
        ("clipboardText".to_owned(), Value::from("a")),
    ]]));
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
