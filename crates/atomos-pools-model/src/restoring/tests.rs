// SPDX-License-Identifier: Apache-2.0

//! The tests of the restore order a pool's key reads: its file's two
//! forms and every other refused, and when a restore is due -- a file of
//! its own, as the module it tests is critical and its tests are not.

use super::{Carried, Due, Unordered, carried, due};

/// The file the build writes for a restore of the order `order`, as
/// atomos-modules' `order_file` writes it.
fn restore(order: &str) -> String {
    format!("restore {order} 20261215T020000Z\n")
}

/// A row of [`due`]'s table: the text of the order's file, the root's
/// record carried out, `atomos-replaced`'s mark, the root's record of what
/// is put in place, the datasets of the key moved aside below
/// `atomos-replaced`, by name, and the restore due.
type Row<'a> = (
    Option<&'a str>,
    Option<&'a str>,
    Option<&'a str>,
    Option<&'a str>,
    &'a [&'a str],
    Option<Due>,
);

/// Where the restore moves the dataset `name` of `data` aside.
fn aside(name: &str) -> String {
    format!("data/atomos-replaced/{name}")
}

/// The restore due on `data` of the order `order`.
fn due_on_data(order: &str) -> Due {
    Due {
        pool: "data".to_owned(),
        order: order.to_owned(),
    }
}

/// Verifies: REQ-ZFS-21. Technique: decision-table. Oracle: the restore
/// program's own steps (`restore-a-pool`: it refuses an earlier restore
/// kept unconfirmed before it marks `atomos-replaced` with the order; it
/// marks it, then refuses what it was to put in place unsealed, not as
/// checked or not fetched -- nothing moved --, then moves each live dataset
/// below `atomos-replaced` and renames the fetched one into its place,
/// records each put in place (`atomos:restore-placed`) after its renames,
/// and records the order carried out after its last rename, or leaves it
/// pending for a dataset its check did not find whole).
///
/// Each row of what the pool and its image hold, and whether the key is
/// held: due only where the order is carried, begun, a dataset moved aside
/// that the pool does not record put in place for the order, and the order
/// not recorded carried out -- whichever datasets the restore had moved
/// when it was cut; never where it refused, which moved nothing, nor where
/// it put in place every dataset it moved aside and left one its check
/// refused, the order pending for it.
#[test]
fn a_restore_is_due_only_where_it_moved_a_dataset_aside_and_is_not_recorded() {
    let order = "20261216T100000Z";
    let carried = restore(order);
    let earlier = "20261101T000000Z";
    let rows: [Row<'_>; 13] = [
        // No order carried: nothing is due, whatever the pool holds.
        (None, None, None, None, &[], None),
        (None, Some(earlier), Some(order), None, &["srv"], None),
        // Carried, not begun: no `atomos-replaced`, or one an earlier
        // restore marked, kept unconfirmed -- this one refused before it
        // marked -- what it moved aside the earlier's.
        (Some(&carried), None, None, None, &[], None),
        (
            Some(&carried),
            Some(earlier),
            Some(earlier),
            None,
            &["srv"],
            None,
        ),
        // Begun and nothing moved: refused after its mark -- unsealed, not
        // as checked, not fetched -- or cut before its first rename. The
        // live datasets are loaded as they are.
        (Some(&carried), None, Some(order), None, &[], None),
        (Some(&carried), Some(earlier), Some(order), None, &[], None),
        // Begun, a dataset moved aside, not recorded: due -- between two
        // renames, or after the last and before the record.
        (
            Some(&carried),
            None,
            Some(order),
            None,
            &["srv"],
            Some(due_on_data(order)),
        ),
        (
            Some(&carried),
            Some(earlier),
            Some(order),
            None,
            &["srv"],
            Some(due_on_data(order)),
        ),
        // `atomos-replaced` made and not yet marked: the root's mark,
        // inherited, names the order; nothing is below it yet.
        (
            Some(&carried),
            None,
            Some("20261216T100000Z atomos-20261215T020000Z 111 222"),
            None,
            &[],
            None,
        ),
        // Recorded: carried out, with or without the mark taken away yet.
        (
            Some(&carried),
            Some(order),
            Some(order),
            None,
            &["srv"],
            None,
        ),
        (Some(&carried), Some(order), None, None, &[], None),
        // A confirmation moves no dataset into place.
        (
            Some("confirm 20261216T100000Z\n"),
            None,
            Some(order),
            None,
            &["srv"],
            None,
        ),
        (
            Some("confirm 20261216T100000Z\n"),
            None,
            None,
            None,
            &[],
            None,
        ),
    ];
    for (carried, restored, begun, placed, moved, expected) in rows {
        let moved: Vec<String> = moved.iter().map(|name| aside(name)).collect();
        assert_eq!(
            due("data", carried, (restored, None, begun, placed), &moved),
            Ok(expected.clone()),
            "{carried:?} {restored:?} {begun:?} {placed:?} {moved:?}"
        );
    }
}

/// A row of the table of an order left pending: the root's mark, its
/// record of what is put in place, the datasets moved aside by name, and
/// the restore due -- the order carried, begun and not recorded carried
/// out.
type Pending<'a> = (Option<&'a str>, Option<&'a str>, &'a [&'a str], Option<Due>);

/// Verifies: REQ-ZFS-21. Technique: decision-table. Oracle: the restore
/// program's own steps and the coordinator's ruling 3 of 2026-12-30: a
/// restore puts in place every dataset its check found whole, recording
/// each (`atomos:restore-placed`) after its renames, and where one is left
/// -- refused, or its read stopped -- takes the check's mark away from the
/// root and leaves the order pending for it, the services of the datasets
/// in place to start (restorewalkbound's review, finding 1).
///
/// Left pending, each dataset moved aside recorded and the mark spent,
/// the key is held back by nothing; a dataset moved aside and not
/// recorded -- cut between its two renames, or after them and before its
/// record --, a record of another order's or of none, or the mark still
/// on the root -- the restore stopped before its pass ended, right before
/// its record of the order carried out among them -- and it is due.
#[test]
fn an_order_left_pending_with_each_dataset_moved_aside_in_place_holds_the_key_back_nowhere() {
    let order = "20261216T100000Z";
    let carried = restore(order);
    let mark = "20261216T100000Z atomos-20261215T020000Z srv=1 ledger=2";
    let both = "20261216T100000Z atomos-20261215T020000Z srv ledger";
    let rows: [Pending<'_>; 9] = [
        (None, Some(both), &["srv", "ledger"], None),
        // The state a later pass for the dataset left leaves where it refused
        // before it moved it: its mark spent. `due` reads it alone; that the
        // restore spends the mark there is the programs' test's
        // (`a_later_pass_spends_the_mark_where_it_refused_and_keeps_it_where_it_moved_a_dataset`).
        (
            None,
            Some("20261216T100000Z atomos-20261215T020000Z srv"),
            &["srv"],
            None,
        ),
        // Another order's mark is this one's spent.
        (
            Some("20261101T000000Z atomos-20261015T020000Z srv=1"),
            Some(both),
            &["srv", "ledger"],
            None,
        ),
        (
            Some(mark),
            Some(both),
            &["srv", "ledger"],
            Some(due_on_data(order)),
        ),
        (
            None,
            Some("20261216T100000Z atomos-20261215T020000Z srv"),
            &["srv", "ledger"],
            Some(due_on_data(order)),
        ),
        (
            None,
            Some("20261101T000000Z atomos-20261215T020000Z srv ledger"),
            &["srv"],
            Some(due_on_data(order)),
        ),
        (None, Some(order), &["srv"], Some(due_on_data(order))),
        (None, None, &["srv"], Some(due_on_data(order))),
        // The order's own name and the moment are no dataset's.
        (
            None,
            Some("20261216T100000Z 20261216T100000Z"),
            &["20261216T100000Z"],
            Some(due_on_data(order)),
        ),
    ];
    for (marked, placed, moved, expected) in rows {
        let moved: Vec<String> = moved.iter().map(|name| aside(name)).collect();
        assert_eq!(
            due(
                "data",
                Some(&carried),
                (None, marked, Some(order), placed),
                &moved
            ),
            Ok(expected.clone()),
            "{marked:?} {placed:?} {moved:?}"
        );
    }
    // A place aside not below the pool's own `atomos-replaced` is never
    // taken for one the record names.
    assert_eq!(
        due(
            "data",
            Some(&carried),
            (
                None,
                None,
                Some(order),
                Some("20261216T100000Z atomos-20261215T020000Z srv")
            ),
            &["other/atomos-replaced/srv".to_owned()]
        ),
        Ok(Some(due_on_data(order)))
    );
}

/// Verifies: REQ-ZFS-21. Technique: partition. Oracle: the restore
/// program's names (`restore-a-pool`: `$pool/atomos-replaced/$name`).
///
/// Each of the key's datasets below the pool has its place aside; a name
/// of another pool, the pool's root and a name that only begins as the
/// pool's do not.
#[test]
fn each_dataset_of_the_key_has_its_place_aside_below_atomos_replaced() {
    let datasets = [
        "data/srv",
        "data/var/papers",
        "database/x",
        "data",
        "other/srv",
    ]
    .map(str::to_owned);
    assert_eq!(
        super::moved_aside("data", &datasets),
        [
            "data/atomos-replaced/srv",
            "data/atomos-replaced/var/papers"
        ]
    );
}

/// Verifies: REQ-ZFS-21. Technique: example. Oracle: specification.
///
/// What the key says while a restore is due: the pool, the order, that
/// nothing of the key is loaded or made, and what carries it out.
#[test]
fn a_due_restore_says_the_pool_the_order_and_that_nothing_of_the_key_is_loaded() {
    assert_eq!(
        due_on_data("20261216T100000Z").to_string(),
        "the pool data's restore 20261216T100000Z has moved datasets aside and is not recorded \
         carried out: nothing of the pool's key is loaded or made, so nothing kept under it is \
         mounted, until the restore is carried out -- this start's restore ended without it, and \
         the next start takes it up where it was left"
    );
}

/// Verifies: REQ-ZFS-21. Technique: partition, syntax. Oracle: the form
/// the build writes (`order_file`, held to it by atomos-modules' test).
///
/// The two forms are read, by their words alone; anything else -- no line
/// end, two lines, a word missing or extra, two spaces, a control
/// character, another verb -- is refused, naming the pool, the file and
/// what it holds.
#[test]
fn an_order_s_file_reads_as_a_restore_or_a_confirmation_and_nothing_else() {
    assert_eq!(
        Carried::read("data", "restore 20261216T100000Z newest\n"),
        Ok(Carried::Restore("20261216T100000Z".to_owned()))
    );
    assert_eq!(
        Carried::read("data", "confirm 20261216T100000Z\n"),
        Ok(Carried::Confirm)
    );
    for text in [
        "",
        "\n",
        "restore 20261216T100000Z newest",
        "restore 20261216T100000Z newest\nrestore 20261216T100000Z newest\n",
        "restore 20261216T100000Z\n",
        "restore 20261216T100000Z newest extra\n",
        "restore  20261216T100000Z newest\n",
        "restore 20261216T100000Z\tnewest\n",
        "confirm\n",
        "confirm 20261216T100000Z newest\n",
        "rewind 20261216T100000Z newest\n",
    ] {
        let refused = Carried::read("data", text);
        assert_eq!(
            refused,
            Err(Unordered {
                pool: "data".to_owned(),
                text: text.to_owned()
            }),
            "{text:?}"
        );
        assert_eq!(
            due(
                "data",
                Some(text),
                (None, None, None, None),
                &[aside("srv")]
            ),
            refused.map(|_| None)
        );
    }
    assert_eq!(
        Unordered {
            pool: "data".to_owned(),
            text: "rewind\n".to_owned()
        }
        .to_string(),
        "the image's restore order of the pool data, /etc/atomos/backup/restore/data, holds \
         \"rewind\\n\", which is neither `restore <order> <moment|newest>` nor `confirm \
         <order>`, one line: nothing of the pool's key is loaded while no restore can be told \
         apart from none"
    );
}

/// Verifies: REQ-ZFS-21. Technique: partition. Oracle: the file system.
///
/// The order's file read from its directory: its text where it is there,
/// none where the image carries none, and the system's reason where it is
/// there and cannot be read -- a directory in its place.
#[test]
fn an_order_s_file_is_read_where_it_is_there_and_none_where_it_is_not() {
    let directory = tempfile::tempdir().expect("a directory");
    assert_eq!(carried(directory.path(), "data").expect("read"), None);
    std::fs::write(directory.path().join("data"), restore("20261216T100000Z")).expect("written");
    assert_eq!(
        carried(directory.path(), "data").expect("read"),
        Some(restore("20261216T100000Z"))
    );
    std::fs::create_dir(directory.path().join("safe")).expect("made");
    assert!(carried(directory.path(), "safe").is_err());
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-ZFS-21. Technique: property. Oracle: the decision
    /// table above.
    ///
    /// Any text of the order's file, any values of the pool's four
    /// properties and any datasets moved aside: read or refused without a
    /// panic, and a restore due exactly where the file is a restore whose
    /// order the first word of `atomos-replaced`'s mark names and the
    /// record carried out does not, a dataset is moved aside, and either
    /// the root's mark still names the order or a dataset moved aside is
    /// one the record of what is put in place does not name after this
    /// order and a moment.
    #[test]
    fn any_order_and_any_properties_decide_without_a_panic_and_as_the_rule_says(
        text in "(restore|confirm|[a-z]{0,8})( [0-9A-Za-z]{0,17}){0,3}\n?",
        restored in proptest::option::of("[0-9A-Z]{0,17}"),
        begun in proptest::option::of("[0-9A-Z]{0,17}( [a-z0-9-]{0,8}){0,3}"),
        placed in proptest::option::of("[0-9A-Z]{0,17}( [a-z0-9-]{0,8}){0,4}"),
        marked in proptest::option::of("[0-9A-Z]{0,17}( [a-z0-9=-]{0,8}){0,3}"),
        names in proptest::collection::vec("[a-z]{1,3}", 0..4),
        own in proptest::bool::ANY,
        kept in 0_usize..5,
    ) {
        // Half the records the order's own, naming the first `kept` of the
        // datasets moved aside, as the restore writes it.
        let placed = if own {
            text.trim_end().split(' ').nth(1).map(|order| {
                format!("{order} atomos-m {}", names.iter().take(kept).cloned().collect::<Vec<_>>().join(" "))
            })
        } else {
            placed
        };
        let moved: Vec<String> = names.iter().map(|name| aside(name)).collect();
        let marks = (restored.as_deref(), marked.as_deref(), begun.as_deref(), placed.as_deref());
        let decided = due("data", Some(&text), marks, &moved);
        let expected = Carried::read("data", &text).map(|read| match read {
            Carried::Restore(order)
                if begun.as_deref().and_then(|marked| marked.split(' ').next())
                    == Some(order.as_str())
                    && restored.as_deref() != Some(order.as_str())
                    && !names.is_empty()
                    && (marked.as_deref().and_then(|mark| mark.split(' ').next())
                        == Some(order.as_str())
                        || names.iter().any(|name| {
                            let words: Vec<&str> = placed
                                .as_deref()
                                .map_or_else(Vec::new, |record| record.split(' ').collect());
                            !(words.first() == Some(&order.as_str())
                                && words.iter().skip(2).any(|word| word == name))
                        })) =>
            {
                Some(due_on_data(&order))
            }
            _ => None,
        });
        proptest::prop_assert_eq!(decided, expected);
    }
}
