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
/// record, `atomos-replaced`'s mark, whether a dataset of the key is moved
/// aside below it, and the restore due.
type Row<'a> = (
    Option<&'a str>,
    Option<&'a str>,
    Option<&'a str>,
    bool,
    Option<Due>,
);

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
/// below `atomos-replaced` and renames the fetched one into its place, and
/// records the order carried out after its last rename).
///
/// Each row of what the pool and its image hold, and whether the key is
/// held: due only where the order is carried, begun, a dataset moved aside
/// and the order not recorded -- whichever datasets the restore had moved
/// when it was cut; never where it refused, which moved nothing.
#[test]
fn a_restore_is_due_only_where_it_moved_a_dataset_aside_and_is_not_recorded() {
    let order = "20261216T100000Z";
    let carried = restore(order);
    let earlier = "20261101T000000Z";
    let rows: [Row<'_>; 13] = [
        // No order carried: nothing is due, whatever the pool holds.
        (None, None, None, false, None),
        (None, Some(earlier), Some(order), true, None),
        // Carried, not begun: no `atomos-replaced`, or one an earlier
        // restore marked, kept unconfirmed -- this one refused before it
        // marked -- what it moved aside the earlier's.
        (Some(&carried), None, None, false, None),
        (Some(&carried), Some(earlier), Some(earlier), true, None),
        // Begun and nothing moved: refused after its mark -- unsealed, not
        // as checked, not fetched -- or cut before its first rename. The
        // live datasets are loaded as they are.
        (Some(&carried), None, Some(order), false, None),
        (Some(&carried), Some(earlier), Some(order), false, None),
        // Begun, a dataset moved aside, not recorded: due -- between two
        // renames, or after the last and before the record.
        (
            Some(&carried),
            None,
            Some(order),
            true,
            Some(due_on_data(order)),
        ),
        (
            Some(&carried),
            Some(earlier),
            Some(order),
            true,
            Some(due_on_data(order)),
        ),
        // `atomos-replaced` made and not yet marked: the root's mark,
        // inherited, names the order; nothing is below it yet.
        (
            Some(&carried),
            None,
            Some("20261216T100000Z atomos-20261215T020000Z 111 222"),
            false,
            None,
        ),
        // Recorded: carried out, with or without the mark taken away yet.
        (Some(&carried), Some(order), Some(order), true, None),
        (Some(&carried), Some(order), None, false, None),
        // A confirmation moves no dataset into place.
        (
            Some("confirm 20261216T100000Z\n"),
            None,
            Some(order),
            true,
            None,
        ),
        (Some("confirm 20261216T100000Z\n"), None, None, false, None),
    ];
    for (carried, restored, begun, moved, expected) in rows {
        assert_eq!(
            due("data", carried, (restored, begun, moved)),
            Ok(expected.clone()),
            "{carried:?} {restored:?} {begun:?} {moved}"
        );
    }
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
            due("data", Some(text), (None, None, true)),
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
    /// Any text of the order's file, any values of the pool's two
    /// properties and a dataset moved aside or none: read or refused
    /// without a panic, and a restore due exactly where the file is a
    /// restore whose order the first word of `atomos-replaced`'s mark names
    /// and the record does not, and a dataset is moved aside.
    #[test]
    fn any_order_and_any_properties_decide_without_a_panic_and_as_the_rule_says(
        text in "(restore|confirm|[a-z]{0,8})( [0-9A-Za-z]{0,17}){0,3}\n?",
        restored in proptest::option::of("[0-9A-Z]{0,17}"),
        begun in proptest::option::of("[0-9A-Z]{0,17}( [a-z0-9-]{0,8}){0,3}"),
        moved in proptest::bool::ANY,
    ) {
        let marks = (restored.as_deref(), begun.as_deref(), moved);
        let decided = due("data", Some(&text), marks);
        let expected = Carried::read("data", &text).map(|read| match read {
            Carried::Restore(order)
                if moved
                    && begun.as_deref().and_then(|marked| marked.split(' ').next())
                    == Some(order.as_str())
                    && restored.as_deref() != Some(order.as_str()) =>
            {
                Some(due_on_data(&order))
            }
            _ => None,
        });
        proptest::prop_assert_eq!(decided, expected);
    }
}
