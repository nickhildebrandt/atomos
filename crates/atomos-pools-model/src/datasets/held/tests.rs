// SPDX-License-Identifier: Apache-2.0

//! The tests of the facts of the datasets held: what a fact reads and
//! writes, what the acts lay, and what the pool's unit that says what it
//! lost says of them.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use atomos_journal::Priority;
use atomos_journal::message::pools::{
    DATASET_HOLD_NOT_LAID, DATASET_HOLDS_NOT_READ, DATASET_MISSING, DATASET_NONE_LOST,
};
use atomos_journal::{Recorded, Sending};
use proptest::prelude::*;

use super::{DIRECTORY, Held, LONGEST_FACT, RUNTIME, file_name, held, laid, path, said};
use crate::acts::Told;
use crate::datasets::{Given, LONGEST_NAME};

/// `names` owned.
fn named(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

/// Each of `wrong` as it is said, whole.
fn said_whole(wrong: &[super::Unread]) -> Vec<String> {
    wrong.iter().map(|why| atomos_error::said(why)).collect()
}

/// Each file in `directory`, by its name, and what it holds.
fn files(directory: &Path) -> BTreeMap<String, String> {
    std::fs::read_dir(directory)
        .expect("the directory")
        .map(|entry| {
            let entry = entry.expect("an entry");
            (
                entry.file_name().to_string_lossy().into_owned(),
                std::fs::read_to_string(entry.path()).expect("read"),
            )
        })
        .collect()
}

/// Verifies: REQ-ZFS-20. Technique: specification. Oracle: specification
/// (systemd.exec(5): `RuntimeDirectory=` names a directory below `/run`).
/// The directory the acts lay their facts in is the one their units have
/// systemd make, and a dataset's fact is the file its mount's assertion
/// names, `/` written as `+`.
#[test]
fn a_dataset_s_fact_is_named_by_its_name_in_the_directory_the_units_are_given() {
    assert_eq!(DIRECTORY, format!("/run/{RUNTIME}"));
    assert_eq!(file_name("data/srv/db"), "data+srv+db");
    assert_eq!(path("data/srv"), "/run/atomos-pools/held/data+srv");
}

/// Verifies: REQ-ZFS-20. Technique: equivalence partitioning, each fact
/// and each way a file is no fact of the pool's. Oracle: specification
/// (the module's grammar).
#[test]
fn a_fact_is_read_as_it_is_written_and_anything_else_refused_saying_what() {
    for (dataset, held) in [
        ("data/srv", Held::Lost),
        ("data/srv/db", Held::Below("data/srv".to_owned())),
        ("data/a/b/c", Held::Below("data/a".to_owned())),
        ("data/home", Held::Unlike),
        ("data/atomos-journal", Held::Beside("data/home".to_owned())),
        ("data/a/b", Held::Beside("data/elsewhere/c".to_owned())),
    ] {
        assert_eq!(
            Held::read("data", &file_name(dataset), &held.written()),
            Ok((dataset.to_owned(), held))
        );
    }
    assert_eq!(Held::Lost.written(), "lost\n");
    assert_eq!(Held::Below("data/a".to_owned()).written(), "below data/a\n");
    assert_eq!(Held::Unlike.written(), "unlike\n");
    assert_eq!(
        Held::Beside("data/home".to_owned()).written(),
        "beside data/home\n"
    );
    let not_named = "its name is no dataset of the pool below its root";
    let neither = |fact: &str| {
        format!(
            "{fact:?} is neither lost, below a dataset of the pool above it, unlike, nor beside a \
             dataset of the pool"
        )
    };
    for (file, text, why) in [
        ("data", "lost\n", not_named.to_owned()),
        ("other+srv", "lost\n", not_named.to_owned()),
        ("data++srv", "lost\n", not_named.to_owned()),
        ("data+s rv", "lost\n", not_named.to_owned()),
        ("data/srv", "lost\n", not_named.to_owned()),
        ("data+srv", "lost", "\"lost\" is not one line".to_owned()),
        (
            "data+srv",
            "lost\nlost\n",
            "\"lost\\nlost\\n\" is not one line".to_owned(),
        ),
        ("data+srv", "gone\n", neither("gone")),
        ("data+srv", "below data/srv\n", neither("below data/srv")),
        (
            "data+srvx+db",
            "below data/srv\n",
            neither("below data/srv"),
        ),
        (
            "data+srv+db",
            "below other/srv\n",
            neither("below other/srv"),
        ),
        ("data+srv", "beside data\n", neither("beside data")),
        (
            "data+srv",
            "beside other/home\n",
            neither("beside other/home"),
        ),
        ("data+srv", "unlike data/srv\n", neither("unlike data/srv")),
        ("data+srv+db", "lost data/srv\n", neither("lost data/srv")),
    ] {
        let refused = Held::read("data", file, text).expect_err(file);
        assert_eq!(
            (refused.file.as_str(), refused.why.as_str()),
            (file, why.as_str()),
            "{text:?}"
        );
        assert_eq!(
            refused.to_string(),
            format!(
                "{file}, in the facts of the datasets held (/run/atomos-pools/held), is no fact \
                 of the pool data's: {why}"
            )
        );
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-ZFS-20. Technique: property. Oracle: round trip. Any
    /// dataset of the pool, and any dataset above it, written as a fact,
    /// is read as itself.
    #[test]
    fn any_fact_written_is_read_as_itself(
        parts in proptest::collection::vec("[a-zA-Z0-9_.:-]{1,12}", 1..6),
        above in 0..6_usize,
    ) {
        let dataset = format!("data/{}", parts.join("/"));
        let held = match (above % parts.len(), above % 3) {
            (0, 0) => Held::Lost,
            (0, 1) => Held::Unlike,
            (0, _) => Held::Beside(format!("data/{}", parts.join("-"))),
            (cut, _) => Held::Below(format!("data/{}", parts[..cut].join("/"))),
        };
        prop_assert!(held.written().len() <= LONGEST_FACT);
        prop_assert_eq!(
            Held::read("data", &file_name(&dataset), &held.written()),
            Ok((dataset, held))
        );
    }

    /// Verifies: REQ-ZFS-20. Technique: property. Oracle: invariant. Any
    /// file's name and any text are read, or refused, and never panic.
    #[test]
    fn any_file_is_read_or_refused(file in "[a-z+/ .]{0,20}", text in "[a-z/ \n]{0,30}") {
        if let Ok((dataset, _)) = Held::read("data", &file, &text) {
            prop_assert_eq!(file_name(&dataset), file);
        }
    }
}

/// Verifies: REQ-ZFS-20. Technique: decision table, each thing that can
/// become of a dataset an act names. Oracle: specification (the module's
/// documentation). A dataset lost or held below one is laid as its fact,
/// everybody's to read whatever the act's own mask -- one it laid before as
/// its own alone among them; one there or made now
/// has its fact taken away; one absent otherwise is left as it was --
/// refused, its act failed, or on a pool without a record, where its mount
/// fails as before.
#[test]
fn the_facts_laid_are_each_held_one_and_nothing_else() {
    let at = tempfile::tempdir().expect("a directory");
    let directory = at.path();
    for stale in ["data+back", "data+made-now", "data+absent"] {
        std::fs::write(directory.join(stale), "lost\n").expect("written");
    }
    // A fact left by an act that ran before, as its unit's `UMask=0077`
    // makes a file: root's alone, which the readers could not read.
    let own = directory.join("data+lost");
    std::fs::write(&own, "lost\n").expect("written");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test gives the fact it just wrote the mode an earlier act left"
    )]
    std::fs::set_permissions(&own, std::fs::Permissions::from_mode(0o600)).expect("set");
    let names = named(&[
        "data/lost",
        "data/lost/new",
        "data/back",
        "data/made-now",
        "data/absent",
    ]);
    let given = [
        Given::Lost,
        Given::Below("data/lost".to_owned()),
        Given::There,
        Given::Made,
        Given::Absent,
    ];
    let mut told = Told::default();
    laid(directory, (&names, &given), &mut told);
    assert!(!told.failed(), "{:?}", told.lines());
    assert_eq!(
        files(directory),
        BTreeMap::from([
            ("data+absent".to_owned(), "lost\n".to_owned()),
            ("data+lost".to_owned(), "lost\n".to_owned()),
            ("data+lost+new".to_owned(), "below data/lost\n".to_owned()),
        ])
    );
    for held in ["data+lost", "data+lost+new"] {
        let mode = std::fs::metadata(directory.join(held))
            .expect("there")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o644, "{held}");
    }
    // Laid again: the same, as a unit started again lays it.
    laid(directory, (&names, &given), &mut told);
    assert!(!told.failed(), "{:?}", told.lines());
    assert_eq!(files(directory).len(), 3);
}

/// Verifies: REQ-ZFS-20. Technique: error guessing, the directory not
/// made and a fact's place taken by a directory. Oracle: specification. A
/// fact not laid is said with its cause and fails the act: its mount would
/// start, and fail.
#[test]
fn a_fact_not_laid_is_said_and_fails_the_act() {
    let at = tempfile::tempdir().expect("a directory");
    let gone = at.path().join("gone");
    let mut told = Told::default();
    laid(&gone, (&named(&["data/srv"]), &[Given::Lost]), &mut told);
    assert!(told.failed());
    assert_eq!(told.lines().len(), 1);
    let (priority, message, line) = &told.lines()[0];
    assert_eq!(*priority, Priority::Error);
    assert_eq!(*message, &DATASET_HOLD_NOT_LAID);
    assert!(
        line.starts_with(&format!(
            "the fact that data/srv is held, {}/data+srv, was not written: its mount is not held \
             (",
            gone.display()
        )),
        "{line}"
    );
    std::fs::create_dir(at.path().join("data+back")).expect("made");
    let mut told = Told::default();
    laid(
        at.path(),
        (&named(&["data/back"]), &[Given::There]),
        &mut told,
    );
    assert!(told.failed());
    assert!(
        told.lines()[0].2.starts_with(&format!(
            "the fact that data/back is held, {}/data+back, was not taken away: its mount is not \
             held (",
            at.path().display()
        )),
        "{:?}",
        told.lines()
    );
}

/// Verifies: REQ-ZFS-20. Technique: equivalence partitioning. Oracle:
/// specification. The facts of one pool are read in the order of their
/// names, another pool's passed over; none where no act made the
/// directory; and what is no fact refused, each cause said, in order.
#[test]
fn the_facts_of_a_pool_are_read_in_order_and_what_is_none_refused() {
    let at = tempfile::tempdir().expect("a directory");
    let directory = at.path();
    // No directory: the import that makes it never ran, never a pool that
    // lost nothing.
    let gone = directory.join("gone");
    let unread = said_whole(&held(&gone, "data").expect_err("no directory"));
    assert!(
        unread.len() == 1
            && unread[0].starts_with(&format!(
                "the facts of the datasets held, {}, were not read: ",
                gone.display()
            )),
        "{unread:?}"
    );
    for (file, text) in [
        ("data+srv", "lost\n"),
        ("data+a", "lost\n"),
        ("data+a+b", "below data/a\n"),
        ("datas+other", "gone\n"),
        ("other+srv", "lost\n"),
    ] {
        std::fs::write(directory.join(file), text).expect("written");
    }
    assert_eq!(
        held(directory, "data").map_err(|wrong| said_whole(&wrong)),
        Ok(vec![
            ("data/a".to_owned(), Held::Lost),
            ("data/a/b".to_owned(), Held::Below("data/a".to_owned())),
            ("data/srv".to_owned(), Held::Lost),
        ])
    );
    std::fs::write(directory.join("data"), "lost\n").expect("written");
    std::fs::write(
        directory.join("data+long"),
        format!("below data/{}\n", "a".repeat(LONGEST_NAME)),
    )
    .expect("written");
    std::fs::create_dir(directory.join("data+dir")).expect("made");
    let wrong = said_whole(&held(directory, "data").expect_err("refused"));
    assert_eq!(wrong.len(), 3, "{wrong:?}");
    // In the order of the lines: `+` before `,`, and `t` after both.
    assert_eq!(
        wrong[1],
        "data, in the facts of the datasets held (/run/atomos-pools/held), is no fact of the \
         pool data's: its name is no dataset of the pool below its root"
    );
    assert_eq!(
        wrong[0],
        format!(
            "data+long, in the facts of the datasets held (/run/atomos-pools/held), is no fact \
             of the pool data's: it is longer than the {LONGEST_FACT} bytes a fact is at most"
        )
    );
    assert!(
        wrong[2].starts_with(&format!(
            "the fact {}/data+dir was not read: ",
            directory.display()
        )),
        "{wrong:?}"
    );
    let file = directory.join("data+srv");
    let unread = said_whole(&held(&file, "data").expect_err("a file is no directory"));
    assert_eq!(unread.len(), 1);
    assert!(
        unread[0].starts_with(&format!(
            "the facts of the datasets held, {}, were not read: ",
            file.display()
        )),
        "{unread:?}"
    );
}

/// Verifies: REQ-ZFS-20. Technique: error guessing, a directory whose
/// listing fails part way (getdents(2) `EIO`), which no file a test lays
/// provokes. Oracle: specification. An entry not listed is said as a fact
/// of the directory not read, beside the facts read, never passed over.
#[test]
fn an_entry_the_directory_does_not_list_is_a_fact_not_read() {
    let at = tempfile::tempdir().expect("a directory");
    let directory = at.path();
    std::fs::write(directory.join("data+srv"), "lost\n").expect("written");
    let entries = [
        Ok(("data+srv".into(), directory.join("data+srv"))),
        Err(std::io::Error::from_raw_os_error(5)),
    ];
    let wrong = said_whole(&super::listed(directory, "data", entries).expect_err("refused"));
    assert_eq!(
        wrong,
        [format!(
            "the fact {} was not read: {}",
            directory.display(),
            std::io::Error::from_raw_os_error(5)
        )]
    );
}

/// Verifies: REQ-ZFS-20. Technique: partition, the one class of a lost
/// dataset's entry. Oracle: specification (decision 0256, the journal's
/// catalogue). The pool's unit that says what it lost says each lost
/// dataset as an instance of `dataset-missing` at the error level, the
/// pool and the dataset named in its text and no field beside it -- its
/// unit says it by the stream, which carries the message's name and no
/// field (decision 0256 as amended 2026-12-26); one held below a lost one, which
/// its act said, it passes over; and it fails nothing.
#[test]
fn a_dataset_lost_is_said_as_the_catalogue_s_message_with_its_pool_and_name() {
    let at = tempfile::tempdir().expect("a directory");
    let names = named(&["data/srv", "data/srv/db"]);
    let given = [Given::Lost, Given::Below("data/srv".to_owned())];
    laid(at.path(), (&names, &given), &mut Told::default());
    let (sent, heard) = std::sync::mpsc::channel();
    let mut told = Told::to(Box::new(Sending::<Recorded>(sent)));
    said(at.path(), "data", &mut told);
    assert!(!told.failed());
    drop(told);
    let entries: Vec<Recorded> = heard.try_iter().collect();
    assert_eq!(entries.len(), 1, "{entries:?}");
    let entry = &entries[0];
    assert_eq!(
        entry.message.map(|message| message.id),
        Some(DATASET_MISSING.id)
    );
    assert_eq!(entry.priority, Priority::Error);
    assert!(entry.fields.is_empty(), "{entry:?}");
    assert_eq!(entry.text, crate::datasets::missing("data", "data/srv"));
    // Without a journal, as in a test of a unit's lines, the same line.
    let mut told = Told::default();
    said(at.path(), "data", &mut told);
    assert_eq!(
        (told.lines(), told.failed()),
        (
            &[(
                Priority::Error,
                &DATASET_MISSING,
                crate::datasets::missing("data", "data/srv")
            )][..],
            false
        )
    );
}

/// Verifies: REQ-ZFS-20. Technique: equivalence partitioning, nothing lost
/// and the facts unread. Oracle: specification. A pool that lost nothing
/// is said so at the info level; facts that do not read are each said and
/// fail the unit, so that an administrator sees what kept the alarm away.
#[test]
fn a_pool_that_lost_nothing_is_said_so_and_unread_facts_fail_the_unit() {
    let at = tempfile::tempdir().expect("a directory");
    let mut told = Told::default();
    said(at.path(), "data", &mut told);
    assert_eq!(
        (told.lines(), told.failed()),
        (
            &[(
                Priority::Info,
                &DATASET_NONE_LOST,
                "the pool data lost none of the datasets it was given".to_owned()
            )][..],
            false
        )
    );
    std::fs::write(at.path().join("data+srv"), "gone\n").expect("written");
    let mut told = Told::default();
    said(at.path(), "data", &mut told);
    assert!(told.failed());
    assert_eq!(
        told.lines(),
        [(
            Priority::Error,
            &DATASET_HOLDS_NOT_READ,
            "data+srv, in the facts of the datasets held (/run/atomos-pools/held), is no fact \
             of the pool data's: \"gone\" is neither lost, below a dataset of the pool above it, unlike, nor beside a dataset of the pool"
                .to_owned()
        )]
    );
}

/// Verifies: REQ-ZFS-22. Technique: equivalence partitioning -- a pool as
/// declared, one with a named dataset unlike, one with a dataset the image
/// does not name planted plain below a named one. Oracle: specification
/// (the coordinator's ruling R28-9 point 1, attack-r20-2): each dataset
/// unlike said at its name, every dataset the image names held, nothing
/// failed. The pool's unit says each unlike as `dataset-missing`, and
/// passes over the others, which the act said.
#[test]
fn a_pool_not_as_declared_has_every_named_dataset_held_and_the_one_unlike_said() {
    use atomos_zfs_model::encryption::Encryption;

    use crate::datasets::proven::{Declared, Difference, Unlike};
    let at = tempfile::tempdir().expect("a directory");
    let names = named(&["data/home", "data/atomos-journal", "data/srv"]);
    let declared = Declared {
        pool: "data",
        encryption: Encryption::Aes256Gcm,
        named: &names,
        containers: &[],
    };
    // As declared: nothing laid, nothing said.
    let mut told = Told::default();
    super::unproven(at.path(), (&declared, &[]), &mut told);
    assert!(told.lines().is_empty() && !told.failed());
    assert_eq!(
        held(at.path(), "data").map_err(|wrong| said_whole(&wrong)),
        Ok(Vec::new())
    );
    // data/home planted plain: it unlike, the others beside it.
    let home = Difference {
        dataset: "data/home".to_owned(),
        unlike: Unlike::Plain,
    };
    let mut told = Told::default();
    super::unproven(
        at.path(),
        (&declared, std::slice::from_ref(&home)),
        &mut told,
    );
    assert!(!told.failed());
    assert_eq!(
        told.lines(),
        [(Priority::Error, &DATASET_MISSING, home.said(&declared))]
    );
    assert_eq!(
        held(at.path(), "data").map_err(|wrong| said_whole(&wrong)),
        Ok(vec![
            (
                "data/atomos-journal".to_owned(),
                Held::Beside("data/home".to_owned())
            ),
            ("data/home".to_owned(), Held::Unlike),
            ("data/srv".to_owned(), Held::Beside("data/home".to_owned())),
        ])
    );
    let mut told = Told::default();
    said(at.path(), "data", &mut told);
    assert_eq!(
        (told.lines(), told.failed()),
        (
            &[(
                Priority::Error,
                &DATASET_MISSING,
                crate::datasets::unlike("data", "data/home")
            )][..],
            false
        )
    );
    // What a later act reads of it: the one found unlike.
    assert_eq!(
        super::unlike_held(at.path(), "data").map_err(|wrong| said_whole(&wrong)),
        Ok(Some("data/home".to_owned()))
    );
    // A key's act that honours it holds its own beside it, saying nothing.
    let later = tempfile::tempdir().expect("a directory");
    assert_eq!(
        super::unlike_held(later.path(), "data").map_err(|wrong| said_whole(&wrong)),
        Ok(None)
    );
    let mut told = Told::default();
    super::beside(later.path(), (&names[2..], &[], "data/home"), &mut told);
    assert!(told.lines().is_empty() && !told.failed());
    assert_eq!(
        held(later.path(), "data").map_err(|wrong| said_whole(&wrong)),
        Ok(vec![(
            "data/srv".to_owned(),
            Held::Beside("data/home".to_owned())
        )])
    );
    assert!(super::unlike_held(&later.path().join("gone"), "data").is_err());
    // A fact that cannot be written fails the act: its mount would start.
    let file = at.path().join("data+srv");
    let mut told = Told::default();
    super::unproven(&file, (&declared, std::slice::from_ref(&home)), &mut told);
    assert!(told.failed());
}

/// Verifies: REQ-ZFS-22. Technique: equivalence partitioning of the facts
/// a later act of the pool reads -- only lost ones and one below them; the
/// one found unlike first in order. Oracle: specification (attack-r20-2):
/// a lost dataset is no difference to honour, the one unlike is named.
#[test]
fn a_later_act_honours_the_dataset_held_unlike_and_no_lost_one() {
    use atomos_zfs_model::encryption::Encryption;

    use crate::datasets::proven::{Declared, Difference, Unlike};
    let lost = tempfile::tempdir().expect("a directory");
    let names = named(&["data/srv", "data/srv/db"]);
    let given = [Given::Lost, Given::Below("data/srv".to_owned())];
    laid(lost.path(), (&names, &given), &mut Told::default());
    assert_eq!(
        super::unlike_held(lost.path(), "data").map_err(|wrong| said_whole(&wrong)),
        Ok(None)
    );
    let unlike = tempfile::tempdir().expect("a directory");
    let names = named(&["data/home", "data/srv"]);
    let declared = Declared {
        pool: "data",
        encryption: Encryption::Aes256Gcm,
        named: &names,
        containers: &[],
    };
    let home = Difference {
        dataset: "data/home".to_owned(),
        unlike: Unlike::Plain,
    };
    super::unproven(
        unlike.path(),
        (&declared, std::slice::from_ref(&home)),
        &mut Told::default(),
    );
    assert_eq!(
        super::unlike_held(unlike.path(), "data").map_err(|wrong| said_whole(&wrong)),
        Ok(Some("data/home".to_owned()))
    );
}

/// Verifies: REQ-ZFS-22. Technique: example, a dataset the image does not
/// name planted plain below a named one. Oracle: specification (the
/// coordinator's ruling R28-9 point 1): it is held unlike at its own name,
/// which the pool's unit says, and every named dataset beside it.
#[test]
fn a_dataset_planted_below_a_named_one_is_held_and_said_at_its_own_name() {
    use atomos_zfs_model::encryption::Encryption;

    use crate::datasets::proven::{Declared, Difference, Unlike};
    let names = named(&["data/home", "data/atomos-journal", "data/srv"]);
    let declared = Declared {
        pool: "data",
        encryption: Encryption::Aes256Gcm,
        named: &names,
        containers: &[],
    };
    let below = Difference {
        dataset: "data/home/planted".to_owned(),
        unlike: Unlike::Plain,
    };
    let fresh = tempfile::tempdir().expect("a directory");
    let mut told = Told::default();
    super::unproven(
        fresh.path(),
        (&declared, std::slice::from_ref(&below)),
        &mut told,
    );
    let beside_it = Held::Beside("data/home/planted".to_owned());
    assert_eq!(
        held(fresh.path(), "data").map_err(|wrong| said_whole(&wrong)),
        Ok(vec![
            ("data/atomos-journal".to_owned(), beside_it.clone()),
            ("data/home".to_owned(), beside_it.clone()),
            ("data/home/planted".to_owned(), Held::Unlike),
            ("data/srv".to_owned(), beside_it),
        ])
    );
    let mut told = Told::default();
    said(fresh.path(), "data", &mut told);
    assert_eq!(
        told.lines(),
        [(
            Priority::Error,
            &DATASET_MISSING,
            crate::datasets::unlike("data", "data/home/planted")
        )]
    );
}
