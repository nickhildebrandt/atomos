// SPDX-License-Identifier: Apache-2.0

//! The tests of the one model of systemd-boot's menu: the cases measured
//! on systemd-boot itself (`qemu::ranked`), a breaker for each order it
//! replaced, and each rule of systemd-boot 257's entries, order and titles.
//! A module of its own, as they outweigh the model.

#![cfg(test)]

use std::cmp::Ordering;

use atomos_fnmatch::Flags;
use atomos_testkit_machines::uki::{of_version, profiled, release_of, said, with_release};

use super::{
    Entry, Error, Kind, Tries, assignments, compare, described, matched, of_conf, of_uki, ranked,
    shell_pattern, started, titles, unified,
};

/// A moment of a build: the version of the UKI that runs.
const BUILT: &str = "20261226t2259z";

/// A moment later than any build's.
const LATER: &str = "20991231t2359z";

/// A moment earlier than any build's.
const EARLIER: &str = "19700101t0000z";

/// One UKI as a measured case lays it on the ESP: its name, the version its
/// `.osrel` says, and the word its command line is told apart by.
type Laid = (&'static str, &'static str, &'static str);

/// The cases systemd-boot 257 itself chose in (`qemu::ranked`, foldz,
/// 2026-12-24): the UKIs as the ESP's directory lists them, and the word
/// of the one it started.
const MEASURED: &[(&str, &[Laid], &str)] = &[
    (
        "the later moment starts, whatever release built it",
        &[
            ("atomos_20261226t2259z.efi", BUILT, "built"),
            ("atomos_20991231t2359z.efi", LATER, "later"),
        ],
        "later",
    ),
    (
        "a name later whose .osrel says an earlier moment does not",
        &[
            ("atomos_20261226t2259z.efi", BUILT, "built"),
            ("atomos_20991231t2359z.efi", EARLIER, "renamed"),
        ],
        "built",
    ),
    (
        "of one moment the later name starts, counting its boots",
        &[
            ("atomos_20261226t2259z.efi", BUILT, "uncounted"),
            ("atomos_20991231t2359z+3.efi", BUILT, "counted"),
        ],
        "counted",
    ),
    (
        "of one moment the later name starts, counting none",
        &[
            ("atomos_20261226t2259z+3.efi", BUILT, "counted"),
            ("atomos_20991231t2359z.efi", BUILT, "uncounted"),
        ],
        "uncounted",
    ),
    (
        "of one name as atomos writes it, in small letters, the first listed starts: the uncounted",
        &[
            ("atomos_20261226t2259z.efi", BUILT, "uncounted"),
            ("atomos_20261226t2259z+3.efi", BUILT, "counted"),
        ],
        "uncounted",
    ),
    (
        "of one name as atomos writes it, in small letters, the first listed starts: the counted",
        &[
            ("atomos_20261226t2259z+3.efi", BUILT, "counted"),
            ("atomos_20261226t2259z.efi", BUILT, "uncounted"),
        ],
        "counted",
    ),
    (
        // The fault measured before a version was written in small letters
        // (decision 0061 as amended): systemd-boot 257 folds an entry's ID
        // but keeps the case of a counted file's name where it strips the
        // counter, so the two IDs differ and the uncounted ranks first.
        "of one name in capitals the uncounted starts, though listed second",
        &[
            ("atomos_20261226T2259Z+3.efi", BUILT, "counted"),
            ("atomos_20261226T2259Z.efi", BUILT, "uncounted"),
        ],
        "uncounted",
    ),
    (
        "one with no tries left starts after the uncounted, though listed first",
        &[
            ("atomos_20991231t2359z+0-3.efi", BUILT, "spent"),
            ("atomos_20261226t2259z.efi", BUILT, "uncounted"),
        ],
        "uncounted",
    ),
];

/// The entries of `laid`, as the directory lists them.
fn listed(laid: &[Laid]) -> Vec<Entry> {
    laid.iter()
        .flat_map(|(name, version, word)| of_uki(name, &of_version(version, word)))
        .collect()
}

/// The word of the UKI that `rule`'s insertion sort puts first of `laid`.
fn first_by(rule: fn(&Entry, &Entry) -> Ordering, laid: &[Laid]) -> &'static str {
    let mut entries = listed(laid);
    for at in 1..entries.len() {
        let mut to = at;
        while to > 0 && rule(&entries[to - 1], &entries[at]) == Ordering::Greater {
            to -= 1;
        }
        entries[to..=at].rotate_right(1);
    }
    let file = &entries[0].file;
    laid.iter()
        .find(|(name, ..)| name == file)
        .map(|(.., word)| *word)
        .expect("a file laid")
}

/// Verifies: REQ-BOOT-216. Technique: differential. Oracle: reference.
#[test]
fn the_menu_starts_what_systemd_boot_started_in_every_measured_case() {
    // decision 0067 as amended 2026-12-24, roadmap M9.84 --
    // the one model of systemd-boot's order starts what systemd-boot 257
    // starts. Technique: the decision table of the QEMU cases. Oracle:
    // systemd-boot itself, by the command line it handed each case's
    // kernel (`qemu::ranked`), which runs the model beside it.
    for (case, laid, measured) in MEASURED {
        assert_eq!(first_by(compare, laid), *measured, "{case}");
        let menu = ranked(listed(laid));
        assert_eq!(
            laid.iter()
                .find(|(name, ..)| *name == menu[0].file)
                .map(|(.., word)| *word),
            Some(*measured),
            "{case}"
        );
    }
}

/// Verifies: REQ-BOOT-216. Technique: differential. Oracle: reference.
#[test]
fn a_rank_by_the_name_alone_starts_what_systemd_boot_did_not() {
    // Breaker of the test above: the order atomos_image::read had before
    // M9.84, a file's name its version, is told apart by the measured
    // cases -- the case whose later name says an earlier moment.
    let by_name: fn(&Entry, &Entry) -> Ordering =
        |one, other| super::version::compare(&one.identifier, &other.identifier).reverse();
    let told: Vec<_> = MEASURED
        .iter()
        .filter(|(_, laid, measured)| first_by(by_name, laid) != *measured)
        .map(|(case, ..)| *case)
        .collect();
    assert!(
        told.contains(&"a name later whose .osrel says an earlier moment does not"),
        "{told:?}"
    );
}

/// Verifies: REQ-BOOT-216. Technique: differential. Oracle: reference.
#[test]
fn a_rank_of_the_count_above_the_version_starts_what_systemd_boot_did_not() {
    // Breaker: decision 0067's sentence before 2026-12-24, an entry that
    // counts no boots above one that does whatever their versions, is
    // told apart by the measured cases.
    let count_first: fn(&Entry, &Entry) -> Ordering = |one, other| {
        one.tries
            .is_some()
            .cmp(&other.tries.is_some())
            .then_with(|| compare(one, other))
    };
    let told: Vec<_> = MEASURED
        .iter()
        .filter(|(_, laid, measured)| first_by(count_first, laid) != *measured)
        .map(|(case, ..)| *case)
        .collect();
    assert_eq!(
        told,
        [
            "of one moment the later name starts, counting its boots",
            "of one name as atomos writes it, in small letters, the first listed starts: the counted",
        ],
        "{told:?}"
    );
}

/// Verifies: REQ-BOOT-217. Technique: decision-table. Oracle: specification.
#[test]
fn a_tie_is_taken_only_where_both_files_hold_the_same_bytes() {
    // roadmap M9.84 -- where only the directory's order
    // decides, which a rename changes, the entry is taken only where both
    // files hold the same bytes, and refused with both names otherwise.
    // Technique: equivalence partition, the same bytes and others, and a
    // menu with no tie. Oracle: the rule.
    let tied = &[
        ("atomos_20261226t2259z+3.efi", BUILT, "counted"),
        ("atomos_20261226t2259z.efi", BUILT, "uncounted"),
    ];
    let menu = ranked(listed(tied));
    assert_eq!(
        started(&menu, None, |_, _| false),
        Err(Error::Tie {
            one: "atomos_20261226t2259z+3.efi".to_owned(),
            other: "atomos_20261226t2259z.efi".to_owned(),
        })
    );
    let mut asked = Vec::new();
    let taken = started(&menu, None, |one, other| {
        asked.push((one.to_owned(), other.to_owned()));
        true
    })
    .expect("the same bytes");
    assert_eq!(taken.map(|entry| entry.file.as_str()), Some(tied[0].0));
    assert_eq!(
        asked,
        [(tied[0].0.to_owned(), tied[1].0.to_owned())],
        "the two files asked of"
    );
    // A menu ranked by more than its directory asks nothing, and an empty
    // one starts nothing.
    let menu = ranked(listed(MEASURED[0].1));
    let first = started(&menu, None, |_, _| panic!("no tie")).expect("no tie");
    assert_eq!(
        first.map(|entry| entry.version.as_deref()),
        Some(Some(LATER))
    );
    assert_eq!(started(&[], None, |_, _| false), Ok(None));
    assert!(
        Error::Tie {
            one: "a.efi".to_owned(),
            other: "b.efi".to_owned()
        }
        .to_string()
        .starts_with("systemd-boot ranks a.efi and b.efi the same"),
    );
}

/// Verifies: REQ-BOOT-217. Technique: decision-table. Oracle: specification.
#[test]
fn a_silent_tie_would_start_the_file_the_directory_lists_first_whatever_it_holds() {
    // Breaker of the test above: a model that took the first of the menu
    // without asking would start the counted copy of the small-letter pair
    // as listed, and the uncounted one listed the other way -- two versions
    // for one disk, by the order of a directory.
    let firsts: Vec<_> = MEASURED[4..6]
        .iter()
        .map(|(_, laid, _)| first_by(compare, laid))
        .collect();
    assert_eq!(firsts, ["uncounted", "counted"]);
    for (_, laid, _) in &MEASURED[4..6] {
        assert!(started(&ranked(listed(laid)), None, |_, _| false).is_err());
    }
}

/// An entry of the ID `identifier`, its file of that name, with a sort key
/// and version 1: what a row of the order's table changes one step of.
fn entry(identifier: &str) -> Entry {
    Entry {
        file: identifier.to_owned(),
        kind: Kind::Unified,
        identifier: identifier.to_owned(),
        identifier_without_profile: None,
        sort_key: Some("atomos".to_owned()),
        machine_id: None,
        version: Some("1".to_owned()),
        profile: 0,
        tries: None,
        title: None,
    }
}

/// `left` tries left and `done` done.
fn tried(left: u32, done: u32) -> Tries {
    Tries { left, done }
}

/// The rows of `boot_entry_compare`'s table: each step, and two entries
/// equal up to it and apart there, the first ranked first.
fn steps() -> Vec<(&'static str, Entry, Entry)> {
    vec![
        (
            "no tries left last, before anything",
            Entry {
                tries: Some(tried(1, 0)),
                version: Some("0".to_owned()),
                ..entry("a")
            },
            Entry {
                tries: Some(tried(0, 3)),
                version: Some("9".to_owned()),
                ..entry("z")
            },
        ),
        (
            "a sort key before none",
            entry("a"),
            Entry {
                sort_key: None,
                ..entry("z")
            },
        ),
        (
            "the sort key, by its code units",
            Entry {
                sort_key: Some("a".to_owned()),
                ..entry("a")
            },
            Entry {
                sort_key: Some("b".to_owned()),
                ..entry("z")
            },
        ),
        (
            "no machine ID before one",
            entry("a"),
            Entry {
                machine_id: Some("0".to_owned()),
                ..entry("z")
            },
        ),
        (
            "the machine ID, by its code units",
            Entry {
                machine_id: Some("1".to_owned()),
                ..entry("a")
            },
            Entry {
                machine_id: Some("2".to_owned()),
                ..entry("z")
            },
        ),
        (
            "the newer version first",
            Entry {
                version: Some("2".to_owned()),
                ..entry("a")
            },
            entry("z"),
        ),
        ("the later ID first", entry("z"), entry("a")),
        (
            "of one UKI, the lower profile first",
            Entry {
                identifier_without_profile: Some("u.efi".to_owned()),
                profile: 1,
                ..entry("a")
            },
            Entry {
                identifier_without_profile: Some("u.efi".to_owned()),
                profile: 2,
                ..entry("a")
            },
        ),
        (
            "both counted, the more tries left first",
            Entry {
                tries: Some(tried(2, 0)),
                ..entry("a")
            },
            Entry {
                tries: Some(tried(1, 0)),
                ..entry("a")
            },
        ),
        (
            "both counted, as many left, the fewer done first",
            Entry {
                tries: Some(tried(2, 0)),
                ..entry("a")
            },
            Entry {
                tries: Some(tried(2, 1)),
                ..entry("a")
            },
        ),
    ]
}

/// Verifies: REQ-BOOT-216. Technique: decision-table. Oracle: specification.
#[test]
fn every_step_of_the_order_decides_where_those_before_it_are_equal() {
    // systemd-boot 257's `boot_entry_compare`, step by step: each row two
    // entries equal up to the step it tells, then apart there. Oracle: the
    // function's source.
    for (step, first, second) in &steps() {
        assert_eq!(compare(first, second), Ordering::Less, "{step}");
        assert_eq!(compare(second, first), Ordering::Greater, "{step}");
    }
    // Without a sort key on either, the version decides nothing; and one
    // that counts none is equal to one that does.
    let keyless = |version: &str, identifier| Entry {
        sort_key: None,
        version: Some(version.to_owned()),
        ..entry(identifier)
    };
    assert_eq!(
        compare(&keyless("2", "a"), &keyless("1", "a")),
        Ordering::Equal
    );
    assert_eq!(
        compare(
            &entry("a"),
            &Entry {
                tries: Some(tried(3, 0)),
                ..entry("a")
            }
        ),
        Ordering::Equal
    );
}

/// Verifies: REQ-BOOT-216. Technique: partition. Oracle: specification.
#[test]
fn a_uki_s_entries_are_read_from_its_osrel_and_its_profiles_as_systemd_boot_reads_them() {
    // systemd-boot 257's `boot_entry_add_type2` and
    // `bootspec_pick_name_version_sort_key`. Technique: equivalence
    // partition of the fields each is picked from. Oracle: the functions'
    // source.
    let first = |release: &str| {
        of_uki("atomos_1.efi", &with_release(release, ""))
            .into_iter()
            .next()
    };
    let picked =
        |release: &str| first(release).map(|entry| (entry.title, entry.version, entry.sort_key));
    let some = |text: &str| Some(text.to_owned());
    assert_eq!(
        picked("PRETTY_NAME=atomos 0.1.0\nNAME=n\nIMAGE_ID=i\nID=d\nIMAGE_VERSION=v\nVERSION=w\n"),
        Some((some("atomos 0.1.0"), some("v"), some("i")))
    );
    assert_eq!(
        picked("NAME=n\nID=d\nVERSION=w\nVERSION_ID=x\nBUILD_ID=y\n"),
        Some((some("n"), some("w"), some("d")))
    );
    assert_eq!(
        picked("ID=d\nVERSION_ID=x\nBUILD_ID=y\n"),
        Some((some("d"), some("x"), some("d")))
    );
    assert_eq!(
        picked("ID=d\nBUILD_ID=y\n"),
        Some((some("d"), some("y"), some("d")))
    );
    assert_eq!(picked("NAME=n\n"), Some((some("n"), None, None)));
    // Nothing that names the system: no entry; and an empty name is one.
    assert_eq!(picked("IMAGE_VERSION=v\nVERSION_ID=1\n"), None);
    assert_eq!(picked("NAME=\n"), Some((some(""), None, None)));
    // The last assignment holds.
    assert_eq!(
        picked("ID=a\nID=b\n").and_then(|(.., key)| key),
        Some("b".to_owned())
    );
    // An uncounted name folded; a counted one without its counter, its
    // case kept, `.efi` after it.
    let identifiers = |name: &str| {
        of_uki(name, &of_version(BUILT, ""))
            .into_iter()
            .map(|entry| (entry.identifier, entry.tries))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        identifiers("atomos_20261226t2259z.EFI"),
        [("atomos_20261226t2259z.efi".to_owned(), None)]
    );
    assert_eq!(
        identifiers("atomos_20261226t2259z+2-1.EFI"),
        [(
            "atomos_20261226t2259z.efi".to_owned(),
            Some(Tries { left: 2, done: 1 })
        )]
    );
}

/// Verifies: REQ-BOOT-216. Technique: partition. Oracle: specification.
#[test]
fn a_uki_s_entry_is_sorted_by_its_last_image_id_else_its_last_id() {
    // `bootspec_pick_name_version_sort_key`: the last assignment, an empty
    // `IMAGE_ID` kept, and none where the system is named nowhere.
    let cases: [(&str, Option<&str>); 6] = [
        (
            "NAME=\"atomos\"\nID=atomos\nIMAGE_ID=laptop\n",
            Some("laptop"),
        ),
        ("ID=a\nID=b\n", Some("b")),
        ("IMAGE_ID=a\nIMAGE_ID=b\nID=c\n", Some("b")),
        ("IMAGE_ID=\nID=c\n", Some("")),
        ("NAME=n\n", None),
        ("IMAGE_VERSION=v\n", None),
    ];
    for (release, key) in cases {
        let entry = of_uki("atomos_1.efi", &with_release(release, ""))
            .into_iter()
            .next();
        assert_eq!(
            entry.and_then(|entry| entry.sort_key).as_deref(),
            key,
            "{release}"
        );
    }
}

/// Verifies: REQ-BOOT-216, REQ-BOOT-218. Technique: partition. Oracle: specification.
#[test]
fn every_profile_is_an_entry_of_its_own_titled_and_compared_as_systemd_boot_does() {
    // systemd-boot 257 makes one entry of each profile of a
    // UKI whose `.osrel` names the system: `<file>@<ID>`, or its number,
    // titled by its `TITLE`, its ID or "Profile #<n>"; a profile above
    // nought is compared by the whole name folded, its counter kept.
    // Technique: equivalence partition of a profile's `.profile`. Oracle:
    // `boot_entry_add_type2`.
    let image = profiled(
        &release_of(BUILT),
        "",
        &[
            ("ID=system\n", None),
            (
                "ID=setup\nTITLE=atomos Setup\n",
                Some("PRETTY_NAME=atomos 0.1.0\n"),
            ),
            ("ID=rescue\n", None),
            ("# says nothing of itself\n", None),
            ("ID=gone\n", Some("IMAGE_VERSION=1\n")),
        ],
    );
    let entries = of_uki("atomos_20261226t2259z+3.efi", &image);
    let seen: Vec<_> = entries
        .iter()
        .map(|entry| {
            (
                entry.profile,
                entry.title.clone().unwrap_or_default(),
                entry.identifier.clone(),
                entry.identifier_without_profile.clone(),
                entry.sort_key.clone(),
            )
        })
        .collect();
    let counted = "atomos_20261226t2259z.efi".to_owned();
    let whole = Some("atomos_20261226t2259z+3.efi".to_owned());
    assert_eq!(
        seen,
        [
            (
                0,
                "atomos".to_owned(),
                counted.clone(),
                None,
                Some("atomos".to_owned())
            ),
            (
                1,
                "atomos 0.1.0 (atomos Setup)".to_owned(),
                counted.clone(),
                whole.clone(),
                None
            ),
            (
                2,
                "atomos (rescue)".to_owned(),
                counted.clone(),
                whole.clone(),
                Some("atomos".to_owned())
            ),
            (
                3,
                "atomos (Profile #4)".to_owned(),
                counted,
                whole,
                Some("atomos".to_owned())
            ),
        ],
        "the fifth profile's .osrel names no system"
    );
    // Uncounted, a profile's ID is the name, folded, and its own ID.
    let entries = of_uki("Atomos_1.efi", &image);
    let identifiers: Vec<_> = entries
        .iter()
        .map(|entry| entry.identifier.as_str())
        .collect();
    assert_eq!(
        identifiers,
        [
            "atomos_1.efi",
            "atomos_1.efi@setup",
            "atomos_1.efi@rescue",
            "atomos_1.efi@3"
        ]
    );
    // Setup's profile, which has no sort key, ranks after every other; the
    // rest keep their order, as the file lists them.
    let profiles: Vec<_> = ranked(entries).iter().map(|entry| entry.profile).collect();
    assert_eq!(profiles, [0, 2, 3, 1]);
}

/// Verifies: REQ-BOOT-216. Technique: partition. Oracle: specification.
#[test]
fn a_file_systemd_boot_passes_over_is_no_entry() {
    // systemd-boot 257 reads as UKIs only the files under
    // `EFI/Linux` it lists (`config_load_type2_entries`) that are PE
    // images for this machine (`pe_section_table_from_file`) and carry an
    // `.osrel`. Technique: equivalence partition of each refusal. Oracle:
    // the functions' source.
    let image = of_version(BUILT, "");
    for name in [
        ".atomos_1.efi",
        "auto-atomos.efi",
        "AUTO-x.EFI",
        "atomos_1.new",
        "atomos_1.efi.doubled",
    ] {
        assert!(!unified(name), "{name}");
        assert_eq!(of_uki(name, &image), [], "{name}");
    }
    assert!(unified("ATOMOS~1.EFI"));
    // A PE32 optional header is taken as a PE32+ one is.
    let mut pe32 = image.clone();
    pe32[152..154].copy_from_slice(&0x10Bu16.to_le_bytes());
    assert_eq!(of_uki("atomos_1.efi", &pe32).len(), 1);
    // Another machine's image, no PE, no sections, and none with an `.osrel`.
    let mut arm = image.clone();
    arm[132..134].copy_from_slice(&0xAA64u16.to_le_bytes());
    let mut no_optional = image.clone();
    no_optional[152..154].copy_from_slice(&0x107u16.to_le_bytes());
    let mut points_in = image.clone();
    points_in[0x3C..0x40].copy_from_slice(&32u32.to_le_bytes());
    let mut cut = image.clone();
    cut.truncate(400);
    for (why, file) in [
        ("arm64", arm),
        ("no optional header of PE32 or PE32+", no_optional),
        ("pointing into the DOS header", points_in),
        ("cut short in its table", cut),
        ("no sections", atomos_testkit_machines::uki::stub()),
        ("not PE", b"MZ, the UKI the build wrote".to_vec()),
    ] {
        assert_eq!(of_uki("atomos_1.efi", &file), [], "{why}");
    }
    // A UKI with a command line and no `.osrel`.
    let (mut lined, open) = crate::uki::open(
        &atomos_testkit_machines::uki::stub(),
        &[],
        crate::uki::Section::Cmdline,
        &[],
    )
    .expect("opened");
    lined.extend_from_slice(b"quiet");
    let lined = open.close(lined).expect("closed");
    assert_eq!(of_uki("atomos_1.efi", &lined), []);
    assert_eq!(said(&lined), "quiet");
}

/// Verifies: REQ-BOOT-216, REQ-BOOT-218. Technique: partition. Oracle: specification.
#[test]
fn a_described_entry_is_read_as_systemd_boot_reads_a_conf() {
    // systemd-boot 257's `boot_entry_add_type1` and
    // `config_load_type1_entries`. Technique: equivalence partition of
    // each key and refusal. Oracle: the functions' source.
    let present = |path: &str| path == "/EFI/atomos/gw/atomos_1.efi";
    let text = "title gw\nsort-key atomos-001\nversion 20261209t0130z\nmachine-id 8f3a2c1d5e6b7a90\n\
                efi /EFI/atomos/gw/atomos_1.efi\noptions quiet\n";
    let entry = of_conf("gw.conf", text.as_bytes(), present).expect("an entry");
    assert_eq!(
        entry,
        Entry {
            file: "gw.conf".to_owned(),
            kind: Kind::Described,
            identifier: "gw.conf".to_owned(),
            identifier_without_profile: None,
            sort_key: Some("atomos-001".to_owned()),
            machine_id: Some("8f3a2c1d5e6b7a90".to_owned()),
            version: Some("20261209t0130z".to_owned()),
            profile: 0,
            tries: None,
            title: Some("gw".to_owned()),
        }
    );
    // A counter: the ID anew from the name before it, `.conf` after.
    let trial = of_conf(
        "Trial+1.CONF",
        b"linux /EFI/atomos/gw/atomos_1.efi\n",
        present,
    )
    .expect("an entry");
    assert_eq!(
        (trial.identifier.as_str(), trial.tries),
        ("Trial.conf", Some(Tries { left: 1, done: 0 }))
    );
    // An architecture of this machine's, in any case, is read on.
    assert!(
        of_conf(
            "a.conf",
            b"architecture X64\nefi /EFI/atomos/gw/atomos_1.efi\n",
            present
        )
        .is_some()
    );
    for (why, file, text) in [
        ("hidden", ".gw.conf", text),
        ("auto-", "auto-gw.conf", text),
        ("not .conf", "gw.cfg", text),
        ("no program", "gw.conf", "title gw\n"),
        ("its program not there", "gw.conf", "efi /EFI/other.efi\n"),
        (
            "another architecture",
            "gw.conf",
            "efi /EFI/atomos/gw/atomos_1.efi\narchitecture aa64\n",
        ),
    ] {
        assert_eq!(of_conf(file, text.as_bytes(), present), None, "{why}");
    }
    assert!(described("GW.CONF"));
}

/// Verifies: REQ-BOOT-216. Technique: syntax. Oracle: specification.
#[test]
fn assignments_are_read_as_systemd_boot_reads_a_line() {
    // systemd-boot 257's `line_get_key_value`, by which it
    // reads an `.osrel`, a `.profile` and a `.conf`. Technique: one case
    // per rule of the reader. Oracle: the function's source.
    let read = |text: &str, separators: &[u8]| assignments(text.as_bytes(), separators);
    let pairs = |pairs: &[(&str, &str)]| {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        read(
            "  A=1\t\r\n#B=2\n\nC==\"3 \"\nD='4'\nE=\"5'\nF=\"\nG\nH=\nI =6\n",
            b"="
        ),
        pairs(&[
            ("A", "1"),
            ("C", "3 "),
            ("D", "4"),
            ("E", "\"5'"),
            ("F", ""),
            ("H", ""),
            ("I ", "6"),
        ])
    );
    // Up to the first NUL alone, and a `.conf`'s blanks between key and
    // value.
    assert_eq!(read("A=1\0B=2\n", b"="), pairs(&[("A", "1")]));
    assert_eq!(
        read("title  \t atomos Setup\n", b" \t"),
        pairs(&[("title", "atomos Setup")])
    );
}

/// Verifies: REQ-BOOT-218. Technique: decision-table. Oracle: specification.
#[test]
fn titles_that_are_the_same_are_told_apart_as_systemd_boot_tells_them() {
    // the addendum of clarity round 5 (V10) -- the module
    // knows each entry's shown title, by systemd-boot 257's
    // `generate_boot_entry_titles`. Technique: one case per step of it.
    // Oracle: the function's source.
    // Each image's UKI as the build lays it: the system's profile and
    // atomos Setup's, whose `.osrel` names no sort key.
    let image = |version: &str| {
        let setup = format!("PRETTY_NAME=\"atomos 0.1.0\"\nIMAGE_VERSION={version}\n");
        profiled(
            &format!("PRETTY_NAME=\"atomos 0.1.0\"\nID=atomos\nIMAGE_VERSION={version}\n"),
            "",
            &[
                ("ID=system\n", None),
                ("ID=setup\nTITLE=atomos Setup\n", Some(setup.as_str())),
            ],
        )
    };
    // After an update: two versions, each's version after its title.
    let menu = ranked(
        [
            of_uki("atomos_20261226t2259z.efi", &image(BUILT)),
            of_uki("atomos_20991231t2359z+3-0.efi", &image(LATER)),
        ]
        .concat(),
    );
    assert_eq!(
        titles(&menu),
        [
            "atomos 0.1.0 (20991231t2359z)",
            "atomos 0.1.0 (20261226t2259z)",
            "atomos 0.1.0 (atomos Setup) (20991231t2359z)",
            "atomos 0.1.0 (atomos Setup) (20261226t2259z)",
        ]
    );
    // One version under two names, a rename cut short: the version is the
    // same, and the ID after it -- folded where uncounted, as written where
    // counted, the `@setup` of a counted file's profile dropped with its
    // counter.
    let menu = ranked(
        [
            of_uki("atomos_20261226t2259z.efi", &image(BUILT)),
            of_uki("atomos_20261226t2259z+3-0.efi", &image(BUILT)),
        ]
        .concat(),
    );
    assert_eq!(
        titles(&menu),
        [
            "atomos 0.1.0 (20261226t2259z) (atomos_20261226t2259z.efi)",
            "atomos 0.1.0 (20261226t2259z) (atomos_20261226t2259z.efi)",
            "atomos 0.1.0 (atomos Setup) (20261226t2259z) (atomos_20261226t2259z.efi)",
            "atomos 0.1.0 (atomos Setup) (20261226t2259z) (atomos_20261226t2259z.efi@setup)",
        ]
    );
    // One version alone: its titles are its own.
    let menu = ranked(of_uki("atomos_20261226t2259z.efi", &image(BUILT)));
    assert_eq!(
        titles(&menu),
        ["atomos 0.1.0", "atomos 0.1.0 (atomos Setup)"]
    );
    // A `.conf` without a title shows its ID; two of one title and version
    // are told apart by their machine IDs' first eight characters, those
    // without one by their IDs.
    let conf = |file: &str, text: &str| of_conf(file, text.as_bytes(), |_| true).expect("an entry");
    let menu = [
        conf("Untitled.conf", "efi /a.efi\n"),
        conf(
            "a.conf",
            "title gw\nversion 1\nmachine-id 8f3a2c1d5e6b7a90\nefi /a.efi\n",
        ),
        conf(
            "b.conf",
            "title gw\nversion 1\nmachine-id fedcba9876543210\nefi /a.efi\n",
        ),
        conf("c.conf", "title gw\nversion 1\nefi /a.efi\n"),
        conf("d.conf", "title gw\nversion 1\nefi /a.efi\n"),
        conf("e.conf", "title desk\nefi /a.efi\n"),
    ];
    assert_eq!(
        titles(&menu),
        [
            "untitled.conf",
            "gw (1) (8f3a2c1d)",
            "gw (1) (fedcba98)",
            "gw (1) (c.conf)",
            "gw (1) (d.conf)",
            "desk",
        ]
    );
}

/// Verifies: REQ-BOOT-216. Technique: decision-table. Oracle: specification.
#[test]
fn the_insertion_sort_leaves_what_the_order_leaves_unsettled_as_the_directory_lists_it() {
    // systemd-boot 257 sorts its menu by an insertion sort
    // (`sort_pointer_array`), which is stable: entries its order finds
    // equal stay in the directory's order. Technique: equivalence
    // partition, three equal entries and one apart. Oracle: the sort's
    // source.
    let laid = [
        ("atomos_1.efi", "1", "first"),
        ("atomos_1+2.efi", "1", "second"),
        ("atomos_1+3.efi", "1", "third"),
    ];
    let menu = ranked(
        laid.iter()
            .flat_map(|(name, version, word)| {
                of_uki(name, &with_release(&release_of(version), word))
            })
            .collect(),
    );
    let files: Vec<_> = menu.iter().map(|entry| entry.file.as_str()).collect();
    // The uncounted `atomos_1.efi` is equal to both counted ones, which
    // compare by their tries: the one with more left first. The sort
    // compares each newcomer with those before it, from the last.
    assert_eq!(files, ["atomos_1.efi", "atomos_1+3.efi", "atomos_1+2.efi"]);
    assert_eq!(ranked(Vec::new()), Vec::new());
}

/// Verifies: REQ-BOOT-216, REQ-UPDATE-30. Technique: state-transition. Oracle: specification.
#[test]
fn every_state_a_cut_in_an_update_leaves_starts_the_version_that_ran_or_the_new_one_on_trial() {
    // roadmap M9.84 item 4 -- the update renames the version
    // that runs no more (decision 0067 as amended 2026-12-24): every state
    // a power cut in a write, or in the trial after it, can leave starts a
    // version proven here, counting no boots, or the new one on trial.
    // Technique: decision table, a row per step of `atomos-update`'s
    // writer and per name a cut in its one rename leaves, the version that
    // runs never renamed. Oracle: systemd-boot 257's order, which the
    // measured cases above hold this module to.
    const RAN: &str = "20261226t2259z";
    const NEW: &str = "20261227t0600z";
    let ran = ("atomos_20261226t2259z.efi", RAN, "ran");
    let rows: &[(&str, &[Laid], &str, Option<u32>)] = &[
        (
            "before the write: the version that runs alone",
            &[ran],
            "ran",
            None,
        ),
        (
            "cut before the rename, the UKI staged: no entry beside the version that runs",
            &[("20261227t0600z.new", NEW, "new"), ran],
            "ran",
            None,
        ),
        (
            "cut in the rename, both names left: the new one, on trial",
            &[
                ("20261227t0600z.new", NEW, "new"),
                ("atomos_20261227t0600z+3-0.efi", NEW, "new"),
                ran,
            ],
            "new",
            Some(3),
        ),
        (
            "the rename made: the new one, on trial",
            &[("atomos_20261227t0600z+3-0.efi", NEW, "new"), ran],
            "new",
            Some(3),
        ),
        (
            "its last try",
            &[("atomos_20261227t0600z+1-2.efi", NEW, "new"), ran],
            "new",
            Some(1),
        ),
        (
            "out of tries: the version that ran, listed after it",
            &[("atomos_20261227t0600z+0-3.efi", NEW, "new"), ran],
            "ran",
            None,
        ),
        (
            "out of tries: the version that ran, listed before it",
            &[ran, ("atomos_20261227t0600z+0-3.efi", NEW, "new")],
            "ran",
            None,
        ),
        (
            "blessed: the new one, counting none",
            &[("atomos_20261227t0600z.efi", NEW, "new"), ran],
            "new",
            None,
        ),
    ];
    for (step, laid, word, left) in rows {
        let menu = ranked(listed(laid));
        let first = started(&menu, None, |_, _| false)
            .expect("no tie")
            .expect("an entry");
        let image = laid
            .iter()
            .find(|(name, ..)| *name == first.file)
            .map(|(_, version, word)| of_version(version, word))
            .expect("laid");
        assert_eq!(said(&image), *word, "{step}");
        assert_eq!(first.tries.map(|tries| tries.left), *left, "{step}");
    }
    // The one cut whose start is no trial: the rename's long name lost,
    // its alias left -- a name of no count, as a cut in any rename of a
    // UKI that counts leaves -- which systemd-boot starts by its `.osrel`.
    let alias = ranked(listed(&[("ATOMOS~1.EFI", NEW, "new"), ran]));
    let first = started(&alias, None, |_, _| false)
        .expect("no tie")
        .expect("an entry");
    assert_eq!((first.file.as_str(), first.tries), ("ATOMOS~1.EFI", None));
}

/// Verifies: [`matched`] takes an ID as systemd-boot 257's `efi_fnmatch`
/// takes it. Technique: partition -- literals, `?`, `*` at each place, sets
/// with characters, ranges, a `-` or `]` taken as itself, escapes inside
/// and outside a set, a set never closed, the pattern folded to lower case
/// and the ID not. Oracle: specification -- `src/boot/efi-string.c`.
#[test]
fn a_pattern_takes_an_id_as_systemd_boot_takes_it() {
    for (pattern, id, expected) in [
        ("abc", "abc", true),
        ("abc", "abcd", false),
        ("abc", "ab", false),
        ("", "", true),
        ("a?c", "abc", true),
        ("a?c", "ac", false),
        ("*", "", true),
        ("a*", "abc", true),
        ("*c", "abc", true),
        ("a*c", "ac", true),
        ("a*c", "abd", false),
        ("a**c", "abbc", true),
        ("[ab]x", "bx", true),
        ("[ab]x", "cx", false),
        ("[ab]", "", false),
        ("[0-9]", "5", true),
        ("[0-9]", "a", false),
        ("[a-]", "-", true),
        ("[-a]", "-", true),
        ("[]a]", "]", true),
        ("[a-c-f]", "-", true),
        ("[a-c-f]", "e", false),
        ("[a-c-f]", "f", true),
        ("[\\]]", "]", true),
        ("[a-\\z]", "q", true),
        ("[ab", "a", false),
        ("[\\", "a", false),
        ("[a-", "a", false),
        ("\\*", "*", true),
        ("\\*", "a", false),
        ("\\", "", false),
        ("ABC", "abc", true),
        ("abc", "ABC", false),
    ] {
        assert_eq!(matched(pattern, id), expected, "{pattern:?} {id:?}");
    }
}

/// A version's two entries as atomos lays them, the system's under `file`
/// (its count in the name, where it has one).
fn installed_pair(version: &str, file: &str) -> [Entry; 2] {
    use crate::entries::{self, Kind as Of, Version};
    let version = Version::new(version).expect("a version");
    let present = |_: &str| true;
    [
        of_conf(
            file,
            entries::installed(version, Of::System).as_bytes(),
            present,
        )
        .expect("the system's entry"),
        of_conf(
            &entries::id(version, Of::Setup),
            entries::installed(version, Of::Setup).as_bytes(),
            present,
        )
        .expect("Setup's entry"),
    ]
}

/// Verifies: REQ-BOOT-239 (roadmap M8.32). Technique: decision table --
/// every system entry with a try left or none, with atomos's `default` and
/// without. Oracle: specification -- systemd-boot 257's
/// `config_select_default_entry`, measured in `setup_entry` (QEMU).
#[test]
fn the_default_starts_a_system_and_without_it_a_power_cut_starts_setup() {
    use crate::entries::DEFAULT;
    // A failed update, three tries spent, and the version before's one try
    // cut short by a power cut: no system entry has a try left.
    let menu = ranked(
        installed_pair("20261213t1300z", "atomos_20261213t1300z+0-3.conf")
            .into_iter()
            .chain(installed_pair(
                "20261213t1200z",
                "atomos_20261213t1200z+0-1.conf",
            ))
            .collect(),
    );
    let first = |default| {
        started(&menu, default, |_, _| false)
            .expect("no tie")
            .map(|entry| entry.file.clone())
    };
    assert_eq!(
        first(Some(DEFAULT)).as_deref(),
        Some("atomos_20261213t1300z+0-3.conf"),
        "the newest system starts, out of tries"
    );
    // The breaker: without the default, the newest version's Setup, which
    // counts no try, ranks before every entry out of tries -- and starts.
    assert_eq!(
        first(None).as_deref(),
        Some("atomos_20261213t1300z-setup.conf")
    );
    // A pattern no entry takes starts the first of the menu, as systemd-boot
    // does.
    assert_eq!(
        first(Some("nothing.conf")).as_deref(),
        Some("atomos_20261213t1300z-setup.conf")
    );
    // With a try left the newest system starts either way.
    let menu = ranked(
        installed_pair("20261213t1300z", "atomos_20261213t1300z+2-1.conf")
            .into_iter()
            .chain(installed_pair(
                "20261213t1200z",
                "atomos_20261213t1200z.conf",
            ))
            .collect(),
    );
    for default in [Some(DEFAULT), None] {
        let started = started(&menu, default, |_, _| false).expect("no tie");
        assert_eq!(
            started.map(|entry| entry.file.as_str()),
            Some("atomos_20261213t1300z+2-1.conf"),
            "{default:?}"
        );
    }
}

/// Verifies: REQ-BOOT-217, REQ-BOOT-239. Technique: decision table -- a
/// tie of two files the pattern both takes, a tie of which it takes one,
/// and a pattern no entry of a menu of UKIs answers to. Oracle:
/// specification -- `config_select_default_entry` takes the first entry
/// the pattern takes, so only those it takes can tie for the start.
#[test]
fn a_default_starts_among_what_it_takes_and_a_tie_counts_only_there() {
    use crate::entries::DEFAULT;
    // Two system entries of one version, uncounted and counted: the same
    // rank, both taken by atomos's default.
    let tied = || {
        let mut one = entry("atomos_20261213t1200z.conf");
        let mut other = entry("atomos_20261213t1200z.conf");
        one.file = "atomos_20261213t1200z.conf".to_owned();
        other.file = "atomos_20261213t1200z+3-0.conf".to_owned();
        vec![one, other]
    };
    let menu = ranked(tied());
    assert!(matches!(
        started(&menu, Some(DEFAULT), |_, _| false),
        Err(Error::Tie { .. })
    ));
    assert_eq!(
        started(&menu, Some(DEFAULT), |_, _| true)
            .expect("the same bytes")
            .map(|first| first.file.as_str()),
        Some("atomos_20261213t1200z.conf")
    );
    // The same rank, but the pattern takes one alone: the other is no
    // candidate, and no tie is asked of.
    let mut menu = tied();
    menu[1].identifier = "atomos_20261213t1200z-setup.conf".to_owned();
    let menu = ranked(menu);
    let taken = started(&menu, Some(DEFAULT), |_, _| panic!("no tie"))
        .expect("no tie")
        .map(|first| first.file.clone());
    assert_eq!(taken.as_deref(), Some("atomos_20261213t1200z.conf"));
    // A menu of UKIs under `EFI/Linux/`, whose IDs end in `.efi`: atomos's
    // default takes none, and the first of the menu starts, as without it.
    let menu = ranked(listed(MEASURED[0].1));
    let without = started(&menu, None, |_, _| false).expect("no tie");
    let with = started(&menu, Some(DEFAULT), |_, _| false).expect("no tie");
    assert_eq!(
        with.map(|first| first.file.as_str()),
        without.map(|first| first.file.as_str())
    );
    assert!(with.is_some());
}

/// Verifies: REQ-UPDATE-39. Technique: decision-table. Oracle: reference (the table of
/// `TEST(efi_fnmatch)` in `src/boot/test-efi-string.c` of the pinned systemd v263, each
/// answer as it is written there).
///
/// systemd-boot's own cases of its `efi_fnmatch`, each pattern read by
/// [`shell_pattern`] and matched by the one matcher.
#[test]
fn a_pattern_matches_as_systemd_boot_s_own_cases_say() {
    for (pattern, name, answer) in [
        ("", "", true),
        ("abc", "abc", true),
        ("aBc", "abc", false),
        ("b", "a", false),
        ("b", "", false),
        ("abc", "a", false),
        ("a?c", "azc", true),
        ("???", "?.9", true),
        ("1?", "1", false),
        ("***", "", true),
        ("*", "123", true),
        ("**", "abcd", true),
        ("*b*", "abcd", true),
        ("abc*d", "abc", false),
        ("start*end", "startend", true),
        ("start*end", "startendend", true),
        ("start*end", "startenddne", false),
        ("start*end", "startendstartend", true),
        ("start*end", "starten", false),
        ("*.conf", "arch.conf", true),
        ("debian-*.conf", "debian-wheezy.conf", true),
        ("debian-*.*", "debian-wheezy.efi", true),
        ("ab*cde", "abzcd", false),
        ("\\*\\a\\[", "*a[", true),
        ("[abc] [abc] [abc]", "a b c", true),
        ("abc]", "abc]", true),
        ("[abc]", "z", false),
        ("[abc", "a", false),
        ("[][!] [][!] [][!]", "[ ] !", true),
        ("[]-] []-]", "] -", true),
        ("[1\\]] [1\\]]", "1 ]", true),
        ("[$-\\+]", "&", true),
        ("[1-3A-C] [1-3A-C]", "2 B", true),
        ("[3-5] [3-5] [3-5]", "3 4 5", true),
        ("[f-h] [f-h] [f-h]", "f g h", true),
        ("[a-c-f] [a-c-f] [a-c-f] [a-c-f] [a-c-f]", "a b c - f", true),
        ("[a-c-f]", "e", false),
        ("[--0] [--0] [--0]", "- . 0", true),
        ("[+--] [+--] [+--]", "+ , -", true),
        ("[f-l]", "m", false),
        ("[b]", "z-a", false),
        ("[a\\-z]", "b", false),
        ("?a*b[.-0]c", "/a/b/c", true),
        (
            "debian-*-*-*.*",
            "debian-jessie-2018-06-17-kernel-image-5.10.0-16-amd64.efi",
            true,
        ),
        ("console=*", "console=xxx", true),
        ("* console=*", "opt1 console=ttyS0 opt2", true),
        ("console=*", " console=xxx", false),
        ("* console=", "opt1 console=ttyS0 opt2", false),
        ("console=*", "netconsole=@/eth0,@10.0.0.1/", false),
        ("* console=*", "netconsole=@/eth0,@10.0.0.1/", false),
        (
            "a*b*c*d*e*f*g*h*i*j*k*l*m*n*o*p*q*r*s*t*u*v*w*x*y*z*",
            "aaaabbbbccccddddeeeeffffgggghhhhiiiijjjjkkkkllllmmmmnnnnooooppppqqqqrrrrsssstttt\
             uuuuvvvvwwwwxxxxyyyy",
            false,
        ),
        (
            "a*b*c*d*e*f*g*h*i*j*k*l*m*n*o*p*q*r*s*t*u*v*w*x*y*z*",
            "aaaabbbbccccddddeeeeffffgggghhhhiiiijjjjkkkkllllmmmmnnnnooooppppqqqqrrrrsssstttt\
             uuuuvvvvwwwwxxxxyyyyzzzz!!!!",
            true,
        ),
    ] {
        let taken = shell_pattern(pattern)
            .is_some_and(|read| atomos_fnmatch::matches(&read, name, Flags::NONE));
        assert_eq!(taken, answer, "{pattern:?} against {name:?}");
    }
    // Where systemd-boot reads otherwise than fnmatch(3): no complement,
    // and a `\` that ends the pattern matches nothing.
    assert_eq!(shell_pattern("[!a]").as_deref(), Some("[\\!\\a]"));
    assert_eq!(shell_pattern("a\\"), None);
    assert_eq!(shell_pattern("[a-"), None);
    assert_eq!(shell_pattern("[a-\\"), None);
    assert_eq!(shell_pattern("[\\"), None);
}

/// Verifies: REQ-UPDATE-39. Technique: boundary. Oracle: specification.
///
/// A pattern of forty stars and a character that is in no version's
/// name: answered at once, where the matcher that recursed on every
/// star took some 10^17 calls (and a `default` of the boot loader is
/// written by anyone who may write its variables or the ESP).
#[test]
fn a_pattern_of_many_stars_is_answered_at_once() {
    let stars = "*".repeat(40);
    let id = "atomos_20000101t0000z.efi";
    assert!(!matched(&format!("{stars}x"), id));
    assert!(matched(&stars, id));
    assert!(matched(&format!("{stars}.efi"), id));
}
