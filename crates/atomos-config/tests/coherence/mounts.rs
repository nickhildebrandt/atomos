// SPDX-License-Identifier: Apache-2.0

//! Mounts (Q-114) against the paths the image owns, the files copied under
//! them, and persons' homes, which no mount holds (D-20261229-1348).

use indoc::indoc;

use super::accepts;
use crate::common::refusals::expect_contradiction;

#[test]
fn a_mount_over_a_path_the_image_owns_is_refused() {
    for at in ["/usr", "/etc/ssl", "/", "/var", "/var/lib", "/var/lib/dpkg"] {
        let refused =
            expect_contradiction(&format!("mounts:\n  - path: {at}\n    label: scratch\n"));
        assert!(
            refused.problem.contains("is mounted over"),
            "{at}: {}",
            refused.problem
        );
    }
    // Below /var/lib is a place for data, and so is a name that only starts
    // like one of the image's.
    for at in [
        "/srv/cache",
        "/var/lib/builds",
        "/var/log",
        "/usrdata",
        "/var/lib/dpkgs",
    ] {
        accepts(&format!("mounts:\n  - path: {at}\n    label: scratch\n"));
    }
}

#[test]
fn one_path_is_one_mount_whatever_mounts_it() {
    let twice = expect_contradiction(
        "mounts:\n  - path: /srv\n    label: one\n  - path: /srv\n    \
         label: two\n",
    );
    assert!(
        twice
            .problem
            .contains("two filesystems are mounted at /srv"),
        "{}",
        twice.problem
    );
    let with_a_pool = expect_contradiction(indoc! {"
        pools:
          - name: data
            disks: 1
            datasets:
              - name: srv
                path: /srv
        mounts:
          - path: /srv
            label: scratch
    "});
    assert!(
        with_a_pool.related[0]
            .note
            .contains("the dataset srv of the pool data"),
        "{:?}",
        with_a_pool.related
    );
}

#[test]
fn a_file_copied_where_a_mount_covers_it_is_refused() {
    let refused = expect_contradiction(indoc! {"
        files:
          - from: ./motd
            to: /srv/cache/motd
        mounts:
          - path: /srv/cache
            uuid: 0e5c1d2b-9a7f-4e63-8a1b-2c3d4e5f6a7b
    "});
    assert!(
        refused
            .problem
            .starts_with("the mount at /srv/cache takes effect over the copy to /srv/cache/motd"),
        "{}",
        refused.problem
    );
    assert!(
        refused.related[0].note.contains("the filesystem 0e5c1d2b"),
        "{:?}",
        refused.related
    );
    // A path that only begins with the mount's name is beside it, not in it.
    accepts(indoc! {"
        files:
          - from: ./motd
            to: /srv/cache-old/motd
        mounts:
          - path: /srv/cache
            uuid: 0e5c1d2b-9a7f-4e63-8a1b-2c3d4e5f6a7b
    "});
}

/// The persons the partition of a mount's place declares -- none with a
/// home (a service account has none), one, and several -- each with the
/// names whose homes they have.
const HOMES_DECLARED: [(&str, &[&str]); 3] = [
    ("  - name: svc\n    service: true\n", &[]),
    ("  - name: ada\n    service: false\n", &["ada"]),
    (
        "  - name: ada\n    service: false\n  - name: bea\n    service: false\n",
        &["ada", "bea"],
    ),
];

/// Verifies: REQ-CONFIG-721. Technique: partition -- the mount's place
/// (at a home, above it, below it, beside every home: `/home/ad` and
/// `/home/adam` begin as `/home/ada` does and are none of it, and a service
/// account's `/home/svc` is no home) against the persons (none, one,
/// several). Oracle: specification -- Q-585 and D-20261229-1348, a
/// person's home lies on a pool, never on a plain mount; storage design
/// §7.6, a person's data is their home and what lies in it.
#[test]
fn a_mount_at_above_or_below_a_person_s_home_is_refused_beside_every_home_not() {
    // Each place; the persons of `["ada", "bea"]` whose home it meets, with
    // what the refusal says of each; and whose home it says the mount
    // would hold where one person is declared, and where both are.
    type Place<'a> = (&'a str, &'a [(&'a str, &'a str)], [&'a str; 2]);
    let places: [Place<'_>; 7] = [
        (
            "/home/ada",
            &[("ada", "/home/ada, the mount's path, is this person's home")],
            ["ada's home", "ada's home"],
        ),
        (
            "/home",
            &[
                ("ada", "this person's home, /home/ada, lies on the mount"),
                ("bea", "this person's home, /home/bea, lies on the mount"),
            ],
            ["ada's home", "the homes of ada and bea"],
        ),
        (
            "/home/ada/work",
            &[("ada", "this person's home, /home/ada, holds the mount")],
            ["part of ada's home", "part of ada's home"],
        ),
        ("/srv/home/ada", &[], ["", ""]),
        ("/home/ad", &[], ["", ""]),
        ("/home/adam", &[], ["", ""]),
        ("/home/svc", &[], ["", ""]),
    ];
    for (users, persons) in HOMES_DECLARED {
        for (place, meeting, whose) in places {
            let source = format!("users:\n{users}mounts:\n  - path: {place}\n    label: work\n");
            let held: Vec<(&str, &str)> = meeting
                .iter()
                .filter(|(person, _)| persons.contains(person))
                .copied()
                .collect();
            if held.is_empty() {
                accepts(&source);
                continue;
            }
            let refused = expect_contradiction(&source);
            // After `users:`, the persons' lines and `mounts:`.
            let mount_line = 3 + u64::try_from(users.lines().count()).expect("a few lines");
            assert_eq!(
                (
                    refused.primary.field.as_str(),
                    refused.primary.location.line
                ),
                ("mounts.path", mount_line),
                "{source}"
            );
            assert_eq!(
                refused.problem,
                format!(
                    "the filesystem labelled work at {place} would hold {}, and nothing \
                     encrypts a mount",
                    whose[persons.len() - 1]
                )
            );
            let said: Vec<(String, String)> = refused
                .related
                .iter()
                .map(|anchor| (anchor.field.clone(), anchor.note.clone()))
                .collect();
            let wanted: Vec<(String, String)> = held
                .iter()
                .map(|(_, note)| ("users.name".to_owned(), (*note).to_owned()))
                .collect();
            assert_eq!(said, wanted, "{source}");
            // The way that holds: the home as a dataset of a pool, the one
            // home or every one at once.
            let example = if held.len() == 1 {
                format!("`path: /home/{}`", held[0].0)
            } else {
                "`path: /home`".to_owned()
            };
            // Encryption written on the pool until it is the default, and
            // what such a home is until M6.39's open item is built.
            for named in [
                "Q-585",
                "a dataset of a pool written `encrypted: true`",
                "roadmap M19.34",
                "stays root's until roadmap M6.39",
                "(unbuilt-encrypted-home)",
                &example,
                "(home-on-a-mount)",
            ] {
                assert!(
                    refused.remedy.contains(named),
                    "{named}: {}",
                    refused.remedy
                );
            }
        }
    }
}

/// Verifies: REQ-CONFIG-721. Technique: scenario. Oracle: specification.
/// The way the refusal names holds: the home as a dataset of a pool written
/// `encrypted: true` (the standard, Q-585, written until it is the default,
/// roadmap M19.34), the mount moved beside it -- a home held, and said as
/// root's until M6.39's open item is built (`unbuilt-encrypted-home`), as
/// the help says.
#[test]
fn the_home_a_refused_mount_held_is_taken_as_a_dataset_of_an_encrypted_pool() {
    let held = accepts(indoc! {"
        users:
          - name: ada
            service: false
        vault:
          unlock: passphrase
        pools:
          - name: data
            disks: 1
            encrypted: true
            datasets:
              - name: ada
                path: /home/ada
        mounts:
          - path: /srv/work
            label: work
    "});
    let homes: Vec<&str> = held
        .held_homes()
        .iter()
        .map(|person| person.name.value.as_str())
        .collect();
    assert_eq!(homes, ["ada"]);
    assert_eq!(
        held.encrypted_home()
            .map(|dataset| dataset.path.value.as_str()),
        Some("/home/ada")
    );
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-CONFIG-721. Technique: property. Oracle: reference --
    /// `std::path::Path::starts_with`, which compares whole components, as
    /// the check's own comparison of text must: any of three persons, any
    /// mount below `/home` or beside it -- its parts names that begin as a
    /// home's does, and the homes' own -- refused exactly where the mount's
    /// path and a person's home are one, or one lies in the other.
    #[test]
    fn a_mount_is_refused_exactly_where_it_and_a_home_lie_in_one_another(
        names in proptest::sample::subsequence(&["ada", "bea", "cid"][..], 0..=3),
        parts in proptest::collection::vec(
            proptest::sample::select(&["ada", "ad", "adam", "bea", "work"][..]),
            0..3,
        ),
        beside in proptest::bool::ANY,
    ) {
        use std::fmt::Write as _;
        use std::path::Path;
        let users = names.iter().fold(String::new(), |mut users, name| {
            let _ = write!(users, "  - name: {name}\n    service: false\n");
            users
        });
        let top = if beside { "/srv/home" } else { "/home" };
        let place = std::iter::once(top)
            .chain(parts.iter().copied())
            .collect::<Vec<_>>()
            .join("/");
        let source = if users.is_empty() {
            format!("mounts:\n  - path: {place}\n    label: work\n")
        } else {
            format!("users:\n{users}mounts:\n  - path: {place}\n    label: work\n")
        };
        let meets = names.iter().any(|name| {
            let home = format!("/home/{name}");
            Path::new(&home).starts_with(&place) || Path::new(&place).starts_with(&home)
        });
        match crate::common::projects::alone(&source) {
            Ok(_) => proptest::prop_assert!(!meets, "accepted:\n{source}"),
            Err(atomos_config::error::Error::Contradiction(refused)) => {
                proptest::prop_assert!(meets, "refused:\n{source}");
                proptest::prop_assert_eq!(refused.primary.field.as_str(), "mounts.path");
            }
            Err(other) => proptest::prop_assert!(
                false,
                "{source}: {}",
                atomos_error::said(&other)
            ),
        }
    }
}
