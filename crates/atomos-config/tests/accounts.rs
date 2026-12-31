// SPDX-License-Identifier: Apache-2.0

//! The accounts Debian makes, as copied into this crate (Q-090), and the
//! ids a configuration's own are given (Q-125).

use std::collections::BTreeMap;

use atomos_config::schema::User;

/// base-passwd's two lists, against base-passwd's own as an image installs
/// it -- Debian's pinned, read where it was laid out (decision 0077): the
/// copy has not drifted from what every image starts with.
#[test]
#[ignore = "an oracle: needs the pinned base-passwd, and the mechanism stage runs it"]
fn base_passwds_lists_are_what_base_passwd_ships() {
    for (ours, theirs) in [
        (
            include_str!("../data/base-passwd/passwd.master"),
            "/usr/share/base-passwd/passwd.master",
        ),
        (
            include_str!("../data/base-passwd/group.master"),
            "/usr/share/base-passwd/group.master",
        ),
    ] {
        let shipped = std::fs::read_to_string(atomos_testkit::oracle::path(theirs))
            .expect("base-passwd's list");
        assert_eq!(ours, shipped, "data/base-passwd has drifted from {theirs}");
    }
}

/// The packages' list, against the release the oracles' environment is --
/// base-files' own, Debian's pinned (decision 0077), of the stable release
/// every image is built from (§12c), whatever the machine that runs the
/// tests is: a list of an older release is one to write again with
/// `data/package-accounts.py`.
#[test]
#[ignore = "an oracle: needs the pinned base-files, and the mechanism stage runs it"]
fn the_packages_accounts_are_of_the_release_the_environment_is() {
    let os_release = std::fs::read_to_string(atomos_testkit::oracle::path("/usr/lib/os-release"))
        .expect("the environment says what it is");
    let codename = os_release
        .lines()
        .find_map(|line| line.strip_prefix("VERSION_CODENAME="))
        .expect("and which release")
        .trim_matches('"');
    assert_eq!(
        atomos_config::accounts::release(),
        codename,
        "data/package-accounts.tab is of another release: run data/package-accounts.py {codename}"
    );
}

/// Verifies: REQ-PERM-181. Technique: equivalence partition. Oracle: specification.
#[test]
fn two_accounts_that_would_share_an_id_are_refused_naming_both_and_a_free_uid() {
    // akzd and alice lead to one id, 43207. Whichever is written first,
    // neither is given another id: both are named, at their lines, with
    // the `uid` that parts them; written, it is taken.
    for (one, other, shared, free) in [("alice", "akzd", "the id 43207", 43_208)] {
        for (first, second) in [(one, other), (other, one)] {
            let source = format!(
                "users:\n  - name: {first}\n    service: false\n  - name: {second}\n    \
                 service: false\n"
            );
            let error = atomos_config::recommended::alone("gw.atomos.yaml", "gw", &source)
                .expect_err("two accounts would share an id");
            let said = atomos_error::said(&error);
            assert!(
                said.contains(&format!(
                    "{first:?} and {second:?} would both have {shared}"
                )),
                "{said}"
            );
            assert!(said.contains("line 2") && said.contains("line 4"), "{said}");
            let proposed = proposed(&said).expect("a free id proposed");
            if second == other {
                assert_eq!(proposed, free, "{said}");
            }
            let parted = format!("{source}    uid: {proposed}\n");
            let read = atomos_config::recommended::alone("gw.atomos.yaml", "gw", &parted)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!(
                atomos_config::accounts::id_of(&read.users, second),
                Some(proposed)
            );
        }
    }
}

/// Verifies: REQ-PERM-181. Technique: equivalence partition. Oracle: specification.
#[test]
fn a_written_uid_that_another_s_name_leads_to_is_refused_at_the_uid() {
    // A `uid` is a number like any: written where alice's name leads, both
    // are named, the written one at its own line.
    let source = "users:\n  - name: alice\n    service: false\n  - name: bob\n    service: \
                  false\n    uid: 43207\n";
    let said = atomos_error::said(
        &atomos_config::recommended::alone("gw.atomos.yaml", "gw", source)
            .expect_err("43207 twice"),
    );
    assert!(
        said.contains("\"alice\" and \"bob\" would both have the id 43207")
            && said.contains("line 6: users.uid: bob would have the id 43207")
            && said.contains("line 2: users.name: and so would alice")
            && said.contains("`uid: 43208` is free"),
        "{said}"
    );
}

/// Verifies: REQ-PERM-181. Technique: boundary. Oracle: specification.
#[test]
fn where_every_id_of_the_range_is_taken_the_refusal_says_so_and_proposes_none() {
    // Every service id written, and one more service whose name leads to
    // one of them: nothing is free to propose.
    use std::fmt::Write as _;

    let mut source = String::from("users:\n");
    for uid in 100..1000 {
        writeln!(
            source,
            "  - name: s{uid}\n    service: true\n    uid: {uid}"
        )
        .expect("a string takes it");
    }
    source += "  - name: svcaai\n    service: true\n";
    let said = atomos_error::said(
        &atomos_config::recommended::alone("gw.atomos.yaml", "gw", &source).expect_err("505 twice"),
    );
    assert!(
        said.contains("\"s505\" and \"svcaai\" would both have the id 505")
            && said.contains("every id of its range is another account's")
            && proposed(&said).is_none(),
        "{said}"
    );
}

/// Verifies: REQ-PERM-181. Technique: boundary. Oracle: specification.
#[test]
fn a_written_uid_outside_its_account_s_range_is_refused_at_its_line() {
    for (service, uid, range) in [
        (false, 999, "1000 to 59999"),
        (false, 60_000, "1000 to 59999"),
        (true, 99, "100 to 999"),
        (true, 1000, "100 to 999"),
    ] {
        let source = format!("users:\n  - name: ada\n    service: {service}\n    uid: {uid}\n");
        let said = atomos_error::said(
            &atomos_config::recommended::alone("gw.atomos.yaml", "gw", &source)
                .expect_err("outside its range"),
        );
        assert!(
            said.contains("gw.atomos.yaml:4:")
                && said.contains("users.uid")
                && said.contains(range),
            "{said}"
        );
    }
    for (service, uid) in [(false, 1000), (false, 59_999), (true, 100), (true, 999)] {
        let source = format!("users:\n  - name: ada\n    service: {service}\n    uid: {uid}\n");
        let read = atomos_config::recommended::alone("gw.atomos.yaml", "gw", &source)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(atomos_config::accounts::id(&read.users[0]), uid);
    }
}

/// The `uid` a refusal of two accounts that would share an id proposes,
/// as it says it.
fn proposed(said: &str) -> Option<u32> {
    let rest = &said[said.find("`uid: ")? + "`uid: ".len()..];
    rest[..rest.find('`')?].parse().ok()
}

/// Verifies: REQ-PERM-185. Technique: partition, scenario. Oracle: specification.
#[test]
fn an_id_the_lock_list_kept_is_the_account_s_and_one_that_would_move_is_refused() {
    use atomos_config::accounts::kept;

    let config = atomos_config::recommended::alone(
        "gw.atomos.yaml",
        "gw",
        "users:\n  - name: ada\n    service: false\n  - name: grace\n    service: false\n",
    )
    .expect("it reads");
    let ids = |pairs: &[(&str, u32)]| -> BTreeMap<String, u32> {
        pairs
            .iter()
            .map(|(name, id)| ((*name).to_owned(), *id))
            .collect()
    };
    let given = ids(&[("ada", 36_399), ("grace", 47_091), ("root", 0)]);
    // As kept, or kept for nobody yet: the ids stand.
    assert!(
        kept(
            "gw.atomos.yaml",
            &config.users,
            (&given, &ids(&[("grace", 47_091)]))
        )
        .is_ok()
    );
    assert!(kept("gw.atomos.yaml", &config.users, (&given, &BTreeMap::new())).is_ok());
    // ada was given 36398 by an earlier version and would have 36399 now:
    // refused at her line, naming both and the `uid` that keeps the first.
    let why = kept(
        "gw.atomos.yaml",
        &config.users,
        (&given, &ids(&[("ada", 36_398)])),
    )
    .map_err(|error| atomos_error::said(&error))
    .expect_err("a moved id");
    assert!(
        why.starts_with("gw.atomos.yaml:2:")
            && why.contains(
                "\"ada\" would have the id 36399, and the project's lock list keeps 36398"
            )
            && why.contains("write `uid: 36398` on \"ada\""),
        "{why}"
    );
}

/// Verifies: REQ-PERM-184. Technique: partition, boundary. Oracle: specification.
#[test]
fn an_id_an_account_of_the_image_holds_is_refused_at_its_uid_and_proposes_one_nobody_has() {
    use atomos_config::accounts::not_held;

    let read = |users: &str| {
        atomos_config::recommended::alone("gw.atomos.yaml", "gw", &format!("users:\n{users}"))
            .expect("it reads")
    };
    let ids = |pairs: &[(&str, u32)]| -> BTreeMap<String, u32> {
        pairs
            .iter()
            .map(|(name, id)| ((*name).to_owned(), *id))
            .collect()
    };
    // grace has her own, and is passed; ada wrote 36400, which a package's
    // account holds, and was given the next: refused at her `uid`, with an
    // id neither the image nor the file has.
    let config = read(
        "  - name: grace\n    service: false\n  - name: ada\n    service: false\n    uid: \
         36400\n",
    );
    let given = ids(&[("grace", 47_091), ("ada", 36_401), ("holder", 36_400)]);
    let why = not_held("gw.atomos.yaml", (&config.users, true), &given)
        .map_err(|error| atomos_error::said(&error))
        .expect_err("ada's id is held");
    assert!(
        why.starts_with("gw.atomos.yaml:6:") && why.contains("users.uid: \"ada\"'s id, 36400"),
        "{why}"
    );
    assert!(why.contains("`uid: 36401` is free"), "{why}");
    // An account whose id moved with nobody holding its own is no account
    // of the image's doing: the lock list's to hold.
    let unheld = ids(&[("grace", 47_091), ("ada", 36_401)]);
    assert!(not_held("gw.atomos.yaml", (&config.users, true), &unheld).is_ok());
    // A service's every id held by the image's accounts: none proposed.
    let service = read("  - name: wiki\n    service: true\n");
    let own = atomos_config::accounts::id(&service.users[0]);
    let mut full: BTreeMap<String, u32> = (100..1000).map(|id| (format!("pkg{id}"), id)).collect();
    full.insert("wiki".to_owned(), 1000);
    let why = not_held("gw.atomos.yaml", (&service.users, true), &full)
        .map_err(|error| atomos_error::said(&error))
        .expect_err("wiki's id is held");
    assert!(
        why.contains(&format!("\"wiki\"'s id, {own}, is held by \"pkg{own}\""))
            && why.contains("every id of its range is another account's"),
        "{why}"
    );
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-PERM-181. Technique: property (stateful). Oracle: invariant.
    /// A machine's accounts come and go one at a time, a person's or a
    /// service's, and nobody's id ever moves while it is declared: an
    /// account added whose name leads to another's id is refused, naming it and a free `uid`, and that `uid`
    /// written, it is taken. (The brief idskept's proof: run at 200,000
    /// cases by `PROPTEST_CASES`; with the numbers given in the order of
    /// the names it fell at the second account added.)
    #[test]
    fn nobody_s_id_moves_when_another_account_comes_or_goes(
        changes in proptest::collection::vec(change(), 1..40),
    ) {
        use atomos_config::accounts::id;

        // Each declared account, by name: a service's or a person's, and
        // the `uid` written for it.
        let mut declared: BTreeMap<String, (bool, Option<u32>)> = BTreeMap::new();
        // The id each had when it was first declared.
        let mut first: BTreeMap<String, u32> = BTreeMap::new();
        for change in changes {
            let added = match &change {
                Change::Declared(name, service) => {
                    // A person whose name leads to another person's block
                    // of subordinate ids is refused by a rule of its own
                    // (REQ-ENV-43, its test above), not by the ids'.
                    let shares_a_block = !*service
                        && declared.iter().any(|(other, (other_service, _))| {
                            !*other_service
                                && atomos_config::accounts::subordinate(other)
                                    == atomos_config::accounts::subordinate(name)
                        });
                    if declared.contains_key(name) || shares_a_block {
                        continue;
                    }
                    declared.insert(name.clone(), (*service, None));
                    Some(name.clone())
                }
                Change::Removed(nth) => {
                    let Some(name) = declared.keys().nth(nth % declared.len().max(1)).cloned()
                    else {
                        continue;
                    };
                    declared.remove(&name);
                    first.remove(&name);
                    None
                }
            };
            if declared.is_empty() {
                continue;
            }
            let users = match checked(&declared) {
                Ok(users) => users,
                Err(why) => {
                    // Only an account added is refused, and it is named,
                    // with a free id; written, that id is taken.
                    let name = added.clone().unwrap_or_default();
                    proptest::prop_assert!(why.contains(&format!("{name:?}")), "{}", why);
                    let free = proposed(&why);
                    proptest::prop_assert!(free.is_some(), "{}", why);
                    if let Some(entry) = declared.get_mut(&name) {
                        entry.1 = free;
                    }
                    let parted = checked(&declared);
                    proptest::prop_assert!(parted.is_ok(), "{:?}", parted);
                    parted.unwrap_or_default()
                }
            };
            for user in &users {
                let given = id(user);
                let kept = *first.entry(user.name.value.clone()).or_insert(given);
                proptest::prop_assert_eq!(kept, given, "{} after {:?}", user.name.value, change);
            }
        }
    }
}

/// The declared accounts, as one machine's file writes them: what the check
/// gives back, or what it says refusing them.
fn checked(declared: &BTreeMap<String, (bool, Option<u32>)>) -> Result<Vec<User>, String> {
    use std::fmt::Write as _;

    let mut source = String::from("users:\n");
    for (name, (service, uid)) in declared {
        write!(source, "  - name: {name}\n    service: {service}\n").expect("a string takes it");
        if let Some(uid) = uid {
            writeln!(source, "    uid: {uid}").expect("a string takes it");
        }
    }
    atomos_config::recommended::alone("gw.atomos.yaml", "gw", &source)
        .map(|config| config.users)
        .map_err(|error| atomos_error::said(&error))
}

/// One change of a machine's accounts.
#[derive(Debug, Clone)]
enum Change {
    /// An account declared, by name, a service's where `true`.
    Declared(String, bool),
    /// The nth declared account, by name, removed.
    Removed(usize),
}

/// Changes of a machine's accounts, three declarations to a removal; names
/// short and many, so that ids meet.
fn change() -> impl proptest::strategy::Strategy<Value = Change> {
    use proptest::prelude::{Strategy as _, any, prop_oneof};
    prop_oneof![
        3 => ("p[a-z]{1,4}q", any::<bool>()).prop_map(|(name, service)| Change::Declared(name, service)),
        1 => any::<usize>().prop_map(Change::Removed),
    ]
}

/// The accounts a `users` block declares, read as one machine's.
fn users(source: &str) -> Vec<atomos_config::schema::User> {
    atomos_config::recommended::alone("gw.atomos.yaml", "gw", &format!("users:\n{source}"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .users
}

/// Verifies: R18.4. Technique: boundary. Oracle: specification.
#[test]
fn a_person_s_subordinate_ids_are_one_aligned_block_below_2_31_and_a_service_has_none() {
    // The blocks' boundaries (systemd's UIDS-GIDS.md): past the containers'
    // ranges, which end at 0x6FFFFFFF, below the foreign range at
    // 0x7FFE0000 and 2^31; each range 65536 ids whose lower 16 bits are the
    // id inside. ada's is pinned: a change of the derivation would move
    // every person's container files to other owners.
    use atomos_config::accounts::subordinates;

    let ranges = subordinates(&users(
        "  - name: ada\n    service: false\n  - name: wiki\n    service: true\n",
    ));
    assert_eq!(ranges.len(), 1, "{ranges:?}");
    assert_eq!(ranges["ada"], 0x76f2_0000..0x76f3_0000);
    let (first, last) = (0x7000_u32 << 16, 0x7FFE_u32 << 16);
    for range in ranges.values() {
        assert!(range.start >= first && range.end <= last, "{range:?}");
        assert_eq!((range.start % 65_536, range.len()), (0, 65_536));
    }
}

/// Verifies: R18.4, REQ-ENV-43. Technique: partition. Oracle: specification.
///
/// Refused naming both, never parted silently (CONTRIBUTING §6a).
#[test]
fn two_persons_whose_names_lead_to_one_block_are_refused_naming_both() {
    // paaz and paci both lead to block 0x7bcf: whichever is written first,
    // both are named and neither is given another block, which would move
    // whenever a person was declared or removed; a service beside a person
    // has no block at all.
    use atomos_config::accounts::{sharing_a_range, subordinate};

    assert_eq!(subordinate("paaz"), 0x7bcf_0000..0x7bd0_0000);
    assert_eq!(subordinate("paci"), subordinate("paaz"));
    for (source, first, second) in [
        (
            "  - name: paci\n    service: false\n  - name: paaz\n    service: false\n",
            "paci",
            "paaz",
        ),
        (
            "  - name: paaz\n    service: false\n  - name: paci\n    service: false\n",
            "paaz",
            "paci",
        ),
    ] {
        let refused =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", &format!("users:\n{source}"))
                .expect_err("refused");
        let said = atomos_error::said(&refused);
        assert!(
            said.contains(&format!(
                "{first:?} and {second:?} would both have the subordinate ids \
                 2077163520..2077229056"
            )),
            "{said}"
        );
    }
    let beside = users("  - name: paaz\n    service: false\n  - name: paci\n    service: true\n");
    assert!(sharing_a_range(&beside).is_none());
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: R18.4, REQ-ENV-43. Technique: property. Oracle: invariant.
    /// Whatever persons a machine has, their ranges never meet, and each is
    /// a whole block of the blocks: a file one person's container left is
    /// no other person's, and no account's of the image. Persons whose
    /// names lead to one block are refused; beside them, only persons whose
    /// names lead to one account id.
    #[test]
    fn persons_ranges_never_meet_and_stay_in_the_blocks(
        names in proptest::collection::btree_set("w[a-z]{1,6}x", 1..12),
    ) {
        use atomos_config::accounts::{SUBORDINATE_BLOCKS, subordinates};

        let source = names.iter().fold(String::new(), |mut source, name| {
            source.push_str("  - name: ");
            source.push_str(name);
            source.push_str("\n    service: false\n");
            source
        });
        let declared = atomos_config::recommended::alone(
            "gw.atomos.yaml",
            "gw",
            &format!("users:\n{source}"),
        );
        let blocks: std::collections::BTreeSet<u32> = names
            .iter()
            .map(|name| atomos_config::accounts::subordinate(name).start)
            .collect();
        // Two names of one block are refused (CONTRIBUTING §6a); beside
        // them only two names of one account id are (the ids' own rule).
        let config = match declared {
            Ok(config) => config,
            Err(error) => {
                let said = atomos_error::said(&error);
                proptest::prop_assert!(
                    blocks.len() < names.len() || said.contains("would both have the id "),
                    "{}",
                    said
                );
                return Ok(());
            }
        };
        proptest::prop_assert_eq!(blocks.len(), names.len());
        let ranges = subordinates(&config.users);
        proptest::prop_assert_eq!(ranges.len(), names.len());
        let mut sorted: Vec<_> = ranges.values().cloned().collect();
        sorted.sort_by_key(|range| range.start);
        for pair in sorted.windows(2) {
            proptest::prop_assert!(pair[0].end <= pair[1].start, "{:?}", pair);
        }
        for range in &sorted {
            proptest::prop_assert!(SUBORDINATE_BLOCKS.contains(&(range.start >> 16)));
            proptest::prop_assert_eq!(range.len(), 65_536);
        }
    }
}
