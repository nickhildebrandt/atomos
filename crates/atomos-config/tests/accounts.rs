// SPDX-License-Identifier: Apache-2.0

//! The accounts Debian makes, as copied into this crate (Q-090).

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

/// Verifies: R18.4. Technique: equivalence partition. Oracle: specification.
#[test]
fn of_two_persons_whose_names_lead_to_one_block_the_first_by_name_has_it() {
    // paaz and paci both lead to block 0x7bcf; whichever is written first,
    // paaz keeps it and paci is given the next, as ids are given (Q-125).
    use atomos_config::accounts::subordinates;

    for source in [
        "  - name: paci\n    service: false\n  - name: paaz\n    service: false\n",
        "  - name: paaz\n    service: false\n  - name: paci\n    service: false\n",
    ] {
        let ranges = subordinates(&users(source));
        assert_eq!(
            (ranges["paaz"].start, ranges["paci"].start),
            (0x7bcf_0000, 0x7bd0_0000),
            "{source}"
        );
    }
}

proptest::proptest! {
    /// Verifies: R18.4. Technique: property. Oracle: invariant.
    /// Whatever persons a machine has, their ranges never meet, and each is
    /// a whole block of the blocks: a file one person's container left is
    /// no other person's, and no account's of the image.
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
        let ranges = subordinates(&users(&source));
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
