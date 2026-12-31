// SPDX-License-Identifier: Apache-2.0

//! `mounts`, no key any more (D-20261229-1348): what outlives a start lies
//! on a dataset of a pool.

use atomos_config::error::Error;

use crate::common::projects::alone;

/// Verifies: REQ-CONFIG-726. D-20261229-1348 (persistent storage is ZFS
/// alone), as the coordinator's reading R126-3 (b), (d) has it: every
/// lasting `mounts:` entry refused, not warned, at its key, naming the
/// decision and the way -- a dataset of an encrypted pool -- and
/// translating nothing (decision 0082). Technique: partition, one entry of each form the key took (by
/// UUID, by label, a btrfs subvolume) and the key with no entry, an empty
/// list and a bare text. Oracle: specification (the decision's words).
#[test]
fn every_lasting_mount_is_refused_at_its_key_naming_d_20261229_1348_and_a_pool_s_dataset() {
    for entries in [
        "\n  - path: /srv/cache\n    uuid: 0e5c1d2b-9a7f-4e63-8a1b-2c3d4e5f6a7b",
        "\n  - path: /srv/work\n    label: atomos-work",
        "\n  - path: /home/ada\n    label: atomos-work\n    subvolume: home-ada",
        "\n  - path: /mnt/stick\n    uuid: ABCD-1234",
        " []",
        " /srv/cache",
    ] {
        let source = format!("description: a machine\nmounts:{entries}\n");
        let refused = alone(&source).expect_err("no lasting mount stands");
        let said = atomos_error::said(&refused);
        let Error::Parse {
            location,
            field,
            message,
            ..
        } = refused
        else {
            panic!("refused otherwise:\n{said}");
        };
        assert_eq!(&*field, "mounts", "{entries}");
        assert_eq!(location.map(|at| at.line), Some(2), "{entries}: at its key");
        for part in [
            "mounts is no key any more: ",
            "persistent storage is ZFS alone (D-20261229-1348)",
            "nothing is translated before 1.0 (decision 0082)",
            "a dataset of an encrypted pool",
            "`encrypted: true`",
            "a `vault`, which gives the pool its key at boot",
        ] {
            assert!(message.contains(part), "{entries}: {part}:\n{message}");
        }
        // Said at its line, the key named before what it says.
        assert!(
            said.contains(":2:1: mounts: mounts is no key any more: "),
            "{said}"
        );
    }
}

/// The schema page's section on what outlives a start
/// (`docs/schema/README.md`), whose example is the refusal's mend.
const PAGE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/schema/README.md"
));

/// The findings `validate` holds the page's example for until its file
/// acknowledges them, as the page names them.
const HELD_BY_THE_MEND: &[&str] = &[
    "data-without-backup",
    "unlock-key-without-escrow",
    "unbuilt-tpm-staging",
];

/// The page's section, and the example in it.
fn the_page_s_mend() -> (&'static str, &'static str) {
    let (_, section) = PAGE
        .split_once("### What outlives a start lies on a pool\n")
        .expect("the page's section");
    let (section, _) = section.split_once("\n### ").expect("the section ends");
    let (_, block) = section.split_once("```yaml\n").expect("its example");
    let (block, _) = block.split_once("```\n").expect("the example ends");
    (section, block)
}

/// Verifies: REQ-CONFIG-726. The one way the refusal says, as the schema's
/// page shows it to a reader the refusal sends there: the same path a mount
/// held, a dataset of an encrypted pool the vault gives its key, is read,
/// and held only for the findings the page names. Technique: metamorphic --
/// the refused file rewritten as its mend says, the page's own example.
/// Oracle: specification.
#[test]
fn the_mend_the_refusal_names_is_the_page_s_and_is_read() {
    let (section, mend) = the_page_s_mend();
    for part in ["encrypted: true", "datasets:", "path: /srv/cache", "vault:"] {
        assert!(mend.contains(part), "{part}:\n{mend}");
    }
    let config = alone(mend).expect("a pool's dataset where the mount was");
    let dataset = &config.pools[0].datasets[0];
    assert_eq!(dataset.path.value, "/srv/cache");
    assert!(config.pools[0].is_encrypted());
    let held: Vec<&str> = atomos_config::warnings::of_the_configuration(&config.clone().into())
        .iter()
        .filter(|warning| warning.holds())
        .map(atomos_config::warnings::Warning::id)
        .collect();
    assert_eq!(held, HELD_BY_THE_MEND, "{mend}");
    for id in held {
        assert!(section.contains(&format!("`{id}`")), "the page names {id}");
    }
}
