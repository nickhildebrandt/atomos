// SPDX-License-Identifier: Apache-2.0

//! The files a configuration copies, with their metadata and trees.

use std::collections::BTreeSet;

use atomos_config::expectations::Check;
use indoc::indoc;

use super::common::claims::claims;

#[test]
fn declared_file_metadata_carries_its_own_line() {
    // Each of mode, owner and group points at the line it was written on
    // rather than at the copy as a whole, so a wrong group sends the reader
    // to the group.
    let source = indoc! {"
        users:
          - name: nick
            service: false
            groups: [staff]
        files:
          - from: ./f
            to: /etc/thing
            mode: \"0600\"
            owner: nick
            group: staff
    "};
    let expectations = claims(source);
    // Each at its value: the field, its line and its column.
    for (id, said) in [
        ("files:mode/etc/thing", "files.mode:8:11"),
        ("files:owner/etc/thing", "files.owner:9:12"),
        ("files:group/etc/thing", "files.group:10:12"),
    ] {
        let claim = expectations
            .iter()
            .find(|expectation| expectation.id == id)
            .unwrap_or_else(|| panic!("no claim {id}"));
        assert_eq!(claim.origin.to_string(), said, "for {id}");
    }
}

#[test]
fn a_recursive_copy_claims_the_tree_rather_than_each_file() {
    // Derivation is a pure function of the parsed model (§13). Naming the
    // files would mean reading the tree, and the expectation set would then
    // depend on the machine that derived it.
    let source = indoc! {"
        files:
          - from: ./site
            to: /srv/site
            recursive: true
            dot_files: false
    "};
    let expectations = claims(source);
    let ids: BTreeSet<&str> = expectations
        .iter()
        .map(|expectation| expectation.id.as_str())
        .collect();

    assert!(ids.contains("files:directory/srv/site"), "{ids:?}");
    assert!(ids.contains("files:tree/srv/site"), "{ids:?}");
    assert!(
        !ids.contains("files:content/srv/site"),
        "a tree is not one file's contents: {ids:?}"
    );

    let tree = expectations
        .iter()
        .find(|expectation| expectation.id == "files:tree/srv/site")
        .expect("the tree claim");
    assert_eq!(
        tree.check,
        Check::TreeMatchesSource {
            path: "/srv/site".to_owned(),
            source: "./site".to_owned(),
            dot_files: false,
        },
        "the dot-file answer decides what was copied, so the claim has to carry it"
    );

    // And each claim points at the value that decided it: `recursive` on
    // line 4, `dot_files` on line 5, each at its column.
    let directory = expectations
        .iter()
        .find(|expectation| expectation.id == "files:directory/srv/site")
        .expect("the directory claim");
    assert_eq!(directory.origin.to_string(), "files.recursive:4:16");
    assert_eq!(tree.origin.to_string(), "files.dot_files:5:16");
}
