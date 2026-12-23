// SPDX-License-Identifier: Apache-2.0

//! The files a configuration copies, with their metadata and trees.

use std::collections::BTreeSet;

use atomos_config::expectations::Check;
use indoc::indoc;

use super::common::claims::claims;

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own text or lookup: no field of the schema"
)]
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
    for (id, field, line) in [
        ("files:mode/etc/thing", "files.mode", 8),
        ("files:owner/etc/thing", "files.owner", 9),
        ("files:group/etc/thing", "files.group", 10),
    ] {
        let claim = expectations
            .iter()
            .find(|expectation| expectation.id == id)
            .unwrap_or_else(|| panic!("no claim {id}"));
        assert_eq!(claim.origin.field, field);
        assert_eq!(claim.origin.line, Some(line), "for {id}");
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

    // And each claim points at the line that decided it: `recursive` is on
    // line 4, `dot_files` on line 5.
    let directory = expectations
        .iter()
        .find(|expectation| expectation.id == "files:directory/srv/site")
        .expect("the directory claim");
    assert_eq!(
        (directory.origin.field.as_str(), directory.origin.line),
        ("files.recursive", Some(4))
    );
    assert_eq!(tree.origin.line, Some(5));
}
