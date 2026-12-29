// SPDX-License-Identifier: Apache-2.0

//! The table the crate carries, read as every reader reads it: each row
//! in its form and judging a test of atomos's. The test holds the form,
//! never a pin's values, so that a table the upstream watch proposes --
//! another version, digest and size -- is committed without it.

use atomos_suites::{Newest, Suites, TABLE, VARIABLE};

/// Verifies: REQ-CI-6180. Technique: partition. Oracle: decision 0442 --
/// every collection is a row of the one table, pinned by its archive's
/// digest and size, fetched from its origin at the version pinned, and
/// the W3C's XML suite among them, its newest version told by the page
/// that lists its releases.
#[test]
fn the_table_carried_pins_each_collection_by_its_digest_and_size() {
    let suites = Suites::pinned().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(TABLE.lines().any(|line| line.starts_with("w3c-xml\t")));
    for suite in suites.all() {
        let name = &suite.name;
        assert!(!suite.tests.is_empty(), "{name} judges a test");
        assert!(!suite.version.is_empty(), "{name} is pinned at a version");
        assert!(suite.size > 0, "{name} is pinned by its bytes");
        let digest = suite.digest();
        assert!(
            digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "{name}: {digest}"
        );
        assert_eq!(suite.origin_of(&suite.version), suite.origin(), "{name}");
        assert!(suite.origin().contains(&suite.version), "{name}");
    }
    let xml = suites.named("w3c-xml").expect("the W3C's XML suite");
    assert!(!xml.redistributed);
    assert!(matches!(xml.newest, Newest::Listed { .. }));
    assert_eq!(VARIABLE, "ATOMOS_CORPORA");
}
