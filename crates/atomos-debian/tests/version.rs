// SPDX-License-Identifier: Apache-2.0

//! Debian's order of versions, held to dpkg's (Q-094).

use std::cmp::Ordering;

use proptest::prelude::*;

/// What dpkg says of two versions.
fn dpkgs(one: &str, other: &str) -> Ordering {
    let holds = |relation: &str| {
        atomos_testkit::run::command("dpkg")
            .args(["--compare-versions", one, relation, other])
            .status()
            .expect("dpkg runs")
            .success()
    };
    if holds("lt") {
        Ordering::Less
    } else if holds("gt") {
        Ordering::Greater
    } else {
        Ordering::Equal
    }
}

/// A version as Debian writes them: an epoch now and then, an upstream
/// version that starts with a digit, a revision now and then -- and the
/// characters that make the order interesting, `~` and `+` above all.
fn version() -> impl Strategy<Value = String> {
    (
        proptest::option::of(0u8..3),
        "[0-9][0-9a-z.+~]{0,8}",
        proptest::option::of("[0-9a-z.+~]{1,6}"),
    )
        .prop_map(|(epoch, upstream, revision)| {
            let mut version = epoch.map_or_else(String::new, |epoch| format!("{epoch}:"));
            version.push_str(&upstream);
            if let Some(revision) = revision {
                version.push('-');
                version.push_str(&revision);
            }
            version
        })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::with_cases(
        400,
        "More than the tier's count: two versions drawn at random seldom share an epoch and \
        the start of their upstream part, and only where they do do `~` and `+` decide the \
        order; dpkg answers a pair in a moment."
    ))]

    #[test]
    #[ignore = "an oracle: needs dpkg, and the mechanism stage runs it"]
    fn dpkg_orders_versions_as_this_does(one in version(), other in version()) {
        prop_assert_eq!(atomos_debian::version::compare(&one, &other), dpkgs(&one, &other));
    }
}
