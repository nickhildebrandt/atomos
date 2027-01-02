// SPDX-License-Identifier: Apache-2.0

//! What a test's fittings lay at rest for the units the daemon starts and
//! stops on its line (decision 0414, points 2 and 4; roadmap M3.387): the
//! journal's namespaces at the file sizes a reader is measured by. The
//! units themselves -- the flood and its measurement, a compositor taken
//! over, a person's ballast -- are the tests' own files, which
//! atomos-cli's acceptance tests lay (`Fitting::Laid`): the unit module's
//! builder of the test's units has no case for them.

use atomos_engine::deliver;
use atomos_image::pcr::unlaid;
use atomos_image::uki::{Section, carried};
use atomos_test_image::fitting::{JournalSizes, TestFitting};

use super::{CAPABLE, bootable, moded_entries_of, uki};

/// The files the test's layer adds for `fitting` beyond what the fitting
/// every test image has lays, by their paths below the root, with their
/// bytes, in the order of their paths: the archive names the directories
/// above each, which `atomos-init` keeps as the image has them.
fn laid_beyond_alone(fitting: &TestFitting<'_>) -> Vec<(String, String)> {
    let shipped = uki(&bootable(CAPABLE), b"the root", true).expect("an image");
    let layer = |fitting: &TestFitting<'_>| {
        let tested = atomos_test_image::tested(&shipped, fitting).expect("a test image");
        let alone = unlaid(carried(&shipped, Section::Initrd).expect("an initrd")).len();
        moded_entries_of(&carried(&tested, Section::Initrd).expect("an initrd")[alone..])
            .into_iter()
            .filter(|(_, mode, _)| mode & 0o170_000 == 0o100_000)
            .map(|(name, _, bytes)| (name, bytes))
            .collect::<Vec<_>>()
    };
    let alone = layer(&TestFitting::alone(b"a daemon"));
    let mut laid: Vec<(String, String)> = layer(fitting)
        .into_iter()
        .filter(|entry| !alone.contains(entry))
        .filter_map(|(name, bytes)| {
            let path = name.strip_prefix(deliver::TEST_LAYER)?.to_owned();
            // The list of the parts laid, which names them all, is the
            // fitting every test image has.
            (path != "/usr/lib/atomos/test-parts")
                .then(|| (path, String::from_utf8_lossy(&bytes).into_owned()))
        })
        .collect();
    laid.sort();
    laid
}

/// The paths of `laid`, in its order.
fn paths(laid: &[(String, String)]) -> Vec<&str> {
    laid.iter().map(|(path, _)| path.as_str()).collect()
}

/// The text laid at `path` among `laid`.
fn text<'a>(laid: &'a [(String, String)], path: &str) -> &'a str {
    laid.iter().find(|(at, _)| at == path).map_or_else(
        || panic!("{path} is not laid: {:?}", paths(laid)),
        |(_, text)| text,
    )
}

/// Verifies: decision 0414 point 2, roadmap M3.387. Technique: the
/// breaker -- none of the fittings asked. Oracle: the shipped image's own
/// initrd, and the places the fittings lay.
///
/// A fitting not asked lays nothing: the shipped root, byte for byte, and
/// none of its places in the layer.
#[test]
fn a_test_s_own_units_unasked_are_laid_nowhere_and_the_root_is_the_shipped_one() {
    // Not asked: the image that ships is the test image's first part, byte
    // for byte, and the layer the fitting every test image has lays holds
    // none of their places.
    let shipped = uki(&bootable(CAPABLE), b"the root", true).expect("an image");
    let alone = atomos_test_image::tested(&shipped, &TestFitting::alone(b"a daemon"))
        .expect("a test image");
    let own = unlaid(carried(&shipped, Section::Initrd).expect("an initrd"));
    let laid = carried(&alone, Section::Initrd).expect("an initrd");
    assert_eq!(
        laid[..own.len()],
        own[..],
        "the shipped root, byte for byte"
    );
    let places: Vec<String> = moded_entries_of(&laid[own.len()..])
        .into_iter()
        .map(|(name, _, _)| name)
        .collect();
    assert!(
        !places.iter().any(|place| place.contains("journald@")),
        "a namespace laid unasked: {places:?}"
    );
}

/// Verifies: decision 0414 point 2, decisions 0094 and 0100, roadmap
/// M3.387. Technique: example-based, the journal's sizes asked alone.
/// Oracle: specification: journald.conf(5), a namespace's own file at
/// `/etc/systemd/journald@<namespace>.conf`.
///
/// Asked, the fitting lays exactly its namespaces' configurations, at
/// rest. Each is the journal as the machine ships it, every line, but its
/// file size and its rate limit swapped -- or said, where the shipped one
/// says none.
#[test]
fn the_journal_s_sizes_are_laid_as_namespaces_at_rest() {
    const SHIPPED: &str = "[Journal]\n# Kept on the pool data.\nStorage=persistent\n\
                           SplitMode=uid\nSeal=no\nSystemMaxFileSize=16M\nCompress=yes\n\
                           MaxRetentionSec=0\nMaxFileSec=259200s\nSystemMaxFiles=1256\n";
    const HEADER: &str = "# Written by atomos for a test: the machine's journal at a file size a \
                          reader\n# is measured by (decisions 0094 and 0100), in a namespace of \
                          its own, every\n# line of its flood kept.\n";
    let sizes = laid_beyond_alone(&TestFitting {
        journal_sizes: Some(JournalSizes {
            shipped: SHIPPED,
            mebibytes: &[8, 1],
        }),
        ..TestFitting::alone(b"a daemon")
    });
    assert_eq!(
        paths(&sizes),
        [
            "/etc/systemd/journald@atomos-test-1mib.conf",
            "/etc/systemd/journald@atomos-test-8mib.conf",
        ]
    );
    for (namespace, size) in [("atomos-test-8mib", 8), ("atomos-test-1mib", 1)] {
        assert_eq!(
            text(&sizes, &format!("/etc/systemd/journald@{namespace}.conf")),
            format!(
                "{HEADER}{}RateLimitIntervalSec=0\n",
                SHIPPED.replace(
                    "SystemMaxFileSize=16M",
                    &format!("SystemMaxFileSize={size}M")
                )
            )
        );
    }
    let bare = laid_beyond_alone(&TestFitting {
        journal_sizes: Some(JournalSizes {
            shipped: "[Journal]\nStorage=persistent\nRateLimitIntervalSec=30s\n",
            mebibytes: &[1],
        }),
        ..TestFitting::alone(b"a daemon")
    });
    assert_eq!(
        text(&bare, "/etc/systemd/journald@atomos-test-1mib.conf"),
        format!(
            "{HEADER}[Journal]\nStorage=persistent\nRateLimitIntervalSec=0\nSystemMaxFileSize=1M\n"
        )
    );
}
