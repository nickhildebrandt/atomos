// SPDX-License-Identifier: Apache-2.0

//! The units a test's fittings lay at rest, which the daemon starts and
//! stops on its line (decision 0414, points 2 and 4; roadmap M3.387): the
//! journal's file sizes a reader is measured by, a compositor taken over,
//! and the loads a test lays in a person's slice.

use atomos_engine::deliver;
use atomos_image::pcr::unlaid;
use atomos_image::uki::{Section, carried};
use atomos_test_image::fitting::{JournalSizes, TestFitting};
use atomos_test_world::fitted::TakenOver;

use super::{CAPABLE, bootable, moded_entries_of, uki};

/// Where the daemon is laid, which each unit runs.
const DAEMON: &str = atomos_config::expectations::reading::TESTD;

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
    for unasked in [
        "journald@",
        "atomos-test-flood@",
        "atomos-test-journals-measured",
        "96-atomos-test-taken-over",
        "etc/systemd/user",
    ] {
        assert!(
            !places.iter().any(|place| place.contains(unasked)),
            "{unasked} laid unasked: {places:?}"
        );
    }
}

/// Verifies: decision 0414 point 2, decisions 0094 and 0100, roadmap
/// M3.387. Technique: example-based, the journal's sizes asked alone.
/// Oracle: specification: journald.conf(5), a namespace's own file at
/// `/etc/systemd/journald@<namespace>.conf`; systemd.exec(5)'s
/// `LogNamespace=`.
///
/// Asked, the fitting lays exactly its units, at rest -- no link that
/// starts one --, in the test's slice: the flood the first of a PID
/// namespace of its own, the measurement in the machine's, saying why. Each
/// namespace's configuration is the journal as the machine ships it, every
/// line, but its file size and its rate limit swapped -- or said, where the
/// shipped one says none.
#[test]
fn the_journal_s_sizes_are_laid_as_namespaces_and_units_at_rest() {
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
            lines: 600,
            rounds: 2,
        }),
        ..TestFitting::alone(b"a daemon")
    });
    assert_eq!(
        paths(&sizes),
        [
            "/etc/systemd/journald@atomos-test-1mib.conf",
            "/etc/systemd/journald@atomos-test-8mib.conf",
            "/etc/systemd/system/atomos-test-flood@.service",
            "/etc/systemd/system/atomos-test-journals-measured.service",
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
            lines: 600,
            rounds: 2,
        }),
        ..TestFitting::alone(b"a daemon")
    });
    assert_eq!(
        text(&bare, "/etc/systemd/journald@atomos-test-1mib.conf"),
        format!(
            "{HEADER}[Journal]\nStorage=persistent\nRateLimitIntervalSec=0\nSystemMaxFileSize=1M\n"
        )
    );
    let flood = text(&sizes, "/etc/systemd/system/atomos-test-flood@.service");
    for line in [
        "Type=oneshot\n",
        "LogNamespace=%i\n",
        "LogRateLimitIntervalSec=0\n",
        "TimeoutStartSec=2400\n",
        &format!("ExecStart={DAEMON} flood-journal 600\n"),
    ] {
        assert!(flood.contains(line), "{line:?} in:\n{flood}");
    }
    let measure = text(
        &sizes,
        "/etc/systemd/system/atomos-test-journals-measured.service",
    );
    assert!(
        measure.contains(&format!("ExecStart={DAEMON} measure-journals 2 600 8 1\n")),
        "{measure}"
    );
    // The flood in a PID namespace of its own; the measurement, which asks
    // systemd's manager for each flood, in the machine's, and says why.
    assert!(flood.contains("PrivatePIDs=yes\n"), "{flood}");
    assert!(!measure.contains("PrivatePIDs="), "{measure}");
    assert!(
        measure.contains(&format!(
            "{}=it starts each flood by systemd's manager",
            atomos_config::accounts::MACHINE_PIDS
        )),
        "{measure}"
    );
    for unit in [flood, measure] {
        for line in [
            format!("Slice={}\n", atomos_test_world::TEST_SLICE),
            "KillSignal=SIGKILL\n".to_owned(),
        ] {
            assert!(unit.contains(&line), "{line:?} in:\n{unit}");
        }
        assert!(!unit.contains("User="), "root's:\n{unit}");
    }
}

/// Verifies: decision 0414 point 2, decision 0293 rule 2, roadmap M3.387.
/// Technique: exhaustive over the ways of a compositor taken over, and the
/// one load in a person's slice. Oracle: specification: systemd.unit(5)'s
/// drop-in directory, and the user manager's `/etc/systemd/user`.
#[test]
fn a_compositor_taken_over_and_a_person_s_load_are_laid_alone_where_asked() {
    for way in TakenOver::ALL {
        let taken = laid_beyond_alone(&TestFitting {
            taken_over: Some(way),
            ..TestFitting::alone(b"a daemon")
        });
        let drop_in = "/etc/systemd/system/atomos-desktop.service.d/96-atomos-test-taken-over.conf";
        assert_eq!(paths(&taken), [drop_in]);
        assert!(
            text(&taken, drop_in).ends_with(&format!(
                "[Service]\n# It says READY=1, feeds the watchdog and holds the console.\nExecStart=\nExecStart={DAEMON} stand-in-compositor {}\n",
                way.word()
            )),
            "{taken:?}"
        );
    }

    let loads = laid_beyond_alone(&TestFitting {
        session_loads: &[atomos_test_image::fitting::SessionLoad::Ballast],
        ..TestFitting::alone(b"a daemon")
    });
    let (socket, ballast) = (
        "/etc/systemd/user/atomos-test-ballast.socket",
        "/etc/systemd/user/atomos-test-ballast@.service",
    );
    assert_eq!(paths(&loads), [socket, ballast]);
    // Her manager hears the daemon on a socket of hers and root's alone,
    // and starts the ballast by itself for the connection it accepts.
    assert!(
        text(&loads, socket).ends_with(
            "[Socket]\nListenStream=%t/atomos-test-ballast.line\nSocketMode=0600\nAccept=yes\n\
             MaxConnections=1\n"
        ),
        "{loads:?}"
    );
    for line in [
        "Type=notify\n".to_owned(),
        "NotifyAccess=main\n".to_owned(),
        "StandardInput=socket\n".to_owned(),
        "StandardOutput=socket\n".to_owned(),
        format!("ExecStart={DAEMON} fill-memory --held-as-asked\n"),
    ] {
        assert!(
            text(&loads, ballast).contains(&line),
            "{line:?} in {loads:?}"
        );
    }
}
