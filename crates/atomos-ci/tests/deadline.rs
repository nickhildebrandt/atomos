// SPDX-License-Identifier: Apache-2.0

//! The CI's one deadline rule (`atomos_ci::deadline`, decision 0144's point
//! 4) against the shell script's it replaced: `deadlines_of`, as
//! `ci/legacy.sh` held it until 2026-12-22 (develop 73472ece6), run by awk
//! as the script ran it. A differential (decision 0200's proof of a port):
//! on the histories the build machines recorded -- every stage of a
//! machine, and the test steps that hung there -- and on generated ones,
//! the two answer the same deadline for every name, under each set of
//! bounds the script asked with.
//!
//! Each history is of the one form (`atomos_ci::history::HEADER`), as the
//! driver keeps every history now -- the recorded ones given the header and
//! their unsaid fields, `-`, after the six the script wrote: the script's
//! awk reads the same first six fields of each line, and its header, whose
//! tier is the word `when`, as a run of no tier it is asked of.
//!
//! What the two answer differently on purpose, and the differential so
//! leaves out: a line that is not the ten fields, and seconds that are no
//! finite, non-negative number, which the script's awk read as a run of
//! nought seconds and the rule passes over, as the history's reader does.
//! `keep_time` writes neither. And a name of the form `<test>[<case>]`,
//! an acceptance test kept under the case it ran (REQ-CI-777), which the
//! script's awk matched as a name of its own and the rule counts as a run
//! of `<test>`; no recorded history and no generated name holds one.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_ci::deadline::{self, Bounds};
use atomos_ci::history;
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;
use proptest::prelude::*;

/// The awk program of `deadlines_of`, word for word.
const DEADLINES_OF: &str = r#"
        FILENAME == ARGV[1] {
            if ($2 == tier && index(counted, " " $5 " ")) {
                n[$6]++; took[$6, n[$6]] = $4; hung[$6, n[$6]] = ($5 == "hung")
            }
            next
        }
        {
            most = 0; ended = 0
            for (i = (n[$0] > 5 ? n[$0] - 4 : 1); i <= n[$0]; i++) {
                if (took[$0, i] + 0 > most) most = took[$0, i] + 0
                if (!hung[$0, i] && took[$0, i] + 0 > ended) ended = took[$0, i] + 0
            }
            deadline = n[$0] ? int(3 * most) : unmeasured
            ceiling = 3 * ended > unmeasured ? int(3 * ended) : unmeasured
            if (deadline > ceiling) deadline = ceiling
            print (deadline < floor ? floor : deadline) "\t" $0
        }"#;

/// The bounds the script asked its rule with: a test step's, an acceptance
/// test's, and the planted cases' of the contract stage's breakers.
const ASKED: [(u64, u64, &str); 3] = [
    (300, 1800, "ok hung"),
    (900, 3600, "ok high moved"),
    (1, 2, "ok hung"),
];

/// What `deadlines_of` printed for `names` by the history in `file`.
fn scripted(
    file: &Path,
    tier: &str,
    (floor, unmeasured, counted): (u64, u64, &str),
    names: &[Vec<u8>],
) -> Vec<u8> {
    let said = Run::new("awk")
        .args([
            "-F".to_owned(),
            "\t".to_owned(),
            "-v".to_owned(),
            format!("tier={tier}"),
            "-v".to_owned(),
            format!("floor={floor}"),
            "-v".to_owned(),
            format!("unmeasured={unmeasured}"),
            "-v".to_owned(),
            format!("counted= {counted} "),
            DEADLINES_OF.to_owned(),
            file.display().to_string(),
            "-".to_owned(),
        ])
        .stdin(lines(names))
        .timeout(Timeout::Answer)
        .output()
        .expect("awk ran");
    assert!(said.status.success(), "{said:?}");
    said.stdout
}

/// What the rule answers for `names` by the history in `file`.
fn ruled(
    file: &Path,
    tier: &str,
    (floor, unmeasured, counted): (u64, u64, &str),
    names: &[Vec<u8>],
) -> Vec<u8> {
    let bytes = history::read(file).expect("the history read").kept;
    deadline::said(
        &history::fields(&bytes),
        tier,
        counted,
        &lines(names),
        Bounds::new(Duration::from_secs(floor), Duration::from_secs(unmeasured)),
    )
}

/// `names`, a line each, as `printf '%s\n'` gave them to awk.
fn lines(names: &[Vec<u8>]) -> Vec<u8> {
    names.iter().fold(Vec::new(), |mut said, name| {
        said.extend_from_slice(name);
        said.push(b'\n');
        said
    })
}

/// A history the build machines recorded, kept beside this test.
fn recorded(file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/deadline")
        .join(file)
}

/// Every name and every tier of the history in `file`, and a name and a
/// tier it never holds.
fn named_in(file: &Path) -> (Vec<Vec<u8>>, Vec<String>) {
    let rows = history::read_file(file).expect("the history read").kept;
    let mut names: Vec<Vec<u8>> = rows
        .iter()
        .map(|row| row.name.clone().into_bytes())
        .collect();
    let mut tiers: Vec<String> = rows.iter().map(|row| row.tier.clone()).collect();
    names.sort();
    names.dedup();
    names.push(b"never measured".to_vec());
    tiers.sort();
    tiers.dedup();
    tiers.push("never measured".to_owned());
    (names, tiers)
}

// Requirement: decision 0144's point 4, ported once (decision 0200), the
// answers of the rule it replaced kept for every stage and step a machine
// recorded. Technique: differential, over every recorded name, tier and
// set of bounds the script asked. Oracle: the script's own awk.
#[test]
fn the_rule_answers_as_the_script_did_on_the_histories_recorded() {
    for file in ["recorded-stages.tsv", "recorded-steps.tsv"] {
        let path = recorded(file);
        let (names, tiers) = named_in(&path);
        assert!(names.len() > 3, "{file} names too little to compare");
        for tier in &tiers {
            for asked in ASKED {
                assert_eq!(
                    ruled(&path, tier, asked, &names),
                    scripted(&path, tier, asked, &names),
                    "{file}, tier {tier}, bounds {asked:?}"
                );
            }
        }
    }
}

/// A history file of the rows `runs` -- tenths of seconds, a result, a name
/// and a tier each -- written as `keep_time` keeps one, its header first, a
/// name's bytes as they are.
fn kept_as(directory: &Path, runs: &[(u32, &str, &[u8], &str)]) -> PathBuf {
    let path = directory.join("times.tsv");
    let mut bytes = format!("{}\n", history::HEADER).into_bytes();
    for (index, (tenths, result, name, tier)) in runs.iter().enumerate() {
        let (whole, tenth) = (tenths / 10, tenths % 10);
        // Writing to a vector cannot fail.
        let _ = write!(
            bytes,
            "{index}\t{tier}\tc{index}\t{whole}.{tenth}\t{result}\t"
        );
        bytes.extend_from_slice(name);
        bytes.extend_from_slice(b"\t-\t-\t-\t-\n");
    }
    std::fs::write(&path, bytes).expect("written");
    path
}

proptest! {
    #![proptest_config(atomos_testkit::properties::with_cases(
        64,
        "Each case starts awk once: 64 of them compare as many histories as the default's 256 \
        would, in a quarter of the processes."
    ))]

    // Requirement: as above, past what the machines happened to record --
    // runs that hung among those that passed, windows of every length,
    // floors and bounds of every size, names that are no UTF-8 and differ
    // only there. Technique: differential over generated histories.
    // Oracle: the script's own awk, which compares and prints bytes.
    #[test]
    fn the_rule_answers_as_the_script_did_on_any_history(
        runs in prop::collection::vec(
            (
                0_u32..=60_000,
                prop::sample::select(vec!["ok", "hung", "failed", "high", "moved"]),
                prop::sample::select(vec![&b"t"[..], b"a test", b"u", b"t\xff", b"t\xfe"]),
                prop::sample::select(vec!["feature", "release"]),
            ),
            0..30,
        ),
        floor in 0_u64..=900,
        unmeasured in 0_u64..=4_000,
        counted in prop::sample::select(vec!["ok hung", "ok high moved", "ok"]),
    ) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = kept_as(directory.path(), &runs);
        let names: Vec<Vec<u8>> = [&b"t"[..], b"a test", b"u", b"v", b"t\xff", b"t\xfe"]
            .map(<[u8]>::to_vec)
            .to_vec();
        let asked = (floor, unmeasured, counted);
        prop_assert_eq!(
            ruled(&path, "feature", asked, &names),
            scripted(&path, "feature", asked, &names)
        );
    }
}
