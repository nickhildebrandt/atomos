// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask`'s own standard (decision 0285, roadmap M3.221): the
//! book's closed lists its tree is held to -- the top-level verbs, the
//! nouns, the verbs below a noun the book's table lacks, the objects its
//! operands name and the words its names are made of -- argued in
//! `docs/cli/standard.md`'s part on `cargo xtask` (CLI-002, CLI-003,
//! CLI-004, CLI-010, CLI-020), and the departures its tree has today,
//! `ci/xtask-standard-gaps.tsv`, a list that only shrinks.

use atomos_conformance::command_line::{
    ABBREVIATIONS, ACRONYMS, CommonFlag, Standard, VERBS, Verb, WORDS,
};

/// The top-level verbs of `cargo xtask` (CLI-002): the project -- the
/// repository -- is their object.
pub const TOP_LEVEL: &[Verb] = &[
    Verb {
        word: "validate",
        changes: false,
    },
    Verb {
        word: "test",
        changes: false,
    },
    Verb {
        word: "publish",
        changes: true,
    },
    Verb {
        word: "doctor",
        changes: false,
    },
    Verb {
        word: "setup",
        changes: true,
    },
    Verb {
        word: "format",
        changes: true,
    },
    Verb {
        word: "measure",
        changes: false,
    },
];

/// The nouns of `cargo xtask` (CLI-003): each a kind of thing of the
/// repository or of its machines, singular.
pub const NOUNS: &[&str] = &[
    "animation",
    "binding",
    "campaign",
    "component",
    "corpus",
    "coverage",
    "deadline",
    "desktop",
    "feature",
    "file",
    "fold",
    "frame",
    "golden",
    "history",
    "latency",
    "layout",
    "machine",
    "manual",
    "oracle",
    "part",
    "protocol",
    "release",
    "run",
    "scenario",
    "schedule",
    "seed",
    "site",
    "stage",
    "suite",
    "trace",
    "trend",
    "unicode",
];

/// The verbs below a noun that the book's table lacks, each argued as a
/// row of the part on `cargo xtask` (CLI-010).
pub const XTASK_VERBS: &[Verb] = &[
    Verb {
        word: "build",
        changes: true,
    },
    Verb {
        word: "run",
        changes: true,
    },
    Verb {
        word: "install",
        changes: true,
    },
    Verb {
        word: "merge",
        changes: true,
    },
    Verb {
        word: "restart",
        changes: true,
    },
    // Writes again from the tree what a program of the tree writes: the
    // book's `update` keeps "move what is pinned to the newest upstream
    // allows" (the coordinator's ruling of 2026-12-27 on the review).
    Verb {
        word: "regenerate",
        changes: true,
    },
];

/// The kinds an operand of `cargo xtask` names (CLI-020): each the object
/// of its verb, as the part on `cargo xtask` lists them.
pub const OBJECTS: &[&str] = &[
    "CHECK",
    "CLAIM",
    "COMMIT",
    "CRATE",
    "GENERATOR",
    "HISTORY",
    "JOB",
    "RUN",
    "STAGE",
    "TARGET",
    "TOPIC",
    "TRACE",
];

/// The words of `cargo xtask`'s names that the book's vocabulary lacks
/// (CLI-004), argued in its part on `cargo xtask`: the nouns and verbs of
/// the repository's tasks, and the words of their flags. No unit is a word:
/// a flag that names its unit is a departure of the gaps list.
pub const XTASK_WORDS: &[&str] = &[
    "accepted",
    "adopted",
    "advisories",
    "after",
    "again",
    "animation",
    "archive",
    "base",
    "baseline",
    "before",
    "binding",
    "bond",
    "bound",
    "branch",
    "buffer",
    "by",
    "campaign",
    "candidate",
    "ceiling",
    "checkout",
    "checksums",
    "commit",
    "component",
    "conservation",
    "continuous",
    "control",
    "corpus",
    "counted",
    "cycles",
    "date",
    "deadline",
    "deadlines",
    "draft",
    "driver",
    "duration",
    "end",
    "enter",
    "environment",
    "evidence",
    "feature",
    "files",
    "flakes",
    "floor",
    "fold",
    "format",
    "frame",
    "gating",
    "going",
    "golden",
    "group",
    "groups",
    "harness",
    "held",
    "history",
    "hosts",
    "ignored",
    "import",
    "impressum",
    "input",
    "into",
    "job",
    "jobs",
    "judge",
    "kind",
    "known",
    "latency",
    "lay",
    "layout",
    "measure",
    "merge",
    "message",
    "network",
    "onto",
    "oracle",
    "package",
    "pages",
    "part",
    "parts",
    "ports",
    "programs",
    "protocol",
    "ran",
    "reason",
    "recorded",
    "records",
    "reference",
    "refresh",
    "regenerate",
    "release",
    "repository",
    "request",
    "restart",
    "results",
    "rollback",
    "room",
    "rounds",
    "runner",
    "samples",
    "scenario",
    "schedule",
    "seconds",
    "seed",
    "select",
    "setup",
    "shares",
    "site",
    "slack",
    "stage",
    "stale",
    "store",
    "strict",
    "structure",
    "suite",
    "suites",
    "targets",
    "tested",
    "tests",
    "tier",
    "times",
    "timings",
    "trace",
    "tracefs",
    "trend",
    "trigger",
    "umask",
    "unicode",
    "unjudged",
    "unmeasured",
    "upstream",
    "url",
    "verdict",
    "warm",
    "within",
    "workspace",
    "zone",
];

/// The rows of the book's common table `cargo xtask` has (CLI-035,
/// CLI-038): `--yes`, `--project` and `--machine` are `atomos`'s, for a
/// project and its machines the repository is not.
pub const XTASK_COMMON_FLAGS: &[CommonFlag] = &[
    CommonFlag {
        long: "verbose",
        short: Some(b'v'),
        value: None,
        global: true,
    },
    CommonFlag {
        long: "json",
        short: None,
        value: None,
        global: true,
    },
    CommonFlag {
        long: "dry-run",
        short: Some(b'n'),
        value: None,
        global: false,
    },
    CommonFlag {
        long: "output",
        short: Some(b'o'),
        value: Some("PATH"),
        global: false,
    },
];

/// `cargo xtask`'s standard.
pub const XTASK: Standard = Standard {
    program: super::grammar::NAME,
    top_level: TOP_LEVEL,
    nouns: NOUNS,
    verbs: &[VERBS, XTASK_VERBS],
    objects: OBJECTS,
    pairs: &[],
    words: &[WORDS, XTASK_WORDS],
    acronyms: ACRONYMS,
    abbreviations: ABBREVIATIONS,
    common_flags: XTASK_COMMON_FLAGS,
    project: "",
};

/// Where the departures `cargo xtask`'s tree has today are listed, named
/// from the crate as the tests' affected run (ci/affected.py) reads what a
/// test reads.
pub const GAPS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../ci/xtask-standard-gaps.tsv"
);

#[cfg(test)]
mod tests {
    use atomos_conformance::command_line::{Departure, departures, listed, refused};

    use super::{GAPS, XTASK};
    use crate::task::grammar::PROGRAM;

    /// Verifies: CLI-001 to CLI-082, the checks of the tree, over `cargo
    /// xtask`'s own (decision 0285). Technique: the whole tree held to
    /// every check. Oracle: the book, by atomos-conformance's checks; the
    /// list of gaps, which only shrinks.
    #[test]
    fn the_tree_departs_from_the_standard_only_where_its_gaps_list_says() {
        let text = std::fs::read_to_string(GAPS).expect("the gaps list");
        let rows = listed(&text, "xtask-gap-")
            .unwrap_or_else(|unlisted| panic!("{GAPS}: {}", atomos_error::said(&unlisted)));
        let found: Vec<Departure> = departures(&PROGRAM, &XTASK);
        let new: Vec<&Departure> = found
            .iter()
            .filter(|departure| !rows.contains(&departure.to_string()))
            .collect();
        assert!(new.is_empty(), "{}", refused(&new));
        let said: Vec<String> = found.iter().map(ToString::to_string).collect();
        let mended: Vec<&String> = rows.iter().filter(|row| !said.contains(row)).collect();
        assert!(
            mended.is_empty(),
            "ci/xtask-standard-gaps.tsv names departures the tree no longer has; remove their \
             rows: {mended:?}"
        );
    }
}
