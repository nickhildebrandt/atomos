// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask`'s own standard (decision 0285, roadmap M3.221): the
//! book's closed lists its tree is held to -- the top-level verbs, the
//! nouns, the verbs below a noun the book's table lacks, the objects its
//! operands name and the words its names are made of -- argued in
//! `docs/cli/standard.md`'s part on `cargo xtask` (CLI-002, CLI-003,
//! CLI-004, CLI-010, CLI-020) -- and which of its commands rehearse
//! (CLI-060 as amended for it on 2026-12-29: those that act beyond the
//! repository). The tree has no departure from it: the test below fails
//! any, and no list excepts one.

use atomos_conformance::command_line::{
    ABBREVIATIONS, ACRONYMS, CommonFlag, Rehearsed, Standard, VERBS, Verb, WORDS,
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
        word: "build",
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
];

/// The top-level verbs that hold the things of the repository they act on,
/// each a command beneath named by its noun (the coordinator's ruling on
/// M3.221, 2026-12-28): `validate <what>` judges, `build <what>` writes
/// what is generated from the tree, `setup <what>` lays what a run on this
/// host needs; `validate` and `setup` alone still act on the whole.
pub const HOLDING: &[&str] = &["build", "setup", "validate"];

/// The nouns of `cargo xtask` (CLI-003): each a kind of thing of the
/// repository or of its machines -- the nouns that group verbs, and the
/// things the holding verbs act on.
pub const NOUNS: &[&str] = &[
    "animation",
    "base",
    "binding",
    "branch",
    "budget",
    "campaign",
    "compliance",
    "component",
    "compositor",
    "corpora",
    "corpus",
    "coverage-gaps",
    "deadline",
    "declaration",
    "derived",
    "desktop",
    "evidence",
    "features",
    "fold",
    "frame",
    "generated",
    "golden",
    "history",
    "icons",
    "intrusion-rules",
    "landing",
    "latency",
    "layout",
    "machine",
    "manual",
    "oracle",
    "oracles",
    "part-times",
    "picture-corpus",
    "programs",
    "protocol",
    "release",
    "run",
    "rust-release",
    "scenario",
    "schedule",
    "seeds",
    "site",
    "stage",
    "suite",
    "synthetic",
    "sysroot",
    "tablets",
    "times",
    "trace",
    "traffic",
    "trend",
    "unicode",
    "units",
];

/// The verbs below a noun that the book's table lacks, each argued as a
/// row of the part on `cargo xtask` (CLI-010).
pub const XTASK_VERBS: &[Verb] = &[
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
];

/// The kinds an operand of `cargo xtask` names (CLI-020): each the object
/// of its verb, as the part on `cargo xtask` lists them.
pub const OBJECTS: &[&str] = &[
    "CHECK",
    "CLAIM",
    "COMMIT",
    "CRATE",
    "FILE",
    "FROM",
    "GENERATOR",
    "HISTORY",
    "JOB",
    "MANIFEST",
    "ROW",
    "RUN",
    "STAGE",
    "TARGET",
    "TO",
    "TOPIC",
    "TRACE",
];

/// The words of `cargo xtask`'s names that the book's vocabulary lacks
/// (CLI-004), argued in its part on `cargo xtask`: the nouns and verbs of
/// the repository's tasks, and the words of their flags. No unit is a word: a
/// quantity's unit is written in its value (CLI-029).
pub const XTASK_WORDS: &[&str] = &[
    "acceptance",
    "accepted",
    "adopted",
    "advisories",
    "affected",
    "after",
    "again",
    "ancestor",
    "animation",
    "app",
    "archive",
    "atomos",
    "attention",
    "backtest",
    "bad",
    "base",
    "baseline",
    "before",
    "began",
    "binding",
    "bisect",
    "blocks",
    "bond",
    "bound",
    "branch",
    "budget",
    "buffer",
    "bus",
    "by",
    "campaign",
    "candidate",
    "ceiling",
    "checkout",
    "checksums",
    "claims",
    "commit",
    "compliance",
    "component",
    "compositor",
    "condition",
    "conservation",
    "continuous",
    "control",
    "corpora",
    "corpus",
    "counted",
    "cycles",
    "date",
    "deadline",
    "deadlines",
    "declaration",
    "delays",
    "derived",
    "descriptors",
    "desktop",
    "develop",
    "draft",
    "driver",
    "drop",
    "duration",
    "elapsed",
    "end",
    "ended",
    "engine",
    "enter",
    "environment",
    "evidence",
    "feature",
    "features",
    "files",
    "first",
    "flakes",
    "floor",
    "fold",
    "forking",
    "format",
    "frame",
    "gaps",
    "gating",
    "generated",
    "going",
    "golden",
    "good",
    "group",
    "groups",
    "harness",
    "held",
    "history",
    "home",
    "host",
    "hosts",
    "icons",
    "ignored",
    "import",
    "impressum",
    "input",
    "ins",
    "into",
    "intrusion",
    "job",
    "jobs",
    "jobserver",
    "kind",
    "known",
    "laid",
    "landing",
    "lane",
    "latency",
    "lay",
    "layout",
    "map",
    "measure",
    "measured",
    "measurements",
    "merge",
    "message",
    "messages",
    "mutation",
    "name",
    "network",
    "onto",
    "oracle",
    "oracles",
    "ours",
    "overdue",
    "package",
    "pages",
    "part",
    "parts",
    "phases",
    "picture",
    "ports",
    "processors",
    "program",
    "programs",
    "protocol",
    "ran",
    "reach",
    "reason",
    "recorded",
    "recording",
    "records",
    "reds",
    "reference",
    "refresh",
    "release",
    "repository",
    "request",
    "restart",
    "result",
    "results",
    "revision",
    "rollback",
    "room",
    "rounds",
    "rules",
    "runner",
    "rust",
    "samples",
    "scale",
    "scenario",
    "schedule",
    "scope",
    "seconds",
    "seed",
    "seeds",
    "select",
    "selection",
    "settled",
    "setup",
    "shares",
    "shell",
    "signature",
    "site",
    "slack",
    "spool",
    "stage",
    "stale",
    "store",
    "strict",
    "structure",
    "suite",
    "suites",
    "synthetic",
    "sysroot",
    "taken",
    "tablets",
    "target",
    "targets",
    "template",
    "temporary",
    "tested",
    "tests",
    "theirs",
    "tier",
    "times",
    "timings",
    "tools",
    "trace",
    "tracefs",
    "traffic",
    "tree",
    "trend",
    "trigger",
    "umask",
    "unchanged",
    "unicode",
    "units",
    "unjudged",
    "unmeasured",
    "upstream",
    "url",
    "verdict",
    "warm",
    "within",
    "workspace",
    "yield",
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
    holding: HOLDING,
    nouns: NOUNS,
    verbs: &[VERBS, XTASK_VERBS],
    objects: OBJECTS,
    pairs: &[["FROM", "TO"]],
    words: &[WORDS, XTASK_WORDS],
    acronyms: ACRONYMS,
    abbreviations: ABBREVIATIONS,
    common_flags: XTASK_COMMON_FLAGS,
    project: "",
    rehearsed: Rehearsed::Beyond,
};

#[cfg(test)]
mod tests {
    use atomos_conformance::command_line::{Departure, departures};

    use super::XTASK;
    use crate::task::grammar::PROGRAM;

    /// Verifies: CLI-001 to CLI-095, the checks of the tree, over `cargo
    /// xtask`'s own (decision 0285, M3.221). Technique: the whole tree held
    /// to every check. Oracle: the book, by atomos-conformance's checks,
    /// with no exception: a departure is a red until the tree is mended.
    #[test]
    fn the_tree_departs_from_the_standard_nowhere() {
        let found: Vec<Departure> = departures(&PROGRAM, &XTASK);
        let said: Vec<String> = found
            .iter()
            .map(|departure| format!("{} {}", departure.rule, departure.subject))
            .collect();
        assert!(
            said.is_empty(),
            "the tree departs from docs/cli/standard.md, and no list excepts a departure: mend \
             the tree, or argue a word in the part on cargo xtask\n{}",
            said.join("\n")
        );
    }
}
