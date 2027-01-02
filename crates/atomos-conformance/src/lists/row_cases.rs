// SPDX-License-Identifier: Apache-2.0

//! The cases of the rules over the lists' rows ([`super::ROWS`]): for each
//! way a row breaks them, a breaker each must find, and the passers each
//! must pass, judged on the day of [`super::cases`] and on trees written
//! there in part, in a file of their own beside the cases of the base's
//! rules.

use super::cases::{
    PLANNED, QUARANTINE_GRANTED, QUARANTINE_GROWN, QUESTIONS, SURVIVED, TODAY, UNBUILT,
};
use crate::Pair;

/// The roadmap of the cases, a milestone's page: a row planned, rows
/// built -- one past an escaped bar, one past an unescaped one -- a row at
/// the last share short of built, one the ledger names without a share,
/// one without its columns, an id written a second time, not built, whose
/// first row counts; and one the plan dropped, one it merged into another,
/// one planned whose text names the dropping mark without a day, and one
/// another superseded.
const ROADMAP: (&str, &str) = (
    "docs/planning/roadmap/M0.md",
    "# M0 -- The cases\n\n| ID | Item | Days | Source |\n|----|------|------|--------|\n\
     | M0.7 | built, `a \\| b` | 1 | case |\n\
     | M0.8 | planned | 1 | case |\n\
     | M0.9 | built, `a | b` unescaped | 1 | case |\n\
     | M0.10 | without a share | 1 | case |\n\
     | M0.11 | nearly built | 1 | case |\n\
     | M0.12 | without its columns |\n\
     | M0.7 | the same id again, not built | 1 | case |\n\
     | M0.16 | gone **Dropped 2026-12-20** (owner): its reason | 0 | case |\n\
     | M0.17 | moved **Merged 2026-12-21** into M0.8 (case): one block | 0 | case |\n\
     | M0.18 | planned, a row the **Dropped** mark may close | 1 | case |\n\
     | M0.19 | **Superseded 2026-12-19** by M0.8 (case): its successor | 0 | case |\n",
);

/// The shares done of the cases' roadmap: its built rows at 90, the row
/// nearly built at 89, a share that is none, and the table of what was
/// dropped or changed, which alone names M0.13.
const SHARES: [(&str, &str); 2] = [
    (
        "docs/planning/roadmap/done.tsv",
        "M0.7\t90\nM0.9\t90\nM0.10\tsoon\nM0.11\t89\n",
    ),
    (
        "docs/planning/roadmap/dropped-or-changed.md",
        "# Dropped or changed\n| Was | Now | Why |\n| --- | --- | --- |\n\
         | M0.13 | merged into M0.8 | case |\n",
    ),
];

/// The specification's table of levels of the cases: crate `a` major, its
/// module `k.rs` critical, crate `b` levelled nowhere.
const LEVELS: (&str, &str) = (
    "docs/specification/README.md",
    "| Path | Level | Requirements | Why |\n|---|---|---|---|\n\
     | crates/a/ | major | case | the case's crate |\n\
     | crates/a/src/k.rs | critical | case | the case's critical module |\n",
);

/// The carriers of [`SURVIVED`]: each crate and level on an open row.
const CARRIERS: (&str, &str) = (
    "ci/mutants-carriers.tsv",
    "# kind: data\n# columns:\tcrate\tlevel\tcarrier\twhy\n\
     a\tcritical\tM0.8\tthe case's critical survivors\n\
     a\tmajor\tM0.18\tthe case's major survivors\n",
);
/// The breakers of [`super::ROWS`].
pub(super) const ROWS_BREAKERS: &[Pair] = &[
    Pair {
        name: "a survivor said to have entered on a day still to come",
        says: "says `replace + with - in g` in crates/a/src/x.rs entered on 2099-01-01, a day still to come",
        base: &[],
        tree: &[
            LEVELS,
            ROADMAP,
            SHARES[0],
            SHARES[1],
            CARRIERS,
            (
                "ci/mutants-survived.tsv",
                "# kind: exceptions\n# columns:\tpath\tmutation\tmutants\tat\tseen\trevision\n\
                 # subjects:\tpath: path\tmutation: mutation in path\n\
                 crates/a/src/k.rs\treplace < with <= in f\t1\t3:4\t2026-12-13\td3e45266\n\
                 crates/a/src/x.rs\treplace + with - in g\t2\t3:4 9:1\t2099-01-01\td3e45266\n",
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a crate and level of the survivors that no row carries",
        says: "holds the 1 survivor(s) of a at level major, and ci/mutants-carriers.tsv names no roadmap row that carries them",
        base: &[],
        tree: &[
            LEVELS,
            SURVIVED,
            ROADMAP,
            SHARES[0],
            SHARES[1],
            (
                "ci/mutants-carriers.tsv",
                "# kind: data\n# columns:\tcrate\tlevel\tcarrier\twhy\n\
                 a\tcritical\tM0.8\tthe case's critical survivors\n",
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a carrier built while its survivors stand",
        says: "the 1 survivor(s) of a at level critical outlived M0.7, which ends it and is built (90 %)",
        base: &[],
        tree: &[
            LEVELS,
            SURVIVED,
            ROADMAP,
            SHARES[0],
            SHARES[1],
            (
                "ci/mutants-carriers.tsv",
                "# kind: data\n# columns:\tcrate\tlevel\tcarrier\twhy\n\
                 a\tcritical\tM0.7\tthe case's critical survivors\n\
                 a\tmajor\tM0.18\tthe case's major survivors\n",
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a carrier the roadmap dropped",
        says: "the 1 survivor(s) of a at level major is ended by M0.16, which the roadmap dropped",
        base: &[],
        tree: &[
            LEVELS,
            SURVIVED,
            ROADMAP,
            SHARES[0],
            SHARES[1],
            (
                "ci/mutants-carriers.tsv",
                "# kind: data\n# columns:\tcrate\tlevel\tcarrier\twhy\n\
                 a\tcritical\tM0.8\tthe case's critical survivors\n\
                 a\tmajor\tM0.16\tthe case's major survivors\n",
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a carrier of a crate and level with no survivor",
        says: "names M0.8 the carrier of b's survivors at level minor, and ci/mutants-survived.tsv holds none: take the row off",
        base: &[],
        tree: &[
            LEVELS,
            SURVIVED,
            ROADMAP,
            SHARES[0],
            SHARES[1],
            (
                "ci/mutants-carriers.tsv",
                "# kind: data\n# columns:\tcrate\tlevel\tcarrier\twhy\n\
                 a\tcritical\tM0.8\tthe case's critical survivors\n\
                 a\tmajor\tM0.18\tthe case's major survivors\n\
                 b\tminor\tM0.8\tnone left\n",
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a carrier at a level that is none, and a crate and level carried twice",
        says: "names the level grave, which is none of critical, major and minor",
        base: &[],
        tree: &[
            LEVELS,
            SURVIVED,
            ROADMAP,
            SHARES[0],
            SHARES[1],
            (
                "ci/mutants-carriers.tsv",
                "# kind: data\n# columns:\tcrate\tlevel\tcarrier\twhy\n\
                 a\tcritical\tM0.8\tthe case's critical survivors\n\
                 a\tmajor\tM0.18\tthe case's major survivors\n\
                 a\tgrave\tM0.8\tno level\n",
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a crate and level carried twice",
        says: "names a second carrier of a at level major: keep one row",
        base: &[],
        tree: &[
            LEVELS,
            SURVIVED,
            ROADMAP,
            SHARES[0],
            SHARES[1],
            (
                "ci/mutants-carriers.tsv",
                "# kind: data\n# columns:\tcrate\tlevel\tcarrier\twhy\n\
                 a\tcritical\tM0.8\tthe case's critical survivors\n\
                 a\tmajor\tM0.18\tthe case's major survivors\n\
                 a\tmajor\tM0.8\tagain\n",
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a survivor of a file no level holds",
        says: "names crates/b/src/y.rs, which no row of the specification's table of levels holds",
        base: &[],
        tree: &[
            LEVELS,
            ROADMAP,
            SHARES[0],
            SHARES[1],
            CARRIERS,
            (
                "ci/mutants-survived.tsv",
                "# kind: exceptions\n# columns:\tpath\tmutation\tmutants\tat\tseen\trevision\n\
                 # subjects:\tpath: path\tmutation: mutation in path\n\
                 crates/a/src/k.rs\treplace < with <= in f\t1\t3:4\t2026-12-13\td3e45266\n\
                 crates/a/src/x.rs\treplace + with - in g\t2\t3:4 9:1\t2026-12-09\td3e45266\n\
                 crates/b/src/y.rs\tdelete ! in h\t1\t2:2\t2026-12-09\td3e45266\n",
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a quarantine one day past its seven days",
        says: "a stands until 2026-12-30, more than 7 days after 2026-12-22",
        base: &[],
        tree: &[
            (
                "ci/quarantine.tsv",
                "# kind: exceptions\n# columns:\ttest\twhy\na\tuntil: 2026-12-30\trow: M0.8\twhy\n",
            ),
            ROADMAP,
            SHARES[0],
            SHARES[1],
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "no list in ci",
        says: "ci/ holds no list",
        base: &[],
        tree: &[
            ("ci/legacy.sh", ""),
            ROADMAP,
            SHARES[0],
            SHARES[1],
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a row of a whole-file list that names no scope",
        says: "b.rs names no scope: write `whole` after its subject where it excepts all its \
               lines, or `lines: ...` for the part it excepts",
        base: &[],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# whole: #lines\n# columns:\tpath\t[lines:]\twhy\n\
                 a.rs\twhole\tuntil: 2027-01-31\trow: M0.8\tthe file, said\n\
                 b.rs\tuntil: 2027-01-31\trow: M0.8\tits lines left out\n",
            ),
            ROADMAP,
            SHARES[0],
            SHARES[1],
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a row of a whole-file list that says its scope twice",
        says: "has `until: 2027-01-31` out of place",
        base: &[],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# whole: #lines\n# columns:\tpath\t[lines:]\twhy\n\
                 a.rs\tlines: 3\twhole\tuntil: 2027-01-31\trow: M0.8\twhy\n",
            ),
            ROADMAP,
            SHARES[0],
            SHARES[1],
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a list that declares no kind",
        says: "declares no kind",
        base: &[],
        tree: &[
            ("ci/a.tsv", "# columns:\tpath\twhy\na.rs\twhy\n"),
            ROADMAP,
            SHARES[0],
            SHARES[1],
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a list whose columns say no reason",
        says: "declares no column `why`",
        base: &[],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: data\n# columns:\tpath\tliteral\na.rs\tx\n",
            ),
            ROADMAP,
            SHARES[0],
            SHARES[1],
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a row with an empty column",
        says: "has an empty column",
        base: &[],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: data\n# columns:\tpath\twhy\na.rs\t\twhy\n",
            ),
            ROADMAP,
            SHARES[0],
            SHARES[1],
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a row without its reason",
        says: "has no column `why`",
        base: &[],
        tree: &[
            ("ci/a.tsv", "# kind: data\n# columns:\tpath\twhy\na.rs\n"),
            ROADMAP,
            SHARES[0],
            SHARES[1],
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a debt's columns misspelt",
        says: "has `until:2027-01-31` out of place or misspelt",
        base: &[],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil:2027-01-31\trow: M0.8\twhy\n",
            ),
            ROADMAP,
            SHARES[0],
            SHARES[1],
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a debt's columns in the wrong order",
        says: "has `until: 2027-01-31` out of place or misspelt",
        base: &[],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\trow: M0.8\tuntil: 2027-01-31\twhy\n",
            ),
            ROADMAP,
            SHARES[0],
            SHARES[1],
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a figure that is no number",
        says: "says `some` where its figure",
        base: &[],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: data\n# columns:\tpath\t#lines\twhy\na.rs\tsome\twhy\n",
            ),
            ROADMAP,
            SHARES[0],
            SHARES[1],
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "an exception that is neither a debt nor a grant",
        says: "is neither a debt",
        base: &[],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\twhy\n",
            ),
            ROADMAP,
            SHARES[0],
            SHARES[1],
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a debt without its row",
        says: "and not the roadmap row whose work ends it",
        base: &[],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\twhy\n",
            ),
            ROADMAP,
            SHARES[0],
            SHARES[1],
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a debt without its last day",
        says: "and not its last day",
        base: &[],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: data\n# columns:\tpath\twhy\na.rs\trow: M0.8\twhy\n",
            ),
            ROADMAP,
            SHARES[0],
            SHARES[1],
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a last day the calendar has not",
        says: "until: 2027-02-30 is no day of the calendar",
        base: &[],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-02-30\trow: M0.8\twhy\n",
            ),
            ROADMAP,
            SHARES[0],
            SHARES[1],
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a debt whose day has passed",
        says: "a.rs expired on 2026-12-21",
        base: &[],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2026-12-21\trow: M0.8\twhy\n",
            ),
            ROADMAP,
            SHARES[0],
            SHARES[1],
            QUESTIONS,
        ],
        today: TODAY,
    },
    // The known reds' list keeps the form of its days: its past days are
    // the landing's to judge, never a calendar's day it is not (decision
    // 0424 point 5).
    Pair {
        name: "a known red whose last day is no day of the calendar",
        says: "until: 2026-12-32 is no day of the calendar",
        base: &[],
        tree: &[
            (
                "ci/quarantine.tsv",
                "# kind: exceptions\n# columns:\ttest\twhy\n\
                 a\tuntil: 2026-12-32\trow: M0.8\tgranted: Q-643\twhy\n",
            ),
            ROADMAP,
            SHARES[0],
            SHARES[1],
            QUARANTINE_GRANTED,
        ],
        today: TODAY,
    },
    Pair {
        name: "a known red past the quarantine's horizon",
        says: "more than 7 days after 2026-12-22",
        base: &[],
        tree: &[
            (
                "ci/quarantine.tsv",
                "# kind: exceptions\n# columns:\ttest\twhy\n\
                 a\tuntil: 2026-12-30\trow: M0.8\tgranted: Q-643\twhy\n",
            ),
            ROADMAP,
            SHARES[0],
            SHARES[1],
            QUARANTINE_GRANTED,
        ],
        today: TODAY,
    },
    Pair {
        name: "a debt one day past the horizon",
        says: "more than 92 days after 2026-12-22",
        base: &[],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-03-25\trow: M0.8\twhy\n",
            ),
            ROADMAP,
            SHARES[0],
            SHARES[1],
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a row that is no roadmap row's id",
        says: "row: 0.8 is no roadmap row",
        base: &[],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: 0.8\twhy\n",
            ),
            ROADMAP,
            SHARES[0],
            SHARES[1],
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a row the roadmap does not hold",
        says: "M0.80, which no milestone of the roadmap holds",
        base: &[],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.80\twhy\n",
            ),
            ROADMAP,
            SHARES[0],
            SHARES[1],
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a row the table of what was dropped or changed alone names",
        says: "M0.13, which no milestone of the roadmap holds",
        base: &[],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.13\twhy\n",
            ),
            ROADMAP,
            SHARES[0],
            SHARES[1],
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a debt that outlived its row, behind an escaped bar",
        says: "a.rs outlived M0.7",
        base: &[],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.7\twhy\n",
            ),
            ROADMAP,
            SHARES[0],
            SHARES[1],
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a debt that outlived its row, behind an unescaped bar",
        says: "a.rs outlived M0.9",
        base: &[],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: data\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.9\twhy\n",
            ),
            ROADMAP,
            SHARES[0],
            SHARES[1],
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a debt without the roadmap",
        says: "docs/planning/roadmap/ holds no milestone's page",
        base: &[],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n",
            ),
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a grant that is no question's id",
        says: "granted: 2026-12-01 is no question",
        base: &[],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tgranted: 2026-12-01\twhy\n",
            ),
            ROADMAP,
            SHARES[0],
            SHARES[1],
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a grant of a question the record has not",
        says: "the grant Q-4, which docs/QUESTIONS.md does not hold",
        base: &[],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tgranted: Q-4\twhy\n",
            ),
            ROADMAP,
            SHARES[0],
            SHARES[1],
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a grant of an open question",
        says: "cites Q-3, which is open",
        base: &[],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tgranted: Q-3\twhy\n",
            ),
            ROADMAP,
            SHARES[0],
            SHARES[1],
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a grant without the questions",
        says: "docs/QUESTIONS.md is not there",
        base: &[],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tgranted: Q-1\twhy\n",
            ),
            ROADMAP,
            SHARES[0],
            SHARES[1],
        ],
        today: TODAY,
    },
    Pair {
        name: "an unbuilt part whose row the roadmap dropped",
        says: "unbuilt-receiver is ended by M0.16, which the roadmap dropped on 2026-12-20",
        base: &[],
        tree: &[
            (
                "ci/configuration-unbuilt.tsv",
                "# kind: exceptions\n# columns:\twarning\twhy\n\
                 unbuilt-receiver\tuntil: 2027-01-31\trow: M0.16\twhy\n",
            ),
            ROADMAP,
            SHARES[0],
            SHARES[1],
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a planned row of the cryptography standard whose row the roadmap merged into another",
        says: "Mac is ended by M0.17, which the roadmap merged into M0.8 on 2026-12-21",
        base: &[],
        tree: &[
            (
                "ci/cryptography-planned.tsv",
                "# kind: exceptions\n# columns:\tpurpose\twhy\nMac\tuntil: 2027-01-31\trow: M0.17\twhy\n",
            ),
            ROADMAP,
            SHARES[0],
            SHARES[1],
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a debt whose row the roadmap superseded by another",
        says: "a.rs is ended by M0.19, which the roadmap superseded by M0.8 on 2026-12-19",
        base: &[],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.19\twhy\n",
            ),
            ROADMAP,
            SHARES[0],
            SHARES[1],
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a planned row of the cryptography standard whose row is built",
        says: "Signature outlived M0.7",
        base: &[],
        tree: &[
            (
                "ci/cryptography-planned.tsv",
                "# kind: exceptions\n# columns:\tpurpose\twhy\n\
                 Signature\tuntil: 2027-01-31\trow: M0.7\twhy\n",
            ),
            ROADMAP,
            SHARES[0],
            SHARES[1],
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "an unbuilt part past its day",
        says: "unbuilt-telemetry expired on 2026-12-21",
        base: &[],
        tree: &[
            (
                "ci/configuration-unbuilt.tsv",
                "# kind: exceptions\n# columns:\twarning\twhy\n\
                 unbuilt-telemetry\tuntil: 2026-12-21\trow: M0.8\twhy\n",
            ),
            ROADMAP,
            SHARES[0],
            SHARES[1],
            QUESTIONS,
        ],
        today: TODAY,
    },
];

/// The passers of [`super::ROWS`].
pub(super) const ROWS_PASSERS: &[Pair] = &[
    // A known red one day past its last day passes the lists' rule: it holds
    // the landings that change its test program's own crate, judged at the
    // landing alone, never in a stage (decision 0424 points 3 and 5); a
    // debt of another list past its day fails (the breaker above).
    Pair {
        name: "a known red one day past its last day",
        says: "",
        base: &[],
        tree: &[
            (
                "ci/quarantine.tsv",
                "# kind: exceptions\n# columns:\ttest\twhy\n\
                 a\tuntil: 2026-12-21\trow: M0.8\tgranted: Q-643\twhy\n",
            ),
            ROADMAP,
            SHARES[0],
            SHARES[1],
            QUARANTINE_GRANTED,
        ],
        today: TODAY,
    },
    Pair {
        name: "every crate and level of the survivors carried by an open row, once",
        says: "",
        base: &[],
        tree: &[LEVELS, SURVIVED, CARRIERS, ROADMAP, SHARES[0], SHARES[1]],
        today: TODAY,
    },
    Pair {
        name: "the registers' lists, each row a debt on an open row of the roadmap",
        says: "",
        base: &[],
        tree: &[PLANNED, UNBUILT, ROADMAP, SHARES[0], SHARES[1], QUESTIONS],
        today: TODAY,
    },
    Pair {
        name: "a quarantine at its seven days, by its standing grant",
        says: "",
        base: &[],
        tree: &[
            QUARANTINE_GROWN,
            ROADMAP,
            SHARES[0],
            SHARES[1],
            QUARANTINE_GRANTED,
        ],
        today: TODAY,
    },
    Pair {
        name: "a data list, its rows with their reasons, a debt among them",
        says: "",
        base: &[],
        tree: &[
            (
                "ci/a.tsv",
                "# The literals.\n# kind: data\n# columns:\tpath\tthe literal\twhy\n\n\
                 a.rs\tDuration::from_secs(1)\ta moment\n\
                 a.rs\tDuration::from_secs(2)\tuntil: 2027-01-31\trow: M0.8\ta window, to be counted\n",
            ),
            (
                "ci/macros.tsv",
                "# kind: data\n# columns:\tpath\tmacros\twhy\na.rs\t1\trepetition: each type\n\
                 b.rs\t1\tgenerated: the delegations\n",
            ),
            ("ci/legacy.sh", ""),
            ("ci/adopted/rustix.sha256", "not a list"),
            ROADMAP,
            SHARES[0],
            SHARES[1],
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "an exception list of debts and grants, the days and shares at their bounds",
        says: "",
        base: &[],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# whole: #lines\n# columns:\tpath\t[lines:]\twhy\n\
                 a.rs\tlines: 3\tuntil: 2026-12-22\trow: M0.11\tits last day today\n\
                 b.rs\twhole\tuntil: 2027-03-24\trow: M0.8\tgranted: Q-1\tits last day at the horizon\n\
                 c.rs\twhole\tgranted: Q-2\ta standing grant\n",
            ),
            ROADMAP,
            SHARES[0],
            SHARES[1],
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "the list the owner's question leaves open",
        says: "",
        base: &[],
        tree: &[(
            "ci/coverage-gaps.tsv",
            "# kind: exceptions\n# columns:\tpath\t#lines\t[varies:]\na.rs\t3\nb.rs\t1\tvaries: timing\n",
        )],
        today: TODAY,
    },
    Pair {
        name: "the lists a program writes, judged as the data it wrote",
        says: "",
        base: &[],
        tree: &[
            LEVELS,
            SURVIVED,
            CARRIERS,
            ROADMAP,
            SHARES[0],
            SHARES[1],
            (
                "ci/fuzz-crashes.tsv",
                "# kind: exceptions\n# columns:\ttarget\tinput\tseen\trevision\tsays\n\
                 read_x\tcrash-1\t2026-12-22\tabc\tit panics\n",
            ),
        ],
        today: TODAY,
    },
];
