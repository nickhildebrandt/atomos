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

/// The roadmap of the cases: a row planned, rows built -- one past an
/// escaped bar, one past an unescaped one -- a row at the last share short
/// of built, one without a share and one without its Done column, an id
/// written a second time, not built, whose first row counts; a row that
/// only the table of what was dropped or changed names; and one the plan
/// dropped, one it merged into another, one planned whose text names the
/// dropping mark without a day, and one another superseded.
const ROADMAP: (&str, &str) = (
    "docs/planning/roadmap.md",
    "| ID | Item | Days | Done | Source |\n|----|------|------|------|--------|\n\
     | M0.7 | built, `a \\| b` | 1 | 90 | case |\n\
     | M0.8 | planned | 1 | 0 | case |\n\
     | M0.9 | built, `a | b` unescaped | 1 | 90 | case |\n\
     | M0.10 | without a share | 1 | soon | case |\n\
     | M0.11 | nearly built | 1 | 89 | case |\n\
     | M0.12 | without its columns |\n\
     | M0.7 | the same id again, not built | 1 | 0 | case |\n\
     | M0.16 | gone **Dropped 2026-12-20** (owner): its reason | 0 | 0 | case |\n\
     | M0.17 | moved **Merged 2026-12-21** into M0.8 (case): one block | 0 | 0 | case |\n\
     | M0.18 | planned, a row the **Dropped** mark may close | 1 | 0 | case |\n\
     | M0.19 | **Superseded 2026-12-19** by M0.8 (case): its successor | 0 | 0 | case |\n\
     ## Dropped or changed\n| Was | Now | Why |\n| --- | --- | --- |\n\
     | M0.13 | merged into M0.8 | case |\n",
);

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

/// The base of the cases of [`super::ROWS`]: a tree that declares a list,
/// from which a step's last days are compared -- a step from a tree without
/// one has nothing to be compared with.
const DECLARED: (&str, &str) = (
    "ci/declared.tsv",
    "# kind: data\n# columns:\tpath\twhy\nz.rs\twhy\n",
);

/// The breakers of [`super::ROWS`].
pub(super) const ROWS_BREAKERS: &[Pair] = &[
    Pair {
        name: "a survivor said to have entered on a day still to come",
        says: "says `replace + with - in g` in crates/a/src/x.rs entered on 2099-01-01, a day still to come",
        base: &[DECLARED],
        tree: &[
            LEVELS,
            ROADMAP,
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
        base: &[DECLARED],
        tree: &[
            LEVELS,
            SURVIVED,
            ROADMAP,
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
        base: &[DECLARED],
        tree: &[
            LEVELS,
            SURVIVED,
            ROADMAP,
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
        base: &[DECLARED],
        tree: &[
            LEVELS,
            SURVIVED,
            ROADMAP,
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
        base: &[DECLARED],
        tree: &[
            LEVELS,
            SURVIVED,
            ROADMAP,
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
        base: &[DECLARED],
        tree: &[
            LEVELS,
            SURVIVED,
            ROADMAP,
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
        base: &[DECLARED],
        tree: &[
            LEVELS,
            SURVIVED,
            ROADMAP,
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
        base: &[DECLARED],
        tree: &[
            LEVELS,
            ROADMAP,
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
        base: &[DECLARED],
        tree: &[
            (
                "ci/quarantine.tsv",
                "# kind: exceptions\n# columns:\ttest\twhy\na\tuntil: 2026-12-30\trow: M0.8\twhy\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "no list in ci",
        says: "ci/ holds no list",
        base: &[DECLARED],
        tree: &[("ci/legacy.sh", ""), ROADMAP, QUESTIONS],
        today: TODAY,
    },
    Pair {
        name: "a row of a whole-file list that names no scope",
        says: "b.rs names no scope: write `whole` after its subject where it excepts all its \
               lines, or `lines: ...` for the part it excepts",
        base: &[DECLARED],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# whole: #lines\n# columns:\tpath\t[lines:]\twhy\n\
                 a.rs\twhole\tuntil: 2027-01-31\trow: M0.8\tthe file, said\n\
                 b.rs\tuntil: 2027-01-31\trow: M0.8\tits lines left out\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a row of a whole-file list that says its scope twice",
        says: "has `until: 2027-01-31` out of place",
        base: &[DECLARED],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# whole: #lines\n# columns:\tpath\t[lines:]\twhy\n\
                 a.rs\tlines: 3\twhole\tuntil: 2027-01-31\trow: M0.8\twhy\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a list that declares no kind",
        says: "declares no kind",
        base: &[DECLARED],
        tree: &[
            ("ci/a.tsv", "# columns:\tpath\twhy\na.rs\twhy\n"),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a list whose columns say no reason",
        says: "declares no column `why`",
        base: &[DECLARED],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: data\n# columns:\tpath\tliteral\na.rs\tx\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a row with an empty column",
        says: "has an empty column",
        base: &[DECLARED],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: data\n# columns:\tpath\twhy\na.rs\t\twhy\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a row without its reason",
        says: "has no column `why`",
        base: &[DECLARED],
        tree: &[
            ("ci/a.tsv", "# kind: data\n# columns:\tpath\twhy\na.rs\n"),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a debt's columns misspelt",
        says: "has `until:2027-01-31` out of place or misspelt",
        base: &[DECLARED],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil:2027-01-31\trow: M0.8\twhy\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a debt's columns in the wrong order",
        says: "has `until: 2027-01-31` out of place or misspelt",
        base: &[DECLARED],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\trow: M0.8\tuntil: 2027-01-31\twhy\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a figure that is no number",
        says: "says `some` where its figure",
        base: &[DECLARED],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: data\n# columns:\tpath\t#lines\twhy\na.rs\tsome\twhy\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "an exception that is neither a debt nor a grant",
        says: "is neither a debt",
        base: &[DECLARED],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\twhy\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a debt without its row",
        says: "and not the roadmap row whose work ends it",
        base: &[DECLARED],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\twhy\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a debt without its last day",
        says: "and not its last day",
        base: &[DECLARED],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: data\n# columns:\tpath\twhy\na.rs\trow: M0.8\twhy\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a last day the calendar has not",
        says: "until: 2027-02-30 is no day of the calendar",
        base: &[DECLARED],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-02-30\trow: M0.8\twhy\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a debt one day past the horizon",
        says: "more than 3 calendar months after 2026-12-22",
        base: &[DECLARED],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-03-23\trow: M0.8\twhy\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a debt whose last day is before the day it is written",
        says: "before 2026-12-22, the day it was written",
        base: &[DECLARED],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2026-12-21\trow: M0.8\twhy\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a row that is no roadmap row's id",
        says: "row: 0.8 is no roadmap row",
        base: &[DECLARED],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: 0.8\twhy\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a row the roadmap does not hold",
        says: "M0.80, which no milestone of the roadmap holds",
        base: &[DECLARED],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.80\twhy\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a row the table of what was dropped or changed alone names",
        says: "M0.13, which no milestone of the roadmap holds",
        base: &[DECLARED],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.13\twhy\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a row without its Done column",
        says: "the roadmap's row M0.12, which ends a.rs, has no Done column",
        base: &[DECLARED],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.12\twhy\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a row without its share",
        says: "says no share done",
        base: &[DECLARED],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.10\twhy\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a debt that outlived its row, behind an escaped bar",
        says: "a.rs outlived M0.7",
        base: &[DECLARED],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.7\twhy\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a debt that outlived its row, behind an unescaped bar",
        says: "a.rs outlived M0.9",
        base: &[DECLARED],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: data\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.9\twhy\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a debt without the roadmap",
        says: "docs/planning/roadmap.md is not there",
        base: &[DECLARED],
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
        base: &[DECLARED],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tgranted: 2026-12-01\twhy\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a grant of a question the record has not",
        says: "the grant Q-4, which docs/QUESTIONS.md does not hold",
        base: &[DECLARED],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tgranted: Q-4\twhy\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a grant of an open question",
        says: "cites Q-3, which is open",
        base: &[DECLARED],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tgranted: Q-3\twhy\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a grant without the questions",
        says: "docs/QUESTIONS.md is not there",
        base: &[DECLARED],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tgranted: Q-1\twhy\n",
            ),
            ROADMAP,
        ],
        today: TODAY,
    },
    Pair {
        name: "a debt marked in its reason, without a debt's columns",
        says: "says a.rs 1 is a debt (debt:) and has no debt's columns",
        base: &[DECLARED],
        tree: &[
            (
                "ci/macros.tsv",
                "# kind: data\n# columns:\tpath\tmacros\twhy\na.rs\t1\tdebt: control flow\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "an unbuilt part whose row the roadmap dropped",
        says: "unbuilt-receiver is ended by M0.16, which the roadmap dropped on 2026-12-20",
        base: &[DECLARED],
        tree: &[
            (
                "ci/configuration-unbuilt.tsv",
                "# kind: exceptions\n# columns:\twarning\twhy\n\
                 unbuilt-receiver\tuntil: 2027-01-31\trow: M0.16\twhy\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a planned row of the cryptography standard whose row the roadmap merged into another",
        says: "Mac is ended by M0.17, which the roadmap merged into M0.8 on 2026-12-21",
        base: &[DECLARED],
        tree: &[
            (
                "ci/cryptography-planned.tsv",
                "# kind: exceptions\n# columns:\tpurpose\twhy\nMac\tuntil: 2027-01-31\trow: M0.17\twhy\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a debt whose row the roadmap superseded by another",
        says: "a.rs is ended by M0.19, which the roadmap superseded by M0.8 on 2026-12-19",
        base: &[DECLARED],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.19\twhy\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a planned row of the cryptography standard whose row is built",
        says: "Signature outlived M0.7",
        base: &[DECLARED],
        tree: &[
            (
                "ci/cryptography-planned.tsv",
                "# kind: exceptions\n# columns:\tpurpose\twhy\n\
                 Signature\tuntil: 2027-01-31\trow: M0.7\twhy\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
];

/// The passers of [`super::ROWS`].
pub(super) const ROWS_PASSERS: &[Pair] = &[
    Pair {
        name: "a debt written before its day passed, which the landing judges and no stage",
        says: "",
        base: &[(
            "ci/a.tsv",
            "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2026-12-21\trow: M0.8\twhy\n",
        )],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2026-12-21\trow: M0.8\twhy\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "an unbuilt part written before its day passed, which the landing judges and no stage",
        says: "",
        base: &[(
            "ci/configuration-unbuilt.tsv",
            "# kind: exceptions\n# columns:\twarning\twhy\n\
             unbuilt-telemetry\tuntil: 2026-12-21\trow: M0.8\twhy\n",
        )],
        tree: &[
            (
                "ci/configuration-unbuilt.tsv",
                "# kind: exceptions\n# columns:\twarning\twhy\n\
                 unbuilt-telemetry\tuntil: 2026-12-21\trow: M0.8\twhy\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a debt ending on the day it is written",
        says: "",
        base: &[DECLARED],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2026-12-22\trow: M0.8\twhy\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a debt the base wrote further ahead than today's horizon, kept by the change",
        says: "",
        base: &[(
            "ci/a.tsv",
            "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-04-30\trow: M0.8\twhy\n",
        )],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-04-30\trow: M0.8\twhy\n\
                 b.rs\tuntil: 2027-03-22\trow: M0.8\twhy\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "every crate and level of the survivors carried by an open row, once",
        says: "",
        base: &[DECLARED],
        tree: &[LEVELS, SURVIVED, CARRIERS, ROADMAP],
        today: TODAY,
    },
    Pair {
        name: "the registers' lists, each row a debt on an open row of the roadmap",
        says: "",
        base: &[DECLARED],
        tree: &[PLANNED, UNBUILT, ROADMAP, QUESTIONS],
        today: TODAY,
    },
    Pair {
        name: "a quarantine at its seven days, by its standing grant",
        says: "",
        base: &[DECLARED],
        tree: &[QUARANTINE_GROWN, ROADMAP, QUARANTINE_GRANTED],
        today: TODAY,
    },
    Pair {
        name: "a data list, its rows with their reasons, a debt among them",
        says: "",
        base: &[DECLARED],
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
                 b.rs\t1\tuntil: 2027-01-31\trow: M0.8\tdebt: control flow\n",
            ),
            ("ci/legacy.sh", ""),
            ("ci/adopted/rustix.sha256", "not a list"),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "an exception list of debts and grants, the days and shares at their bounds",
        says: "",
        base: &[DECLARED],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# whole: #lines\n# columns:\tpath\t[lines:]\twhy\n\
                 a.rs\tlines: 3\tuntil: 2026-12-22\trow: M0.11\tits last day today\n\
                 b.rs\twhole\tuntil: 2027-03-22\trow: M0.8\tgranted: Q-1\tits last day at the horizon\n\
                 c.rs\twhole\tgranted: Q-2\ta standing grant\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "the list the owner's question leaves open",
        says: "",
        base: &[DECLARED],
        tree: &[(
            "ci/coverage-gaps.tsv",
            "# kind: exceptions\n# columns:\tpath\t#lines\t[varies:]\na.rs\t3\nb.rs\t1\tvaries: timing\n",
        )],
        today: TODAY,
    },
    Pair {
        name: "the lists a program writes, judged as the data it wrote",
        says: "",
        base: &[DECLARED],
        tree: &[
            LEVELS,
            SURVIVED,
            CARRIERS,
            ROADMAP,
            (
                "ci/fuzz-crashes.tsv",
                "# kind: exceptions\n# columns:\ttarget\tinput\tseen\trevision\tsays\n\
                 read_x\tcrash-1\t2026-12-22\tabc\tit panics\n",
            ),
        ],
        today: TODAY,
    },
];
