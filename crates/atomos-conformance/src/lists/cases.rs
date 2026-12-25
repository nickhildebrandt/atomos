// SPDX-License-Identifier: Apache-2.0

//! The cases of the lists' rules: for each way a list or a change breaks
//! them, a breaker each must find, and for each a passer beside it -- the
//! same tree kept -- each must pass. A breaker expects every finding the
//! rule makes of it, by its file and line and in part its words. The day
//! of every case is [`TODAY`], 2026-12-22; its horizon, 92 days ahead,
//! 2027-03-24.

use crate::{Cases, Expected, Pair, PairBreaker};

/// The day every case is judged on.
const TODAY: &str = "2026-12-22";

/// The roadmap of the cases: a row planned, rows built -- one past an
/// escaped bar, one past an unescaped one -- a row at the last share short
/// of built, and one without a share.
const ROADMAP: (&str, &str) = (
    "docs/planning/roadmap.md",
    "| ID | Item | Days | Done | Source |\n|----|------|------|------|--------|\n\
     | M0.7 | built, `a \\| b` | 1 | 90 | case |\n\
     | M0.8 | planned | 1 | 0 | case |\n\
     | M0.9 | built, `a | b` unescaped | 1 | 90 | case |\n\
     | M0.10 | without a share | 1 | soon | case |\n\
     | M0.11 | nearly built | 1 | 89 | case |\n",
);

/// The owner's questions of the cases: three settled -- one granting
/// `a.tsv`, one `a.tsv`, `b.tsv` and the gaps, one another list -- and one
/// open.
const QUESTIONS: (&str, &str) = (
    "docs/QUESTIONS.md",
    "| ID | Answer |\n|---|---|\n| Q-1 | granted for `ci/a.tsv` |\n\
     | Q-2 | granted for `ci/a.tsv`, `ci/b.tsv` and `ci/coverage-gaps.tsv` |\n\
     | Q-3 | **Open -- not answered for `ci/a.tsv`** |\n| Q-5 | granted for `ci/z.tsv` |\n",
);

/// The owner's questions as a change writes them: the base's, and one more
/// it settles itself, naming `ci/a.tsv`.
const QUESTIONS_SELF_GRANTED: (&str, &str) = (
    "docs/QUESTIONS.md",
    "| ID | Answer |\n|---|---|\n| Q-1 | granted for `ci/a.tsv` |\n\
     | Q-2 | granted for `ci/a.tsv`, `ci/b.tsv` and `ci/coverage-gaps.tsv` |\n\
     | Q-3 | **Open -- not answered for `ci/a.tsv`** |\n| Q-5 | granted for `ci/z.tsv` |\n\
     | Q-9 | granted for `ci/a.tsv`, by the change itself |\n",
);

/// The owner's questions with the quarantine's standing grant, Q-643,
/// which names its list -- and, in [`QUARANTINE_AND_A`], another list too.
const QUARANTINE_GRANTED: (&str, &str) = (
    "docs/QUESTIONS.md",
    "| ID | Answer |\n|---|---|\n| Q-643 | a flaky test in `ci/quarantine.tsv` at most seven days |\n",
);

/// The owner's questions with Q-643 naming the quarantine and `ci/a.tsv`.
const QUARANTINE_AND_A: (&str, &str) = (
    "docs/QUESTIONS.md",
    "| ID | Answer |\n|---|---|\n| Q-643 | granted for `ci/quarantine.tsv` and `ci/a.tsv` |\n",
);

/// The owner's questions with Q-643 settled without naming the list.
const QUARANTINE_UNNAMED: (&str, &str) = (
    "docs/QUESTIONS.md",
    "| ID | Answer |\n|---|---|\n| Q-643 | a flaky test out of a gate's way at most seven days |\n",
);

/// A quarantine of one test, granted by Q-643, as the base has it.
const QUARANTINE: (&str, &str) = (
    "ci/quarantine.tsv",
    "# kind: exceptions\n# columns:\ttest\twhy\n\
     a\tuntil: 2026-12-29\trow: M0.8\tgranted: Q-643\twhy\n",
);

/// The quarantine grown by a second test, granted by Q-643.
const QUARANTINE_GROWN: (&str, &str) = (
    "ci/quarantine.tsv",
    "# kind: exceptions\n# columns:\ttest\twhy\n\
     a\tuntil: 2026-12-29\trow: M0.8\tgranted: Q-643\twhy\n\
     b\tuntil: 2026-12-29\trow: M0.8\tgranted: Q-643\twhy\n",
);

/// The quarantine's one test dated later, granted by Q-643: a widening,
/// which the standing grant does not admit.
const QUARANTINE_LATER: (&str, &str) = (
    "ci/quarantine.tsv",
    "# kind: exceptions\n# columns:\ttest\twhy\n\
     a\tuntil: 2026-12-30\trow: M0.8\tgranted: Q-643\twhy\n",
);

/// The breakers of [`super::ROWS`].
pub(super) const ROWS_BREAKERS: &[PairBreaker] = &[
    PairBreaker {
        name: "a quarantine one day past its seven days",
        expects: Cases::of(&[Expected {
            path: "ci/quarantine.tsv",
            line: 3,
            says: "a stands until 2026-12-30, more than 7 days after 2026-12-22",
        }]),
        base: &[],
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
    PairBreaker {
        name: "no list in ci",
        expects: Cases::of(&[Expected {
            path: "ci/",
            line: 0,
            says: "ci/ holds no list",
        }]),
        base: &[],
        tree: &[("ci/legacy.sh", ""), ROADMAP, QUESTIONS],
        today: TODAY,
    },
    PairBreaker {
        name: "a list that declares no kind",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 0,
            says: "declares no kind",
        }]),
        base: &[],
        tree: &[
            ("ci/a.tsv", "# columns:\tpath\twhy\na.rs\twhy\n"),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    PairBreaker {
        name: "a list whose columns say no reason",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 2,
            says: "declares no column `why`",
        }]),
        base: &[],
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
    PairBreaker {
        name: "a row with an empty column",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "has an empty column",
        }]),
        base: &[],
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
    PairBreaker {
        name: "a row without its reason",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "has no column `why`",
        }]),
        base: &[],
        tree: &[
            ("ci/a.tsv", "# kind: data\n# columns:\tpath\twhy\na.rs\n"),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    PairBreaker {
        name: "a debt's columns misspelt",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "has `until:2027-01-31` out of place or misspelt",
        }]),
        base: &[],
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
    PairBreaker {
        name: "a debt's columns in the wrong order",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "has `until: 2027-01-31` out of place or misspelt",
        }]),
        base: &[],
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
    PairBreaker {
        name: "a figure that is no number",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "says `some` where its figure",
        }]),
        base: &[],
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
    PairBreaker {
        name: "an exception that is neither a debt nor a grant",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "is neither a debt",
        }]),
        base: &[],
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
    PairBreaker {
        name: "a debt without its row",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "and not the roadmap row whose work ends it",
        }]),
        base: &[],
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
    PairBreaker {
        name: "a debt without its last day",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "and not its last day",
        }]),
        base: &[],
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
    PairBreaker {
        name: "a last day the calendar has not",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "until: 2027-02-30 is no day of the calendar",
        }]),
        base: &[],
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
    PairBreaker {
        name: "a debt whose day has passed",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "a.rs expired on 2026-12-21",
        }]),
        base: &[],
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
    PairBreaker {
        name: "a debt one day past the horizon",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "more than 92 days after 2026-12-22",
        }]),
        base: &[],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-03-25\trow: M0.8\twhy\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    PairBreaker {
        name: "a row that is no roadmap row's id",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "row: 0.8 is no roadmap row",
        }]),
        base: &[],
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
    PairBreaker {
        name: "a row the roadmap does not hold",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "M0.80, which the roadmap does not hold",
        }]),
        base: &[],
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
    PairBreaker {
        name: "a row without its share",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "says no share done",
        }]),
        base: &[],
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
    PairBreaker {
        name: "a debt that outlived its row, behind an escaped bar",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "a.rs outlived M0.7",
        }]),
        base: &[],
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
    PairBreaker {
        name: "a debt that outlived its row, behind an unescaped bar",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "a.rs outlived M0.9",
        }]),
        base: &[],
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
    PairBreaker {
        name: "a debt without the roadmap",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "docs/planning/roadmap.md is not there",
        }]),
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
    PairBreaker {
        name: "a grant that is no question's id",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "granted: 2026-12-01 is no question",
        }]),
        base: &[],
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
    PairBreaker {
        name: "a grant of a question the record has not",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "the grant Q-4, which docs/QUESTIONS.md does not hold",
        }]),
        base: &[],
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
    PairBreaker {
        name: "a grant of an open question",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "cites Q-3, which is open",
        }]),
        base: &[],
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
    PairBreaker {
        name: "a grant without the questions",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "docs/QUESTIONS.md is not there",
        }]),
        base: &[],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tgranted: Q-1\twhy\n",
            ),
            ROADMAP,
        ],
        today: TODAY,
    },
    PairBreaker {
        name: "a debt marked in its reason, without a debt's columns",
        expects: Cases::of(&[Expected {
            path: "ci/macros.tsv",
            line: 3,
            says: "says a.rs 1 is a debt (debt:) and has no debt's columns",
        }]),
        base: &[],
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
];

/// The passers of [`super::ROWS`].
pub(super) const ROWS_PASSERS: &[Pair] = &[
    Pair {
        name: "a quarantine at its seven days, by its standing grant",
        base: &[],
        tree: &[QUARANTINE_GROWN, ROADMAP, QUARANTINE_GRANTED],
        today: TODAY,
    },
    Pair {
        name: "a data list, its rows with their reasons, a debt among them",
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
        base: &[],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# whole: #lines\n# columns:\tpath\t[lines:]\twhy\n\
                 a.rs\tlines: 3\tuntil: 2026-12-22\trow: M0.11\tits last day today\n\
                 b.rs\tuntil: 2027-03-24\trow: M0.8\tgranted: Q-1\tits last day at the horizon\n\
                 c.rs\tgranted: Q-2\ta standing grant\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "the list the owner's question leaves open",
        base: &[],
        tree: &[(
            "ci/coverage-gaps.tsv",
            "# kind: exceptions\n# columns:\tpath\t#lines\t[varies:]\na.rs\t3\nb.rs\t1\tvaries: timing\n",
        )],
        today: TODAY,
    },
    Pair {
        name: "the lists a program writes, judged as the data it wrote",
        base: &[],
        tree: &[
            (
                "ci/mutants-survived.tsv",
                "# kind: exceptions\n# columns:\tpath\tmutation\t#mutants\tat\tseen\trevision\n\
                 crates/a/src/x.rs\treplace + with -\t2\t3:4\t2026-12-22\tabc\n",
            ),
            (
                "ci/fuzz-crashes.tsv",
                "# kind: exceptions\n# columns:\ttarget\tinput\tseen\trevision\tsays\n\
                 read_x\tcrash-1\t2026-12-22\tabc\tit panics\n",
            ),
            (
                "ci/continuous-jobs.tsv",
                "# kind: data\n# columns:\tjob\tgood\trevision\tdone\tnewest\twhy\n\
                 fuzz\tyes\tabc\t2026-12-22\t2026-12-22\tthe router's fuzz loop\n",
            ),
        ],
        today: TODAY,
    },
];

/// An exception list of one debt, as the base has it.
const ONE_DEBT: (&str, &str) = (
    "ci/a.tsv",
    "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n",
);

/// A list of figures of lines, as the base has it.
const LINES: (&str, &str) = (
    "ci/a.tsv",
    "# kind: data\n# columns:\tpath\t#lines\twhy\ncrates/a/src/x.rs\t1\twhy\n",
);

/// The coverage gaps' list of figures, as the base has it.
const GAPS: (&str, &str) = (
    "ci/coverage-gaps.tsv",
    "# kind: exceptions\n# columns:\tpath\t#lines\ncrates/a/src/x.rs\t3\ncrates/b/src/y.rs\t2\n",
);

/// A list that excepts files from coverage, a row without `lines:` the
/// whole file, as the base has it.
const WHOLE: (&str, &str) = (
    "ci/c.tsv",
    "# kind: exceptions\n# whole: #lines\n# columns:\tpath\t[lines:]\twhy\n\
     crates/a/src/w.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n\
     crates/a/src/v.rs\tlines: 3-4\tuntil: 2027-01-31\trow: M0.8\twhy\n",
);

/// The breakers of [`super::BASE`].
pub(super) const BASE_BREAKERS: &[PairBreaker] = &[
    PairBreaker {
        name: "a quarantine's last day moved later on its standing grant",
        expects: Cases::of(&[Expected {
            path: "ci/quarantine.tsv",
            line: 3,
            says: "moves the last day of a from 2026-12-29 to 2026-12-30 against the base",
        }]),
        base: &[QUARANTINE, QUARANTINE_GRANTED],
        tree: &[QUARANTINE_LATER, QUARANTINE_GRANTED],
        today: TODAY,
    },
    PairBreaker {
        name: "another list grown by the quarantine's grant its base cites",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 4,
            says: "b.rs is a breach the base's list had not",
        }]),
        base: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tgranted: Q-643\twhy\n",
            ),
            QUARANTINE_AND_A,
        ],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tgranted: Q-643\twhy\n\
                 b.rs\tgranted: Q-643\twhy\n",
            ),
            QUARANTINE_AND_A,
        ],
        today: TODAY,
    },
    PairBreaker {
        name: "the quarantine grown by its grant, settled without naming the list",
        expects: Cases::of(&[Expected {
            path: "ci/quarantine.tsv",
            line: 4,
            says: "b is a breach the base's list had not",
        }]),
        base: &[QUARANTINE, QUARANTINE_UNNAMED],
        tree: &[QUARANTINE_GROWN, QUARANTINE_UNNAMED],
        today: TODAY,
    },
    PairBreaker {
        name: "an exception list grown without a grant",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 4,
            says: "b.rs is a breach the base's list had not",
        }]),
        base: &[ONE_DEBT],
        tree: &[(
            "ci/a.tsv",
            "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n\
             b.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n",
        )],
        today: TODAY,
    },
    PairBreaker {
        name: "an exception list grown by a grant its base cites",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 4,
            says: "b.rs is a breach the base's list had not",
        }]),
        base: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tgranted: Q-1\twhy\n",
            ),
            QUESTIONS,
        ],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tgranted: Q-1\twhy\nb.rs\tgranted: Q-1\twhy\n",
            ),
            QUESTIONS,
        ],
        today: TODAY,
    },
    PairBreaker {
        name: "an exception list grown by a grant of another list",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 4,
            says: "b.rs is a breach the base's list had not",
        }]),
        base: &[ONE_DEBT, QUESTIONS],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n\
                 b.rs\tgranted: Q-5\twhy\n",
            ),
            QUESTIONS,
        ],
        today: TODAY,
    },
    PairBreaker {
        name: "a breach swapped for another, the count kept and the day not",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "b.rs is a breach the base's list had not",
        }]),
        base: &[ONE_DEBT],
        tree: &[(
            "ci/a.tsv",
            "# kind: exceptions\n# columns:\tpath\twhy\nb.rs\tuntil: 2027-01-30\trow: M0.8\twhy\n",
        )],
        today: TODAY,
    },
    PairBreaker {
        name: "a row written twice",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 4,
            says: "a.rs is a breach the base's list had not",
        }]),
        base: &[ONE_DEBT],
        tree: &[(
            "ci/a.tsv",
            "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n\
             a.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n",
        )],
        today: TODAY,
    },
    PairBreaker {
        name: "a new list standing by a grant of another list",
        expects: Cases::of(&[Expected {
            path: "ci/b.tsv",
            line: 3,
            says: "b.rs stands in a list the base has not",
        }]),
        base: &[ONE_DEBT, QUESTIONS],
        tree: &[
            ONE_DEBT,
            (
                "ci/b.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\nb.rs\tgranted: Q-5\twhy\n",
            ),
            QUESTIONS,
        ],
        today: TODAY,
    },
    PairBreaker {
        name: "a debt's last day moved later",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "moves the last day of a.rs from 2027-01-31 to 2027-02-01",
        }]),
        base: &[ONE_DEBT],
        tree: &[(
            "ci/a.tsv",
            "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-02-01\trow: M0.8\twhy\n",
        )],
        today: TODAY,
    },
    PairBreaker {
        name: "a debt's last day moved later under a grant its base cites",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "moves the last day of a.rs from 2027-01-31 to 2027-02-01",
        }]),
        base: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\n\
             a.rs\tuntil: 2027-01-31\trow: M0.8\tgranted: Q-1\twhy\n",
            ),
            QUESTIONS,
        ],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\n\
                 a.rs\tuntil: 2027-02-01\trow: M0.8\tgranted: Q-1\twhy\n",
            ),
            QUESTIONS,
        ],
        today: TODAY,
    },
    PairBreaker {
        name: "a debt made a standing exception by a grant its base cites",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "drops the last day of a.rs, 2027-01-31 on the base",
        }]),
        base: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n\
             b.rs\tgranted: Q-1\twhy\n",
            ),
            QUESTIONS,
        ],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tgranted: Q-1\twhy\n\
                 b.rs\tgranted: Q-1\twhy\n",
            ),
            QUESTIONS,
        ],
        today: TODAY,
    },
    PairBreaker {
        name: "a debt made data",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "drops the last day of a.rs, 2027-01-31 on the base",
        }]),
        base: &[(
            "ci/a.tsv",
            "# kind: data\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n",
        )],
        tree: &[(
            "ci/a.tsv",
            "# kind: data\n# columns:\tpath\twhy\na.rs\twhy, a fact now\n",
        )],
        today: TODAY,
    },
    PairBreaker {
        name: "an exception list made data",
        expects: Cases::of(&[
            Expected {
                path: "ci/a.tsv",
                line: 0,
                says: "declares itself data, which the base held as exceptions",
            },
            Expected {
                path: "ci/a.tsv",
                line: 3,
                says: "makes a.rs data, which the base's list held as a breach",
            },
        ]),
        base: &[(
            "ci/a.tsv",
            "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tgranted: Q-1\twhy\n",
        )],
        tree: &[(
            "ci/a.tsv",
            "# kind: data\n# columns:\tpath\twhy\na.rs\twhy\n",
        )],
        today: TODAY,
    },
    PairBreaker {
        name: "a crate's lines risen in a list of their own",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "raises the lines of crates/a from 1 to 2 against the base",
        }]),
        base: &[LINES],
        tree: &[(
            "ci/a.tsv",
            "# kind: data\n# columns:\tpath\t#lines\twhy\ncrates/a/src/x.rs\t2\twhy\n",
        )],
        today: TODAY,
    },
    PairBreaker {
        name: "a crate's lines risen across the gaps and the machines' list",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "raises the lines of crates/a from 4 to 5 against the base",
        }]),
        base: &[GAPS, LINES],
        tree: &[
            (
                "ci/coverage-gaps.tsv",
                "# kind: exceptions\n# columns:\tpath\t#lines\ncrates/a/src/x.rs\t1\ncrates/b/src/y.rs\t2\n",
            ),
            (
                "ci/a.tsv",
                "# kind: data\n# columns:\tpath\t#lines\twhy\ncrates/a/src/x.rs\t1\twhy\n\
                 crates/a/src/z.rs\t3\twhy\n",
            ),
        ],
        today: TODAY,
    },
    PairBreaker {
        name: "a crate's lines risen under a grant its base's list cites",
        expects: Cases::of(&[Expected {
            path: "ci/coverage-gaps.tsv",
            line: 3,
            says: "raises the lines of crates/a from 3 to 4 against the base",
        }]),
        base: &[
            (
                "ci/coverage-gaps.tsv",
                "# kind: exceptions\n# columns:\tpath\t#lines\ncrates/a/src/x.rs\t3\tgranted: Q-2\n",
            ),
            QUESTIONS,
        ],
        tree: &[
            (
                "ci/coverage-gaps.tsv",
                "# kind: exceptions\n# columns:\tpath\t#lines\ncrates/a/src/x.rs\t4\tgranted: Q-2\n",
            ),
            QUESTIONS,
        ],
        today: TODAY,
    },
    PairBreaker {
        name: "a crate's lines risen by more than its granted row carries",
        expects: Cases::of(&[Expected {
            path: "ci/coverage-gaps.tsv",
            line: 3,
            says: "raises the lines of crates/a from 3 to 6 against the base, summed over every \
                   list that counts them, 1 of them granted",
        }]),
        base: &[GAPS, QUESTIONS],
        tree: &[
            (
                "ci/coverage-gaps.tsv",
                "# kind: exceptions\n# columns:\tpath\t#lines\ncrates/a/src/x.rs\t5\n\
                 crates/a/src/n.rs\t1\tgranted: Q-2\ncrates/b/src/y.rs\t2\n",
            ),
            QUESTIONS,
        ],
        today: TODAY,
    },
    PairBreaker {
        name: "a file excepted in part, its lines moved to the gaps",
        expects: Cases::of(&[Expected {
            path: "ci/coverage-gaps.tsv",
            line: 3,
            says: "raises the lines of crates/a from 3 to 5 against the base",
        }]),
        base: &[GAPS, WHOLE],
        tree: &[
            (
                "ci/coverage-gaps.tsv",
                "# kind: exceptions\n# columns:\tpath\t#lines\ncrates/a/src/x.rs\t3\n\
                 crates/a/src/v.rs\t2\ncrates/b/src/y.rs\t2\n",
            ),
            (
                "ci/c.tsv",
                "# kind: exceptions\n# whole: #lines\n# columns:\tpath\t[lines:]\twhy\n\
                 crates/a/src/w.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n",
            ),
        ],
        today: TODAY,
    },
    PairBreaker {
        name: "a grant the change settles itself",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 4,
            says: "b.rs is a breach the base's list had not",
        }]),
        base: &[ONE_DEBT, QUESTIONS],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n\
                 b.rs\tgranted: Q-9\twhy\n",
            ),
            QUESTIONS_SELF_GRANTED,
        ],
        today: TODAY,
    },
    PairBreaker {
        name: "a breach that takes a gone one's day and row, its reason another",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "check_y is a breach the base's list had not",
        }]),
        base: &[(
            "ci/a.tsv",
            "# kind: exceptions\n# columns:\tcheck\twhy\n\
             check_x\tuntil: 2027-01-31\trow: M0.8\tchecks x, written before breakers\n",
        )],
        tree: &[(
            "ci/a.tsv",
            "# kind: exceptions\n# columns:\tcheck\twhy\n\
             check_y\tuntil: 2027-01-31\trow: M0.8\tchecks y, new\n",
        )],
        today: TODAY,
    },
    PairBreaker {
        name: "a crate's lines risen past what its granted row rose by",
        expects: Cases::of(&[Expected {
            path: "ci/coverage-gaps.tsv",
            line: 3,
            says: "raises the lines of crates/a from 6 to 11 against the base, summed over every \
                   list that counts them, 1 of them granted",
        }]),
        base: &[
            (
                "ci/coverage-gaps.tsv",
                "# kind: exceptions\n# columns:\tpath\t#lines\ncrates/a/src/x.rs\t5\n\
                 crates/a/src/n.rs\t1\n",
            ),
            QUESTIONS,
        ],
        tree: &[
            (
                "ci/coverage-gaps.tsv",
                "# kind: exceptions\n# columns:\tpath\t#lines\ncrates/a/src/x.rs\t6\tgranted: Q-2\n\
                 crates/a/src/n.rs\t5\n",
            ),
            QUESTIONS,
        ],
        today: TODAY,
    },
    PairBreaker {
        name: "an exception list made data, its subjects renamed",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 0,
            says: "declares itself data, which the base held as exceptions",
        }]),
        base: &[(
            "ci/a.tsv",
            "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tgranted: Q-1\twhy\n",
        )],
        tree: &[(
            "ci/a.tsv",
            "# kind: data\n# columns:\tpath\tkind\twhy\na.rs\tfile\twhy\n",
        )],
        today: TODAY,
    },
    PairBreaker {
        name: "a row of a whole-file list that drops its lines",
        expects: Cases::of(&[Expected {
            path: "ci/c.tsv",
            line: 5,
            says: "changes what crates/a/src/v.rs excepts from `lines: 3-4` on the base to ``",
        }]),
        base: &[WHOLE],
        tree: &[(
            "ci/c.tsv",
            "# kind: exceptions\n# whole: #lines\n# columns:\tpath\t[lines:]\twhy\n\
             crates/a/src/w.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n\
             crates/a/src/v.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n",
        )],
        today: TODAY,
    },
    PairBreaker {
        name: "a written list's survivors risen in a crate",
        expects: Cases::of(&[Expected {
            path: "ci/mutants-survived.tsv",
            line: 3,
            says: "raises the mutants of crates/a from 2 to 3 against the base",
        }]),
        base: &[(
            "ci/mutants-survived.tsv",
            "# kind: exceptions\n# columns:\tpath\tmutation\t#mutants\tat\tseen\trevision\n\
             crates/a/src/x.rs\treplace + with -\t2\t3:4\t2026-12-22\tabc\n",
        )],
        tree: &[(
            "ci/mutants-survived.tsv",
            "# kind: exceptions\n# columns:\tpath\tmutation\t#mutants\tat\tseen\trevision\n\
             crates/a/src/x.rs\treplace + with -\t2\t3:4\t2026-12-22\tabc\n\
             crates/a/src/y.rs\tdelete !\t1\t9:1\t2026-12-22\tdef\n",
        )],
        today: TODAY,
    },
    PairBreaker {
        name: "a whole-file list that drops its `# whole:` with its keyed column",
        expects: Cases::of(&[
            Expected {
                path: "ci/c.tsv",
                line: 0,
                says: "declares no longer the column `[lines:]`, `# whole: #lines`, which the \
                       base declares",
            },
            Expected {
                path: "ci/c.tsv",
                line: 4,
                says: "changes what crates/a/src/v.rs excepts from `lines: 3-4` on the base to ``",
            },
        ]),
        base: &[WHOLE],
        tree: &[(
            "ci/c.tsv",
            "# kind: exceptions\n# columns:\tpath\twhy\n\
             crates/a/src/w.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n\
             crates/a/src/v.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n",
        )],
        today: TODAY,
    },
    PairBreaker {
        name: "a whole-file list that drops its `# whole:` alone",
        expects: Cases::of(&[Expected {
            path: "ci/c.tsv",
            line: 0,
            says: "declares no longer `# whole: #lines`, which the base declares",
        }]),
        base: &[WHOLE],
        tree: &[(
            "ci/c.tsv",
            "# kind: exceptions\n# columns:\tpath\t[lines:]\twhy\n\
             crates/a/src/w.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n\
             crates/a/src/v.rs\tlines: 3-4\tuntil: 2027-01-31\trow: M0.8\twhy\n",
        )],
        today: TODAY,
    },
    PairBreaker {
        name: "a crate's lines risen under their figure redeclared as a name",
        expects: Cases::of(&[
            Expected {
                path: "ci/a.tsv",
                line: 0,
                says: "declares no longer the figure `#lines`, which the base declares",
            },
            Expected {
                path: "ci/a.tsv",
                line: 3,
                says: "raises the lines of crates/a from 1 to 2 against the base",
            },
        ]),
        base: &[LINES],
        tree: &[(
            "ci/a.tsv",
            "# kind: data\n# columns:\tpath\tlines\twhy\ncrates/a/src/x.rs\t2\twhy\n",
        )],
        today: TODAY,
    },
    PairBreaker {
        name: "a debt tied to another roadmap row",
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "ties a.rs to M0.11 where the base ends it by M0.8",
        }]),
        base: &[ONE_DEBT],
        tree: &[(
            "ci/a.tsv",
            "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.11\twhy\n",
        )],
        today: TODAY,
    },
    PairBreaker {
        name: "a figure renamed by a grant, its rows given a column more",
        expects: Cases::of(&[
            Expected {
                path: "ci/a.tsv",
                line: 3,
                says: "is no row by the base's declaration, which the change declares no longer \
                       (the figure `#lines`)",
            },
            Expected {
                path: "ci/a.tsv",
                line: 4,
                says: "is no row by the base's declaration, which the change declares no longer \
                       (the figure `#lines`)",
            },
        ]),
        base: &[LINES, QUESTIONS],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: data\n# columns:\tpath\tlines\tkind\twhy\n\
                 crates/a/src/x.rs\t1\tfile\tgranted: Q-1\twhy\n\
                 crates/a/src/y.rs\t5\tfile\twhy\n",
            ),
            QUESTIONS,
        ],
        today: TODAY,
    },
];

/// The passers of [`super::BASE`].
pub(super) const BASE_PASSERS: &[Pair] = &[
    Pair {
        name: "the quarantine grown by its standing grant, which its base cites",
        base: &[QUARANTINE, QUARANTINE_GRANTED],
        tree: &[QUARANTINE_GROWN, QUARANTINE_GRANTED],
        today: TODAY,
    },
    Pair {
        name: "a base that declares no list yet",
        base: &[("ci/a.tsv", "a.rs\twhy\n")],
        tree: &[(
            "ci/a.tsv",
            "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n\
             b.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n",
        )],
        today: TODAY,
    },
    Pair {
        name: "a debt renamed, its day and row kept, and a list grown by a grant that names it",
        base: &[
            ONE_DEBT,
            (
                "ci/b.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\nb.rs\tgranted: Q-1\twhy\n",
            ),
            QUESTIONS,
        ],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\nmoved.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n",
            ),
            (
                "ci/b.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\nb.rs\tgranted: Q-1\twhy\nc.rs\tgranted: Q-2\twhy\n",
            ),
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a debt's last day moved earlier, and one moved later by a grant",
        base: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n\
             b.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n",
            ),
            QUESTIONS,
        ],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-30\trow: M0.8\twhy\n\
                 b.rs\tuntil: 2027-03-01\trow: M0.8\tgranted: Q-2\twhy\n",
            ),
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a debt ended and taken off a data list, a fact added",
        base: &[(
            "ci/a.tsv",
            "# kind: data\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n",
        )],
        tree: &[(
            "ci/a.tsv",
            "# kind: data\n# columns:\tpath\twhy\nb.rs\ta new fact\n",
        )],
        today: TODAY,
    },
    Pair {
        name: "a data list made an exception list, its facts made debts",
        base: &[(
            "ci/a.tsv",
            "# kind: data\n# columns:\tpath\twhy\na.rs\twhy\nb.rs\twhy\n",
        )],
        tree: &[(
            "ci/a.tsv",
            "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n\
             b.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n",
        )],
        today: TODAY,
    },
    Pair {
        name: "a new list of debts and a grant that names it, as a new check lists its breaches",
        base: &[ONE_DEBT, QUESTIONS],
        tree: &[
            ONE_DEBT,
            (
                "ci/b.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\nb.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n\
                 c.rs\tgranted: Q-2\twhy\n",
            ),
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "lines moved within a crate and from the gaps to the machines' list, fewer in all",
        base: &[GAPS, LINES],
        tree: &[
            (
                "ci/coverage-gaps.tsv",
                "# kind: exceptions\n# columns:\tpath\t#lines\ncrates/b/src/y.rs\t1\n\
                 crates/b/src/moved.rs\t1\n",
            ),
            (
                "ci/a.tsv",
                "# kind: data\n# columns:\tpath\t#lines\twhy\ncrates/a/src/x.rs\t2\twhy\n\
                 crates/a/src/z.rs\t1\twhy\n",
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a crate's lines risen by what its granted rows carry, and a crate new by one",
        base: &[GAPS, QUESTIONS],
        tree: &[
            (
                "ci/coverage-gaps.tsv",
                "# kind: exceptions\n# columns:\tpath\t#lines\ncrates/a/src/x.rs\t3\n\
                 crates/a/src/n.rs\t2\tgranted: Q-2\ncrates/b/src/y.rs\t2\n\
                 crates/c/src/w.rs\t1\tgranted: Q-2\n",
            ),
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a file excepted whole, its lines moved to the gaps: narrowed",
        base: &[GAPS, WHOLE],
        tree: &[
            (
                "ci/coverage-gaps.tsv",
                "# kind: exceptions\n# columns:\tpath\t#lines\ncrates/a/src/x.rs\t3\n\
                 crates/a/src/w.rs\t7\ncrates/b/src/y.rs\t2\n",
            ),
            (
                "ci/c.tsv",
                "# kind: exceptions\n# whole: #lines\n# columns:\tpath\t[lines:]\twhy\n\
                 crates/a/src/v.rs\tlines: 3-4\tuntil: 2027-01-31\trow: M0.8\twhy\n",
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a granted rise held to what its row rose by, and a grant settled on the base",
        base: &[
            (
                "ci/coverage-gaps.tsv",
                "# kind: exceptions\n# columns:\tpath\t#lines\ncrates/a/src/x.rs\t5\n\
                 crates/a/src/n.rs\t1\n",
            ),
            QUESTIONS,
        ],
        tree: &[
            (
                "ci/coverage-gaps.tsv",
                "# kind: exceptions\n# columns:\tpath\t#lines\ncrates/a/src/x.rs\t9\tgranted: Q-2\n\
                 crates/a/src/n.rs\t1\n",
            ),
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a debt renamed with its every column kept",
        base: &[(
            "ci/a.tsv",
            "# kind: exceptions\n# columns:\tcheck\twhy\n\
             check_x\tuntil: 2027-01-31\trow: M0.8\tchecks x, written before breakers\n",
        )],
        tree: &[(
            "ci/a.tsv",
            "# kind: exceptions\n# columns:\tcheck\twhy\n\
             check_x_renamed\tuntil: 2027-01-31\trow: M0.8\tchecks x, written before breakers\n",
        )],
        today: TODAY,
    },
    Pair {
        name: "an exception list made data by a grant that names it",
        base: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tgranted: Q-1\twhy\n",
            ),
            QUESTIONS,
        ],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: data\n# columns:\tpath\twhy\na.rs\tgranted: Q-2\twhy\n",
            ),
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a crash a program wrote into its list, no breach by hand",
        base: &[(
            "ci/fuzz-crashes.tsv",
            "# kind: exceptions\n# columns:\ttarget\tinput\tseen\trevision\tsays\n\
             read_x\tcrash-1\t2026-12-22\tabc\tit panics\n",
        )],
        tree: &[(
            "ci/fuzz-crashes.tsv",
            "# kind: exceptions\n# columns:\ttarget\tinput\tseen\trevision\tsays\n\
             read_x\tcrash-1\t2026-12-22\tabc\tit panics\n\
             read_y\tcrash-2\t2026-12-22\tdef\tit loops\n",
        )],
        today: TODAY,
    },
    Pair {
        name: "a figure renamed openly, by a grant that names its list",
        base: &[LINES, QUESTIONS],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: data\n# columns:\tpath\tlines\twhy\ncrates/a/src/x.rs\t1\tgranted: Q-1\twhy\n",
            ),
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a debt tied to another roadmap row by a grant that names its list",
        base: &[ONE_DEBT, QUESTIONS],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\n\
                 a.rs\tuntil: 2027-01-31\trow: M0.11\tgranted: Q-1\twhy\n",
            ),
            QUESTIONS,
        ],
        today: TODAY,
    },
];
