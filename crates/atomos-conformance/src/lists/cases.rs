// SPDX-License-Identifier: Apache-2.0

//! The cases of the lists' rules: for each way a list or a change breaks
//! them, a breaker each must find, and for each a passer beside it -- the
//! same tree kept -- each must pass. A breaker says what its finding says,
//! in part; a passer says nothing. The day of every case is [`TODAY`],
//! 2026-12-22; its horizon, 92 days ahead, 2027-03-24.

use crate::Pair;
use crate::{Cases, Expected, PairBreaker};

/// The day every case is judged on.
const TODAY: &str = "2026-12-22";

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

/// The owner's questions of the cases: four settled -- one granting
/// `a.tsv`, one `a.tsv`, `b.tsv` and the gaps, one another list, one the
/// two registers' lists -- and one open.
const QUESTIONS: (&str, &str) = (
    "docs/QUESTIONS.md",
    "| ID | Answer |\n|---|---|\n| Q-1 | granted for `ci/a.tsv` |\n\
     | Q-2 | granted for `ci/a.tsv`, `ci/b.tsv` and `ci/coverage-gaps.tsv` |\n\
     | Q-3 | **Open -- not answered for `ci/a.tsv`** |\n| Q-5 | granted for `ci/z.tsv` |\n\
     | Q-6 | granted for `ci/cryptography-planned.tsv` and `ci/configuration-unbuilt.tsv` |\n",
);

/// The cryptography standard's rows the code does not meet yet, as
/// `atomos-cryptography`'s register writes them and the base has them.
const PLANNED: (&str, &str) = (
    "ci/cryptography-planned.tsv",
    "# @generated\n# kind: exceptions\n# columns:\tpurpose\twhy\n\
     Signature\tuntil: 2027-01-31\trow: M0.8\tnot yet as the row says\n\
     WireGuard\tuntil: 2027-01-31\trow: M0.11\tnot yet as the row says\n",
);

/// The parts of a configuration nothing builds yet, as `atomos-config`'s
/// register writes them and the base has them.
const UNBUILT: (&str, &str) = (
    "ci/configuration-unbuilt.tsv",
    "# @generated\n# kind: exceptions\n# columns:\twarning\twhy\n\
     unbuilt-receiver\tuntil: 2027-01-31\trow: M0.8\tnot built yet\n\
     unbuilt-telemetry\tuntil: 2027-01-31\trow: M0.18\tnot built yet\n",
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

/// The owner's questions with the standing grant of the reds landed until
/// 1.0, Q-723, which names the list -- and `ci/a.tsv` too.
const LANDED_GRANTED: (&str, &str) = (
    "docs/QUESTIONS.md",
    "| ID | Answer |\n|---|---|\n| Q-723 | a red landed in `ci/quarantine.tsv` until 1.0, and \
     `ci/a.tsv` |\n",
);

/// The list of known reds with one landed red, granted by Q-723, as the
/// base has it.
const LANDED: (&str, &str) = (
    "ci/quarantine.tsv",
    "# kind: exceptions\n# columns:\ttest\twhy\n\
     a\tuntil: 2026-12-29\trow: M0.8\tgranted: Q-723\twhy\n",
);

/// The list of known reds grown by a second landed red, granted by Q-723.
const LANDED_GROWN: (&str, &str) = (
    "ci/quarantine.tsv",
    "# kind: exceptions\n# columns:\ttest\twhy\n\
     a\tuntil: 2026-12-29\trow: M0.8\tgranted: Q-723\twhy\n\
     b\tuntil: 2026-12-29\trow: M0.8\tgranted: Q-723\twhy\n",
);

/// The owner's questions as the base holds them: one settled, the
/// decision that takes away what a row of the list of the tests of what
/// is on its way out leaves out, and one still open.
const OBSOLETE_DECIDED: (&str, &str) = (
    "docs/QUESTIONS.md",
    "| ID | Answer |\n|---|---|\n| Q-1 | the old path goes |\n\
     | Q-8 | **Open -- does the old path go?** |\n",
);

/// The list of the tests of what is on its way out, one row under the
/// owner's settled decision, which stands for his grant (Q-657).
const OBSOLETE: (&str, &str) = (
    "ci/obsolete.tsv",
    "# kind: exceptions\n# columns:\tkind\tname\tdecision\twhy\n\
     test\ta/lib/a/x\tQ-1\tuntil: 2027-01-03\trow: M0.8\twhy\n",
);

/// The list of the tests of what is on its way out, as it starts: empty.
const OBSOLETE_EMPTY: (&str, &str) = (
    "ci/obsolete.tsv",
    "# kind: exceptions\n# columns:\tkind\tname\tdecision\twhy\n",
);

/// A record in force that decides `x`.
const X_DECIDED: (&str, &str) = (
    "docs/decisions/0001-x.md",
    "# 0001 -- x\n\n**Date:** 2026-12-24 \u{b7} **Status:** accepted\n",
);

/// A record of `x` still proposed, which decides nothing.
const X_PROPOSED: (&str, &str) = (
    "docs/decisions/0002-x.md",
    "# 0002 -- x\n\n**Date:** 2026-12-24 \u{b7} **Status:** proposed\n",
);

/// The judgement of `x`, a debt while the record it cites is proposed.
const X_DEBT: (&str, &str) = (
    "ci/dependencies.tsv",
    concat!(
        "# kind: data\n# columns:\tcrate\tjudged\tdecision\twhat\talternative\tcost\thealth\tpain\trecommendation\twhy\n",
        "x\t2\t0002\tits use\tnone\tlittle\tgood\t1\tkeep\tuntil: 2027-01-31\trow: M0.8\tno record in force yet\n",
    ),
);

/// The owner's questions with standing grants ([`super::STANDING`]): of
/// two lists' debts widened too, Q-715; of a list of exceptions' debts
/// added, Q-713; and of a list of figures' rows added, Q-708.
const STANDING_GRANTED: (&str, &str) = (
    "docs/QUESTIONS.md",
    "| ID | Answer |\n|---|---|\n| Q-715 | the doubles of `ci/dependencies.tsv` and \
     `ci/owners.tsv`, each dated |\n| Q-713 | the kept waits of `ci/pauses.tsv`, each dated |\n\
     | Q-708 | the lines only a machine reaches, in `ci/coverage-machines.tsv` |\n",
);

/// The set of the doubles that stood, as the base has it: a crate and a
/// double of the owner table, its ceiling one file.
const DOUBLES_SET: (&str, &str) = (
    "ci/doubles.tsv",
    "# kind: exceptions\n# columns:\tkind\titem\t[owners:]\twhy\n\
     crate\tx\tuntil: 2027-03-24\trow: M0.8\tstood\n\
     type\ta::B\towners: crates/a/src/b.rs,crates/a/src/c.rs\tuntil: 2027-03-24\trow: M0.8\tstood\n",
);

/// The owner's questions with the standing grant of the doubles, Q-715, and
/// a question settled for the set itself, Q-7.
const DOUBLES_SET_GRANTED: (&str, &str) = (
    "docs/QUESTIONS.md",
    "| ID | Answer |\n|---|---|\n| Q-715 | the doubles of `ci/dependencies.tsv` and \
     `ci/owners.tsv`, each dated |\n| Q-7 | a double more for `ci/doubles.tsv` |\n",
);

/// The units without a profile of their own, as atomos-config's register
/// writes them and the base has them.
const UNPROFILED: (&str, &str) = (
    "ci/hardening-unprofiled.tsv",
    "# @generated\n# kind: exceptions\n# columns:\tunit\twhy\n\
     dbus.service\tuntil: 2027-03-22\trow: M0.8\tno profile yet\n\
     ssh.service\tuntil: 2027-03-22\trow: M0.8\tno profile yet\n",
);

/// The owner's questions with one settled for the units without a profile
/// of their own, Q-12.
const UNPROFILED_GRANTED: (&str, &str) = (
    "docs/QUESTIONS.md",
    "| ID | Answer |\n|---|---|\n| Q-12 | a unit more for `ci/hardening-unprofiled.tsv` |\n",
);

/// A kept wait, a debt, as the base has it without a grant.
const PAUSE: (&str, &str) = (
    "ci/pauses.tsv",
    "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n",
);

/// A file only a machine reaches, granted by Q-708 on the base.
const MACHINES: (&str, &str) = (
    "ci/coverage-machines.tsv",
    "# kind: data\n# columns:\tpath\t#lines\twhy\ncrates/a/src/x.rs\t3\tgranted: Q-708\twhy\n",
);

/// The breakers of [`super::ROWS`].
pub(super) const ROWS_BREAKERS: &[PairBreaker] = &[
    PairBreaker {
        name: "a quarantine one day past its seven days",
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
        expects: Cases::of(&[Expected {
            path: "ci/quarantine.tsv",
            line: 3,
            says: "a stands until 2026-12-30, more than 7 days after 2026-12-22",
        }]),
    },
    PairBreaker {
        name: "no list in ci",
        base: &[],
        tree: &[("ci/legacy.sh", ""), ROADMAP, QUESTIONS],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/",
            line: 0,
            says: "ci/ holds no list",
        }]),
    },
    PairBreaker {
        name: "a row of a whole-file list that names no scope",
        base: &[],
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
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 5,
            says: "b.rs names no scope: write `whole` after its subject where it excepts all its lines, or `lines: ...` for the part it excepts",
        }]),
    },
    PairBreaker {
        name: "a row of a whole-file list that says its scope twice",
        base: &[],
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
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 4,
            says: "has `until: 2027-01-31` out of place",
        }]),
    },
    PairBreaker {
        name: "a list that declares no kind",
        base: &[],
        tree: &[
            ("ci/a.tsv", "# columns:\tpath\twhy\na.rs\twhy\n"),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 0,
            says: "declares no kind",
        }]),
    },
    PairBreaker {
        name: "a list whose columns say no reason",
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
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 2,
            says: "declares no column `why`",
        }]),
    },
    PairBreaker {
        name: "a row with an empty column",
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
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "has an empty column",
        }]),
    },
    PairBreaker {
        name: "a row without its reason",
        base: &[],
        tree: &[
            ("ci/a.tsv", "# kind: data\n# columns:\tpath\twhy\na.rs\n"),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "has no column `why`",
        }]),
    },
    PairBreaker {
        name: "a debt's columns misspelt",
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
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "has `until:2027-01-31` out of place or misspelt",
        }]),
    },
    PairBreaker {
        name: "a debt's columns in the wrong order",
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
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "has `until: 2027-01-31` out of place or misspelt",
        }]),
    },
    PairBreaker {
        name: "a figure that is no number",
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
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "says `some` where its figure",
        }]),
    },
    PairBreaker {
        name: "an exception that is neither a debt nor a grant",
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
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "is neither a debt",
        }]),
    },
    PairBreaker {
        name: "a debt without its row",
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
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "and not the roadmap row whose work ends it",
        }]),
    },
    PairBreaker {
        name: "a debt without its last day",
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
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "and not its last day",
        }]),
    },
    PairBreaker {
        name: "a last day the calendar has not",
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
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "until: 2027-02-30 is no day of the calendar",
        }]),
    },
    PairBreaker {
        name: "a debt whose day has passed",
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
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "a.rs expired on 2026-12-21",
        }]),
    },
    PairBreaker {
        name: "a debt one day past the horizon",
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
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "more than 92 days after 2026-12-22",
        }]),
    },
    PairBreaker {
        name: "a row that is no roadmap row's id",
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
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "row: 0.8 is no roadmap row",
        }]),
    },
    PairBreaker {
        name: "a row the roadmap does not hold",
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
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "a.rs is ended by M0.80, which no milestone of the roadmap holds",
        }]),
    },
    PairBreaker {
        name: "a row the table of what was dropped or changed alone names",
        base: &[],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.13\twhy\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "M0.13, which no milestone of the roadmap holds",
        }]),
    },
    PairBreaker {
        name: "a row without its Done column",
        base: &[],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.12\twhy\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "the roadmap's row M0.12, which ends a.rs, has no Done column",
        }]),
    },
    PairBreaker {
        name: "a row without its share",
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
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "says no share done",
        }]),
    },
    PairBreaker {
        name: "a debt that outlived its row, behind an escaped bar",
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
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "a.rs outlived M0.7",
        }]),
    },
    PairBreaker {
        name: "a debt that outlived its row, behind an unescaped bar",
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
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "a.rs outlived M0.9",
        }]),
    },
    PairBreaker {
        name: "a debt without the roadmap",
        base: &[],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n",
            ),
            QUESTIONS,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "docs/planning/roadmap.md is not there",
        }]),
    },
    PairBreaker {
        name: "a grant that is no question's id",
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
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "granted: 2026-12-01 is no question",
        }]),
    },
    PairBreaker {
        name: "a grant of a question the record has not",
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
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "the grant Q-4, which docs/QUESTIONS.md does not hold",
        }]),
    },
    PairBreaker {
        name: "a grant of an open question",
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
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "cites Q-3, which is open",
        }]),
    },
    PairBreaker {
        name: "a grant without the questions",
        base: &[],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tgranted: Q-1\twhy\n",
            ),
            ROADMAP,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "docs/QUESTIONS.md is not there",
        }]),
    },
    PairBreaker {
        name: "a debt marked in its reason, without a debt's columns",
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
        expects: Cases::of(&[Expected {
            path: "ci/macros.tsv",
            line: 3,
            says: "says a.rs 1 is a debt (debt:) and has no debt's columns",
        }]),
    },
    PairBreaker {
        name: "an unbuilt part whose row the roadmap dropped",
        base: &[],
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
        expects: Cases::of(&[Expected {
            path: "ci/configuration-unbuilt.tsv",
            line: 3,
            says: "unbuilt-receiver is ended by M0.16, which the roadmap dropped on 2026-12-20: no work of it is left to end the breach -- end it and take the row off, or tie it",
        }]),
    },
    PairBreaker {
        name: "a planned row of the cryptography standard whose row the roadmap merged into another",
        base: &[],
        tree: &[
            (
                "ci/cryptography-planned.tsv",
                "# kind: exceptions\n# columns:\tpurpose\twhy\nMac\tuntil: 2027-01-31\trow: M0.17\twhy\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/cryptography-planned.tsv",
            line: 3,
            says: "Mac is ended by M0.17, which the roadmap merged into M0.8 on 2026-12-21: tie it to the row its work went to, with the owner's grant",
        }]),
    },
    PairBreaker {
        name: "a debt whose row the roadmap superseded by another",
        base: &[],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.19\twhy\n",
            ),
            ROADMAP,
            QUESTIONS,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "a.rs is ended by M0.19, which the roadmap superseded by M0.8 on 2026-12-19: tie it to the row its work went to, with the owner's grant",
        }]),
    },
    PairBreaker {
        name: "a planned row of the cryptography standard whose row is built",
        base: &[],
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
        expects: Cases::of(&[Expected {
            path: "ci/cryptography-planned.tsv",
            line: 3,
            says: "Signature outlived M0.7, which ends it and is built (90 %): end the breach and take the row off -- or, where M0.7 cannot, tie it to the row that can, with the",
        }]),
    },
    PairBreaker {
        name: "an unbuilt part past its day",
        base: &[],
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
        expects: Cases::of(&[Expected {
            path: "ci/configuration-unbuilt.tsv",
            line: 3,
            says: "unbuilt-telemetry expired on 2026-12-21: end the breach and take the row off -- a later day is the owner's to grant (granted: Q-<n>)",
        }]),
    },
];

/// The passers of [`super::ROWS`].
pub(super) const ROWS_PASSERS: &[Pair] = &[
    Pair {
        name: "the registers' lists, each row a debt on an open row of the roadmap",
        base: &[],
        tree: &[PLANNED, UNBUILT, ROADMAP, QUESTIONS],
        today: TODAY,
    },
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
                 b.rs\twhole\tuntil: 2027-03-24\trow: M0.8\tgranted: Q-1\tits last day at the horizon\n\
                 c.rs\twhole\tgranted: Q-2\ta standing grant\n",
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

/// A list that excepts files from coverage, a row of `whole` the whole
/// file, as the base has it.
const WHOLE: (&str, &str) = (
    "ci/c.tsv",
    "# kind: exceptions\n# whole: #lines\n# columns:\tpath\t[lines:]\twhy\n\
     crates/a/src/w.rs\twhole\tuntil: 2027-01-31\trow: M0.8\twhy\n\
     crates/a/src/v.rs\tlines: 3-4\tuntil: 2027-01-31\trow: M0.8\twhy\n",
);

/// A crate's gaps before the repository's move: flat, its manifest
/// declaring its place and the name the move gives it.
const BEFORE_THE_MOVE: [(&str, &str); 3] = [
    (
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/atomos-a\"]\n",
    ),
    (
        "crates/atomos-a/Cargo.toml",
        "[package]\nname = \"atomos-a\"\n\n[package.metadata.atomos]\ndomain = \"foundation\"\n\
         renamed = \"atomos-alpha\"\n",
    ),
    (
        "ci/coverage-gaps.tsv",
        "# kind: exceptions\n# columns:\tpath\t#lines\ncrates/atomos-a/src/x.rs\t3\n",
    ),
];

/// The same crate after the move, in its place under its new name.
const AFTER_THE_MOVE: [(&str, &str); 2] = [
    (
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/foundation/atomos-alpha\"]\n",
    ),
    (
        "crates/foundation/atomos-alpha/Cargo.toml",
        "[package]\nname = \"atomos-alpha\"\n",
    ),
];

/// The registry of generated files with one debt: a list of languages
/// whose writer marks it not yet.
const REGISTRY_DEBT: (&str, &str) = (
    "ci/generated.tsv",
    "# kind: data\n# columns:\tpath\tgenerator\tinputs\t[unmarked:]\twhy\n\
     crates/atomos-a/po/LINGUAS\tcargo xtask build golden --package atomos-a --test translations\tcrates/atomos-a/po/\t\
     unmarked: its writer marks it not yet\tuntil: 2027-01-31\trow: M0.8\tevery language\n",
);

/// The same registry with its debt's columns gone.
const REGISTRY_PAID: (&str, &str) = (
    "ci/generated.tsv",
    "# kind: data\n# columns:\tpath\tgenerator\tinputs\t[unmarked:]\twhy\n\
     crates/atomos-a/po/LINGUAS\tcargo xtask build golden --package atomos-a --test translations\tcrates/atomos-a/po/\t\
     every language\n",
);

/// The list of languages without the mark.
const LANGUAGES: (&str, &str) = ("crates/atomos-a/po/LINGUAS", "# A licence\nde\n");

/// The list of languages with the mark in its first five lines.
const LANGUAGES_MARKED: (&str, &str) = (
    "crates/atomos-a/po/LINGUAS",
    "# A licence\n# @generated by `cargo xtask build golden --package atomos-a --test translations`\nde\n",
);

/// The list of languages with a mark below its first five lines, which
/// C-GENERATED-1 reads not.
const LANGUAGES_MARKED_LATE: (&str, &str) = (
    "crates/atomos-a/po/LINGUAS",
    "# A licence\nde\nen\nfr\nit\nnl\n# @generated by `cargo xtask build golden --package atomos-a --test translations`\n",
);

/// The breakers of [`super::BASE`].
pub(super) const BASE_BREAKERS: &[PairBreaker] = &[
    PairBreaker {
        name: "a judgement's debt made data while the record it cites is proposed",
        base: &[X_DEBT, X_PROPOSED],
        tree: &[
            (
                "ci/dependencies.tsv",
                concat!(
                    "# kind: data\n# columns:\tcrate\tjudged\tdecision\twhat\talternative\tcost\thealth\tpain\trecommendation\twhy\n",
                    "x\t2\t0002\tits use\tnone\tlittle\tgood\t1\tkeep\tdecided\n",
                ),
            ),
            X_PROPOSED,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/dependencies.tsv",
            line: 3,
            says: "drops the last day of x 2 0002 its use none little good 1 keep, 2027-01-31 in the list before: a breach without end is the owner's to grant, granted: Q-<n>, a",
        }]),
    },
    PairBreaker {
        name: "a judgement's debt made data, a record it cites not there",
        base: &[X_DEBT, X_DECIDED, X_PROPOSED],
        tree: &[
            (
                "ci/dependencies.tsv",
                concat!(
                    "# kind: data\n# columns:\tcrate\tjudged\tdecision\twhat\talternative\tcost\thealth\tpain\trecommendation\twhy\n",
                    "x\t2\t0001, 0003\tits use\tnone\tlittle\tgood\t1\tkeep\tdecided\n",
                ),
            ),
            X_DECIDED,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/dependencies.tsv",
            line: 3,
            says: "drops the last day of x 2 0001, 0003 its use none little good 1 keep, 2027-01-31 in the list before: a breach without end is the owner's to grant, granted:",
        }]),
    },
    PairBreaker {
        name: "a double's debt made data while it is judged to be replaced, its record in force",
        base: &[
            (
                "ci/dependencies.tsv",
                concat!(
                    "# kind: data\n# columns:\tcrate\tjudged\tdecision\twhat\talternative\tcost\thealth\tpain\trecommendation\twhy\n",
                    "x\t2\t0001\tits use\tours\tlittle\tgood\t1\treplace M0.8\tuntil: 2027-01-31\trow: M0.8\ta double\n",
                ),
            ),
            X_DECIDED,
        ],
        tree: &[
            (
                "ci/dependencies.tsv",
                concat!(
                    "# kind: data\n# columns:\tcrate\tjudged\tdecision\twhat\talternative\tcost\thealth\tpain\trecommendation\twhy\n",
                    "x\t2\t0001\tits use\tours\tlittle\tgood\t1\treplace M0.8\ta double\n",
                ),
            ),
            X_DECIDED,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/dependencies.tsv",
            line: 3,
            says: "drops the last day of x 2 0001 its use ours little good 1 replace M0.8, 2027-01-31 in the list before: a breach without end is the owner's to grant, granted:",
        }]),
    },
    PairBreaker {
        name: "a judgement's debt moved later while its judgement is written anew",
        base: &[X_DEBT, X_PROPOSED],
        tree: &[
            (
                "ci/dependencies.tsv",
                concat!(
                    "# kind: data\n# columns:\tcrate\tjudged\tdecision\twhat\talternative\tcost\thealth\tpain\trecommendation\twhy\n",
                    "x\t2\t0002\tits use\tours\tlittle\tgood\t1\treplace M0.8\tuntil: 2027-02-01\trow: M0.8\ta double\n",
                ),
            ),
            X_PROPOSED,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/dependencies.tsv",
            line: 3,
            says: "moves the last day of x 2 0002 its use ours little good 1 replace M0.8 from 2027-01-31 to 2027-02-01 against the list before: a later day is the owner's to",
        }]),
    },
    PairBreaker {
        name: "a judgement's debt dropped while the record it cites was in force before",
        base: &[
            (
                "ci/dependencies.tsv",
                concat!(
                    "# kind: data\n# columns:\tcrate\tjudged\tdecision\twhat\talternative\tcost\thealth\tpain\trecommendation\twhy\n",
                    "x\t2\t0001\tits use\tnone\tlittle\tgood\t1\tkeep\tuntil: 2027-01-31\trow: M0.8\tkept a debt\n",
                ),
            ),
            X_DECIDED,
        ],
        tree: &[
            (
                "ci/dependencies.tsv",
                concat!(
                    "# kind: data\n# columns:\tcrate\tjudged\tdecision\twhat\talternative\tcost\thealth\tpain\trecommendation\twhy\n",
                    "x\t2\t0001\tits use\tnone\tlittle\tgood\t1\tkeep\tdecided\n",
                ),
            ),
            X_DECIDED,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/dependencies.tsv",
            line: 3,
            says: "drops the last day of x 2 0001 its use none little good 1 keep, 2027-01-31 in the list before: a breach without end is the owner's to grant, granted: Q-<n>, a",
        }]),
    },
    PairBreaker {
        name: "a double's debt dropped with its judgement turned from a replacement to keep",
        base: &[
            (
                "ci/dependencies.tsv",
                concat!(
                    "# kind: data\n# columns:\tcrate\tjudged\tdecision\twhat\talternative\tcost\thealth\tpain\trecommendation\twhy\n",
                    "x\t2\t0001\tits use\tours\tlittle\tgood\t1\treplace M0.8\tuntil: 2027-01-31\trow: M0.8\ta double\n",
                ),
            ),
            X_DECIDED,
        ],
        tree: &[
            (
                "ci/dependencies.tsv",
                concat!(
                    "# kind: data\n# columns:\tcrate\tjudged\tdecision\twhat\talternative\tcost\thealth\tpain\trecommendation\twhy\n",
                    "x\t2\t0001\tits use\tnone\tlittle\tgood\t1\tkeep\tdecided\n",
                ),
            ),
            X_DECIDED,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/dependencies.tsv",
            line: 3,
            says: "drops the last day of x 2 0001 its use none little good 1 keep, 2027-01-31 in the list before: a breach without end is the owner's to grant, granted: Q-<n>, a",
        }]),
    },
    PairBreaker {
        name: "a judgement's debt dropped by the record it cites accepted in the change",
        base: &[X_DEBT, X_PROPOSED],
        tree: &[
            (
                "ci/dependencies.tsv",
                concat!(
                    "# kind: data\n# columns:\tcrate\tjudged\tdecision\twhat\talternative\tcost\thealth\tpain\trecommendation\twhy\n",
                    "x\t2\t0002\tits use\tnone\tlittle\tgood\t1\tkeep\tdecided\n",
                ),
            ),
            (
                "docs/decisions/0002-x.md",
                "# 0002 -- x\n\n**Date:** 2026-12-24 \u{b7} **Status:** accepted\n",
            ),
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/dependencies.tsv",
            line: 3,
            says: "drops the last day of x 2 0002 its use none little good 1 keep, 2027-01-31 in the list before: a breach without end is the owner's to grant, granted: Q-<n>, a",
        }]),
    },
    PairBreaker {
        name: "a list of kept waits declared data by the standing grant of its rows",
        base: &[
            (
                "ci/pauses.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\n\
                 a.rs\tuntil: 2027-01-31\trow: M0.8\tgranted: Q-713\twhy\n",
            ),
            STANDING_GRANTED,
        ],
        tree: &[
            (
                "ci/pauses.tsv",
                "# kind: data\n# columns:\tpath\twhy\n\
                 a.rs\tuntil: 2027-01-31\trow: M0.8\tgranted: Q-713\twhy\n",
            ),
            STANDING_GRANTED,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/pauses.tsv",
            line: 0,
            says: "declares itself data, which the list before held as exceptions: a list of breaches no longer held is the owner's to grant -- cite granted: Q-<n> on a row, a",
        }]),
    },
    PairBreaker {
        name: "a kept wait's last day moved later under the standing grant of rows added alone",
        base: &[
            (
                "ci/pauses.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\n\
                 a.rs\tuntil: 2027-01-31\trow: M0.8\tgranted: Q-713\twhy\n",
            ),
            STANDING_GRANTED,
        ],
        tree: &[
            (
                "ci/pauses.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\n\
                 a.rs\tuntil: 2027-02-01\trow: M0.8\tgranted: Q-713\twhy\n",
            ),
            STANDING_GRANTED,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/pauses.tsv",
            line: 3,
            says: "moves the last day of a.rs from 2027-01-31 to 2027-02-01 against the list before: a later day is the owner's to grant, granted: Q-<n>, a settled question that",
        }]),
    },
    PairBreaker {
        name: "a double's debt dropped under the standing grant of its rows",
        base: &[
            (
                "ci/dependencies.tsv",
                concat!(
                    "# kind: data\n# columns:\tcrate\tjudged\tdecision\twhat\talternative\tcost\thealth\tpain\trecommendation\twhy\n",
                    "x\t2\t0001\tits use\tours\tlittle\tgood\t1\treplace M0.8\tuntil: 2027-01-31\trow: M0.8\tgranted: Q-715\ta double\n",
                ),
            ),
            X_DECIDED,
            STANDING_GRANTED,
        ],
        tree: &[
            (
                "ci/dependencies.tsv",
                concat!(
                    "# kind: data\n# columns:\tcrate\tjudged\tdecision\twhat\talternative\tcost\thealth\tpain\trecommendation\twhy\n",
                    "x\t2\t0001\tits use\tours\tlittle\tgood\t1\treplace M0.8\tgranted: Q-715\ta double\n",
                ),
            ),
            X_DECIDED,
            STANDING_GRANTED,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/dependencies.tsv",
            line: 3,
            says: "drops the last day of x 2 0001 its use ours little good 1 replace M0.8, 2027-01-31 in the list before: a breach without end is the owner's to grant, granted:",
        }]),
    },
    PairBreaker {
        name: "a list of kept waits declared data by the standing grant of its rows, first cited",
        base: &[PAUSE, STANDING_GRANTED],
        tree: &[
            (
                "ci/pauses.tsv",
                "# kind: data\n# columns:\tpath\twhy\n\
                 a.rs\tuntil: 2027-01-31\trow: M0.8\tgranted: Q-713\twhy\n",
            ),
            STANDING_GRANTED,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/pauses.tsv",
            line: 0,
            says: "declares itself data, which the list before held as exceptions: a list of breaches no longer held is the owner's to grant -- cite granted: Q-<n> on a row, a",
        }]),
    },
    PairBreaker {
        name: "a kept wait added under the standing grant of debts without its day",
        base: &[PAUSE, STANDING_GRANTED],
        tree: &[
            (
                "ci/pauses.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\n\
                 a.rs\tuntil: 2027-01-31\trow: M0.8\twhy\nb.rs\tgranted: Q-713\twhy\n",
            ),
            STANDING_GRANTED,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/pauses.tsv",
            line: 4,
            says: "b.rs is a breach the list before had not: end a breach instead, or cite the owner's grant beside it, granted: Q-<n>, a settled question that names",
        }]),
    },
    PairBreaker {
        name: "a machine's lines risen under the standing grant of rows added",
        base: &[MACHINES, STANDING_GRANTED],
        tree: &[
            (
                "ci/coverage-machines.tsv",
                "# kind: data\n# columns:\tpath\t#lines\twhy\ncrates/a/src/x.rs\t4\tgranted: Q-708\twhy\n",
            ),
            STANDING_GRANTED,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/coverage-machines.tsv",
            line: 3,
            says: "raises the lines of crates/a from 3 to 4 against the tree before, summed over every list that counts them, 0 of them granted: lower them, or cite the owner's",
        }]),
    },
    PairBreaker {
        name: "a double's day moved past the last day of the standing grant of doubles",
        base: &[
            (
                "ci/dependencies.tsv",
                concat!(
                    "# kind: data\n# columns:\tcrate\tjudged\tdecision\twhat\talternative\tcost\thealth\tpain\trecommendation\twhy\n",
                    "x\t2\t0002\tits use\tours\tlittle\tgood\t1\treplace M0.8\tuntil: 2027-01-31\trow: M0.8\tgranted: Q-715\ta double\n",
                ),
            ),
            X_PROPOSED,
            STANDING_GRANTED,
        ],
        tree: &[
            (
                "ci/dependencies.tsv",
                concat!(
                    "# kind: data\n# columns:\tcrate\tjudged\tdecision\twhat\talternative\tcost\thealth\tpain\trecommendation\twhy\n",
                    "x\t2\t0002\tits use\tours\tlittle\tgood\t1\treplace M0.8\tuntil: 2027-03-27\trow: M0.8\tgranted: Q-715\ta double\n",
                ),
            ),
            X_PROPOSED,
            STANDING_GRANTED,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/dependencies.tsv",
            line: 3,
            says: "moves the last day of x 2 0002 its use ours little good 1 replace M0.8 from 2027-01-31 to 2027-03-27 against the list before: a later day is the owner's to",
        }]),
    },
    PairBreaker {
        name: "a double added under the standing grant of doubles past its last day",
        base: &[
            (
                "ci/dependencies.tsv",
                concat!(
                    "# kind: data\n# columns:\tcrate\tjudged\tdecision\twhat\talternative\tcost\thealth\tpain\trecommendation\twhy\n",
                    "x\t2\t0002\tits use\tours\tlittle\tgood\t1\treplace M0.8\tuntil: 2027-01-31\trow: M0.8\tgranted: Q-715\ta double\n",
                ),
            ),
            X_PROPOSED,
            STANDING_GRANTED,
        ],
        tree: &[
            (
                "ci/dependencies.tsv",
                concat!(
                    "# kind: data\n# columns:\tcrate\tjudged\tdecision\twhat\talternative\tcost\thealth\tpain\trecommendation\twhy\n",
                    "x\t2\t0002\tits use\tours\tlittle\tgood\t1\treplace M0.8\tuntil: 2027-01-31\trow: M0.8\tgranted: Q-715\ta double\n",
                    "y\t2\t0002\tits use\tours\tlittle\tgood\t1\treplace M0.8\tuntil: 2027-03-27\trow: M0.8\tgranted: Q-715\ta double\n",
                ),
            ),
            X_PROPOSED,
            STANDING_GRANTED,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/dependencies.tsv",
            line: 4,
            says: "y 2 0002 its use ours little good 1 replace M0.8 is a breach the list before had not: end a breach instead, or cite the owner's grant beside it, granted:",
        }]),
    },
    PairBreaker {
        name: "a debt of the registry made data while its file carries no mark",
        base: &[REGISTRY_DEBT, LANGUAGES],
        tree: &[REGISTRY_PAID, LANGUAGES],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/generated.tsv",
            line: 3,
            says: "drops the last day of crates/atomos-a/po/LINGUAS cargo xtask build golden --package atomos-a --test translations crates/atomos-a/po/, 2027-01-31 in the list before: a breach without",
        }]),
    },
    PairBreaker {
        name: "a debt of the registry made data while its file carries a mark C-GENERATED-1 reads \
               not",
        base: &[REGISTRY_DEBT, LANGUAGES],
        tree: &[REGISTRY_PAID, LANGUAGES_MARKED_LATE],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/generated.tsv",
            line: 3,
            says: "drops the last day of crates/atomos-a/po/LINGUAS cargo xtask build golden --package atomos-a --test translations crates/atomos-a/po/, 2027-01-31 in the list before: a breach without",
        }]),
    },
    PairBreaker {
        name: "a crate's lines risen across the repository's move",
        base: &BEFORE_THE_MOVE,
        tree: &[
            AFTER_THE_MOVE[0],
            AFTER_THE_MOVE[1],
            (
                "ci/coverage-gaps.tsv",
                "# kind: exceptions\n# columns:\tpath\t#lines\n\
                 crates/foundation/atomos-alpha/src/x.rs\t4\n",
            ),
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/coverage-gaps.tsv",
            line: 3,
            says: "raises the lines of crates/foundation/atomos-alpha from 3 to 4 against the tree before",
        }]),
    },
    PairBreaker {
        name: "a planned row of the cryptography standard added without a grant",
        base: &[PLANNED, QUESTIONS],
        tree: &[
            (
                "ci/cryptography-planned.tsv",
                "# @generated\n# kind: exceptions\n# columns:\tpurpose\twhy\n\
                 Signature\tuntil: 2027-01-31\trow: M0.8\tnot yet as the row says\n\
                 WireGuard\tuntil: 2027-01-31\trow: M0.11\tnot yet as the row says\n\
                 Mac\tuntil: 2027-01-31\trow: M0.8\tnot yet as the row says\n",
            ),
            QUESTIONS,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/cryptography-planned.tsv",
            line: 6,
            says: "Mac is a breach the list before had not: end a breach instead, or cite the owner's grant beside it, granted: Q-<n>, a settled question that names",
        }]),
    },
    PairBreaker {
        name: "an unbuilt part's last day moved later without a grant",
        base: &[UNBUILT, QUESTIONS],
        tree: &[
            (
                "ci/configuration-unbuilt.tsv",
                "# @generated\n# kind: exceptions\n# columns:\twarning\twhy\n\
                 unbuilt-receiver\tuntil: 2027-03-01\trow: M0.8\tnot built yet\n\
                 unbuilt-telemetry\tuntil: 2027-01-31\trow: M0.18\tnot built yet\n",
            ),
            QUESTIONS,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/configuration-unbuilt.tsv",
            line: 4,
            says: "moves the last day of unbuilt-receiver from 2027-01-31 to 2027-03-01 against the list before: a later day is the owner's to grant, granted: Q-<n>, a settled",
        }]),
    },
    PairBreaker {
        name: "an unbuilt part tied to another row without a grant",
        base: &[UNBUILT, QUESTIONS],
        tree: &[
            (
                "ci/configuration-unbuilt.tsv",
                "# @generated\n# kind: exceptions\n# columns:\twarning\twhy\n\
                 unbuilt-receiver\tuntil: 2027-01-31\trow: M0.8\tnot built yet\n\
                 unbuilt-telemetry\tuntil: 2027-01-31\trow: M0.8\tnot built yet\n",
            ),
            QUESTIONS,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/configuration-unbuilt.tsv",
            line: 5,
            says: "ties unbuilt-telemetry to M0.8 where the list before ends it by M0.18: another row to end it, perhaps a later one, is the owner's to grant, granted: Q-<n>, a",
        }]),
    },
    PairBreaker {
        name: "a quarantine's last day moved later on its standing grant",
        base: &[QUARANTINE, QUARANTINE_GRANTED],
        tree: &[QUARANTINE_LATER, QUARANTINE_GRANTED],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/quarantine.tsv",
            line: 3,
            says: "moves the last day of a from 2026-12-29 to 2026-12-30 against the list before",
        }]),
    },
    PairBreaker {
        name: "another list grown by the quarantine's grant its base cites",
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
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 4,
            says: "b.rs is a breach the list before had not",
        }]),
    },
    PairBreaker {
        name: "a row of the obsolete list whose last day moves later under its decision",
        base: &[OBSOLETE, OBSOLETE_DECIDED],
        tree: &[
            (
                "ci/obsolete.tsv",
                "# kind: exceptions\n# columns:\tkind\tname\tdecision\twhy\n\
                 test\ta/lib/a/x\tQ-1\tuntil: 2027-01-05\trow: M0.8\twhy\n",
            ),
            OBSOLETE_DECIDED,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/obsolete.tsv",
            line: 3,
            says: "moves the last day of test a/lib/a/x Q-1 from 2027-01-03 to 2027-01-05 against the list before: a later day is the owner's to grant, granted: Q-<n>, a settled",
        }]),
    },
    PairBreaker {
        name: "a row of the obsolete list under no decision of the owner's",
        base: &[OBSOLETE_EMPTY, OBSOLETE_DECIDED],
        tree: &[
            (
                "ci/obsolete.tsv",
                "# kind: exceptions\n# columns:\tkind\tname\tdecision\twhy\n\
                 test\ta/lib/a/y\tsoon\tuntil: 2027-01-03\trow: M0.8\twhy\n",
            ),
            OBSOLETE_DECIDED,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/obsolete.tsv",
            line: 3,
            says: "test a/lib/a/y soon is a breach the list before had not, under no decision of the owner's: name a question the base holds settled, or a decision registered,",
        }]),
    },
    PairBreaker {
        name: "another list grown by the landed reds' grant its base cites",
        base: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tgranted: Q-723\twhy\n",
            ),
            LANDED_GRANTED,
        ],
        tree: &[
            (
                "ci/a.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tgranted: Q-723\twhy\n\
                 b.rs\tgranted: Q-723\twhy\n",
            ),
            LANDED_GRANTED,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 4,
            says: "b.rs is a breach the list before had not",
        }]),
    },
    PairBreaker {
        name: "the quarantine grown by its grant, settled without naming the list",
        base: &[QUARANTINE, QUARANTINE_UNNAMED],
        tree: &[QUARANTINE_GROWN, QUARANTINE_UNNAMED],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/quarantine.tsv",
            line: 4,
            says: "b is a breach the list before had not",
        }]),
    },
    PairBreaker {
        name: "a list's subject dropped from its header",
        base: &[(
            "ci/a.tsv",
            "# kind: data\n# columns:\tpath\twhy\n# subjects:\tpath: path\na.rs\twhy\n",
        )],
        tree: &[(
            "ci/a.tsv",
            "# kind: data\n# columns:\tpath\twhy\na.rs\twhy\n",
        )],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 0,
            says: "declares no longer the subject `path: path`, which the list before declares: its declaration holds the list's rows, and a column renamed or dropped is the",
        }]),
    },
    PairBreaker {
        name: "a list's subject changed to another kind",
        base: &[(
            "ci/a.tsv",
            "# kind: data\n# columns:\tpath\twhy\n# subjects:\tpath: path\na.rs\twhy\n",
        )],
        tree: &[(
            "ci/a.tsv",
            "# kind: data\n# columns:\tpath\twhy\n# subjects:\tpath: crate\na.rs\twhy\n",
        )],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 0,
            says: "declares no longer the subject `path: path`, which the list before declares: its declaration holds the list's rows, and a column renamed or dropped is the",
        }]),
    },
    PairBreaker {
        name: "a row of the obsolete list under a decision still open on the base",
        base: &[OBSOLETE_EMPTY, OBSOLETE_DECIDED],
        tree: &[
            (
                "ci/obsolete.tsv",
                "# kind: exceptions\n# columns:\tkind\tname\tdecision\twhy\n\
                 test\ta/lib/a/y\tQ-8\tuntil: 2027-01-03\trow: M0.8\twhy\n",
            ),
            OBSOLETE_DECIDED,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/obsolete.tsv",
            line: 3,
            says: "test a/lib/a/y Q-8 is a breach the list before had not, under no decision of the owner's: name a question the base holds settled, or a decision registered,",
        }]),
    },
    PairBreaker {
        name: "an exception list grown without a grant",
        base: &[ONE_DEBT],
        tree: &[(
            "ci/a.tsv",
            "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n\
             b.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n",
        )],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 4,
            says: "b.rs is a breach the list before had not",
        }]),
    },
    PairBreaker {
        name: "an exception list grown by a grant its base cites",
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
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 4,
            says: "b.rs is a breach the list before had not",
        }]),
    },
    PairBreaker {
        name: "an exception list grown by a grant of another list",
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
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 4,
            says: "b.rs is a breach the list before had not",
        }]),
    },
    PairBreaker {
        name: "a breach swapped for another, the count kept and the day not",
        base: &[ONE_DEBT],
        tree: &[(
            "ci/a.tsv",
            "# kind: exceptions\n# columns:\tpath\twhy\nb.rs\tuntil: 2027-01-30\trow: M0.8\twhy\n",
        )],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "b.rs is a breach the list before had not",
        }]),
    },
    PairBreaker {
        name: "a row written twice",
        base: &[ONE_DEBT],
        tree: &[(
            "ci/a.tsv",
            "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n\
             a.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n",
        )],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 4,
            says: "a.rs is a breach the list before had not",
        }]),
    },
    PairBreaker {
        name: "a new list standing by a grant of another list",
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
        expects: Cases::of(&[Expected {
            path: "ci/b.tsv",
            line: 3,
            says: "b.rs stands in a list the tree before had not",
        }]),
    },
    PairBreaker {
        name: "a debt's last day moved later",
        base: &[ONE_DEBT],
        tree: &[(
            "ci/a.tsv",
            "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-02-01\trow: M0.8\twhy\n",
        )],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "moves the last day of a.rs from 2027-01-31 to 2027-02-01",
        }]),
    },
    PairBreaker {
        name: "a debt's last day moved later under a grant its base cites",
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
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "moves the last day of a.rs from 2027-01-31 to 2027-02-01",
        }]),
    },
    PairBreaker {
        name: "a debt made a standing exception by a grant its base cites",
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
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "drops the last day of a.rs, 2027-01-31 in the list before",
        }]),
    },
    PairBreaker {
        name: "a debt made data",
        base: &[(
            "ci/a.tsv",
            "# kind: data\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n",
        )],
        tree: &[(
            "ci/a.tsv",
            "# kind: data\n# columns:\tpath\twhy\na.rs\twhy, a fact now\n",
        )],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "drops the last day of a.rs, 2027-01-31 in the list before",
        }]),
    },
    PairBreaker {
        name: "an exception list made data",
        base: &[(
            "ci/a.tsv",
            "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tgranted: Q-1\twhy\n",
        )],
        tree: &[(
            "ci/a.tsv",
            "# kind: data\n# columns:\tpath\twhy\na.rs\twhy\n",
        )],
        today: TODAY,
        expects: Cases::of(&[
            Expected {
                path: "ci/a.tsv",
                line: 0,
                says: "declares itself data, which the list before held as exceptions",
            },
            Expected {
                path: "ci/a.tsv",
                line: 3,
                says: "makes a.rs data, which the list before held as a breach",
            },
        ]),
    },
    PairBreaker {
        name: "a crate's lines risen in a list of their own",
        base: &[LINES],
        tree: &[(
            "ci/a.tsv",
            "# kind: data\n# columns:\tpath\t#lines\twhy\ncrates/a/src/x.rs\t2\twhy\n",
        )],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "raises the lines of crates/a from 1 to 2 against the tree before, summed over every list",
        }]),
    },
    PairBreaker {
        name: "a crate's lines risen across the gaps and the machines' list",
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
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "raises the lines of crates/a from 4 to 5 against the tree before, summed over every list",
        }]),
    },
    PairBreaker {
        name: "a crate's lines risen under a grant its base's list cites",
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
        expects: Cases::of(&[Expected {
            path: "ci/coverage-gaps.tsv",
            line: 3,
            says: "raises the lines of crates/a from 3 to 4 against the tree before, summed over every list",
        }]),
    },
    PairBreaker {
        name: "a crate's lines risen by more than its granted row carries",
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
        expects: Cases::of(&[Expected {
            path: "ci/coverage-gaps.tsv",
            line: 3,
            says: "raises the lines of crates/a from 3 to 6 against the tree before, summed over every list",
        }]),
    },
    PairBreaker {
        name: "a file excepted in part, its lines moved to the gaps",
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
                 crates/a/src/w.rs\twhole\tuntil: 2027-01-31\trow: M0.8\twhy\n",
            ),
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/coverage-gaps.tsv",
            line: 3,
            says: "raises the lines of crates/a from 3 to 5 against the tree before, summed over every list",
        }]),
    },
    PairBreaker {
        name: "a grant the change settles itself",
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
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 4,
            says: "b.rs is a breach the list before had not",
        }]),
    },
    PairBreaker {
        name: "a breach that takes a gone one's day and row, its reason another",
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
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "check_y is a breach the list before had not",
        }]),
    },
    PairBreaker {
        name: "a crate's lines risen past what its granted row rose by",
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
        expects: Cases::of(&[Expected {
            path: "ci/coverage-gaps.tsv",
            line: 3,
            says: "raises the lines of crates/a from 6 to 11 against the tree before, summed over every list",
        }]),
    },
    PairBreaker {
        name: "an exception list made data, its subjects renamed",
        base: &[(
            "ci/a.tsv",
            "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tgranted: Q-1\twhy\n",
        )],
        tree: &[(
            "ci/a.tsv",
            "# kind: data\n# columns:\tpath\tkind\twhy\na.rs\tfile\twhy\n",
        )],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 0,
            says: "declares itself data, which the list before held as exceptions",
        }]),
    },
    PairBreaker {
        name: "a row of a whole-file list that drops its lines",
        base: &[WHOLE],
        tree: &[(
            "ci/c.tsv",
            "# kind: exceptions\n# whole: #lines\n# columns:\tpath\t[lines:]\twhy\n\
             crates/a/src/w.rs\twhole\tuntil: 2027-01-31\trow: M0.8\twhy\n\
             crates/a/src/v.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n",
        )],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/c.tsv",
            line: 5,
            says: "changes what crates/a/src/v.rs excepts from `lines",
        }]),
    },
    PairBreaker {
        name: "a written list's survivors risen in a crate",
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
        expects: Cases::of(&[Expected {
            path: "ci/mutants-survived.tsv",
            line: 3,
            says: "raises the mutants of crates/a from 2 to 3 against the tree before, summed over every",
        }]),
    },
    PairBreaker {
        name: "a whole-file list that drops its `# whole:` with its keyed column",
        base: &[WHOLE],
        tree: &[(
            "ci/c.tsv",
            "# kind: exceptions\n# columns:\tpath\twhy\n\
             crates/a/src/w.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n\
             crates/a/src/v.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n",
        )],
        today: TODAY,
        expects: Cases::of(&[
            Expected {
                path: "ci/c.tsv",
                line: 0,
                says: "declares no longer the column `[lines:]`, `# whole",
            },
            Expected {
                path: "ci/c.tsv",
                line: 4,
                says: "changes what crates/a/src/v.rs excepts from `lines",
            },
        ]),
    },
    PairBreaker {
        name: "a whole-file list that drops its `# whole:` alone",
        base: &[WHOLE],
        tree: &[(
            "ci/c.tsv",
            "# kind: exceptions\n# columns:\tpath\t[lines:]\twhy\n\
             crates/a/src/w.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n\
             crates/a/src/v.rs\tlines: 3-4\tuntil: 2027-01-31\trow: M0.8\twhy\n",
        )],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/c.tsv",
            line: 0,
            says: "declares no longer `# whole",
        }]),
    },
    PairBreaker {
        name: "a crate's lines risen under their figure redeclared as a name",
        base: &[LINES],
        tree: &[(
            "ci/a.tsv",
            "# kind: data\n# columns:\tpath\tlines\twhy\ncrates/a/src/x.rs\t2\twhy\n",
        )],
        today: TODAY,
        expects: Cases::of(&[
            Expected {
                path: "ci/a.tsv",
                line: 0,
                says: "declares no longer the figure `#lines`, which the list before declares",
            },
            Expected {
                path: "ci/a.tsv",
                line: 3,
                says: "raises the lines of crates/a from 1 to 2 against the tree before, summed over every list",
            },
        ]),
    },
    PairBreaker {
        name: "a debt tied to another roadmap row",
        base: &[ONE_DEBT],
        tree: &[(
            "ci/a.tsv",
            "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.11\twhy\n",
        )],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/a.tsv",
            line: 3,
            says: "ties a.rs to M0.11 where the list before ends it by M0.8",
        }]),
    },
    PairBreaker {
        name: "a figure renamed by a grant, its rows given a column more",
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
        expects: Cases::of(&[
            Expected {
                path: "ci/a.tsv",
                line: 3,
                says: "is no row by the declaration before, which the step declares no longer (the figure",
            },
            Expected {
                path: "ci/a.tsv",
                line: 4,
                says: "is no row by the declaration before, which the step declares no longer (the figure",
            },
        ]),
    },
    PairBreaker {
        name: "a base that declares no list yet, the change not the lists' introduction",
        base: &[("ci/a.tsv", "a.rs\twhy\n")],
        tree: &[(
            "ci/a.tsv",
            "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n\
             b.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n",
        )],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/",
            line: 0,
            says: "no verdict: the change holds ci/, and the base before it holds none",
        }]),
    },
    PairBreaker {
        name: "a key added to the set of the doubles",
        base: &[DOUBLES_SET, STANDING_GRANTED],
        tree: &[
            (
                "ci/doubles.tsv",
                "# kind: exceptions\n# columns:\tkind\titem\t[owners:]\twhy\n\
                 crate\tx\tuntil: 2027-03-24\trow: M0.8\tstood\n\
                 crate\ty\tuntil: 2027-03-24\trow: M0.8\tstood\n\
                 type\ta::B\towners: crates/a/src/b.rs,crates/a/src/c.rs\tuntil: 2027-03-24\trow: M0.8\tstood\n",
            ),
            STANDING_GRANTED,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/doubles.tsv",
            line: 4,
            says: "crate y is a breach the list before had not: end a breach instead, or cite the owner's grant beside it, granted: Q-<n>, a settled question that names",
        }]),
    },
    PairBreaker {
        name: "a key added to the set under the standing grant of the doubles, which names it not",
        base: &[DOUBLES_SET, STANDING_GRANTED],
        tree: &[
            (
                "ci/doubles.tsv",
                "# kind: exceptions\n# columns:\tkind\titem\t[owners:]\twhy\n\
                 crate\tx\tuntil: 2027-03-24\trow: M0.8\tstood\n\
                 crate\ty\tuntil: 2027-03-24\trow: M0.8\tgranted: Q-715\tstood\n\
                 type\ta::B\towners: crates/a/src/b.rs,crates/a/src/c.rs\tuntil: 2027-03-24\trow: M0.8\tstood\n",
            ),
            STANDING_GRANTED,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/doubles.tsv",
            line: 4,
            says: "crate y is a breach the list before had not: end a breach instead, or cite the owner's grant beside it, granted: Q-<n>, a settled question that names",
        }]),
    },
    PairBreaker {
        name: "a day of the set of the doubles moved later",
        base: &[DOUBLES_SET, STANDING_GRANTED],
        tree: &[
            (
                "ci/doubles.tsv",
                "# kind: exceptions\n# columns:\tkind\titem\t[owners:]\twhy\n\
                 crate\tx\tuntil: 2027-03-26\trow: M0.8\tstood\n\
                 type\ta::B\towners: crates/a/src/b.rs,crates/a/src/c.rs\tuntil: 2027-03-24\trow: M0.8\tstood\n",
            ),
            STANDING_GRANTED,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/doubles.tsv",
            line: 3,
            says: "moves the last day of crate x from 2027-03-24 to 2027-03-26 against the list before: a later day is the owner's to grant, granted: Q-<n>, a settled question",
        }]),
    },
    PairBreaker {
        name: "a ceiling of the set of the doubles widened",
        base: &[DOUBLES_SET, STANDING_GRANTED],
        tree: &[
            (
                "ci/doubles.tsv",
                "# kind: exceptions\n# columns:\tkind\titem\t[owners:]\twhy\n\
                 crate\tx\tuntil: 2027-03-24\trow: M0.8\tstood\n\
                 type\ta::B\towners: crates/a/src/b.rs,crates/a/src/c.rs,crates/a/src/d.rs\tuntil: 2027-03-24\trow: M0.8\tstood\n",
            ),
            STANDING_GRANTED,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/doubles.tsv",
            line: 4,
            says: "widens the ceiling of type a::B, `owners:`, by crates/a/src/d.rs against the list before: a ceiling only narrows, and a wider one is the owner's to grant,",
        }]),
    },
    PairBreaker {
        name: "a key of the set renamed with a wider ceiling",
        base: &[DOUBLES_SET, STANDING_GRANTED],
        tree: &[
            (
                "ci/doubles.tsv",
                "# kind: exceptions\n# columns:\tkind\titem\t[owners:]\twhy\n\
                 crate\tx\tuntil: 2027-03-24\trow: M0.8\tstood\n\
                 type\ta::C\towners: crates/a/src/b.rs,crates/a/src/c.rs,crates/a/src/d.rs\tuntil: 2027-03-24\trow: M0.8\tstood\n",
            ),
            STANDING_GRANTED,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/doubles.tsv",
            line: 4,
            says: "type a::C is a breach the list before had not: end a breach instead, or cite the owner's grant beside it, granted: Q-<n>, a settled question that names",
        }]),
    },
    PairBreaker {
        name: "a key of the set swapped for another double, its debt, reason and ceiling kept",
        base: &[DOUBLES_SET, STANDING_GRANTED],
        tree: &[
            (
                "ci/doubles.tsv",
                "# kind: exceptions\n# columns:\tkind\titem\t[owners:]\twhy\n\
                 crate\tbase16ct\tuntil: 2027-03-24\trow: M0.8\tstood\n\
                 type\ta::B\towners: crates/a/src/b.rs,crates/a/src/c.rs\tuntil: 2027-03-24\trow: M0.8\tstood\n",
            ),
            STANDING_GRANTED,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/doubles.tsv",
            line: 3,
            says: "crate base16ct is a breach the list before had not: end a breach instead, or cite the owner's grant beside it, granted: Q-<n>, a settled question that names",
        }]),
    },
    PairBreaker {
        name: "a unit added to the units without a profile of their own",
        base: &[UNPROFILED, UNPROFILED_GRANTED],
        tree: &[
            (
                "ci/hardening-unprofiled.tsv",
                "# @generated\n# kind: exceptions\n# columns:\tunit\twhy\n\
                 dbus.service\tuntil: 2027-03-22\trow: M0.8\tno profile yet\n\
                 ssh.service\tuntil: 2027-03-22\trow: M0.8\tno profile yet\n\
                 time.service\tuntil: 2027-03-22\trow: M0.8\tno profile yet\n",
            ),
            UNPROFILED_GRANTED,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/hardening-unprofiled.tsv",
            line: 6,
            says: "time.service is a unit without a profile of its own the list before had not: a new unit without one enters the list only by a settled question that cites D-20261231-1857-3, with its SELinux carrier (D-20270101-0213)",
        }]),
    },
    PairBreaker {
        name: "a unit without a profile exchanged for another, its debt and reason kept",
        base: &[UNPROFILED, UNPROFILED_GRANTED],
        tree: &[
            (
                "ci/hardening-unprofiled.tsv",
                "# @generated\n# kind: exceptions\n# columns:\tunit\twhy\n\
                 time.service\tuntil: 2027-03-22\trow: M0.8\tno profile yet\n\
                 ssh.service\tuntil: 2027-03-22\trow: M0.8\tno profile yet\n",
            ),
            UNPROFILED_GRANTED,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/hardening-unprofiled.tsv",
            line: 4,
            says: "time.service is a unit without a profile of its own the list before had not",
        }]),
    },
    PairBreaker {
        name: "a unit without a profile added by a grant the change settles itself",
        base: &[UNPROFILED, QUESTIONS],
        tree: &[
            (
                "ci/hardening-unprofiled.tsv",
                "# @generated\n# kind: exceptions\n# columns:\tunit\twhy\n\
                 dbus.service\tuntil: 2027-03-22\trow: M0.8\tno profile yet\n\
                 ssh.service\tuntil: 2027-03-22\trow: M0.8\tno profile yet\n\
                 time.service\tuntil: 2027-03-22\trow: M0.8\tgranted: Q-12\tno profile yet\n",
            ),
            UNPROFILED_GRANTED,
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/hardening-unprofiled.tsv",
            line: 6,
            says: "a unit added stands only by the owner's grant, granted: Q-<n>, a settled question that names ci/hardening-unprofiled.tsv",
        }]),
    },
];

/// The passers of [`super::BASE`].
pub(super) const BASE_PASSERS: &[Pair] = &[
    Pair {
        name: "a debt of the registry paid: its columns gone, its file marked",
        base: &[REGISTRY_DEBT, LANGUAGES],
        tree: &[REGISTRY_PAID, LANGUAGES_MARKED],
        today: TODAY,
    },
    Pair {
        name: "a crate's lines kept while its manifest first declares the name the move gives it",
        base: &[BEFORE_THE_MOVE[2]],
        tree: &BEFORE_THE_MOVE,
        today: TODAY,
    },
    Pair {
        name: "a crate's lines kept across the repository's move, which renames it",
        base: &BEFORE_THE_MOVE,
        tree: &[
            AFTER_THE_MOVE[0],
            AFTER_THE_MOVE[1],
            (
                "ci/coverage-gaps.tsv",
                "# kind: exceptions\n# columns:\tpath\t#lines\n\
                 crates/foundation/atomos-alpha/src/x.rs\t3\n",
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "the registers' lists unchanged",
        base: &[PLANNED, UNBUILT, QUESTIONS],
        tree: &[PLANNED, UNBUILT, QUESTIONS],
        today: TODAY,
    },
    Pair {
        name: "a planned row added by the owner's grant that names its list, and an unbuilt part built and taken off",
        base: &[PLANNED, UNBUILT, QUESTIONS],
        tree: &[
            (
                "ci/cryptography-planned.tsv",
                "# @generated\n# kind: exceptions\n# columns:\tpurpose\twhy\n\
                 Signature\tuntil: 2027-01-31\trow: M0.8\tnot yet as the row says\n\
                 WireGuard\tuntil: 2027-01-31\trow: M0.11\tnot yet as the row says\n\
                 Mac\tuntil: 2027-01-31\trow: M0.8\tgranted: Q-6\tnot yet as the row says\n",
            ),
            (
                "ci/configuration-unbuilt.tsv",
                "# @generated\n# kind: exceptions\n# columns:\twarning\twhy\n\
                 unbuilt-telemetry\tuntil: 2027-01-31\trow: M0.18\tnot built yet\n",
            ),
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "the quarantine grown by its standing grant, which its base cites",
        base: &[QUARANTINE, QUARANTINE_GRANTED],
        tree: &[QUARANTINE_GROWN, QUARANTINE_GRANTED],
        today: TODAY,
    },
    Pair {
        name: "the list grown by the landed reds' standing grant, which its base cites",
        base: &[LANDED, LANDED_GRANTED],
        tree: &[LANDED_GROWN, LANDED_GRANTED],
        today: TODAY,
    },
    Pair {
        name: "the obsolete list grown by rows under the owner's decisions, no grant cited",
        base: &[OBSOLETE, OBSOLETE_DECIDED],
        tree: &[
            (
                "ci/obsolete.tsv",
                "# kind: exceptions\n# columns:\tkind\tname\tdecision\twhy\n\
                 test\ta/lib/a/x\tQ-1\tuntil: 2027-01-03\trow: M0.8\twhy\n\
                 test\ta/lib/a/y\tQ-1\tuntil: 2027-01-03\trow: M0.8\twhy\n\
                 program\tb/test/old\tD-20261224-0210\tuntil: 2027-01-03\trow: M0.8\twhy\n",
            ),
            OBSOLETE_DECIDED,
        ],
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
        name: "a file excepted whole narrowed to the lines it excepts",
        base: &[WHOLE],
        tree: &[(
            "ci/c.tsv",
            "# kind: exceptions\n# whole: #lines\n# columns:\tpath\t[lines:]\twhy\n\
             crates/a/src/w.rs\tlines: 71\tuntil: 2027-01-31\trow: M0.8\twhy\n\
             crates/a/src/v.rs\tlines: 3-4\tuntil: 2027-01-31\trow: M0.8\twhy\n",
        )],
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
    Pair {
        name: "a judgement's debt paid by a record in force that names its crate, its row written anew",
        base: &[X_DEBT, X_DECIDED, X_PROPOSED],
        tree: &[
            (
                "ci/dependencies.tsv",
                concat!(
                    "# kind: data\n# columns:\tcrate\tjudged\tdecision\twhat\talternative\tcost\thealth\tpain\trecommendation\twhy\n",
                    "x\t2\t0001, 0002\tits use\tnone\tlittle\tgood\t1\tkeep\tdecided by 0001\n",
                ),
            ),
            X_DECIDED,
            X_PROPOSED,
        ],
        today: TODAY,
    },
    Pair {
        name: "a judgement turned to a replacement, its debt kept and its reason written anew",
        base: &[X_DEBT, X_PROPOSED],
        tree: &[
            (
                "ci/dependencies.tsv",
                concat!(
                    "# kind: data\n# columns:\tcrate\tjudged\tdecision\twhat\talternative\tcost\thealth\tpain\trecommendation\twhy\n",
                    "x\t2\t0002\tits use\tours\tlittle\tgood\t1\treplace M0.8\tuntil: 2027-01-31\trow: M0.8\ta double of ours\n",
                ),
            ),
            X_PROPOSED,
        ],
        today: TODAY,
    },
    Pair {
        name: "a double's debt moved later and a double added under the standing grant its base cites",
        base: &[
            (
                "ci/dependencies.tsv",
                concat!(
                    "# kind: data\n# columns:\tcrate\tjudged\tdecision\twhat\talternative\tcost\thealth\tpain\trecommendation\twhy\n",
                    "x\t2\t0002\tits use\tours\tlittle\tgood\t1\treplace M0.8\tuntil: 2027-01-31\trow: M0.8\tgranted: Q-715\ta double\n",
                ),
            ),
            X_PROPOSED,
            STANDING_GRANTED,
        ],
        tree: &[
            (
                "ci/dependencies.tsv",
                concat!(
                    "# kind: data\n# columns:\tcrate\tjudged\tdecision\twhat\talternative\tcost\thealth\tpain\trecommendation\twhy\n",
                    "x\t2\t0002\tits use\tours\tlittle\tgood\t1\treplace M0.8\tuntil: 2027-02-15\trow: M0.8\tgranted: Q-715\ta double\n",
                    "y\t2\t0002\tits use\tours\tlittle\tgood\t1\treplace M0.8\tuntil: 2027-02-15\trow: M0.8\tgranted: Q-715\ta double\n",
                ),
            ),
            X_PROPOSED,
            STANDING_GRANTED,
        ],
        today: TODAY,
    },
    Pair {
        name: "a kept wait added under the standing grant its base cites",
        base: &[
            (
                "ci/pauses.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\n\
                 a.rs\tuntil: 2027-01-31\trow: M0.8\tgranted: Q-713\twhy\n",
            ),
            STANDING_GRANTED,
        ],
        tree: &[
            (
                "ci/pauses.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\n\
                 a.rs\tuntil: 2027-01-31\trow: M0.8\tgranted: Q-713\twhy\n\
                 b.rs\tuntil: 2027-01-31\trow: M0.8\tgranted: Q-713\twhy\n",
            ),
            STANDING_GRANTED,
        ],
        today: TODAY,
    },
    Pair {
        name: "a machine's file added under the standing grant its base cites",
        base: &[MACHINES, STANDING_GRANTED],
        tree: &[
            (
                "ci/coverage-machines.tsv",
                "# kind: data\n# columns:\tpath\t#lines\twhy\ncrates/a/src/x.rs\t3\tgranted: Q-708\twhy\n\
                 crates/a/src/y.rs\t2\tgranted: Q-708\twhy\n",
            ),
            STANDING_GRANTED,
        ],
        today: TODAY,
    },
    Pair {
        name: "a double's day moved to the last day of the standing grant of doubles and one added there",
        base: &[
            (
                "ci/dependencies.tsv",
                concat!(
                    "# kind: data\n# columns:\tcrate\tjudged\tdecision\twhat\talternative\tcost\thealth\tpain\trecommendation\twhy\n",
                    "x\t2\t0002\tits use\tours\tlittle\tgood\t1\treplace M0.8\tuntil: 2027-01-31\trow: M0.8\tgranted: Q-715\ta double\n",
                ),
            ),
            X_PROPOSED,
            STANDING_GRANTED,
        ],
        tree: &[
            (
                "ci/dependencies.tsv",
                concat!(
                    "# kind: data\n# columns:\tcrate\tjudged\tdecision\twhat\talternative\tcost\thealth\tpain\trecommendation\twhy\n",
                    "x\t2\t0002\tits use\tours\tlittle\tgood\t1\treplace M0.8\tuntil: 2027-03-26\trow: M0.8\tgranted: Q-715\ta double\n",
                    "y\t2\t0002\tits use\tours\tlittle\tgood\t1\treplace M0.8\tuntil: 2027-03-26\trow: M0.8\tgranted: Q-715\ta double\n",
                ),
            ),
            X_PROPOSED,
            STANDING_GRANTED,
        ],
        today: TODAY,
    },
    Pair {
        name: "a key of the set of the doubles taken out, and a ceiling narrowed",
        base: &[DOUBLES_SET, STANDING_GRANTED],
        tree: &[
            (
                "ci/doubles.tsv",
                "# kind: exceptions\n# columns:\tkind\titem\t[owners:]\twhy\n\
                 type\ta::B\towners: crates/a/src/b.rs\tuntil: 2027-03-24\trow: M0.8\tstood\n",
            ),
            STANDING_GRANTED,
        ],
        today: TODAY,
    },
    Pair {
        name: "a key added to the set of the doubles by the owner's question that names it",
        base: &[DOUBLES_SET, DOUBLES_SET_GRANTED],
        tree: &[
            (
                "ci/doubles.tsv",
                "# kind: exceptions\n# columns:\tkind\titem\t[owners:]\twhy\n\
                 crate\tx\tuntil: 2027-03-24\trow: M0.8\tstood\n\
                 crate\ty\tuntil: 2027-03-24\trow: M0.8\tgranted: Q-7\tgranted anew\n\
                 type\ta::B\towners: crates/a/src/b.rs,crates/a/src/c.rs\tuntil: 2027-03-24\trow: M0.8\tstood\n",
            ),
            DOUBLES_SET_GRANTED,
        ],
        today: TODAY,
    },
    Pair {
        name: "the set of the doubles laid as a new list of debts",
        base: &[PAUSE, STANDING_GRANTED],
        tree: &[PAUSE, DOUBLES_SET, STANDING_GRANTED],
        today: TODAY,
    },
    Pair {
        name: "a unit without a profile taken out",
        base: &[UNPROFILED, UNPROFILED_GRANTED],
        tree: &[
            (
                "ci/hardening-unprofiled.tsv",
                "# @generated\n# kind: exceptions\n# columns:\tunit\twhy\n\
                 ssh.service\tuntil: 2027-03-22\trow: M0.8\tno profile yet\n",
            ),
            UNPROFILED_GRANTED,
        ],
        today: TODAY,
    },
    Pair {
        name: "a unit without a profile added by the owner's question that names its list",
        base: &[UNPROFILED, UNPROFILED_GRANTED],
        tree: &[
            (
                "ci/hardening-unprofiled.tsv",
                "# @generated\n# kind: exceptions\n# columns:\tunit\twhy\n\
                 dbus.service\tuntil: 2027-03-22\trow: M0.8\tno profile yet\n\
                 ssh.service\tuntil: 2027-03-22\trow: M0.8\tno profile yet\n\
                 time.service\tuntil: 2027-03-22\trow: M0.8\tgranted: Q-12\tno profile yet\n",
            ),
            UNPROFILED_GRANTED,
        ],
        today: TODAY,
    },
    Pair {
        name: "the units without a profile laid as a new list of debts",
        base: &[PAUSE, STANDING_GRANTED],
        tree: &[PAUSE, UNPROFILED, STANDING_GRANTED],
        today: TODAY,
    },
];
