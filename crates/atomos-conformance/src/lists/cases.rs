// SPDX-License-Identifier: Apache-2.0

//! The cases of the lists' rules: for each way a list or a change breaks
//! them, a breaker each must find, and for each a passer beside it -- the
//! same tree kept -- each must pass. A breaker says what its finding says,
//! in part; a passer says nothing. The day of every case is [`TODAY`],
//! 2026-12-22; its horizon, 92 days ahead, 2027-03-24.

use crate::Pair;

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

/// The owner's questions with Q-12 settled for the units without a profile
/// of their own as the list asks: naming it, citing his answer
/// D-20261231-1857-3 and one of its `SELinux` carriers.
const UNPROFILED_CITED: (&str, &str) = (
    "docs/QUESTIONS.md",
    "| ID | Answer |\n|---|---|\n| Q-12 | a unit more for `ci/hardening-unprofiled.tsv` \
     until SELinux confines it (D-20261231-1857-3; carried by 09-selinuxenforce) |\n",
);

/// The owner's questions with Q-12 settled for the units without a profile
/// of their own, citing his answer but none of its `SELinux` carriers.
const UNPROFILED_UNCARRIED: (&str, &str) = (
    "docs/QUESTIONS.md",
    "| ID | Answer |\n|---|---|\n| Q-12 | a unit more for `ci/hardening-unprofiled.tsv` \
     (D-20261231-1857-3) |\n",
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

/// The list of the technologies' dependents as the base has it, none of
/// its rows granted: a cell of `glib-unix` the grant of the doubles is read
/// onto ([`super::GLIB_UNIX_DEPENDENTS`]), and one it is not -- the same
/// package's in another crate.
const DEPENDENTS: (&str, &str) = (
    "ci/technology-dependents.tsv",
    "# kind: exceptions\n# columns:\tpackage\tdependent\twhy\n\
     glib-unix\tatomos-greeter\tuntil: 2027-01-25\trow: M0.8\tthe toolkit\n\
     glib-unix\tatomos-clocks\tuntil: 2027-01-25\trow: M0.8\tthe toolkit\n",
);

/// The breakers of [`super::ROWS`].
pub(super) const ROWS_BREAKERS: &[Pair] = &[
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
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "no list in ci",
        says: "ci/ holds no list",
        base: &[],
        tree: &[("ci/legacy.sh", ""), ROADMAP, QUESTIONS],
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
            QUESTIONS,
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
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a row without its Done column",
        says: "the roadmap's row M0.12, which ends a.rs, has no Done column",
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
    },
    Pair {
        name: "a row without its share",
        says: "says no share done",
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
            QUESTIONS,
        ],
        today: TODAY,
    },
    Pair {
        name: "a debt without the roadmap",
        says: "docs/planning/roadmap.md is not there",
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
        ],
        today: TODAY,
    },
    Pair {
        name: "a debt marked in its reason, without a debt's columns",
        says: "says a.rs 1 is a debt (debt:) and has no debt's columns",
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
            QUESTIONS,
        ],
        today: TODAY,
    },
];

/// The passers of [`super::ROWS`].
pub(super) const ROWS_PASSERS: &[Pair] = &[
    Pair {
        name: "the registers' lists, each row a debt on an open row of the roadmap",
        says: "",
        base: &[],
        tree: &[PLANNED, UNBUILT, ROADMAP, QUESTIONS],
        today: TODAY,
    },
    Pair {
        name: "a quarantine at its seven days, by its standing grant",
        says: "",
        base: &[],
        tree: &[QUARANTINE_GROWN, ROADMAP, QUARANTINE_GRANTED],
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

/// The modules' mutation scores before (roadmap M0.133): a module
/// levelled major at 91.00 %, a critical one at 80.00 %.
const MODULE_SCORES: (&str, &str) = (
    "ci/mutation-module-scores.tsv",
    "# kind: data\n# columns:\tmodule\tlevel\tscore\tkilled\tmissed\tunviable\trevision\tended\n\
     crates/v/src/key.rs\tmajor\t91.00\t91\t9\t0\t0349a0d1\t2026-12-20T08:00:00Z\n\
     crates/v/src/seal/\tcritical\t80.00\t8\t2\t0\t0349a0d1\t2026-12-20T08:00:00Z\n",
);

/// A table of levels that levels `crates/v/src/key.rs` major apart from
/// its crate.
const KEY_MAJOR: (&str, &str) = (
    "docs/specification/README.md",
    "| Path | Level | Requirements | Why |\n| --- | --- | --- | --- |\n\
     | crates/v/ | minor | Q-1 | x |\n| crates/v/src/key.rs | major | Q-1 | x |\n\
     | crates/v/src/seal/ | critical | Q-1 | x |\n",
);

/// The same table, `crates/v/src/key.rs` levelled minor.
const KEY_MINOR: (&str, &str) = (
    "docs/specification/README.md",
    "| Path | Level | Requirements | Why |\n| --- | --- | --- | --- |\n\
     | crates/v/ | minor | Q-1 | x |\n| crates/v/src/key.rs | minor | Q-1 | x |\n\
     | crates/v/src/seal/ | critical | Q-1 | x |\n",
);

/// The breakers of [`super::BASE`].
pub(super) const BASE_BREAKERS: &[Pair] = &[
    Pair {
        name: "a major module's mutation score lowered by hand",
        says: "lowers the row of crates/v/src/key.rs, a module the table of levels levels major, \
               from major 91.00 % to major 60.00 %",
        base: &[MODULE_SCORES, KEY_MAJOR],
        tree: &[
            (
                "ci/mutation-module-scores.tsv",
                "# kind: data\n# columns:\tmodule\tlevel\tscore\tkilled\tmissed\tunviable\trevision\tended\n\
                 crates/v/src/key.rs\tmajor\t60.00\t60\t40\t0\t0349a0d1\t2026-12-20T08:00:00Z\n\
                 crates/v/src/seal/\tcritical\t80.00\t8\t2\t0\t0349a0d1\t2026-12-20T08:00:00Z\n",
            ),
            KEY_MAJOR,
        ],
        today: TODAY,
    },
    Pair {
        name: "a major module's mutation score's row deleted",
        says: "drops the row of crates/v/src/key.rs, a module the table of levels levels major, \
               whose score was 91.00 %",
        base: &[MODULE_SCORES, KEY_MAJOR],
        tree: &[
            (
                "ci/mutation-module-scores.tsv",
                "# kind: data\n# columns:\tmodule\tlevel\tscore\tkilled\tmissed\tunviable\trevision\tended\n\
                 crates/v/src/seal/\tcritical\t80.00\t8\t2\t0\t0349a0d1\t2026-12-20T08:00:00Z\n",
            ),
            KEY_MAJOR,
        ],
        today: TODAY,
    },
    Pair {
        name: "a major module's row written as minor while no table of levels says so",
        says: "lowers the row of crates/v/src/key.rs, a module the table of levels levels major, \
               from major 91.00 % to minor 91.00 %",
        base: &[MODULE_SCORES],
        tree: &[(
            "ci/mutation-module-scores.tsv",
            "# kind: data\n# columns:\tmodule\tlevel\tscore\tkilled\tmissed\tunviable\trevision\tended\n\
             crates/v/src/key.rs\tminor\t91.00\t91\t9\t0\t0349a0d1\t2026-12-20T08:00:00Z\n\
             crates/v/src/seal/\tcritical\t80.00\t8\t2\t0\t0349a0d1\t2026-12-20T08:00:00Z\n",
        )],
        today: TODAY,
    },
    Pair {
        name: "a major module's score lowered while its list declares a figure no longer",
        says: "lowers the row of crates/v/src/key.rs, a module the table of levels levels major, \
               from major 91.00 % to major 60.00 %",
        base: &[
            (
                "ci/mutation-module-scores.tsv",
                "# kind: data\n# columns:\tmodule\tlevel\tscore\t#mutants\n\
                 crates/v/src/key.rs\tmajor\t91.00\t100\n",
            ),
            KEY_MAJOR,
        ],
        tree: &[
            (
                "ci/mutation-module-scores.tsv",
                "# kind: data\n# columns:\tmodule\tlevel\tscore\tmutants\n\
                 crates/v/src/key.rs\tmajor\t60.00\t100\n",
            ),
            KEY_MAJOR,
        ],
        today: TODAY,
    },
    Pair {
        name: "a major module's score written as no figure",
        says: "from major 91.00 % to major high %",
        base: &[MODULE_SCORES, KEY_MAJOR],
        tree: &[
            (
                "ci/mutation-module-scores.tsv",
                "# kind: data\n# columns:\tmodule\tlevel\tscore\tkilled\tmissed\tunviable\trevision\tended\n\
                 crates/v/src/key.rs\tmajor\thigh\t91\t9\t0\t0349a0d1\t2026-12-20T08:00:00Z\n\
                 crates/v/src/seal/\tcritical\t80.00\t8\t2\t0\t0349a0d1\t2026-12-20T08:00:00Z\n",
            ),
            KEY_MAJOR,
        ],
        today: TODAY,
    },
    Pair {
        name: "a judgement's debt made data while the record it cites is proposed",
        says: "drops the last day of x 2 0002",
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
    },
    Pair {
        name: "a judgement's debt made data, a record it cites not there",
        says: "drops the last day of x 2 0001, 0003",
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
    },
    Pair {
        name: "a double's debt made data while it is judged to be replaced, its record in force",
        says: "drops the last day of x 2 0001",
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
    },
    Pair {
        name: "a judgement's debt moved later while its judgement is written anew",
        says: "moves the last day of x 2 0002 its use ours little good 1 replace M0.8 from 2027-01-31 to \
               2027-02-01",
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
    },
    Pair {
        name: "a judgement's debt dropped while the record it cites was in force before",
        says: "drops the last day of x 2 0001",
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
    },
    Pair {
        name: "a double's debt dropped with its judgement turned from a replacement to keep",
        says: "drops the last day of x 2 0001",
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
    },
    Pair {
        name: "a judgement's debt dropped by the record it cites accepted in the change",
        says: "drops the last day of x 2 0002",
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
    },
    Pair {
        name: "a list of kept waits declared data by the standing grant of its rows",
        says: "declares itself data, which the list before held as exceptions",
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
    },
    Pair {
        name: "a kept wait's last day moved later under the standing grant of rows added alone",
        says: "moves the last day of a.rs from 2027-01-31 to 2027-02-01",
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
    },
    Pair {
        name: "a double's debt dropped under the standing grant of its rows",
        says: "drops the last day of x 2 0001",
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
    },
    Pair {
        name: "a list of kept waits declared data by the standing grant of its rows, first cited",
        says: "declares itself data, which the list before held as exceptions",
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
    },
    Pair {
        name: "a kept wait added under the standing grant of debts without its day",
        says: "b.rs is a breach the list before had not",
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
    },
    Pair {
        name: "a machine's lines risen under the standing grant of rows added",
        says: "raises the lines of crates/a from 3 to 4 against the tree before",
        base: &[MACHINES, STANDING_GRANTED],
        tree: &[
            (
                "ci/coverage-machines.tsv",
                "# kind: data\n# columns:\tpath\t#lines\twhy\ncrates/a/src/x.rs\t4\tgranted: Q-708\twhy\n",
            ),
            STANDING_GRANTED,
        ],
        today: TODAY,
    },
    Pair {
        name: "a double's day moved past the last day of the standing grant of doubles",
        says: "moves the last day of x 2 0002 its use ours little good 1 replace M0.8 from 2027-01-31 to 2027-03-27",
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
    },
    Pair {
        name: "a double added under the standing grant of doubles past its last day",
        says: "y 2 0002 its use ours little good 1 replace M0.8 is a breach the list before had not",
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
    },
    Pair {
        name: "a cell of glib-unix moved past the last day of the grant of the doubles read onto it",
        says: "moves the last day of glib-unix atomos-greeter from 2027-01-25 to 2027-03-27",
        base: &[DEPENDENTS, STANDING_GRANTED],
        tree: &[
            (
                "ci/technology-dependents.tsv",
                "# kind: exceptions\n# columns:\tpackage\tdependent\twhy\n\
                 glib-unix\tatomos-greeter\tuntil: 2027-03-27\trow: M0.8\tgranted: Q-715\tthe toolkit\n\
                 glib-unix\tatomos-clocks\tuntil: 2027-01-25\trow: M0.8\tthe toolkit\n",
            ),
            STANDING_GRANTED,
        ],
        today: TODAY,
    },
    Pair {
        name: "a dependent beyond the five cells of glib-unix moved later under the grant of the doubles",
        says: "moves the last day of glib-unix atomos-clocks from 2027-01-25 to 2027-02-28",
        base: &[DEPENDENTS, STANDING_GRANTED],
        tree: &[
            (
                "ci/technology-dependents.tsv",
                "# kind: exceptions\n# columns:\tpackage\tdependent\twhy\n\
                 glib-unix\tatomos-greeter\tuntil: 2027-01-25\trow: M0.8\tthe toolkit\n\
                 glib-unix\tatomos-clocks\tuntil: 2027-02-28\trow: M0.8\tgranted: Q-715\tthe toolkit\n",
            ),
            STANDING_GRANTED,
        ],
        today: TODAY,
    },
    Pair {
        name: "a sixth cell of glib-unix added under the grant of the doubles",
        says: "glib-unix atomos-files is a breach the list before had not",
        base: &[DEPENDENTS, STANDING_GRANTED],
        tree: &[
            (
                "ci/technology-dependents.tsv",
                "# kind: exceptions\n# columns:\tpackage\tdependent\twhy\n\
                 glib-unix\tatomos-greeter\tuntil: 2027-01-25\trow: M0.8\tthe toolkit\n\
                 glib-unix\tatomos-clocks\tuntil: 2027-01-25\trow: M0.8\tthe toolkit\n\
                 glib-unix\tatomos-files\tuntil: 2027-02-28\trow: M0.8\tgranted: Q-715\tthe toolkit\n",
            ),
            STANDING_GRANTED,
        ],
        today: TODAY,
    },
    Pair {
        name: "one of the five cells of glib-unix put back under the grant of the doubles once paid",
        says: "glib-unix atomos-greeter is a breach the list before had not",
        base: &[
            (
                "ci/technology-dependents.tsv",
                "# kind: exceptions\n# columns:\tpackage\tdependent\twhy\n\
                 glib-unix\tatomos-clocks\tuntil: 2027-01-25\trow: M0.8\tthe toolkit\n",
            ),
            STANDING_GRANTED,
        ],
        tree: &[
            (
                "ci/technology-dependents.tsv",
                "# kind: exceptions\n# columns:\tpackage\tdependent\twhy\n\
                 glib-unix\tatomos-greeter\tuntil: 2027-03-26\trow: M0.8\tgranted: Q-715\tthe toolkit\n\
                 glib-unix\tatomos-clocks\tuntil: 2027-01-25\trow: M0.8\tthe toolkit\n",
            ),
            STANDING_GRANTED,
        ],
        today: TODAY,
    },
    Pair {
        name: "a cell of glib-unix tied to another roadmap row under the grant of the doubles",
        says: "ties glib-unix atomos-greeter to M0.11 where the list before ends it by M0.8",
        base: &[DEPENDENTS, STANDING_GRANTED],
        tree: &[
            (
                "ci/technology-dependents.tsv",
                "# kind: exceptions\n# columns:\tpackage\tdependent\twhy\n\
                 glib-unix\tatomos-greeter\tuntil: 2027-01-25\trow: M0.11\tgranted: Q-715\tthe toolkit\n\
                 glib-unix\tatomos-clocks\tuntil: 2027-01-25\trow: M0.8\tthe toolkit\n",
            ),
            STANDING_GRANTED,
        ],
        today: TODAY,
    },
    Pair {
        name: "a cell of glib-unix moved later while the grant of the doubles is open",
        says: "moves the last day of glib-unix atomos-greeter from 2027-01-25 to 2027-03-26",
        base: &[
            DEPENDENTS,
            (
                "docs/QUESTIONS.md",
                "| ID | Answer |\n|---|---|\n| Q-715 | **Open -- the doubles, each dated** |\n",
            ),
        ],
        tree: &[
            (
                "ci/technology-dependents.tsv",
                "# kind: exceptions\n# columns:\tpackage\tdependent\twhy\n\
                 glib-unix\tatomos-greeter\tuntil: 2027-03-26\trow: M0.8\tgranted: Q-715\tthe toolkit\n\
                 glib-unix\tatomos-clocks\tuntil: 2027-01-25\trow: M0.8\tthe toolkit\n",
            ),
            (
                "docs/QUESTIONS.md",
                "| ID | Answer |\n|---|---|\n| Q-715 | **Open -- the doubles, each dated** |\n",
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a debt of the registry made data while its file carries no mark",
        says: "drops the last day of crates/atomos-a/po/LINGUAS",
        base: &[REGISTRY_DEBT, LANGUAGES],
        tree: &[REGISTRY_PAID, LANGUAGES],
        today: TODAY,
    },
    Pair {
        name: "a debt of the registry made data while its file carries a mark C-GENERATED-1 reads \
               not",
        says: "drops the last day of crates/atomos-a/po/LINGUAS",
        base: &[REGISTRY_DEBT, LANGUAGES],
        tree: &[REGISTRY_PAID, LANGUAGES_MARKED_LATE],
        today: TODAY,
    },
    Pair {
        name: "a crate's lines risen across the repository's move",
        says: "raises the lines of crates/foundation/atomos-alpha from 3 to 4 against the tree before",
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
    },
    Pair {
        name: "a planned row of the cryptography standard added without a grant",
        says: "Mac is a breach the list before had not",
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
    },
    Pair {
        name: "an unbuilt part's last day moved later without a grant",
        says: "moves the last day of unbuilt-receiver from 2027-01-31 to 2027-03-01",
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
    },
    Pair {
        name: "an unbuilt part tied to another row without a grant",
        says: "ties unbuilt-telemetry to M0.8 where the list before ends it by M0.18",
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
    },
    Pair {
        name: "a quarantine's last day moved later on its standing grant",
        says: "moves the last day of a from 2026-12-29 to 2026-12-30 against the list before",
        base: &[QUARANTINE, QUARANTINE_GRANTED],
        tree: &[QUARANTINE_LATER, QUARANTINE_GRANTED],
        today: TODAY,
    },
    Pair {
        name: "another list grown by the quarantine's grant its base cites",
        says: "b.rs is a breach the list before had not",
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
    Pair {
        name: "a row of the obsolete list whose last day moves later under its decision",
        says: "moves the last day of test a/lib/a/x Q-1 from 2027-01-03 to 2027-01-05",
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
    },
    Pair {
        name: "a row of the obsolete list under no decision of the owner's",
        says: "test a/lib/a/y soon is a breach the list before had not, under no decision",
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
    },
    Pair {
        name: "another list grown by the landed reds' grant its base cites",
        says: "b.rs is a breach the list before had not",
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
    },
    Pair {
        name: "the quarantine grown by its grant, settled without naming the list",
        says: "b is a breach the list before had not",
        base: &[QUARANTINE, QUARANTINE_UNNAMED],
        tree: &[QUARANTINE_GROWN, QUARANTINE_UNNAMED],
        today: TODAY,
    },
    Pair {
        name: "a list's subject dropped from its header",
        says: "declares no longer the subject `path: path`, which the list before declares",
        base: &[(
            "ci/a.tsv",
            "# kind: data\n# columns:\tpath\twhy\n# subjects:\tpath: path\na.rs\twhy\n",
        )],
        tree: &[(
            "ci/a.tsv",
            "# kind: data\n# columns:\tpath\twhy\na.rs\twhy\n",
        )],
        today: TODAY,
    },
    Pair {
        name: "a list's subject changed to another kind",
        says: "declares no longer the subject `path: path`, which the list before declares",
        base: &[(
            "ci/a.tsv",
            "# kind: data\n# columns:\tpath\twhy\n# subjects:\tpath: path\na.rs\twhy\n",
        )],
        tree: &[(
            "ci/a.tsv",
            "# kind: data\n# columns:\tpath\twhy\n# subjects:\tpath: crate\na.rs\twhy\n",
        )],
        today: TODAY,
    },
    Pair {
        name: "a row of the obsolete list under a decision still open on the base",
        says: "test a/lib/a/y Q-8 is a breach the list before had not, under no decision",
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
    },
    Pair {
        name: "an exception list grown without a grant",
        says: "b.rs is a breach the list before had not",
        base: &[ONE_DEBT],
        tree: &[(
            "ci/a.tsv",
            "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n\
             b.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n",
        )],
        today: TODAY,
    },
    Pair {
        name: "an exception list grown by a grant its base cites",
        says: "b.rs is a breach the list before had not",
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
    Pair {
        name: "an exception list grown by a grant of another list",
        says: "b.rs is a breach the list before had not",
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
    Pair {
        name: "a breach swapped for another, the count kept and the day not",
        says: "b.rs is a breach the list before had not",
        base: &[ONE_DEBT],
        tree: &[(
            "ci/a.tsv",
            "# kind: exceptions\n# columns:\tpath\twhy\nb.rs\tuntil: 2027-01-30\trow: M0.8\twhy\n",
        )],
        today: TODAY,
    },
    Pair {
        name: "a row written twice",
        says: "a.rs is a breach the list before had not",
        base: &[ONE_DEBT],
        tree: &[(
            "ci/a.tsv",
            "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n\
             a.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n",
        )],
        today: TODAY,
    },
    Pair {
        name: "a new list standing by a grant of another list",
        says: "b.rs stands in a list the tree before had not",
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
    Pair {
        name: "a debt's last day moved later",
        says: "moves the last day of a.rs from 2027-01-31 to 2027-02-01",
        base: &[ONE_DEBT],
        tree: &[(
            "ci/a.tsv",
            "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-02-01\trow: M0.8\twhy\n",
        )],
        today: TODAY,
    },
    Pair {
        name: "a debt's last day moved later under a grant its base cites",
        says: "moves the last day of a.rs from 2027-01-31 to 2027-02-01",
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
    Pair {
        name: "a debt made a standing exception by a grant its base cites",
        says: "drops the last day of a.rs, 2027-01-31 in the list before",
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
    Pair {
        name: "a debt made data",
        says: "drops the last day of a.rs, 2027-01-31 in the list before",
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
    Pair {
        name: "an exception list made data",
        says: "makes a.rs data, which the list before held as a breach",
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
    Pair {
        name: "a crate's lines risen in a list of their own",
        says: "raises the lines of crates/a from 1 to 2 against the tree before",
        base: &[LINES],
        tree: &[(
            "ci/a.tsv",
            "# kind: data\n# columns:\tpath\t#lines\twhy\ncrates/a/src/x.rs\t2\twhy\n",
        )],
        today: TODAY,
    },
    Pair {
        name: "a crate's lines risen across the gaps and the machines' list",
        says: "raises the lines of crates/a from 4 to 5 against the tree before",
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
    Pair {
        name: "a crate's lines risen under a grant its base's list cites",
        says: "raises the lines of crates/a from 3 to 4 against the tree before",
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
    Pair {
        name: "a crate's lines risen by more than its granted row carries",
        says: "raises the lines of crates/a from 3 to 6 against the tree before, summed over every list that \
         counts them, 1 of them granted",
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
    Pair {
        name: "a file excepted in part, its lines moved to the gaps",
        says: "raises the lines of crates/a from 3 to 5 against the tree before",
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
    },
    Pair {
        name: "a grant the change settles itself",
        says: "b.rs is a breach the list before had not",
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
    Pair {
        name: "a breach that takes a gone one's day and row, its reason another",
        says: "check_y is a breach the list before had not",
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
    Pair {
        name: "a crate's lines risen past what its granted row rose by",
        says: "raises the lines of crates/a from 6 to 11 against the tree before, summed over every list \
               that counts them, 1 of them granted",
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
    Pair {
        name: "an exception list made data, its subjects renamed",
        says: "declares itself data, which the list before held as exceptions",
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
    Pair {
        name: "a row of a whole-file list that drops its lines",
        says: "changes what crates/a/src/v.rs excepts from `lines: 3-4` in the list before to `whole`",
        base: &[WHOLE],
        tree: &[(
            "ci/c.tsv",
            "# kind: exceptions\n# whole: #lines\n# columns:\tpath\t[lines:]\twhy\n\
             crates/a/src/w.rs\twhole\tuntil: 2027-01-31\trow: M0.8\twhy\n\
             crates/a/src/v.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n",
        )],
        today: TODAY,
    },
    Pair {
        name: "a written list's survivors risen in a crate",
        says: "raises the mutants of crates/a from 2 to 3 against the tree before",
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
    Pair {
        name: "a whole-file list that drops its `# whole:` with its keyed column",
        says: "changes what crates/a/src/v.rs excepts from `lines: 3-4` in the list before to `whole`",
        base: &[WHOLE],
        tree: &[(
            "ci/c.tsv",
            "# kind: exceptions\n# columns:\tpath\twhy\n\
             crates/a/src/w.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n\
             crates/a/src/v.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n",
        )],
        today: TODAY,
    },
    Pair {
        name: "a whole-file list that drops its `# whole:` alone",
        says: "declares no longer `# whole: #lines`, which the list before declares",
        base: &[WHOLE],
        tree: &[(
            "ci/c.tsv",
            "# kind: exceptions\n# columns:\tpath\t[lines:]\twhy\n\
             crates/a/src/w.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n\
             crates/a/src/v.rs\tlines: 3-4\tuntil: 2027-01-31\trow: M0.8\twhy\n",
        )],
        today: TODAY,
    },
    Pair {
        name: "a crate's lines risen under their figure redeclared as a name",
        says: "raises the lines of crates/a from 1 to 2 against the tree before",
        base: &[LINES],
        tree: &[(
            "ci/a.tsv",
            "# kind: data\n# columns:\tpath\tlines\twhy\ncrates/a/src/x.rs\t2\twhy\n",
        )],
        today: TODAY,
    },
    Pair {
        name: "a debt tied to another roadmap row",
        says: "ties a.rs to M0.11 where the list before ends it by M0.8",
        base: &[ONE_DEBT],
        tree: &[(
            "ci/a.tsv",
            "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.11\twhy\n",
        )],
        today: TODAY,
    },
    Pair {
        name: "a figure renamed by a grant, its rows given a column more",
        says: "is no row by the declaration before, which the step declares no longer (the \
               figure `#lines`)",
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
    Pair {
        name: "a base that declares no list yet, the change not the lists' introduction",
        says: "no verdict: the change holds ci/, and the base before it holds none",
        base: &[("ci/a.tsv", "a.rs\twhy\n")],
        tree: &[(
            "ci/a.tsv",
            "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n\
             b.rs\tuntil: 2027-01-31\trow: M0.8\twhy\n",
        )],
        today: TODAY,
    },
    Pair {
        name: "a key added to the set of the doubles",
        says: "crate y is a breach the list before had not",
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
    },
    Pair {
        name: "a key added to the set under the standing grant of the doubles, which names it not",
        says: "crate y is a breach the list before had not",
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
    },
    Pair {
        name: "a day of the set of the doubles moved later",
        says: "moves the last day of crate x from 2027-03-24 to 2027-03-26 against the list before",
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
    },
    Pair {
        name: "a ceiling of the set of the doubles widened",
        says: "widens the ceiling of type a::B, `owners:`, by crates/a/src/d.rs against the list \
               before: a ceiling only narrows",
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
    },
    Pair {
        name: "a key of the set renamed with a wider ceiling",
        says: "type a::C is a breach the list before had not",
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
    },
    Pair {
        name: "a key of the set swapped for another double, its debt, reason and ceiling kept",
        says: "crate base16ct is a breach the list before had not",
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
    },
    Pair {
        name: "a unit added to the units without a profile of their own",
        says: "time.service is a unit without a profile of its own the list before had not: a \
               new unit without one enters the list only by a settled question that cites \
               D-20261231-1857-3, with its SELinux carrier (D-20270101-0213)",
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
    },
    Pair {
        name: "a unit without a profile exchanged for another, its debt and reason kept",
        says: "time.service is a unit without a profile of its own the list before had not",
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
    },
    Pair {
        name: "a unit without a profile added by a question that names its list alone",
        says: "time.service is a unit without a profile of its own the list before had not",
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
        name: "a unit without a profile added by a question citing the answer, no carrier",
        says: "time.service is a unit without a profile of its own the list before had not",
        base: &[UNPROFILED, UNPROFILED_UNCARRIED],
        tree: &[
            (
                "ci/hardening-unprofiled.tsv",
                "# @generated\n# kind: exceptions\n# columns:\tunit\twhy\n\
                 dbus.service\tuntil: 2027-03-22\trow: M0.8\tno profile yet\n\
                 ssh.service\tuntil: 2027-03-22\trow: M0.8\tno profile yet\n\
                 time.service\tuntil: 2027-03-22\trow: M0.8\tgranted: Q-12\tno profile yet\n",
            ),
            UNPROFILED_UNCARRIED,
        ],
        today: TODAY,
    },
    Pair {
        name: "a unit without a profile added by a grant the change settles itself",
        says: "a unit added stands only by the owner's grant, granted: Q-<n>, a settled question \
               that names ci/hardening-unprofiled.tsv",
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
    },
];

/// The passers of [`super::BASE`].
pub(super) const BASE_PASSERS: &[Pair] = &[
    Pair {
        name: "a major module's score risen and a critical one's written lower, as the import writes \
               them",
        says: "",
        base: &[MODULE_SCORES, KEY_MAJOR],
        tree: &[
            (
                "ci/mutation-module-scores.tsv",
                "# kind: data\n# columns:\tmodule\tlevel\tscore\tkilled\tmissed\tunviable\trevision\tended\n\
                 crates/v/src/key.rs\tmajor\t91.01\t9101\t899\t0\t9f1c2e3d\t2026-12-21T08:00:00Z\n\
                 crates/v/src/seal/\tcritical\t50.00\t5\t5\t0\t9f1c2e3d\t2026-12-21T08:00:00Z\n",
            ),
            KEY_MAJOR,
        ],
        today: TODAY,
    },
    Pair {
        name: "a row dropped from a list of the modules' scores before that declares no score, \
               and one whose score was no figure",
        says: "",
        base: &[
            (
                "ci/mutation-module-scores.tsv",
                "# kind: data\n# columns:\tmodule\tlevel\t#mutants\t[note:]\n\
                 crates/v/src/key.rs\tmajor\t100\n",
            ),
            KEY_MAJOR,
        ],
        tree: &[
            (
                "ci/mutation-module-scores.tsv",
                "# kind: data\n# columns:\tmodule\tlevel\t#mutants\t[note:]\n",
            ),
            KEY_MAJOR,
        ],
        today: TODAY,
    },
    Pair {
        name: "a major module's row dropped whose score before was no figure",
        says: "",
        base: &[
            (
                "ci/mutation-module-scores.tsv",
                "# kind: data\n# columns:\tmodule\tlevel\tscore\tkilled\tmissed\tunviable\trevision\tended\n\
                 crates/v/src/key.rs\tmajor\tunmeasured\t0\t0\t0\t0349a0d1\t2026-12-20T08:00:00Z\n",
            ),
            KEY_MAJOR,
        ],
        tree: &[
            (
                "ci/mutation-module-scores.tsv",
                "# kind: data\n# columns:\tmodule\tlevel\tscore\tkilled\tmissed\tunviable\trevision\tended\n",
            ),
            KEY_MAJOR,
        ],
        today: TODAY,
    },
    Pair {
        name: "a module levelled minor anew, its row written minor and lower",
        says: "",
        base: &[MODULE_SCORES, KEY_MAJOR],
        tree: &[
            (
                "ci/mutation-module-scores.tsv",
                "# kind: data\n# columns:\tmodule\tlevel\tscore\tkilled\tmissed\tunviable\trevision\tended\n\
                 crates/v/src/key.rs\tminor\t60.00\t60\t40\t0\t9f1c2e3d\t2026-12-21T08:00:00Z\n\
                 crates/v/src/seal/\tcritical\t80.00\t8\t2\t0\t0349a0d1\t2026-12-20T08:00:00Z\n",
            ),
            KEY_MINOR,
        ],
        today: TODAY,
    },
    Pair {
        name: "a module the table of levels names apart no more, its row gone",
        says: "",
        base: &[MODULE_SCORES, KEY_MAJOR],
        tree: &[
            (
                "ci/mutation-module-scores.tsv",
                "# kind: data\n# columns:\tmodule\tlevel\tscore\tkilled\tmissed\tunviable\trevision\tended\n\
                 crates/v/src/seal/\tcritical\t80.00\t8\t2\t0\t0349a0d1\t2026-12-20T08:00:00Z\n",
            ),
            (
                "docs/specification/README.md",
                "| Path | Level | Requirements | Why |\n| --- | --- | --- | --- |\n\
                 | crates/v/ | minor | Q-1 | x |\n| crates/v/src/seal/ | critical | Q-1 | x |\n",
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a debt of the registry paid: its columns gone, its file marked",
        says: "",
        base: &[REGISTRY_DEBT, LANGUAGES],
        tree: &[REGISTRY_PAID, LANGUAGES_MARKED],
        today: TODAY,
    },
    Pair {
        name: "a crate's lines kept while its manifest first declares the name the move gives it",
        says: "",
        base: &[BEFORE_THE_MOVE[2]],
        tree: &BEFORE_THE_MOVE,
        today: TODAY,
    },
    Pair {
        name: "a crate's lines kept across the repository's move, which renames it",
        says: "",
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
        says: "",
        base: &[PLANNED, UNBUILT, QUESTIONS],
        tree: &[PLANNED, UNBUILT, QUESTIONS],
        today: TODAY,
    },
    Pair {
        name: "a planned row added by the owner's grant that names its list, and an unbuilt part built and taken off",
        says: "",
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
        says: "",
        base: &[QUARANTINE, QUARANTINE_GRANTED],
        tree: &[QUARANTINE_GROWN, QUARANTINE_GRANTED],
        today: TODAY,
    },
    Pair {
        name: "the list grown by the landed reds' standing grant, which its base cites",
        says: "",
        base: &[LANDED, LANDED_GRANTED],
        tree: &[LANDED_GROWN, LANDED_GRANTED],
        today: TODAY,
    },
    Pair {
        name: "the obsolete list grown by rows under the owner's decisions, no grant cited",
        says: "",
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
        says: "",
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
        says: "",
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
        says: "",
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
        says: "",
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
        says: "",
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
        says: "",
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
        says: "",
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
        says: "",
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
        says: "",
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
        says: "",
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
        says: "",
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
        says: "",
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
        says: "",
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
        says: "",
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
        says: "",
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
        says: "",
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
        says: "",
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
        says: "",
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
        says: "",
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
        says: "",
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
        says: "",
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
        name: "a cell of glib-unix moved to the last day of the grant of the doubles read onto it",
        says: "",
        base: &[DEPENDENTS, STANDING_GRANTED],
        tree: &[
            (
                "ci/technology-dependents.tsv",
                "# kind: exceptions\n# columns:\tpackage\tdependent\twhy\n\
                 glib-unix\tatomos-greeter\tuntil: 2027-03-26\trow: M0.8\tgranted: Q-715\tthe toolkit\n\
                 glib-unix\tatomos-clocks\tuntil: 2027-01-25\trow: M0.8\tthe toolkit\n",
            ),
            STANDING_GRANTED,
        ],
        today: TODAY,
    },
    Pair {
        name: "a double tied to another roadmap row under the standing grant of doubles",
        says: "",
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
                    "x\t2\t0002\tits use\tours\tlittle\tgood\t1\treplace M0.8\tuntil: 2027-01-31\trow: M0.11\tgranted: Q-715\ta double\n",
                ),
            ),
            X_PROPOSED,
            STANDING_GRANTED,
        ],
        today: TODAY,
    },
    Pair {
        name: "a key of the set of the doubles taken out, and a ceiling narrowed",
        says: "",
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
        says: "",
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
        says: "",
        base: &[PAUSE, STANDING_GRANTED],
        tree: &[PAUSE, DOUBLES_SET, STANDING_GRANTED],
        today: TODAY,
    },
    Pair {
        name: "a unit without a profile taken out",
        says: "",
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
        name: "a unit without a profile added by the owner's question that names its list, \
               his answer and its carrier",
        says: "",
        base: &[UNPROFILED, UNPROFILED_CITED],
        tree: &[
            (
                "ci/hardening-unprofiled.tsv",
                "# @generated\n# kind: exceptions\n# columns:\tunit\twhy\n\
                 dbus.service\tuntil: 2027-03-22\trow: M0.8\tno profile yet\n\
                 ssh.service\tuntil: 2027-03-22\trow: M0.8\tno profile yet\n\
                 time.service\tuntil: 2027-03-22\trow: M0.8\tgranted: Q-12\tno profile yet\n",
            ),
            UNPROFILED_CITED,
        ],
        today: TODAY,
    },
    Pair {
        name: "the units without a profile laid as a new list of debts",
        says: "",
        base: &[PAUSE, STANDING_GRANTED],
        tree: &[PAUSE, UNPROFILED, STANDING_GRANTED],
        today: TODAY,
    },
];
