// SPDX-License-Identifier: Apache-2.0

//! The cases of the quarantine's rules: for each way a change breaks them,
//! a breaker each must find, and beside them the passers each must pass. A
//! breaker says what its finding says, in part; a passer says nothing. The
//! day of every case is [`TODAY`], 2026-12-23; an entry of that day may
//! stand until 2026-12-30, seven days later.

use crate::Pair;

/// The day every case is judged on.
const TODAY: &str = "2026-12-23";

/// The quarantine's header and `$row`s after it.
macro_rules! list {
    ($($row:expr),* $(,)?) => {
        concat!(
            "# kind: exceptions\n# columns:\ttest\tsignature\t[kind:]\t[class:]\t[verifies:]\t[failed:]\t[runs:]\t\
             [condition:]\t[captured:]\t[owner:]\t[entered:]\twhy\n",
            $($row),*
        )
    };
}

/// The ledger's header and `$row`s after it.
macro_rules! ledger {
    ($($row:expr),* $(,)?) => {
        concat!(
            "# kind: data\n# columns:\ttest\tsignature\tentered\twhy\n",
            $($row),*
        )
    };
}

/// A row of the quarantine for the test `a_window_opens` of the program
/// `window` of atomos-files: its signature, failures and runs, captures,
/// owner, day of entry and last day.
macro_rules! entry {
    ($signature:expr, $failed:expr, $runs:expr, $captured:expr, $owner:expr, $entered:expr,
     $until:expr) => {
        concat!(
            "atomos-files/test/window/browser::tests::a_window_opens\t",
            $signature,
            "\tkind: flaky\tfailed: ",
            $failed,
            "\truns: ",
            $runs,
            "\tcondition: stage 2 coverage on the build VMs\tcaptured: \
             0123456789abcdef0123456789abcdef01234567 ",
            $captured,
            "\towner: ",
            $owner,
            "\tentered: ",
            $entered,
            "\tuntil: ",
            $until,
            "\trow: M0.180\tgranted: Q-643\ta window opens before its compositor answers\n"
        )
    };
}

/// A row of the ledger for the test `a_window_opens`, of its signature and
/// day of entry.
macro_rules! entered {
    ($signature:expr, $entered:expr) => {
        concat!(
            "atomos-files/test/window/browser::tests::a_window_opens\t",
            $signature,
            "\t",
            $entered,
            "\tentered by 00-windowflakes\n"
        )
    };
}

/// The signature the cases' test fails by, in its normal form.
macro_rules! cause {
    () => {
        "src/window.rs:61: assertion failed: <n> windows"
    };
}

/// An entry proven: three failures in 41 runs, two captures, a lane, seven
/// days from today.
macro_rules! proven {
    () => {
        entry!(
            cause!(),
            "3",
            "41",
            "gate-1.log gate-2.log",
            "00-windowflakes",
            "2026-12-23",
            "2026-12-30"
        )
    };
}

/// The ledger of the proven entry.
const LEDGER: (&str, &str) = (
    "ci/quarantine-entries.tsv",
    ledger!(entered!(cause!(), "2026-12-23")),
);

/// A ledger without a row: the base of a case whose change enters the
/// quarantine's first test.
const NO_ENTRY: (&str, &str) = ("ci/quarantine-entries.tsv", ledger!());

/// The quarantine of the proven entry.
const PROVEN: (&str, &str) = ("ci/quarantine.tsv", list!(proven!()));

/// A landed row of the list for the test `a_window_opens`, first seen on
/// the cases' commit in the run `effect-7.log`, entered today, its
/// columns after its kind `$proof` and its grant `$grant`.
macro_rules! landed {
    ($proof:expr, $grant:expr) => {
        concat!(
            "atomos-files/test/window/browser::tests::a_window_opens\t",
            cause!(),
            "\tkind: landed\t",
            $proof,
            "captured: 0123456789abcdef0123456789abcdef01234567 effect-7.log\towner: \
             00-windowmend\tentered: 2026-12-23\tuntil: 2026-12-30\trow: M0.180\tgranted: ",
            $grant,
            "\tthe effect stage's window test, red since its landing\n"
        )
    };
}

/// The workspace's manifest before 1.0.
const BEFORE_ONE: (&str, &str) = (
    "Cargo.toml",
    "[workspace]\nmembers = []\n\n[workspace.package]\nversion = \"0.1.0\"\n",
);

/// The breakers of [`super::PROOF`].
pub(super) const PROOF_BREAKERS: &[Pair] = &[
    REDATED,
    Pair {
        name: "a landed red in a workspace of 1.0",
        says: "the workspace's version is of 1.0 or later (Cargo.toml): from 1.0 no red lands",
        base: &[NO_ENTRY, BEFORE_ONE],
        tree: &[
            ("ci/quarantine.tsv", list!(landed!("", "Q-723"))),
            LEDGER,
            (
                "Cargo.toml",
                "[workspace]\nmembers = []\n\n[workspace.package]\nversion = \"1.0.0\"\n",
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a landed red in a workspace whose version is not known",
        says: "Cargo.toml names no version of [workspace.package], and a landed row stands only in \
               a tree before 1.0",
        base: &[NO_ENTRY],
        tree: &[
            ("ci/quarantine.tsv", list!(landed!("", "Q-723"))),
            LEDGER,
            ("Cargo.toml", "[workspace]\nmembers = []\n"),
        ],
        today: TODAY,
    },
    Pair {
        name: "a row of a kind the list does not know",
        says: "`kind: chance` is no kind of the list's",
        base: &[NO_ENTRY],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(concat!(
                    "atomos-files/test/window/browser::tests::a_window_opens\t",
                    cause!(),
                    "\tkind: chance\towner: 00-windowmend\tentered: 2026-12-23\tuntil: \
                     2026-12-30\trow: M0.180\twhy\n"
                )),
            ),
            LEDGER,
        ],
        today: TODAY,
    },
    Pair {
        name: "a landed red seen in two runs, not one",
        says: "is not a commit and a run",
        base: &[NO_ENTRY],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(concat!(
                    "atomos-files/test/window/browser::tests::a_window_opens\t",
                    cause!(),
                    "\tkind: landed\tcaptured: 0123456789abcdef0123456789abcdef01234567 a.log \
                     b.log\towner: 00-windowmend\tentered: 2026-12-23\tuntil: 2026-12-30\trow: \
                     M0.180\twhy\n"
                )),
            ),
            LEDGER,
            BEFORE_ONE,
        ],
        today: TODAY,
    },
    Pair {
        name: "a landed red with no run it was seen in",
        says: "has no `captured:` column: write `captured: <the commit it was first seen on",
        base: &[NO_ENTRY],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(concat!(
                    "atomos-files/test/window/browser::tests::a_window_opens\t",
                    cause!(),
                    "\tkind: landed\towner: 00-windowmend\tentered: 2026-12-23\tuntil: \
                     2026-12-30\trow: M0.180\twhy\n"
                )),
            ),
            LEDGER,
            BEFORE_ONE,
        ],
        today: TODAY,
    },
    Pair {
        name: "a landed red proven by a flaky test's count",
        says: "`failed:` proves a flaky test, and a landed red is proven by the run it failed in",
        base: &[NO_ENTRY],
        tree: &[
            ("ci/quarantine.tsv", list!(landed!("failed: 3\t", "Q-723"))),
            LEDGER,
            BEFORE_ONE,
        ],
        today: TODAY,
    },
    Pair {
        name: "a landed red citing the flaky tests' standing grant",
        says: "is a landed row and cites Q-643, the standing grant of another kind",
        base: &[NO_ENTRY],
        tree: &[
            ("ci/quarantine.tsv", list!(landed!("", "Q-643"))),
            LEDGER,
            BEFORE_ONE,
        ],
        today: TODAY,
    },
    Pair {
        name: "a list that declares no kind",
        says: "declares no kind",
        base: &[NO_ENTRY],
        tree: &[
            ("ci/quarantine.tsv", "# columns:\tcrate\twhy\na\twhy\n"),
            LEDGER,
        ],
        today: TODAY,
    },
    Pair {
        name: "a list declared otherwise than the quarantine",
        says: "declares another list than the quarantine",
        base: &[NO_ENTRY],
        tree: &[
            (
                "ci/quarantine.tsv",
                "# kind: exceptions\n# columns:\tcrate\ttest\twhy\n\
                 atomos-files\ta\tuntil: 2026-12-30\trow: M0.180\twhy\n",
            ),
            LEDGER,
        ],
        today: TODAY,
    },
    Pair {
        name: "a row with an empty column",
        says: "has an empty column",
        base: &[NO_ENTRY],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!("atomos-files/test/window/x\t\tkind: flaky\tfailed: 1\twhy\n"),
            ),
            LEDGER,
        ],
        today: TODAY,
    },
    Pair {
        name: "a count that is no whole number",
        says: "`failed: three` is no whole number",
        base: &[NO_ENTRY],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(entry!(
                    cause!(),
                    "three",
                    "41",
                    "gate-1.log gate-2.log",
                    "00-windowflakes",
                    "2026-12-23",
                    "2026-12-30"
                )),
            ),
            LEDGER,
        ],
        today: TODAY,
    },
    Pair {
        name: "a day of entry the calendar has not",
        says: "`entered: 2026-02-30` is no day of the calendar",
        base: &[NO_ENTRY],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(entry!(
                    cause!(),
                    "3",
                    "41",
                    "gate-1.log gate-2.log",
                    "00-windowflakes",
                    "2026-02-30",
                    "2026-12-30"
                )),
            ),
            LEDGER,
        ],
        today: TODAY,
    },
    Pair {
        name: "a row without its condition",
        says: "has no `condition:` column: write `condition: <the condition it failed under>`",
        base: &[NO_ENTRY],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(
                    "atomos-files/test/window/browser::tests::a_window_opens\t",
                    cause!(),
                    "\tkind: flaky\tfailed: 3\truns: 41\tcaptured: 0123456789abcdef0123456789abcdef01234567 gate-1.log gate-2.log\towner: \
                     00-windowflakes\tentered: 2026-12-23\tuntil: 2026-12-30\trow: M0.180\twhy\n"
                ),
            ),
            LEDGER,
        ],
        today: TODAY,
    },
    Pair {
        name: "one capture written twice",
        says: "`captured: 0123456789abcdef0123456789abcdef01234567 gate-1.log gate-1.log` is not a \
               commit and two captures",
        base: &[NO_ENTRY],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(entry!(
                    cause!(),
                    "3",
                    "41",
                    "gate-1.log gate-1.log",
                    "00-windowflakes",
                    "2026-12-23",
                    "2026-12-30"
                )),
            ),
            LEDGER,
        ],
        today: TODAY,
    },
    Pair {
        name: "a test named without its target's kind",
        says: "names the test `atomos-files/window/browser::tests::a_window_opens`: write it as \
               the lists' one identity names a test",
        base: &[NO_ENTRY],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(
                    "atomos-files/window/browser::tests::a_window_opens\t",
                    cause!(),
                    "\tkind: flaky\tfailed: 3\truns: 41\tcondition: c\tcaptured: 0123456789abcdef0123456789abcdef01234567 a b\towner: 00-windowflakes\t\
                     entered: 2026-12-23\tuntil: 2026-12-30\trow: M0.180\twhy\n"
                ),
            ),
            LEDGER,
        ],
        today: TODAY,
    },
    Pair {
        name: "a quarantine on a grant alone",
        says: "has no last day: write `until: <YYYY-MM-DD>` before its why -- a quarantine is a \
               debt",
        base: &[NO_ENTRY],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(
                    "atomos-files/test/window/browser::tests::a_window_opens\t",
                    cause!(),
                    "\tkind: flaky\tfailed: 3\truns: 41\tcondition: c\tcaptured: 0123456789abcdef0123456789abcdef01234567 a b\towner: 00-windowflakes\t\
                     entered: 2026-12-23\tgranted: Q-643\twhy\n"
                ),
            ),
            LEDGER,
        ],
        today: TODAY,
    },
    Pair {
        name: "a last day without the row that mends it",
        says: "names no roadmap row that ends it: write `row: M<milestone>.<item>`",
        base: &[NO_ENTRY],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(
                    "atomos-files/test/window/browser::tests::a_window_opens\t",
                    cause!(),
                    "\tkind: flaky\tfailed: 3\truns: 41\tcondition: c\tcaptured: 0123456789abcdef0123456789abcdef01234567 a b\towner: 00-windowflakes\t\
                     entered: 2026-12-23\tuntil: 2026-12-30\twhy\n"
                ),
            ),
            LEDGER,
        ],
        today: TODAY,
    },
    Pair {
        name: "a row that mends it not of a roadmap row's form",
        says: "`row: soon` is no roadmap row: write `row: M<milestone>.<item>`",
        base: &[],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(
                    "atomos-files/test/window/browser::tests::a_window_opens\t",
                    cause!(),
                    "\tkind: flaky\tfailed: 3\truns: 41\tcondition: c\tcaptured: 0123456789abcdef0123456789abcdef01234567 a b\towner: 00-windowflakes\t\
                     entered: 2026-12-23\tuntil: 2026-12-30\trow: soon\twhy\n"
                ),
            ),
            LEDGER,
        ],
        today: TODAY,
    },
    Pair {
        name: "a list of the former columns crate, target and test",
        says: "declares the quarantine's former columns crate, target and test, which one test \
               column replaced (archreview-r50 R50-9(a); decision 0082",
        base: &[],
        tree: &[
            (
                "ci/quarantine.tsv",
                "# kind: exceptions\n# columns:\tcrate\ttarget\ttest\tsignature\t[failed:]\t\
                 [runs:]\t[condition:]\t[captured:]\t[owner:]\t[entered:]\twhy\n",
            ),
            LEDGER,
        ],
        today: TODAY,
    },
    Pair {
        name: "a test that failed every run: broken, not flaky",
        says: "failed 41 of 41 runs: failing each time it is broken, not flaky",
        base: &[NO_ENTRY],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(entry!(
                    cause!(),
                    "41",
                    "41",
                    "gate-1.log gate-2.log",
                    "00-windowflakes",
                    "2026-12-23",
                    "2026-12-30"
                )),
            ),
            LEDGER,
        ],
        today: TODAY,
    },
    Pair {
        name: "a test that never failed: no proof",
        says: "failed in none of its 41 runs: a quarantine stands on proof",
        base: &[NO_ENTRY],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(entry!(
                    cause!(),
                    "0",
                    "41",
                    "gate-1.log gate-2.log",
                    "00-windowflakes",
                    "2026-12-23",
                    "2026-12-30"
                )),
            ),
            LEDGER,
        ],
        today: TODAY,
    },
    Pair {
        name: "an owner that is no lane",
        says: "is owned by `Window flakes`, which is no lane",
        base: &[NO_ENTRY],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(entry!(
                    cause!(),
                    "3",
                    "41",
                    "gate-1.log gate-2.log",
                    "Window flakes",
                    "2026-12-23",
                    "2026-12-30"
                )),
            ),
            LEDGER,
        ],
        today: TODAY,
    },
    Pair {
        name: "an entry dated after today",
        says: "entered on 2026-12-24, after today, 2026-12-23",
        base: &[NO_ENTRY],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(entry!(
                    cause!(),
                    "3",
                    "41",
                    "gate-1.log gate-2.log",
                    "00-windowflakes",
                    "2026-12-24",
                    "2026-12-31"
                )),
            ),
            (
                "ci/quarantine-entries.tsv",
                ledger!(entered!(cause!(), "2026-12-24")),
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "an entry of six days",
        says: "stands until 2026-12-29, where it entered on 2026-12-23: its last day is 7 days \
               after it entered",
        base: &[],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(entry!(
                    cause!(),
                    "3",
                    "41",
                    "gate-1.log gate-2.log",
                    "00-windowflakes",
                    "2026-12-23",
                    "2026-12-29"
                )),
            ),
            (
                "ci/quarantine-entries.tsv",
                ledger!(entered!(cause!(), "2026-12-23")),
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a proof without its commit",
        says: "`captured: 0123456789abcdef0123456789abcdef01234567 a.log` is not a commit and two \
               captures",
        base: &[],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(entry!(
                    cause!(),
                    "3",
                    "41",
                    "a.log",
                    "00-windowflakes",
                    "2026-12-23",
                    "2026-12-30"
                )),
            ),
            (
                "ci/quarantine-entries.tsv",
                ledger!(entered!(cause!(), "2026-12-23")),
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "an entry of eight days",
        says: "stands until 2026-12-30, where it entered on 2026-12-22: its last day is 7 days \
               after it entered",
        base: &[NO_ENTRY],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(entry!(
                    cause!(),
                    "3",
                    "41",
                    "gate-1.log gate-2.log",
                    "00-windowflakes",
                    "2026-12-22",
                    "2026-12-30"
                )),
            ),
            (
                "ci/quarantine-entries.tsv",
                ledger!(entered!(cause!(), "2026-12-22")),
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a signature not in its normal form",
        says: "is not in its normal form: write `src/window.rs:61: assertion failed: <n> windows`",
        base: &[NO_ENTRY],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(entry!(
                    "src/window.rs:61: assertion failed: 2 windows",
                    "3",
                    "41",
                    "gate-1.log gate-2.log",
                    "00-windowflakes",
                    "2026-12-23",
                    "2026-12-30"
                )),
            ),
            (
                "ci/quarantine-entries.tsv",
                ledger!(entered!(
                    "src/window.rs:61: assertion failed: 2 windows",
                    "2026-12-23"
                )),
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "an entry the ledger does not hold",
        says: "browser::tests::a_window_opens is in no row of the ledger",
        base: &[NO_ENTRY],
        tree: &[PROVEN, ("ci/quarantine-entries.tsv", ledger!())],
        today: TODAY,
    },
    Pair {
        name: "a ledger brought in from a base without one, by no introduction",
        says: "no verdict: the change holds ci/quarantine-entries.tsv, and the base before it \
               holds none",
        base: &[],
        tree: &[PROVEN, LEDGER],
        today: TODAY,
    },
    Pair {
        name: "an entry without the ledger",
        says: "ci/quarantine-entries.tsv is not there",
        base: &[],
        tree: &[PROVEN],
        today: TODAY,
    },
    Pair {
        name: "a ledger declared as exceptions",
        says: "does not read as the ledger",
        base: &[NO_ENTRY],
        tree: &[
            PROVEN,
            (
                "ci/quarantine-entries.tsv",
                "# kind: exceptions\n# columns:\tcrate\ttarget\ttest\tsignature\tentered\twhy\n",
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a row of the ledger taken off",
        says: "the row of atomos-files/test/window/browser::tests::a_window_opens entered \
               2026-12-01 that the ledger before holds is gone or changed: the ledger only grows",
        base: &[(
            "ci/quarantine-entries.tsv",
            ledger!(
                entered!("src/window.rs:9: an old cause", "2026-12-01"),
                entered!(cause!(), "2026-12-23")
            ),
        )],
        tree: &[PROVEN, LEDGER],
        today: TODAY,
    },
    Pair {
        name: "a cause entered a second time",
        says: "entered the list for the cause `src/window.rs:61: assertion failed: <n> \
               windows` before, as the ledger before says",
        base: &[(
            "ci/quarantine-entries.tsv",
            ledger!(entered!(cause!(), "2026-12-01")),
        )],
        tree: &[
            PROVEN,
            (
                "ci/quarantine-entries.tsv",
                ledger!(
                    entered!(cause!(), "2026-12-01"),
                    entered!(cause!(), "2026-12-23")
                ),
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a landed test entered again for a new cause, by no grant that names it",
        says: "entered the list before, as the ledger before says: a landed test enters once",
        base: &[
            (
                "ci/quarantine-entries.tsv",
                ledger!(entered!("src/window.rs:9: an old cause", "2026-12-01")),
            ),
            BEFORE_ONE,
        ],
        tree: &[
            ("ci/quarantine.tsv", list!(landed!("", "Q-723"))),
            (
                "ci/quarantine-entries.tsv",
                ledger!(
                    entered!("src/window.rs:9: an old cause", "2026-12-01"),
                    entered!(cause!(), "2026-12-23")
                ),
            ),
            BEFORE_ONE,
        ],
        today: TODAY,
    },
    Pair {
        name: "a landed red sorted by a word the list does not know",
        says: "`class: chance, it waits on a clock` is not a sort and why",
        base: &[NO_ENTRY, BEFORE_ONE],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(landed!("class: chance, it waits on a clock\t", "Q-723")),
            ),
            LEDGER,
            BEFORE_ONE,
        ],
        today: TODAY,
    },
    Pair {
        name: "a flaky row sorted as a landed red is",
        says: "`class:` sorts a landed red, and a flaky row is never one of security",
        base: &[NO_ENTRY],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(
                    "atomos-files/test/window/browser::tests::a_window_opens\t",
                    cause!(),
                    "\tkind: flaky\tclass: other, it waits on a clock\tfailed: 3\truns: 41\t\
                     condition: c\tcaptured: 0123456789abcdef0123456789abcdef01234567 a b\towner: \
                     00-windowflakes\tentered: 2026-12-23\tuntil: 2026-12-30\trow: M0.180\t\
                     granted: Q-643\twhy\n"
                ),
            ),
            LEDGER,
        ],
        today: TODAY,
    },
];

/// The breakers of the standing grant in C-LISTS-2 and of the ledger's one
/// row a cause: a quarantine dated again, its old day kept in the ledger
/// beside the new.
pub(super) const REDATED: Pair = Pair {
    name: "a quarantine dated again",
    says: "a second time: the ledger holds one row a cause",
    base: &[
        (
            "ci/quarantine.tsv",
            list!(entry!(
                cause!(),
                "3",
                "41",
                "gate-1.log gate-2.log",
                "00-windowflakes",
                "2026-12-16",
                "2026-12-23"
            )),
        ),
        (
            "ci/quarantine-entries.tsv",
            ledger!(entered!(cause!(), "2026-12-16")),
        ),
    ],
    tree: &[
        PROVEN,
        (
            "ci/quarantine-entries.tsv",
            ledger!(
                entered!(cause!(), "2026-12-16"),
                entered!(cause!(), "2026-12-23")
            ),
        ),
    ],
    today: TODAY,
};

/// The passers of [`super::PROOF`].
pub(super) const PROOF_PASSERS: &[Pair] = &[
    Pair {
        name: "a tree with no quarantine",
        says: "",
        base: &[],
        tree: &[],
        today: TODAY,
    },
    Pair {
        name: "a landed red before 1.0, seven days, its ledger row beside it",
        says: "",
        base: &[NO_ENTRY, BEFORE_ONE],
        tree: &[
            ("ci/quarantine.tsv", list!(landed!("", "Q-723"))),
            LEDGER,
            BEFORE_ONE,
        ],
        today: TODAY,
    },
    Pair {
        name: "a landed test entered again for a new cause by a decision of its own its row names",
        says: "",
        base: &[
            (
                "ci/quarantine-entries.tsv",
                ledger!(entered!("src/window.rs:9: an old cause", "2026-12-01")),
            ),
            BEFORE_ONE,
            (
                "docs/decisions/0438-landing-until-1-0.md",
                "# 0438 -- `atomos-files/test/window/browser::tests::a_window_opens` enters \
                 ci/quarantine.tsv again\n\nIts count of windows is a new cause.\n",
            ),
        ],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(
                    "atomos-files/test/window/browser::tests::a_window_opens\t",
                    cause!(),
                    "\tkind: landed\tclass: other, it counts windows\tcaptured: \
                     0123456789abcdef0123456789abcdef01234567 effect-7.log\towner: 00-windowmend\t\
                     entered: 2026-12-23\tuntil: 2026-12-30\trow: M0.180\tgranted: Q-723\t\
                     red again by decision 0438\n"
                ),
            ),
            (
                "ci/quarantine-entries.tsv",
                ledger!(
                    entered!("src/window.rs:9: an old cause", "2026-12-01"),
                    entered!(cause!(), "2026-12-23")
                ),
            ),
            BEFORE_ONE,
        ],
        today: TODAY,
    },
    Pair {
        name: "an entry at its bounds: one run passed, seven days, its ledger row beside it",
        says: "",
        base: &[NO_ENTRY],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(entry!(
                    cause!(),
                    "40",
                    "41",
                    "gate-1.log gate-2.log",
                    "00-windowflakes",
                    "2026-12-23",
                    "2026-12-30"
                )),
            ),
            LEDGER,
        ],
        today: TODAY,
    },
    Pair {
        name: "an entry kept from the base, its runs counted on",
        says: "",
        base: &[PROVEN, LEDGER],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(entry!(
                    cause!(),
                    "4",
                    "60",
                    "gate-1.log gate-2.log",
                    "00-windowflakes",
                    "2026-12-23",
                    "2026-12-30"
                )),
            ),
            LEDGER,
        ],
        today: TODAY,
    },
    Pair {
        name: "the same test entered again for another cause",
        says: "",
        base: &[(
            "ci/quarantine-entries.tsv",
            ledger!(entered!("src/window.rs:9: an old cause", "2026-12-01")),
        )],
        tree: &[
            PROVEN,
            (
                "ci/quarantine-entries.tsv",
                ledger!(
                    entered!("src/window.rs:9: an old cause", "2026-12-01"),
                    entered!(cause!(), "2026-12-23")
                ),
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a test mended and gone from the quarantine, its ledger row kept",
        says: "",
        base: &[PROVEN, LEDGER],
        tree: &[LEDGER],
        today: TODAY,
    },
];

/// The specification of the security cases, a page as the specification
/// writes one: a requirement outside security, and one of it by its
/// quality key -- the registry's class.
const SPECIFICATION: (&str, &str) = (
    "docs/specification/network.md",
    "# Specification: the network\n\n\
     | ID | Requirement | Source | Status | Quality | Level | Verified by |\n\
     | --- | --- | --- | --- | --- | --- | --- |\n\
     | REQ-PORT-1 | A port opens, `a \\| b`. | Case | in force | functional.correctness | major \
     | test: partition |\n\
     | REQ-PORT-2 | A port shuts. | Case | in force | security.integrity | critical | test: \
     partition |\n\n\
     | REQ-PORT-3 | Outside any table. |\n",
);

/// A quarantine of the test `rules::tests::a_port_opens` of the firewall's
/// library.
const FIREWALL: (&str, &str) = (
    "ci/quarantine.tsv",
    list!(
        "atomos-ingress/lib/atomos_ingress/rules::tests::a_port_opens\tsrc/rules.rs:9: a port\t\
         kind: flaky\tfailed: 3\truns: 41\tcondition: c\tcaptured: 0123456789abcdef0123456789abcdef01234567 a b\towner: 00-portflakes\t\
         entered: 2026-12-23\tuntil: 2026-12-30\trow: M0.180\tgranted: Q-643\twhy\n"
    ),
);

/// The firewall's test, traced as `$trace` says.
macro_rules! port {
    ($trace:expr) => {
        (
            "crates/atomos-ingress/src/rules.rs",
            concat!(
                "pub fn open() {}\n\n#[cfg(test)]\nmod tests {\n    /// A port opens.\n    ///\n",
                $trace,
                "    #[test]\n    fn a_port_opens() {}\n}\n"
            ),
        )
    };
}

/// A landed red of the test and signature `$red` -- the firewall's
/// `rules::tests::a_port_opens`, of a guarded part, or the window test
/// `a_file_opens`, of none and found nowhere -- sorted by `$class`, a
/// column with its tab, or nothing.
macro_rules! sorted {
    ($red:expr, $class:expr) => {
        (
            "ci/quarantine.tsv",
            list!(
                $red,
                "\tkind: landed\t",
                $class,
                "captured: 0123456789abcdef0123456789abcdef01234567 effect-7.log\towner: \
                 00-mend\tentered: 2026-12-23\tuntil: 2026-12-30\trow: M0.180\tgranted: \
                 Q-723\twhy\n"
            ),
        )
    };
}

/// The breakers of [`super::SECURITY`].
pub(super) const SECURITY_BREAKERS: &[Pair] = &[
    Pair {
        name: "a landed red of the firewall the change brings, of no trace by its kind, sorted \
               other and naming no requirement",
        says: "has no trace by its kind (its documentation says no `Verifies:` trace) and its \
               row names no requirement it verifies, and a red nobody classed counts as one of \
               security",
        base: &[],
        tree: &[
            sorted!(
                "atomos-ingress/lib/atomos_ingress/rules::tests::a_port_opens\tsrc/rules.rs:9: a port",
                "class: other, a slow port\t"
            ),
            SPECIFICATION,
            port!(""),
        ],
        today: TODAY,
    },
    Pair {
        name: "a landed red the change brings, of no trace by its kind, naming a requirement the \
               base's specification does not hold",
        says: "is classed by `verifies: REQ-PORT-1`, which the base's specification does not hold",
        base: &[],
        tree: &[
            sorted!(
                "atomos-ingress/lib/atomos_ingress/rules::tests::a_port_opens\tsrc/rules.rs:9: a port",
                "class: other, a slow port\tverifies: REQ-PORT-1\t"
            ),
            SPECIFICATION,
            port!(""),
        ],
        today: TODAY,
    },
    Pair {
        name: "a landed red the change brings of a test it traces out of security",
        says: "is a test of security: it verifies REQ-PORT-2, whose quality characteristic is \
               security -- and the change brings it",
        base: &[SPECIFICATION, port!("    /// Verifies: REQ-PORT-2.\n")],
        tree: &[
            sorted!(
                "atomos-ingress/lib/atomos_ingress/rules::tests::a_port_opens\tsrc/rules.rs:9: a port",
                "class: other, a slow port\t"
            ),
            SPECIFICATION,
            port!("    /// Verifies: REQ-PORT-1.\n"),
        ],
        today: TODAY,
    },
    Pair {
        name: "a landed red of the firewall, traced outside security and not sorted, that the \
               change brings",
        says: "is sorted by no `class:`, and a landed red not sorted counts as one of security \
               -- and the change brings it",
        base: &[],
        tree: &[
            sorted!(
                "atomos-ingress/lib/atomos_ingress/rules::tests::a_port_opens\tsrc/rules.rs:9: a port",
                ""
            ),
            SPECIFICATION,
            port!("    /// Verifies: REQ-PORT-1.\n"),
        ],
        today: TODAY,
    },
    Pair {
        name: "a landed red the change brings, traced to security though sorted otherwise",
        says: "is a test of security: it verifies REQ-PORT-2, whose quality characteristic is \
               security -- and the change brings it",
        base: &[],
        tree: &[
            sorted!(
                "atomos-ingress/lib/atomos_ingress/rules::tests::a_port_opens\tsrc/rules.rs:9: a port",
                "class: other, a slow port\t"
            ),
            SPECIFICATION,
            port!("    /// Verifies: REQ-PORT-2.\n"),
        ],
        today: TODAY,
    },
    Pair {
        name: "a landed red the change brings, traced outside security and sorted security",
        says: "is sorted `class: security`: it opens a port it should not -- and the change \
               brings it",
        base: &[],
        tree: &[
            sorted!(
                "atomos-files/test/window/a_file_opens\tsrc/x.rs:1: x",
                "class: security, it opens a port it should not\t"
            ),
            SPECIFICATION,
            (
                "crates/atomos-files/tests/window.rs",
                "/// Verifies: REQ-PORT-1.\n#[test]\nfn a_file_opens() {}\n",
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a landed red the change brings, traced outside security and not sorted",
        says: "is sorted by no `class:`, and a landed red not sorted counts as one of security",
        base: &[],
        tree: &[
            sorted!("atomos-files/test/window/a_file_opens\tsrc/x.rs:1: x", ""),
            SPECIFICATION,
            (
                "crates/atomos-files/tests/window.rs",
                "/// Verifies: REQ-PORT-1.\n#[test]\nfn a_file_opens() {}\n",
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a test of the firewall whose trace runs on after a comma",
        says: "its `Verifies:` line does not end its list on its line",
        base: &[],
        tree: &[
            FIREWALL,
            SPECIFICATION,
            port!("    /// Verifies: REQ-PORT-1,\n    /// REQ-SEC-3.\n"),
        ],
        today: TODAY,
    },
    Pair {
        name: "a test of the firewall whose trace runs on without a comma",
        says: "its `Verifies:` line does not end its list on its line",
        base: &[],
        tree: &[
            FIREWALL,
            SPECIFICATION,
            port!("    /// Verifies: REQ-PORT-1\n    /// and REQ-SEC-3.\n"),
        ],
        today: TODAY,
    },
    Pair {
        name: "a test of the firewall whose documentation a macro writes",
        says: "its `Verifies:` line does not end its list on its line",
        base: &[],
        tree: &[
            FIREWALL,
            SPECIFICATION,
            port!(
                "    /// Verifies: REQ-PORT-1.\n    #[doc = concat!(\"Verifies\", \": REQ-SEC-3\")]\n"
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a test of the firewall without a trace",
        says: "a test of the firewall is never in quarantine (decision 0259 §9): its \
               documentation says no `Verifies:` trace",
        base: &[],
        tree: &[FIREWALL, SPECIFICATION, port!("")],
        today: TODAY,
    },
    Pair {
        name: "a test of the firewall traced to a requirement of security",
        says: "it verifies REQ-SEC-3, a requirement of security",
        base: &[],
        tree: &[
            FIREWALL,
            SPECIFICATION,
            port!("    /// Verifies: REQ-SEC-3. Technique: example.\n"),
        ],
        today: TODAY,
    },
    Pair {
        name: "a test of the firewall traced to a requirement whose characteristic is security",
        says: "it verifies REQ-PORT-2, whose quality characteristic is security",
        base: &[],
        tree: &[
            FIREWALL,
            SPECIFICATION,
            port!("    /// Verifies: REQ-PORT-1, REQ-PORT-2\n"),
        ],
        today: TODAY,
    },
    Pair {
        name: "a test of the firewall traced to a requirement the specification has not",
        says: "it verifies REQ-PORT-3, which no table of docs/specification/ holds",
        base: &[],
        tree: &[
            FIREWALL,
            SPECIFICATION,
            port!("    /// Verifies: REQ-PORT-3\n"),
        ],
        today: TODAY,
    },
    Pair {
        name: "a test of the firewall whose function is not found",
        says: "its function is found in no file of the test program lib/atomos_ingress of \
               atomos-ingress",
        base: &[],
        tree: &[
            FIREWALL,
            SPECIFICATION,
            (
                "crates/atomos-ingress/src/rules.rs",
                "/// Verifies: REQ-PORT-1\n#[test]\nfn a_port_opens() {}\n",
            ),
            ("crates/atomos-ingress/src/broken.rs", "fn ("),
        ],
        today: TODAY,
    },
    Pair {
        name: "a test of the firewall's main program traced to a requirement of security",
        says: "it verifies REQ-SEC-3, a requirement of security",
        base: &[],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(
                    "atomos-ingress/bin/atomos-ingress/a_port_opens\tsrc/rules.rs:9: a port\tkind: flaky\tfailed: 3\t\
                     runs: 41\tcondition: c\tcaptured: 0123456789abcdef0123456789abcdef01234567 a b\towner: 00-portflakes\t\
                     entered: 2026-12-23\tuntil: 2026-12-30\trow: M0.180\twhy\n"
                ),
            ),
            SPECIFICATION,
            (
                "crates/atomos-ingress/src/main.rs",
                "/// Verifies: REQ-SEC-3.\n#[test]\nfn a_port_opens() {}\n",
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a test of another program of the firewall, untraced",
        says: "a test of the firewall is never in quarantine (decision 0259 §9): its \
               documentation says no `Verifies:` trace",
        base: &[],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(
                    "atomos-ingress/bin/probe/a_port_opens\tsrc/rules.rs:9: a port\tkind: flaky\tfailed: 3\t\
                     runs: 41\tcondition: c\tcaptured: 0123456789abcdef0123456789abcdef01234567 a b\towner: 00-portflakes\t\
                     entered: 2026-12-23\tuntil: 2026-12-30\trow: M0.180\twhy\n"
                ),
            ),
            SPECIFICATION,
            (
                "crates/atomos-ingress/src/bin/probe.rs",
                "#[test]\nfn a_port_opens() {}\n",
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a test of a library of the firewall named otherwise than its crate",
        says: "its function is found in no file of the test program lib/ingress of \
               atomos-ingress",
        base: &[],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(
                    "atomos-ingress/lib/ingress/rules::tests::a_port_opens\tsrc/rules.rs:9: a port\tkind: flaky\tfailed: 3\t\
                     runs: 41\tcondition: c\tcaptured: 0123456789abcdef0123456789abcdef01234567 a b\towner: 00-portflakes\t\
                     entered: 2026-12-23\tuntil: 2026-12-30\trow: M0.180\twhy\n"
                ),
            ),
            SPECIFICATION,
            port!("    /// Verifies: REQ-PORT-1.\n"),
        ],
        today: TODAY,
    },
    Pair {
        name: "a test of a firewall's test program, untraced",
        says: "is a test of the firewall",
        base: &[],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(
                    "atomos-config/test/filtering/a_rule_filters\tsrc/x.rs:1: x\tkind: flaky\tfailed: 1\truns: 2\t\
                     condition: c\tcaptured: 0123456789abcdef0123456789abcdef01234567 a b\towner: o\tentered: 2026-12-23\t\
                     until: 2026-12-30\trow: M0.180\twhy\n"
                ),
            ),
            (
                "crates/atomos-config/tests/filtering.rs",
                "#[test]\nfn a_rule_filters() {}\n",
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a test of no guarded part, traced to a requirement whose quality is security",
        says: "atomos-files/test/window/a_file_opens is in quarantine only by the class of what \
               it verifies, read whole and all of a class whose tests may be left out, since a \
               test of security never is (decision 0259 §9; decision 0358): it verifies \
               REQ-PORT-2, whose quality characteristic is security",
        base: &[],
        tree: &[
            FILES,
            SPECIFICATION,
            (
                "crates/atomos-files/tests/window.rs",
                "/// Verifies: REQ-PORT-2.\n#[test]\nfn a_file_opens() {}\n",
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a critical test of boot of another characteristic, entered as flaky",
        says: "atomos-files/test/window/a_file_opens is in quarantine only by the class of what \
               it verifies, read whole and all of a class whose tests may be left out, since a \
               test of security never is (decision 0259 §9; decision 0358): it verifies \
               REQ-BOOT-1, a requirement of boot, whose tests are never left out (decision 0259 \
               §9)",
        base: &[],
        tree: &[
            FILES,
            KEPT,
            (
                "crates/atomos-files/tests/window.rs",
                "/// Verifies: REQ-BOOT-1.\n#[test]\nfn a_file_opens() {}\n",
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a critical test of the owner's key integrity, entered as flaky",
        says: "it verifies REQ-PORT-4, whose quality key is `integrity`, security's integrity \
               (ISO/IEC 25010:2023 §3.6.2)",
        base: &[],
        tree: &[
            FILES,
            KEPT,
            (
                "crates/atomos-files/tests/window.rs",
                "/// Verifies: REQ-PORT-4.\n#[test]\nfn a_file_opens() {}\n",
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a test of no guarded part, traced to a requirement of the area of security the \
               specification holds",
        says: "it verifies REQ-SEC-5, a requirement of the hardening of services and the kernel, \
               whose tests are never left out (decision 0259 §9: a test of security is never \
               exempt)",
        base: &[],
        tree: &[
            FILES,
            KEPT,
            (
                "crates/atomos-files/tests/window.rs",
                "/// Verifies: REQ-SEC-5.\n#[test]\nfn a_file_opens() {}\n",
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a test of no guarded part, traced to an id of security",
        says: "is in quarantine only by the class of what it verifies",
        base: &[],
        tree: &[
            FILES,
            SPECIFICATION,
            (
                "crates/atomos-files/tests/window.rs",
                "/// Verifies: REQ-SEC-9.\n#[test]\nfn a_file_opens() {}\n",
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a test of no guarded part with no trace: its class unread",
        says: "its documentation says no `Verifies:` trace",
        base: &[],
        tree: &[
            FILES,
            SPECIFICATION,
            (
                "crates/atomos-files/tests/window.rs",
                "#[test]\nfn a_file_opens() {}\n",
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a test of the updates' module of the configuration, traced to security",
        says: "a test of updates is never in quarantine (decision 0259 §9): it verifies \
               STD-SEC-4",
        base: &[],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(
                    "atomos-config/lib/atomos_config/expectations::updates::tests::a_floor_holds\t\
                     src/x.rs:1: x\tkind: flaky\tfailed: 1\truns: 2\tcondition: c\tcaptured: 0123456789abcdef0123456789abcdef01234567 a b\towner: o\t\
                     entered: 2026-12-23\tuntil: 2026-12-30\trow: M0.180\twhy\n"
                ),
            ),
            (
                "crates/atomos-config/src/expectations/updates/mod.rs",
                "#[cfg(test)]\nmod tests {\n    /// Verifies: STD-SEC-4\n    #[test]\n    fn \
                 a_floor_holds() {}\n}\n",
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a test of the packet socket's module of the system calls, untraced",
        says: "a test of permissions is never in quarantine (decision 0259 §9): its \
               documentation says no `Verifies:` trace",
        base: &[],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(
                    "atomos-syscall/lib/atomos_syscall/net::tests::one_card_alone_is_heard\t\
                     src/x.rs:1: x\tkind: flaky\tfailed: 1\truns: 6\tcondition: c\tcaptured: 0123456789abcdef0123456789abcdef01234567 a b\towner: o\t\
                     entered: 2026-12-23\tuntil: 2026-12-30\trow: M0.180\twhy\n"
                ),
            ),
            (
                "crates/atomos-syscall/src/net/mod.rs",
                "#[cfg(test)]\nmod tests {\n    #[test]\n    fn one_card_alone_is_heard() {}\n}\n",
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a test of a binary named as a guarded test program, untraced",
        says: "atomos-modules/bin/pair/a_pair_forms is in quarantine only by the class of what it \
               verifies",
        base: &[],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(
                    "atomos-modules/bin/pair/a_pair_forms\tsrc/x.rs:1: x\tkind: flaky\tfailed: 1\truns: 2\t\
                     condition: c\tcaptured: 0123456789abcdef0123456789abcdef01234567 a b\towner: o\tentered: 2026-12-23\t\
                     until: 2026-12-30\trow: M0.180\twhy\n"
                ),
            ),
            (
                "crates/atomos-modules/src/bin/pair.rs",
                "#[test]\nfn a_pair_forms() {}\n",
            ),
            SPECIFICATION,
        ],
        today: TODAY,
    },
    Pair {
        name: "a landed red the change brings, sorted outside security and traced nowhere",
        says: "counts as a test of security whatever its class says, since its trace cannot be \
               read, as a flaky test's counts: its function is found in no file of the test \
               program test/window of atomos-files, whose trace would say what it verifies -- and \
               the change brings it",
        base: &[],
        tree: &[
            sorted!(
                "atomos-files/test/window/a_file_opens\tsrc/x.rs:1: x",
                "class: other, it waits on a clock\t"
            ),
            SPECIFICATION,
        ],
        today: TODAY,
    },
];

/// The specification of the cases of what is never left out beside the
/// characteristic security: a critical requirement of boot of another
/// characteristic (decision 0259 §9), a critical one of the owner's key
/// `integrity` (ISO/IEC 25010:2023 §3.6.2), and a critical one of safety
/// of no area decision 0259 names; and one of the book's own area of
/// security, `SEC`, of another characteristic.
const KEPT: (&str, &str) = (
    "docs/specification/boot.md",
    "| ID | Requirement | Source | Status | Quality | Level | Verified by |\n\
     | --- | --- | --- | --- | --- | --- | --- |\n\
     | REQ-BOOT-1 | A slot boots. | Case | in force | reliability.recoverability | critical | test |\n\
     | REQ-PORT-4 | A block reads. | Case | in force | integrity | critical | test |\n\
     | REQ-PORT-5 | A port falls back. | Case | in force | safety.fail-safe | critical | test |\n\
     | REQ-SEC-5 | A unit is hardened. | Case | in force | reliability.faultlessness | major | test |\n",
);

/// A quarantine of `a_file_opens` of atomos-files' window tests: a part no
/// list of security names.
const FILES: (&str, &str) = (
    "ci/quarantine.tsv",
    list!(
        "atomos-files/test/window/a_file_opens\tsrc/x.rs:1: x\tkind: flaky\tfailed: 1\truns: 2\tcondition: c\t\
         captured: 0123456789abcdef0123456789abcdef01234567 a b\towner: o\tentered: 2026-12-23\t\
         until: 2026-12-30\trow: M0.180\twhy\n"
    ),
);

/// The passers of [`super::SECURITY`].
pub(super) const SECURITY_PASSERS: &[Pair] = &[
    Pair {
        name: "a landed red the change brings, of no trace by its kind, classed by a requirement \
               of the base's outside security and sorted other",
        says: "",
        base: &[SPECIFICATION],
        tree: &[
            sorted!(
                "atomos-ingress/lib/atomos_ingress/rules::tests::a_port_opens\tsrc/rules.rs:9: a port",
                "class: other, a slow port\tverifies: REQ-PORT-1\t"
            ),
            SPECIFICATION,
            port!(""),
        ],
        today: TODAY,
    },
    Pair {
        name: "a landed red of the firewall, untraced, the base's own: no run honours it, and it \
               holds every release",
        says: "",
        base: &[sorted!(
            "atomos-ingress/lib/atomos_ingress/rules::tests::a_port_opens\tsrc/rules.rs:9: a port",
            ""
        )],
        tree: &[
            sorted!(
                "atomos-ingress/lib/atomos_ingress/rules::tests::a_port_opens\tsrc/rules.rs:9: a port",
                ""
            ),
            SPECIFICATION,
            port!("    /// A port opens.\n"),
        ],
        today: TODAY,
    },
    Pair {
        name: "a critical test of safety of no area decision 0259 names, entered as flaky",
        says: "",
        base: &[],
        tree: &[
            FILES,
            KEPT,
            (
                "crates/atomos-files/tests/window.rs",
                "/// Verifies: REQ-PORT-5.\n#[test]\nfn a_file_opens() {}\n",
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a test of no guarded part, traced to a requirement outside security",
        says: "",
        base: &[],
        tree: &[
            FILES,
            SPECIFICATION,
            (
                "crates/atomos-files/tests/window.rs",
                "/// Verifies: REQ-PORT-1.\n#[test]\nfn a_file_opens() {}\n",
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a test of the firewall whose trace ends at another key, ignored by a reason",
        says: "",
        base: &[],
        tree: &[
            FIREWALL,
            SPECIFICATION,
            port!(
                "    /// Verifies: REQ-PORT-1\n    /// Technique: example.\n    #[ignore = \"needs a \
                 machine\"]\n"
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a test of the firewall traced to a requirement outside security",
        says: "",
        base: &[],
        tree: &[
            FIREWALL,
            SPECIFICATION,
            port!("    /// Verifies: REQ-PORT-1. Technique: example. Oracle: the table.\n"),
        ],
        today: TODAY,
    },
    Pair {
        name: "a test of a firewall's program of a directory, traced outside security",
        says: "",
        base: &[],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(
                    "atomos-modules/test/pair/cases::a_pair_forms\tsrc/x.rs:1: x\tkind: flaky\tfailed: 1\truns: \
                     2\tcondition: c\tcaptured: 0123456789abcdef0123456789abcdef01234567 a b\towner: o\tentered: 2026-12-23\t\
                     until: 2026-12-30\trow: M0.180\twhy\n"
                ),
            ),
            ("crates/atomos-modules/tests/pair/main.rs", "mod cases;\n"),
            (
                "crates/atomos-modules/tests/pair/cases.rs",
                "/// A pair forms.\n///\n/// Verifies: REQ-PORT-1\n#[test]\nfn a_pair_forms() {}\n",
            ),
            ("crates/atomos-modules/tests/pair/notes.md", "not Rust\n"),
            SPECIFICATION,
        ],
        today: TODAY,
    },
    Pair {
        name: "a tree with no quarantine",
        says: "",
        base: &[],
        tree: &[SPECIFICATION],
        today: TODAY,
    },
];
