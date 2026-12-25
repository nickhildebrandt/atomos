// SPDX-License-Identifier: Apache-2.0

//! The cases of the quarantine's rules: for each way a change breaks them,
//! a breaker each must find, and beside them the passers each must pass. A
//! breaker expects every finding the rule makes of it, by its file and line
//! and in part its words. The day of every case is [`TODAY`], 2026-12-23;
//! an entry of that day may stand until 2026-12-30, seven days later.

use crate::{Cases, Expected, Pair, PairBreaker};

/// The day every case is judged on.
const TODAY: &str = "2026-12-23";

/// The quarantine's header and `$row`s after it.
macro_rules! list {
    ($($row:expr),* $(,)?) => {
        concat!(
            "# kind: exceptions\n# columns:\tcrate\ttarget\ttest\tsignature\t[failed:]\t[runs:]\t\
             [condition:]\t[captured:]\t[owner:]\t[entered:]\twhy\n",
            $($row),*
        )
    };
}

/// The ledger's header and `$row`s after it.
macro_rules! ledger {
    ($($row:expr),* $(,)?) => {
        concat!(
            "# kind: data\n# columns:\tcrate\ttarget\ttest\tsignature\tentered\twhy\n",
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
            "atomos-files\twindow\tbrowser::tests::a_window_opens\t",
            $signature,
            "\tfailed: ",
            $failed,
            "\truns: ",
            $runs,
            "\tcondition: stage 2 coverage on the build VMs\tcaptured: ",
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
            "atomos-files\twindow\tbrowser::tests::a_window_opens\t",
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

/// The quarantine of the proven entry.
const PROVEN: (&str, &str) = ("ci/quarantine.tsv", list!(proven!()));

/// The breakers of [`super::PROOF`].
pub(super) const PROOF_BREAKERS: &[PairBreaker] = &[
    REDATED,
    PairBreaker {
        name: "a list that declares no kind",
        expects: Cases::of(&[Expected {
            path: "ci/quarantine.tsv",
            line: 0,
            says: "declares no kind",
        }]),
        base: &[],
        tree: &[
            ("ci/quarantine.tsv", "# columns:\tcrate\twhy\na\twhy\n"),
            LEDGER,
        ],
        today: TODAY,
    },
    PairBreaker {
        name: "a list declared otherwise than the quarantine",
        expects: Cases::of(&[Expected {
            path: "ci/quarantine.tsv",
            line: 0,
            says: "declares another list than the quarantine",
        }]),
        base: &[],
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
    PairBreaker {
        name: "a row with an empty column",
        expects: Cases::of(&[Expected {
            path: "ci/quarantine.tsv",
            line: 3,
            says: "has an empty column",
        }]),
        base: &[],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!("atomos-files\t\tx\ty\tfailed: 1\twhy\n"),
            ),
            LEDGER,
        ],
        today: TODAY,
    },
    PairBreaker {
        name: "a count that is no whole number",
        expects: Cases::of(&[Expected {
            path: "ci/quarantine.tsv",
            line: 3,
            says: "`failed: three` is no whole number",
        }]),
        base: &[],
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
    PairBreaker {
        name: "a day of entry the calendar has not",
        expects: Cases::of(&[Expected {
            path: "ci/quarantine.tsv",
            line: 3,
            says: "`entered: 2026-02-30` is no day of the calendar",
        }]),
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
                    "2026-02-30",
                    "2026-12-30"
                )),
            ),
            LEDGER,
        ],
        today: TODAY,
    },
    PairBreaker {
        name: "a row without its condition",
        expects: Cases::of(&[Expected {
            path: "ci/quarantine.tsv",
            line: 3,
            says: "has no `condition:` column: write `condition: <the condition it failed under>`",
        }]),
        base: &[],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(
                    "atomos-files\twindow\tbrowser::tests::a_window_opens\t",
                    cause!(),
                    "\tfailed: 3\truns: 41\tcaptured: gate-1.log gate-2.log\towner: \
                     00-windowflakes\tentered: 2026-12-23\tuntil: 2026-12-30\trow: M0.180\twhy\n"
                ),
            ),
            LEDGER,
        ],
        today: TODAY,
    },
    PairBreaker {
        name: "one capture written twice",
        expects: Cases::of(&[Expected {
            path: "ci/quarantine.tsv",
            line: 3,
            says: "`captured: gate-1.log gate-1.log` is not two captures",
        }]),
        base: &[],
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
    PairBreaker {
        name: "a program written as cargo's kind of target",
        expects: Cases::of(&[Expected {
            path: "ci/quarantine.tsv",
            line: 3,
            says: "names the test program `bin/window`",
        }]),
        base: &[],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(
                    "atomos-files\tbin/window\tbrowser::tests::a_window_opens\t",
                    cause!(),
                    "\tfailed: 3\truns: 41\tcondition: c\tcaptured: a b\towner: 00-windowflakes\t\
                     entered: 2026-12-23\tuntil: 2026-12-30\trow: M0.180\twhy\n"
                ),
            ),
            LEDGER,
        ],
        today: TODAY,
    },
    PairBreaker {
        name: "a quarantine on a grant alone",
        expects: Cases::of(&[
            Expected {
                path: "ci/quarantine.tsv",
                line: 3,
                says: "has no last day: a quarantine is a debt",
            },
            Expected {
                path: "ci/quarantine.tsv",
                line: 3,
                says: "names no roadmap row that mends it: a quarantine is a debt",
            },
        ]),
        base: &[],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(
                    "atomos-files\twindow\tbrowser::tests::a_window_opens\t",
                    cause!(),
                    "\tfailed: 3\truns: 41\tcondition: c\tcaptured: a b\towner: 00-windowflakes\t\
                     entered: 2026-12-23\tgranted: Q-643\twhy\n"
                ),
            ),
            LEDGER,
        ],
        today: TODAY,
    },
    PairBreaker {
        name: "a last day without the row that mends it",
        expects: Cases::of(&[Expected {
            path: "ci/quarantine.tsv",
            line: 3,
            says: "names no roadmap row that mends it",
        }]),
        base: &[],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(
                    "atomos-files\twindow\tbrowser::tests::a_window_opens\t",
                    cause!(),
                    "\tfailed: 3\truns: 41\tcondition: c\tcaptured: a b\towner: 00-windowflakes\t\
                     entered: 2026-12-23\tuntil: 2026-12-30\twhy\n"
                ),
            ),
            LEDGER,
        ],
        today: TODAY,
    },
    PairBreaker {
        name: "a test that failed every run: broken, not flaky",
        expects: Cases::of(&[Expected {
            path: "ci/quarantine.tsv",
            line: 3,
            says: "failed 41 of 41 runs: failing each time it is broken, not flaky",
        }]),
        base: &[],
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
    PairBreaker {
        name: "a test that never failed: no proof",
        expects: Cases::of(&[Expected {
            path: "ci/quarantine.tsv",
            line: 3,
            says: "failed in none of its 41 runs: a quarantine stands on proof",
        }]),
        base: &[],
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
    PairBreaker {
        name: "an owner that is no lane",
        expects: Cases::of(&[Expected {
            path: "ci/quarantine.tsv",
            line: 3,
            says: "is owned by `Window flakes`, which is no lane",
        }]),
        base: &[],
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
    PairBreaker {
        name: "an entry dated after today",
        expects: Cases::of(&[Expected {
            path: "ci/quarantine.tsv",
            line: 3,
            says: "entered on 2026-12-24, after today, 2026-12-23",
        }]),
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
                    "2026-12-24",
                    "2026-12-30"
                )),
            ),
            (
                "ci/quarantine-entries.tsv",
                ledger!(entered!(cause!(), "2026-12-24")),
            ),
        ],
        today: TODAY,
    },
    PairBreaker {
        name: "an entry of eight days",
        expects: Cases::of(&[Expected {
            path: "ci/quarantine.tsv",
            line: 3,
            says: "stands until 2026-12-30, more than 7 days after it entered on 2026-12-22",
        }]),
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
    PairBreaker {
        name: "a signature not in its normal form",
        expects: Cases::of(&[Expected {
            path: "ci/quarantine.tsv",
            line: 3,
            says: "is not in its normal form: write `src/window.rs:61: assertion failed: <n> \
                   windows`",
        }]),
        base: &[],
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
    PairBreaker {
        name: "an entry the ledger does not hold",
        expects: Cases::of(&[Expected {
            path: "ci/quarantine.tsv",
            line: 3,
            says: "browser::tests::a_window_opens is in no row of the ledger",
        }]),
        base: &[],
        tree: &[PROVEN, ("ci/quarantine-entries.tsv", ledger!())],
        today: TODAY,
    },
    PairBreaker {
        name: "an entry without the ledger",
        expects: Cases::of(&[Expected {
            path: "ci/quarantine-entries.tsv",
            line: 0,
            says: "ci/quarantine-entries.tsv is not there",
        }]),
        base: &[],
        tree: &[PROVEN],
        today: TODAY,
    },
    PairBreaker {
        name: "a ledger declared as exceptions",
        expects: Cases::of(&[Expected {
            path: "ci/quarantine-entries.tsv",
            line: 0,
            says: "does not read as the ledger",
        }]),
        base: &[],
        tree: &[
            PROVEN,
            (
                "ci/quarantine-entries.tsv",
                "# kind: exceptions\n# columns:\tcrate\ttarget\ttest\tsignature\tentered\twhy\n",
            ),
        ],
        today: TODAY,
    },
    PairBreaker {
        name: "a row of the ledger taken off",
        expects: Cases::of(&[
            Expected {
                path: "ci/quarantine-entries.tsv",
                line: 3,
                says: "the base's row of browser::tests::a_window_opens, entered 2026-12-01, is \
                       gone or changed: the ledger only grows",
            },
            Expected {
                path: "ci/quarantine.tsv",
                line: 3,
                says: "entered the quarantine for the cause `src/window.rs:61: assertion failed: \
                       <n> windows` before, as the base's ledger says",
            },
        ]),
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
    PairBreaker {
        name: "a cause entered a second time",
        expects: Cases::of(&[
            Expected {
                path: "ci/quarantine.tsv",
                line: 3,
                says: "entered the quarantine for the cause `src/window.rs:61: assertion failed: \
                       <n> windows` before, as the base's ledger says",
            },
            Expected {
                path: "ci/quarantine-entries.tsv",
                line: 4,
                says: "a second time: the ledger holds one row a cause",
            },
        ]),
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
];

/// The breakers of the standing grant in C-LISTS-2 and of the ledger's one
/// row a cause: a quarantine dated again, its old day kept in the ledger
/// beside the new.
pub(super) const REDATED: PairBreaker = PairBreaker {
    name: "a quarantine dated again",
    expects: Cases::of(&[Expected {
        path: "ci/quarantine-entries.tsv",
        line: 4,
        says: "a second time: the ledger holds one row a cause",
    }]),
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
        base: &[],
        tree: &[],
        today: TODAY,
    },
    Pair {
        name: "an entry at its bounds: one run passed, seven days, its ledger row beside it",
        base: &[],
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
        base: &[PROVEN, LEDGER],
        tree: &[LEDGER],
        today: TODAY,
    },
];

/// The specification of the security cases: a requirement outside
/// security, and one of it.
const SPECIFICATION: (&str, &str) = (
    "docs/specification/network.md",
    "# Specification: the network\n\n\
     | Id | Requirement | Source | Status | Characteristic | Integrity | Verified by |\n\
     | --- | --- | --- | --- | --- | --- | --- |\n\
     | REQ-NET-1 | A port opens, `a \\| b`. | Case | In force | Functional suitability: correctness \
     | Major | Test |\n\
     | REQ-NET-2 | A port shuts. | Case | In force | Security: integrity | Critical | Test |\n\n\
     | REQ-NET-3 | Outside any table. |\n",
);

/// A quarantine of the test `rules::tests::a_port_opens` of the firewall's
/// library.
const FIREWALL: (&str, &str) = (
    "ci/quarantine.tsv",
    list!(
        "atomos-ingress\tatomos_ingress\trules::tests::a_port_opens\tsrc/rules.rs:9: a port\t\
         failed: 3\truns: 41\tcondition: c\tcaptured: a b\towner: 00-portflakes\t\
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

/// The breakers of [`super::SECURITY`].
pub(super) const SECURITY_BREAKERS: &[PairBreaker] = &[
    PairBreaker {
        name: "a test of the firewall whose trace runs on after a comma",
        expects: Cases::of(&[Expected {
            path: "ci/quarantine.tsv",
            line: 3,
            says: "its `Verifies:` line does not end its list on its line",
        }]),
        base: &[],
        tree: &[
            FIREWALL,
            SPECIFICATION,
            port!("    /// Verifies: REQ-NET-1,\n    /// REQ-SEC-3.\n"),
        ],
        today: TODAY,
    },
    PairBreaker {
        name: "a test of the firewall whose trace runs on without a comma",
        expects: Cases::of(&[Expected {
            path: "ci/quarantine.tsv",
            line: 3,
            says: "its `Verifies:` line does not end its list on its line",
        }]),
        base: &[],
        tree: &[
            FIREWALL,
            SPECIFICATION,
            port!("    /// Verifies: REQ-NET-1\n    /// and REQ-SEC-3.\n"),
        ],
        today: TODAY,
    },
    PairBreaker {
        name: "a test of the firewall whose documentation a macro writes",
        expects: Cases::of(&[Expected {
            path: "ci/quarantine.tsv",
            line: 3,
            says: "its `Verifies:` line does not end its list on its line",
        }]),
        base: &[],
        tree: &[
            FIREWALL,
            SPECIFICATION,
            port!(
                "    /// Verifies: REQ-NET-1.\n    #[doc = concat!(\"Verifies\", \": REQ-SEC-3\")]\n"
            ),
        ],
        today: TODAY,
    },
    PairBreaker {
        name: "a test of the firewall without a trace",
        expects: Cases::of(&[Expected {
            path: "ci/quarantine.tsv",
            line: 3,
            says: "a test of the firewall is never in quarantine (decision 0259 §9): its \
                   documentation says no `Verifies:` trace",
        }]),
        base: &[],
        tree: &[FIREWALL, SPECIFICATION, port!("")],
        today: TODAY,
    },
    PairBreaker {
        name: "a test of the firewall traced to a requirement of security",
        expects: Cases::of(&[Expected {
            path: "ci/quarantine.tsv",
            line: 3,
            says: "it verifies REQ-SEC-3, a requirement of security",
        }]),
        base: &[],
        tree: &[
            FIREWALL,
            SPECIFICATION,
            port!("    /// Verifies: REQ-SEC-3. Technique: example.\n"),
        ],
        today: TODAY,
    },
    PairBreaker {
        name: "a test of the firewall traced to a requirement whose characteristic is security",
        expects: Cases::of(&[Expected {
            path: "ci/quarantine.tsv",
            line: 3,
            says: "it verifies REQ-NET-2, whose quality characteristic is security",
        }]),
        base: &[],
        tree: &[
            FIREWALL,
            SPECIFICATION,
            port!("    /// Verifies: REQ-NET-1, REQ-NET-2\n"),
        ],
        today: TODAY,
    },
    PairBreaker {
        name: "a test of the firewall traced to a requirement the specification has not",
        expects: Cases::of(&[Expected {
            path: "ci/quarantine.tsv",
            line: 3,
            says: "it verifies REQ-NET-3, which no table of docs/specification/ holds",
        }]),
        base: &[],
        tree: &[
            FIREWALL,
            SPECIFICATION,
            port!("    /// Verifies: REQ-NET-3\n"),
        ],
        today: TODAY,
    },
    PairBreaker {
        name: "a test of the firewall whose function is not found",
        expects: Cases::of(&[Expected {
            path: "ci/quarantine.tsv",
            line: 3,
            says: "its function is found in no file of the test program atomos_ingress of \
                   atomos-ingress",
        }]),
        base: &[],
        tree: &[
            FIREWALL,
            SPECIFICATION,
            (
                "crates/atomos-ingress/src/rules.rs",
                "/// Verifies: REQ-NET-1\n#[test]\nfn a_port_opens() {}\n",
            ),
            ("crates/atomos-ingress/src/broken.rs", "fn ("),
        ],
        today: TODAY,
    },
    PairBreaker {
        name: "a test of a firewall's test program, untraced",
        expects: Cases::of(&[Expected {
            path: "ci/quarantine.tsv",
            line: 3,
            says: "is a test of the firewall",
        }]),
        base: &[],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(
                    "atomos-config\tfiltering\ta_rule_filters\tsrc/x.rs:1: x\tfailed: 1\truns: 2\t\
                     condition: c\tcaptured: a b\towner: o\tentered: 2026-12-23\t\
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
    PairBreaker {
        name: "a test of the updates' module of the configuration, traced to security",
        expects: Cases::of(&[Expected {
            path: "ci/quarantine.tsv",
            line: 3,
            says: "a test of updates is never in quarantine (decision 0259 §9): it verifies \
                   STD-SEC-4",
        }]),
        base: &[],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(
                    "atomos-config\tatomos_config\texpectations::updates::tests::a_floor_holds\t\
                     src/x.rs:1: x\tfailed: 1\truns: 2\tcondition: c\tcaptured: a b\towner: o\t\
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
];

/// The passers of [`super::SECURITY`].
pub(super) const SECURITY_PASSERS: &[Pair] = &[
    Pair {
        name: "a test of the firewall whose trace ends at another key, ignored by a reason",
        base: &[],
        tree: &[
            FIREWALL,
            SPECIFICATION,
            port!(
                "    /// Verifies: REQ-NET-1\n    /// Technique: example.\n    #[ignore = \"needs a \
                 machine\"]\n"
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a test of the firewall traced to a requirement outside security",
        base: &[],
        tree: &[
            FIREWALL,
            SPECIFICATION,
            port!("    /// Verifies: REQ-NET-1. Technique: example. Oracle: the table.\n"),
        ],
        today: TODAY,
    },
    Pair {
        name: "a test of a firewall's program of a directory, traced outside security",
        base: &[],
        tree: &[
            (
                "ci/quarantine.tsv",
                list!(
                    "atomos-modules\tpair\tcases::a_pair_forms\tsrc/x.rs:1: x\tfailed: 1\truns: \
                     2\tcondition: c\tcaptured: a b\towner: o\tentered: 2026-12-23\t\
                     until: 2026-12-30\trow: M0.180\twhy\n"
                ),
            ),
            ("crates/atomos-modules/tests/pair/main.rs", "mod cases;\n"),
            (
                "crates/atomos-modules/tests/pair/cases.rs",
                "/// A pair forms.\n///\n/// Verifies: REQ-NET-1\n#[test]\nfn a_pair_forms() {}\n",
            ),
            ("crates/atomos-modules/tests/pair/notes.md", "not Rust\n"),
            SPECIFICATION,
        ],
        today: TODAY,
    },
    Pair {
        name: "a test of no guarded part, untraced",
        base: &[],
        tree: &[PROVEN, SPECIFICATION],
        today: TODAY,
    },
    Pair {
        name: "a tree with no quarantine",
        base: &[],
        tree: &[SPECIFICATION],
        today: TODAY,
    },
];
