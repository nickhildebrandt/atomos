// SPDX-License-Identifier: Apache-2.0

//! The passers of the lists' rule over a change's base ([`super::BASE`]):
//! for each breaker of [`super::cases::BASE_BREAKERS`], a change beside it
//! -- the same trees kept -- that the rule must pass. Their day is
//! [`super::cases::TODAY`], as every case's.

use super::cases::{
    AFTER_THE_MOVE, BEFORE_THE_MOVE, DEPENDENTS, DOUBLES_SET, DOUBLES_SET_GRANTED, GAPS, LANDED,
    LANDED_GRANTED, LANDED_GROWN, LANGUAGES, LANGUAGES_MARKED, LINES, MACHINES, OBSOLETE,
    OBSOLETE_DECIDED, ONE_DEBT, PAUSE, PLANNED, QUARANTINE, QUARANTINE_GRANTED, QUARANTINE_GROWN,
    QUESTIONS, REGISTRY_DEBT, REGISTRY_PAID, STANDING_GRANTED, TODAY, UNBUILT, UNPROFILED,
    UNPROFILED_CITED, UNPROFILED_GRANTED, WHOLE, X_DEBT, X_DECIDED, X_PROPOSED,
};
use crate::Pair;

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
        name: "a cell of glib-unix moved to the last day of the grant of the doubles read onto it",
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
        name: "a unit without a profile added by the owner's question that names its list, \
               his answer and its carrier",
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
        base: &[PAUSE, STANDING_GRANTED],
        tree: &[PAUSE, UNPROFILED, STANDING_GRANTED],
        today: TODAY,
    },
];
