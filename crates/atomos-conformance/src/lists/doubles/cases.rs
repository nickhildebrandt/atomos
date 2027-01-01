// SPDX-License-Identifier: Apache-2.0

//! The cases of C-LISTS-4: for each way the two lists and the set of the
//! doubles part, a breaker it must find, and beside them the lists as the
//! set holds them, which it must pass. Every case is judged on
//! 2026-12-30, the day the set was taken.

use crate::{Cases, Expected, Pair, PairBreaker};

/// The day every case is judged on.
const TODAY: &str = "2026-12-30";

/// The changes C-LISTS-4 must find.
pub(super) const BREAKERS: &[PairBreaker] = &[
    PairBreaker {
        name: "a crate granted the doubles that is no key of the set",
        base: &[],
        tree: &[
            (
                "ci/dependencies.tsv",
                concat!(
                    "# kind: data\n# columns:\tcrate\tjudged\tdecision\twhat\talternative\tcost\thealth\tpain\trecommendation\twhy\n",
                    "x\t2\t0001\tits use\tours\tlittle\tgood\t1\treplace M0.8\tuntil: 2027-01-31\trow: M0.8\tgranted: Q-715\ta double\n",
                    "y\t1\t0001\tits use\tours\tlittle\tgood\t1\treplace M0.8\tuntil: 2027-01-31\trow: M0.8\tgranted: Q-715\ta new double\n"
                ),
            ),
            (
                "ci/doubles.tsv",
                concat!(
                    "# kind: exceptions\n# columns:\tkind\titem\t[owners:]\twhy\n",
                    "crate\tx\tuntil: 2027-03-26\trow: M0.8\tstood\n"
                ),
            ),
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/dependencies.tsv",
            line: 4,
            says: "the crate y cites the grant of the doubles, Q-715, and is no double that stood on develop when the one-technology rule came: ci/doubles.tsv, the set of them",
        }]),
    },
    PairBreaker {
        name: "a double of the owner table that is no key of the set",
        base: &[],
        tree: &[
            (
                "ci/owners.tsv",
                concat!(
                    "# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\n",
                    "type\ta::B\tcrates/a/src/b.rs,crates/a/src/c.rs\twhere-depended\tuntil: 2027-01-31\trow: M0.8\tgranted: Q-715\ta double\n",
                    "type\ta::C\tcrates/a/src/b.rs\twhere-depended\tuntil: 2027-01-31\trow: M0.8\tgranted: Q-715\ta new double\n"
                ),
            ),
            (
                "ci/doubles.tsv",
                concat!(
                    "# kind: exceptions\n# columns:\tkind\titem\t[owners:]\twhy\n",
                    "type\ta::B\towners: crates/a/src/b.rs,crates/a/src/c.rs\tuntil: 2027-03-26\trow: M0.8\tstood\n"
                ),
            ),
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/owners.tsv",
            line: 4,
            says: "the type a::C cites the grant of the doubles, Q-715, and is no double that stood on develop when the one-technology rule came: ci/doubles.tsv, the set of them",
        }]),
    },
    PairBreaker {
        name: "a key of the set whose crate's row is gone",
        base: &[],
        tree: &[
            (
                "ci/dependencies.tsv",
                concat!(
                    "# kind: data\n# columns:\tcrate\tjudged\tdecision\twhat\talternative\tcost\thealth\tpain\trecommendation\twhy\n",
                    "x\t2\t0001\tits use\tours\tlittle\tgood\t1\treplace M0.8\tuntil: 2027-01-31\trow: M0.8\tgranted: Q-715\ta double\n"
                ),
            ),
            (
                "ci/doubles.tsv",
                concat!(
                    "# kind: exceptions\n# columns:\tkind\titem\t[owners:]\twhy\n",
                    "crate\tx\tuntil: 2027-03-26\trow: M0.8\tstood\n",
                    "crate\tz\tuntil: 2027-03-26\trow: M0.8\tstood\n"
                ),
            ),
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/doubles.tsv",
            line: 4,
            says: "the crate z stands in the set, and ci/dependencies.tsv holds no row of it that cites Q-715: the set shrinks with its doubles -- take its row out with the",
        }]),
    },
    PairBreaker {
        name: "a key of the set whose row of the owner table cites the grant no longer",
        base: &[],
        tree: &[
            (
                "ci/owners.tsv",
                concat!(
                    "# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\n",
                    "type\ta::B\tcrates/a/src/b.rs,crates/a/src/c.rs\twhere-depended\tthe one way\n"
                ),
            ),
            (
                "ci/doubles.tsv",
                concat!(
                    "# kind: exceptions\n# columns:\tkind\titem\t[owners:]\twhy\n",
                    "type\ta::B\towners: crates/a/src/b.rs,crates/a/src/c.rs\tuntil: 2027-03-26\trow: M0.8\tstood\n"
                ),
            ),
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/doubles.tsv",
            line: 3,
            says: "the type a::B stands in the set, and ci/owners.tsv holds no row of it that cites Q-715: the set shrinks with its doubles -- take its row out with the double's",
        }]),
    },
    PairBreaker {
        name: "a double of the owner table granted a file beyond its ceiling",
        base: &[],
        tree: &[
            (
                "ci/owners.tsv",
                concat!(
                    "# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\n",
                    "type\ta::B\tcrates/a/src/b.rs,crates/a/src/c.rs,crates/a/src/d.rs\twhere-depended\tuntil: 2027-01-31\trow: M0.8\tgranted: Q-715\ta double\n"
                ),
            ),
            (
                "ci/doubles.tsv",
                concat!(
                    "# kind: exceptions\n# columns:\tkind\titem\t[owners:]\twhy\n",
                    "type\ta::B\towners: crates/a/src/b.rs,crates/a/src/c.rs\tuntil: 2027-03-26\trow: M0.8\tstood\n"
                ),
            ),
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/owners.tsv",
            line: 3,
            says: "the type a::B grants crates/a/src/d.rs, beyond the owners its row of ci/doubles.tsv stood with at 791a8dd49cb: a double reaches no further than it stood (the",
        }]),
    },
    PairBreaker {
        name: "a key written twice in the set",
        base: &[],
        tree: &[
            (
                "ci/dependencies.tsv",
                concat!(
                    "# kind: data\n# columns:\tcrate\tjudged\tdecision\twhat\talternative\tcost\thealth\tpain\trecommendation\twhy\n",
                    "x\t2\t0001\tits use\tours\tlittle\tgood\t1\treplace M0.8\tuntil: 2027-01-31\trow: M0.8\tgranted: Q-715\ta double\n"
                ),
            ),
            (
                "ci/doubles.tsv",
                concat!(
                    "# kind: exceptions\n# columns:\tkind\titem\t[owners:]\twhy\n",
                    "crate\tx\tuntil: 2027-03-26\trow: M0.8\tstood\n",
                    "crate\tx\tuntil: 2027-03-26\trow: M0.8\tstood again\n"
                ),
            ),
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/doubles.tsv",
            line: 4,
            says: "is a second row of the crate x: one row a double",
        }]),
    },
    PairBreaker {
        name: "a key of a kind neither list holds",
        base: &[],
        tree: &[(
            "ci/doubles.tsv",
            concat!(
                "# kind: exceptions\n# columns:\tkind\titem\t[owners:]\twhy\n",
                "trait\ta::T\tuntil: 2027-03-26\trow: M0.8\tstood\n"
            ),
        )],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/doubles.tsv",
            line: 3,
            says: "names the kind \"trait\", which is none of crate, a row of ci/dependencies.tsv, and method, type and macro, rows of ci/owners.tsv",
        }]),
    },
    PairBreaker {
        name: "a crate's key with a ceiling",
        base: &[],
        tree: &[
            (
                "ci/dependencies.tsv",
                concat!(
                    "# kind: data\n# columns:\tcrate\tjudged\tdecision\twhat\talternative\tcost\thealth\tpain\trecommendation\twhy\n",
                    "x\t2\t0001\tits use\tours\tlittle\tgood\t1\treplace M0.8\tuntil: 2027-01-31\trow: M0.8\tgranted: Q-715\ta double\n"
                ),
            ),
            (
                "ci/doubles.tsv",
                concat!(
                    "# kind: exceptions\n# columns:\tkind\titem\t[owners:]\twhy\n",
                    "crate\tx\towners: atomos-a\tuntil: 2027-03-26\trow: M0.8\tstood\n"
                ),
            ),
        ],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/doubles.tsv",
            line: 3,
            says: "gives the crate x `owners:`: ci/dependencies.tsv names no users of a crate, whose fence is its crate row of ci/owners.tsv -- take the column off",
        }]),
    },
    PairBreaker {
        name: "a set that declares other columns",
        base: &[],
        tree: &[(
            "ci/doubles.tsv",
            "# kind: exceptions\n# columns:\tkind\titem\twhy\n\
             crate\tx\tuntil: 2027-03-26\trow: M0.8\tstood\n",
        )],
        today: TODAY,
        expects: Cases::of(&[Expected {
            path: "ci/doubles.tsv",
            line: 0,
            says: "declares the columns `kind item why`, where its reader reads `kind item [owners:] why`: the set is read by its own columns, as its header declares them",
        }]),
    },
];

/// The lists C-LISTS-4 must pass.
pub(super) const PASSERS: &[Pair] = &[
    Pair {
        name: "every double a key of the set, within its ceiling, and every key a double",
        base: &[],
        tree: &[
            (
                "ci/dependencies.tsv",
                concat!(
                    "# kind: data\n# columns:\tcrate\tjudged\tdecision\twhat\talternative\tcost\
                     \thealth\tpain\trecommendation\twhy\n",
                    "w\t1\t0001\tits use\tours\tlittle\tgood\t1\tkeep\tno double\n",
                    "x\t2\t0001\tits use\tours\tlittle\tgood\t1\treplace M0.8\tuntil: 2027-01-31\trow: M0.8\tgranted: Q-715\ta double\n",
                ),
            ),
            (
                "ci/owners.tsv",
                concat!(
                    "# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\n",
                    "type\ta::B\tcrates/a/src/b.rs,crates/a/src/c.rs\twhere-depended\tuntil: 2027-01-31\trow: M0.8\tgranted: Q-715\ta double\n",
                    "crate\tx\tatomos-a\t-\tthe double's fence\n",
                ),
            ),
            (
                "ci/doubles.tsv",
                concat!(
                    "# kind: exceptions\n# columns:\tkind\titem\t[owners:]\twhy\n",
                    "crate\tx\tuntil: 2027-03-26\trow: M0.8\tstood\n",
                    "type\ta::B\towners: crates/a/src/b.rs,crates/a/src/c.rs\tuntil: 2027-03-26\trow: M0.8\tstood\n",
                ),
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a double of the owner table whose owners shrank",
        base: &[],
        tree: &[
            (
                "ci/owners.tsv",
                concat!(
                    "# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\n",
                    "type\ta::B\tcrates/a/src/b.rs\twhere-depended\tuntil: 2027-01-31\trow: M0.8\tgranted: Q-715\ta double\n"
                ),
            ),
            (
                "ci/doubles.tsv",
                concat!(
                    "# kind: exceptions\n# columns:\tkind\titem\t[owners:]\twhy\n",
                    "type\ta::B\towners: crates/a/src/b.rs,crates/a/src/c.rs\tuntil: 2027-03-26\trow: M0.8\tstood\n"
                ),
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "a double whose day moved earlier",
        base: &[],
        tree: &[
            (
                "ci/dependencies.tsv",
                concat!(
                    "# kind: data\n# columns:\tcrate\tjudged\tdecision\twhat\talternative\tcost\thealth\tpain\trecommendation\twhy\n",
                    "x\t2\t0001\tits use\tours\tlittle\tgood\t1\treplace M0.8\tuntil: 2027-01-15\trow: M0.8\tgranted: Q-715\ta double\n"
                ),
            ),
            (
                "ci/doubles.tsv",
                concat!(
                    "# kind: exceptions\n# columns:\tkind\titem\t[owners:]\twhy\n",
                    "crate\tx\tuntil: 2027-03-26\trow: M0.8\tstood\n"
                ),
            ),
        ],
        today: TODAY,
    },
    Pair {
        name: "no double and no set",
        base: &[],
        tree: &[(
            "ci/dependencies.tsv",
            concat!(
                "# kind: data\n# columns:\tcrate\tjudged\tdecision\twhat\talternative\tcost\thealth\tpain\trecommendation\twhy\n",
                "w\t1\t0001\tits use\tours\tlittle\tgood\t1\tkeep\tno double\n"
            ),
        )],
        today: TODAY,
    },
];
