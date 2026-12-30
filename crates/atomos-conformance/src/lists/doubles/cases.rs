// SPDX-License-Identifier: Apache-2.0

//! The cases of C-LISTS-4: for each way the two lists and the set of the
//! doubles part, a breaker it must find, and beside them the lists as the
//! set holds them, which it must pass. Every case is judged on
//! 2026-12-30, the day the set was taken.

use crate::Pair;

/// The day every case is judged on.
const TODAY: &str = "2026-12-30";

/// The changes C-LISTS-4 must find.
pub(super) const BREAKERS: &[Pair] = &[
    Pair {
        name: "a crate granted the doubles that is no key of the set",
        says: "the crate y cites the grant of the doubles, Q-715, and is no double that stood on \
               develop when the one-technology rule came: ci/doubles.tsv, the set of them taken \
               at 791a8dd49cb, has no row of it",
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
    },
    Pair {
        name: "a double of the owner table that is no key of the set",
        says: "the type a::C cites the grant of the doubles, Q-715, and is no double that stood",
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
    },
    Pair {
        name: "a key of the set whose crate's row is gone",
        says: "the crate z stands in the set, and ci/dependencies.tsv holds no row of it that \
               cites Q-715: the set shrinks with its doubles",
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
    },
    Pair {
        name: "a key of the set whose row of the owner table cites the grant no longer",
        says: "the type a::B stands in the set, and ci/owners.tsv holds no row of it that cites \
               Q-715",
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
    },
    Pair {
        name: "a double of the owner table granted a file beyond its ceiling",
        says: "the type a::B grants crates/a/src/d.rs, beyond the owners its row of \
               ci/doubles.tsv stood with at 791a8dd49cb",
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
    },
    Pair {
        name: "a key written twice in the set",
        says: "is a second row of the crate x: one row a double",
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
    },
    Pair {
        name: "a key of a kind neither list holds",
        says: "names the kind \"trait\", which is none of crate, a row of ci/dependencies.tsv, \
               and method, type and macro, rows of ci/owners.tsv",
        base: &[],
        tree: &[(
            "ci/doubles.tsv",
            concat!(
                "# kind: exceptions\n# columns:\tkind\titem\t[owners:]\twhy\n",
                "trait\ta::T\tuntil: 2027-03-26\trow: M0.8\tstood\n"
            ),
        )],
        today: TODAY,
    },
    Pair {
        name: "a crate's key with a ceiling",
        says: "gives the crate x `owners:`: ci/dependencies.tsv names no users of a crate, whose \
               fence is its crate row of ci/owners.tsv",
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
    },
    Pair {
        name: "a set that declares other columns",
        says: "declares the columns `kind item why`, where its reader reads `kind item [owners:] \
               why`: the set is read by its own columns, as its header declares them",
        base: &[],
        tree: &[(
            "ci/doubles.tsv",
            "# kind: exceptions\n# columns:\tkind\titem\twhy\n\
             crate\tx\tuntil: 2027-03-26\trow: M0.8\tstood\n",
        )],
        today: TODAY,
    },
];

/// The lists C-LISTS-4 must pass.
pub(super) const PASSERS: &[Pair] = &[
    Pair {
        name: "every double a key of the set, within its ceiling, and every key a double",
        says: "",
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
        says: "",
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
        says: "",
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
        says: "",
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
