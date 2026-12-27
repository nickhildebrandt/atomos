// SPDX-License-Identifier: Apache-2.0

//! The breakers and passers of C-FORMATS-1 and C-FORMATS-2: a tree of three
//! crates -- a picture loader that owns PNG's pixels through the `png`
//! crate, a crate that owns PNG's framing in its own code and takes `png`
//! as its tests' reference, and a scanner that still decodes PNG itself, a
//! debt -- with the lock, the owner table and the fuzz project they are
//! read against, and each breaker that tree with one thing wrong.

use crate::{Breaker, Case, Cases, Expected};

/// The workspace's root manifest.
const ROOT: (&str, &str) = (
    "Cargo.toml",
    "[workspace]\nmembers = [\"crates/*\"]\n\n[workspace.dependencies]\npng = \"0.18.0\"\n",
);

/// The workspace's lock: `png`; `fdeflate`, which builds on nothing of the
/// table; and `apng`, which builds on `png`.
const LOCK: (&str, &str) = (
    "Cargo.lock",
    "version = 4\n\n[[package]]\nname = \"png\"\nversion = \"0.18.0\"\ndependencies = [\n \
     \"fdeflate\",\n]\n\n[[package]]\nname = \"fdeflate\"\nversion = \"0.3.7\"\n\n[[package]]\n\
     name = \"apng\"\nversion = \"0.1.0\"\ndependencies = [\n \"png 0.18.0\",\n]\n",
);

/// The crate that owns PNG's pixels, through `png`.
const LOADER: (&str, &str) = (
    "crates/atomos-loader/Cargo.toml",
    "[package]\nname = \"atomos-loader\"\n\n[dependencies]\npng = { workspace = true }\n",
);

/// The loader, depending on no library.
const LOADER_WITHOUT_PNG: (&str, &str) = (
    "crates/atomos-loader/Cargo.toml",
    "[package]\nname = \"atomos-loader\"\n",
);

/// The loader, depending on a library the lock does not hold too.
const LOADER_WITH_LODEPNG: (&str, &str) = (
    "crates/atomos-loader/Cargo.toml",
    "[package]\nname = \"atomos-loader\"\n\n[dependencies]\npng = { workspace = true }\nlodepng = \
     \"3.12.1\"\n",
);

/// The loader, its tests alone taking the library.
const LOADER_TESTING_PNG: (&str, &str) = (
    "crates/atomos-loader/Cargo.toml",
    "[package]\nname = \"atomos-loader\"\n\n[dev-dependencies]\npng = { workspace = true }\n",
);

/// The crate that owns PNG's framing in its own code, `png` its tests'
/// reference.
const FRAMES: (&str, &str) = (
    "crates/atomos-frames/Cargo.toml",
    "[package]\nname = \"atomos-frames\"\n\n[dev-dependencies]\npng = { workspace = true }\n",
);

/// The framing's crate, linking `png` in its built code.
const FRAMES_LINKING_PNG: (&str, &str) = (
    "crates/atomos-frames/Cargo.toml",
    "[package]\nname = \"atomos-frames\"\n\n[dependencies]\npng = { workspace = true }\n",
);

/// The framing's crate, its tests taking no reference.
const FRAMES_WITHOUT_PNG: (&str, &str) = (
    "crates/atomos-frames/Cargo.toml",
    "[package]\nname = \"atomos-frames\"\n",
);

/// The crate that still decodes PNG itself: the debt.
const SCANNER: (&str, &str) = (
    "crates/atomos-scanner/Cargo.toml",
    "[package]\nname = \"atomos-scanner\"\n\n[dependencies]\npng = { workspace = true }\n",
);

/// The scanner, its debt paid.
const SCANNER_PAID: (&str, &str) = (
    "crates/atomos-scanner/Cargo.toml",
    "[package]\nname = \"atomos-scanner\"\n",
);

/// The owner table, refusing a crate of no format.
const OWNER_TABLE: (&str, &str) = (
    "ci/owners.tsv",
    "# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\ncrate\tzbus\t-\t-\tthe own \
     client\n",
);

/// The owner table, refusing the format's library too.
const OWNER_TABLE_OF_PNG: (&str, &str) = (
    "ci/owners.tsv",
    "# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\ncrate\tpng\tatomos-loader\t-\t\
     one decoder\n",
);

/// The format table: PNG's pixels through `png`, which `apng` builds on and
/// the framing's tests take as their reference; PNG's framing in its
/// owner's own code.
const TABLE: (&str, &str) = (
    "ci/formats.tsv",
    concat!(
        "# kind: data\n# columns:\tformat\towner\taccess\tlibraries\tfuzz\t[foreign:]\t[tests:]\t\
         [standard:]\t[versions:]\twhy\n",
        "PNG's pixels\tatomos-loader\treads\tpng\tdecode_png\tforeign: apng\ttests: \
         atomos-frames\tdecision 0247\n",
        "PNG's framing\tatomos-frames\treads and writes\t-\tread_png\tdecision 0251\n",
    ),
);

/// The format table of a library one row reads and another writes: the
/// loader reads PNG's pixels through `png`, the framing's crate writes PNG
/// through it.
const SPLIT_TABLE: (&str, &str) = (
    "ci/formats.tsv",
    concat!(
        "# kind: data\n# columns:\tformat\towner\taccess\tlibraries\tfuzz\t[foreign:]\t[tests:]\t\
         [standard:]\t[versions:]\twhy\n",
        "PNG's pixels\tatomos-loader\treads\tpng\tdecode_png\tforeign: apng\tdecision 0247\n",
        "PNG written\tatomos-frames\twrites\tpng\t-\tdecision 0296\n",
    ),
);

/// The debts: the scanner's.
const DEBTS: (&str, &str) = (
    "ci/format-dependents.tsv",
    concat!(
        "# kind: exceptions\n# columns:\tlibrary\tdependent\twhy\n",
        "png\tatomos-scanner\tuntil: 2027-01-31\trow: M0.317\tits pages decoded in process\n",
    ),
);

/// The fuzz project, a target of each format.
const FUZZ: (&str, &str) = (
    "fuzz/Cargo.toml",
    "[package]\nname = \"atomos-fuzz\"\n\n[[bin]]\nname = \"decode_png\"\npath = \
     \"targets/decode_png.rs\"\n\n[[bin]]\nname = \"read_png\"\npath = \"targets/read_png.rs\"\n",
);

/// The loader's target, which reads through it.
const DECODE: (&str, &str) = (
    "fuzz/targets/decode_png.rs",
    "fn main() {\n    let _ = atomos_loader::decode(&[]);\n}\n",
);

/// The framing's target, which reads through it.
const READ: (&str, &str) = (
    "fuzz/targets/read_png.rs",
    "use atomos_frames::read;\n\nfn main() {\n    let _ = read(&[]);\n}\n",
);

/// The format table, the fuzz project named in the pixels' `tests:` beside
/// the framing's crate.
const TABLE_OF_FUZZ: (&str, &str) = (
    "ci/formats.tsv",
    concat!(
        "# kind: data\n# columns:\tformat\towner\taccess\tlibraries\tfuzz\t[foreign:]\t[tests:]\t\
         [standard:]\t[versions:]\twhy\n",
        "PNG's pixels\tatomos-loader\treads\tpng\tdecode_png\tforeign: apng\ttests: \
         atomos-frames,atomos-fuzz\tdecision 0247\n",
        "PNG's framing\tatomos-frames\treads and writes\t-\tread_png\tdecision 0251\n",
    ),
);

/// The fuzz project, depending on `png` to write its inputs by.
const FUZZ_TAKING_PNG: (&str, &str) = (
    "fuzz/Cargo.toml",
    "[package]\nname = \"atomos-fuzz\"\n\n[dependencies]\npng = \"0.18.0\"\n\n[[bin]]\nname = \
     \"decode_png\"\npath = \"targets/decode_png.rs\"\n\n[[bin]]\nname = \"read_png\"\npath = \
     \"targets/read_png.rs\"\n",
);

/// The loader's target, which reads through it an input `png` wrote.
const DECODE_WRITTEN_BY_PNG: (&str, &str) = (
    "fuzz/targets/decode_png.rs",
    "fn main() {\n    let input = png::Encoder::new(Vec::new(), 1, 1);\n    let _ = \
     atomos_loader::decode(&input);\n}\n",
);

/// The breakers of C-FORMATS-1.
pub(super) const OWNERS_BREAKERS: &[Breaker] = &[
    Breaker {
        name: "the table missing",
        files: &[ROOT, LOCK, LOADER, FRAMES, SCANNER, OWNER_TABLE, DEBTS],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/formats.tsv",
            line: 0,
            says: "is not there, and every data format's one owner is read from it",
        }]),
    },
    Breaker {
        name: "a table that declares other columns",
        files: &[
            ROOT,
            LOCK,
            LOADER,
            FRAMES,
            SCANNER,
            OWNER_TABLE,
            DEBTS,
            (
                "ci/formats.tsv",
                "# kind: data\n# columns:\tformat\towner\twhy\nPNG's pixels\tatomos-loader\t\
                 decision 0247\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/formats.tsv",
            line: 0,
            says: "declares `format owner why`, and the rules over the formats read `format owner access libraries fuzz [foreign:] [tests:] [standard:] [versions:] why`",
        }]),
    },
    Breaker {
        name: "a root manifest that does not read",
        files: &[
            ("Cargo.toml", "[workspace\n"),
            LOCK,
            LOADER,
            FRAMES,
            SCANNER,
            OWNER_TABLE,
            DEBTS,
            TABLE,
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "Cargo.toml",
                line: 1,
                says: "Cargo.toml is no TOML",
            },
            Expected {
                path: "ci/formats.tsv",
                line: 3,
                says: "names the owner atomos-loader, which is no crate of the workspace",
            },
            Expected {
                path: "ci/formats.tsv",
                line: 3,
                says: "names atomos-frames in `tests:`, which is no crate of the workspace",
            },
            Expected {
                path: "ci/formats.tsv",
                line: 4,
                says: "names the owner atomos-frames, which is no crate of the workspace",
            },
            Expected {
                path: "ci/format-dependents.tsv",
                line: 3,
                says: "names atomos-scanner, which is no crate of the workspace",
            },
        ]),
    },
    Breaker {
        name: "an owner that is no crate of the workspace",
        files: &[
            ROOT,
            LOCK,
            LOADER,
            FRAMES,
            SCANNER,
            OWNER_TABLE,
            DEBTS,
            (
                "ci/formats.tsv",
                concat!(
                    "# kind: data\n# columns:\tformat\towner\taccess\tlibraries\tfuzz\t\
                     [foreign:]\t[tests:]\t[standard:]\t[versions:]\twhy\n",
                    "PNG's pixels\tatomos-viewer\treads\tpng\tdecode_png\tdecision 0247\n"
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/formats.tsv",
            line: 3,
            says: "names the owner atomos-viewer, which is no crate of the workspace",
        }]),
    },
    Breaker {
        name: "an owner that does not depend on its library",
        files: &[
            ROOT,
            LOCK,
            LOADER_WITHOUT_PNG,
            FRAMES,
            SCANNER,
            OWNER_TABLE,
            DEBTS,
            TABLE,
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/formats.tsv",
            line: 3,
            says: "names the library png, on which its owner atomos-loader's built code does not depend",
        }]),
    },
    Breaker {
        name: "a library the owner table refuses too",
        files: &[
            ROOT,
            LOCK,
            LOADER,
            FRAMES,
            SCANNER,
            OWNER_TABLE_OF_PNG,
            DEBTS,
            TABLE,
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/formats.tsv",
            line: 3,
            says: "names the library png, which ci/owners.tsv refuses too",
        }]),
    },
    Breaker {
        name: "a library that is no package of the lock",
        files: &[
            ROOT,
            LOCK,
            LOADER_WITH_LODEPNG,
            FRAMES,
            SCANNER,
            OWNER_TABLE,
            DEBTS,
            (
                "ci/formats.tsv",
                concat!(
                    "# kind: data\n# columns:\tformat\towner\taccess\tlibraries\tfuzz\t\
                     [foreign:]\t[tests:]\t[standard:]\t[versions:]\twhy\n",
                    "PNG's pixels\tatomos-loader\treads\tpng,lodepng\tdecode_png\tdecision 0247\n"
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/formats.tsv",
            line: 3,
            says: "names lodepng, which is no package of Cargo.lock",
        }]),
    },
    Breaker {
        name: "a crate of the workspace where a foreign crate stands",
        files: &[
            ROOT,
            LOCK,
            LOADER,
            FRAMES,
            SCANNER,
            OWNER_TABLE,
            DEBTS,
            (
                "ci/formats.tsv",
                concat!(
                    "# kind: data\n# columns:\tformat\towner\taccess\tlibraries\tfuzz\t\
                     [foreign:]\t[tests:]\t[standard:]\t[versions:]\twhy\n",
                    "PNG's pixels\tatomos-loader\treads\tpng\tdecode_png\tforeign: \
                     atomos-frames\tdecision 0247\n"
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/formats.tsv",
            line: 3,
            says: "names atomos-frames, a crate of the workspace, where a foreign crate stands",
        }]),
    },
    Breaker {
        name: "a foreign crate that is no package of the lock",
        files: &[
            ROOT,
            LOCK,
            LOADER,
            FRAMES,
            SCANNER,
            OWNER_TABLE,
            DEBTS,
            (
                "ci/formats.tsv",
                concat!(
                    "# kind: data\n# columns:\tformat\towner\taccess\tlibraries\tfuzz\t\
                     [foreign:]\t[tests:]\t[standard:]\t[versions:]\twhy\n",
                    "PNG's pixels\tatomos-loader\treads\tpng\tdecode_png\tforeign: mng\t\
                     decision 0247\n"
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/formats.tsv",
            line: 3,
            says: "names mng, which is no package of Cargo.lock",
        }]),
    },
    Breaker {
        name: "a foreign crate that builds on no library of its row",
        files: &[
            ROOT,
            LOCK,
            LOADER,
            FRAMES,
            SCANNER,
            OWNER_TABLE,
            DEBTS,
            (
                "ci/formats.tsv",
                concat!(
                    "# kind: data\n# columns:\tformat\towner\taccess\tlibraries\tfuzz\t\
                     [foreign:]\t[tests:]\t[standard:]\t[versions:]\twhy\n",
                    "PNG's pixels\tatomos-loader\treads\tpng\tdecode_png\tforeign: fdeflate\t\
                     decision 0247\n"
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/formats.tsv",
            line: 3,
            says: "names the foreign crate fdeflate, which the lock says depends on no library of the row",
        }]),
    },
    Breaker {
        name: "a crate of tests whose built code links the library",
        files: &[
            ROOT,
            LOCK,
            LOADER,
            FRAMES_LINKING_PNG,
            SCANNER,
            OWNER_TABLE,
            DEBTS,
            TABLE,
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/formats.tsv",
            line: 3,
            says: "names atomos-frames in `tests:`, whose built code depends on a library of the row",
        }]),
    },
    Breaker {
        name: "a crate of tests that depends on no library of its row",
        files: &[
            ROOT,
            LOCK,
            LOADER,
            FRAMES_WITHOUT_PNG,
            SCANNER,
            OWNER_TABLE,
            DEBTS,
            TABLE,
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/formats.tsv",
            line: 3,
            says: "names atomos-frames in `tests:`, whose tests depend on no library of the row",
        }]),
    },
    Breaker {
        name: "a crate of tests that is not of the workspace",
        files: &[
            ROOT,
            LOCK,
            LOADER,
            FRAMES,
            SCANNER,
            OWNER_TABLE,
            DEBTS,
            (
                "ci/formats.tsv",
                concat!(
                    "# kind: data\n# columns:\tformat\towner\taccess\tlibraries\tfuzz\t\
                     [foreign:]\t[tests:]\t[standard:]\t[versions:]\twhy\n",
                    "PNG's pixels\tatomos-loader\treads\tpng\tdecode_png\ttests: atomos-gone\t\
                     decision 0247\n"
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/formats.tsv",
            line: 3,
            says: "names atomos-gone in `tests:`, which is no crate of the workspace",
        }]),
    },
    Breaker {
        name: "the fuzz project in tests whose row's targets use no library of the row",
        files: &[
            ROOT,
            LOCK,
            LOADER,
            FRAMES,
            SCANNER,
            OWNER_TABLE,
            DEBTS,
            TABLE_OF_FUZZ,
            FUZZ_TAKING_PNG,
            DECODE,
            READ,
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/formats.tsv",
            line: 3,
            says: "names the fuzz project atomos-fuzz in `tests:`, and no fuzz target of the row uses a",
        }]),
    },
    Breaker {
        name: "the fuzz project in tests depending on no library of the row",
        files: &[
            ROOT,
            LOCK,
            LOADER,
            FRAMES,
            SCANNER,
            OWNER_TABLE,
            DEBTS,
            TABLE_OF_FUZZ,
            FUZZ,
            DECODE_WRITTEN_BY_PNG,
            READ,
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/formats.tsv",
            line: 3,
            says: "names the fuzz project atomos-fuzz in `tests:`, and no fuzz target of the row uses a",
        }]),
    },
    Breaker {
        name: "a fuzz dependency on a library whose row does not name the fuzz project",
        files: &[
            ROOT,
            LOCK,
            LOADER,
            FRAMES,
            SCANNER,
            OWNER_TABLE,
            DEBTS,
            TABLE,
            FUZZ_TAKING_PNG,
            DECODE_WRITTEN_BY_PNG,
            READ,
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/formats.tsv",
            line: 3,
            says: "names the library png, on which the fuzz project atomos-fuzz depends, and no row of it",
        }]),
    },
    Breaker {
        name: "a library two formats read",
        files: &[
            ROOT,
            LOCK,
            LOADER,
            FRAMES_LINKING_PNG,
            SCANNER,
            OWNER_TABLE,
            DEBTS,
            (
                "ci/formats.tsv",
                concat!(
                    "# kind: data\n# columns:\tformat\towner\taccess\tlibraries\tfuzz\t\
                     [foreign:]\t[tests:]\t[standard:]\t[versions:]\twhy\n",
                    "PNG's pixels\tatomos-loader\treads\tpng\tdecode_png\tdecision 0247\n",
                    "APNG\tatomos-frames\treads\tpng\tread_png\tanother\n"
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/formats.tsv",
            line: 4,
            says: "names the library png, which line 3 names to read too",
        }]),
    },
    Breaker {
        name: "a library two formats write",
        files: &[
            ROOT,
            LOCK,
            LOADER,
            FRAMES_LINKING_PNG,
            SCANNER,
            OWNER_TABLE,
            DEBTS,
            (
                "ci/formats.tsv",
                concat!(
                    "# kind: data\n# columns:\tformat\towner\taccess\tlibraries\tfuzz\t\
                     [foreign:]\t[tests:]\t[standard:]\t[versions:]\twhy\n",
                    "PNG written\tatomos-loader\twrites\tpng\t-\tdecision 0296\n",
                    "APNG\tatomos-frames\treads and writes\tpng\tread_png\tanother\n"
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/formats.tsv",
            line: 4,
            says: "names the library png, which line 3 names to write too",
        }]),
    },
    Breaker {
        name: "an owner whose tests alone take its library",
        files: &[
            ROOT,
            LOCK,
            LOADER_TESTING_PNG,
            FRAMES,
            SCANNER,
            OWNER_TABLE,
            DEBTS,
            TABLE,
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/formats.tsv",
            line: 3,
            says: "names the library png, on which its owner atomos-loader's built code does not depend",
        }]),
    },
    Breaker {
        name: "a row that holds a control character",
        files: &[
            ROOT,
            LOCK,
            LOADER,
            FRAMES,
            SCANNER,
            OWNER_TABLE,
            DEBTS,
            (
                "ci/formats.tsv",
                concat!(
                    "# kind: data\n# columns:\tformat\towner\taccess\tlibraries\tfuzz\t\
                     [foreign:]\t[tests:]\t[standard:]\t[versions:]\twhy\n",
                    "PNG's pixels\tatomos-loader\treads\tpng\tdecode_png\tforeign: apng\ttests: \
                     atomos-frames\tdecision 0247\x1b[0m\n",
                    "PNG's framing\tatomos-frames\treads and writes\t-\tread_png\tdecision 0251\n",
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "ci/formats.tsv",
                line: 3,
                says: "holds a control character, which the files it is written into could not hold",
            },
            Expected {
                path: "ci/format-dependents.tsv",
                line: 3,
                says: "names the library png, which is no format's of ci/formats.tsv",
            },
        ]),
    },
    Breaker {
        name: "a debt of the owner that writes",
        files: &[
            ROOT,
            LOCK,
            LOADER,
            FRAMES_LINKING_PNG,
            SCANNER,
            OWNER_TABLE,
            SPLIT_TABLE,
            (
                "ci/format-dependents.tsv",
                concat!(
                    "# kind: exceptions\n# columns:\tlibrary\tdependent\twhy\n",
                    "png\tatomos-scanner\tuntil: 2027-01-31\trow: M0.317\tits pages\n",
                    "png\tatomos-frames\tuntil: 2027-01-31\trow: M0.317\tits own\n",
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/format-dependents.tsv",
            line: 4,
            says: "names atomos-frames, an owner of png, which owes nothing",
        }]),
    },
    Breaker {
        name: "an access none of the three",
        files: &[
            ROOT,
            LOCK,
            LOADER,
            FRAMES,
            SCANNER_PAID,
            OWNER_TABLE,
            (
                "ci/formats.tsv",
                concat!(
                    "# kind: data\n# columns:\tformat\towner\taccess\tlibraries\tfuzz\t\
                     [foreign:]\t[tests:]\t[standard:]\t[versions:]\twhy\n",
                    "PNG's pixels\tatomos-loader\tdecodes\tpng\tdecode_png\tdecision 0247\n"
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/formats.tsv",
            line: 3,
            says: "says the owner decodes the format",
        }]),
    },
    Breaker {
        name: "an owner that is no crate's name",
        files: &[
            ROOT,
            LOCK,
            LOADER,
            FRAMES,
            SCANNER_PAID,
            OWNER_TABLE,
            (
                "ci/formats.tsv",
                concat!(
                    "# kind: data\n# columns:\tformat\towner\taccess\tlibraries\tfuzz\t\
                     [foreign:]\t[tests:]\t[standard:]\t[versions:]\twhy\n",
                    "PNG's pixels\tthe loader\treads\tpng\tdecode_png\tdecision 0247\n"
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/formats.tsv",
            line: 3,
            says: "names \"the loader\" where a crate's name stands",
        }]),
    },
    Breaker {
        name: "a fuzz target that is no target's name",
        files: &[
            ROOT,
            LOCK,
            LOADER,
            FRAMES,
            SCANNER_PAID,
            OWNER_TABLE,
            (
                "ci/formats.tsv",
                concat!(
                    "# kind: data\n# columns:\tformat\towner\taccess\tlibraries\tfuzz\t\
                     [foreign:]\t[tests:]\t[standard:]\t[versions:]\twhy\n",
                    "PNG's pixels\tatomos-loader\treads\tpng\tdecode-png\tdecision 0247\n"
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/formats.tsv",
            line: 3,
            says: "names \"decode-png\" where a fuzz target's name stands",
        }]),
    },
    Breaker {
        name: "the lock missing",
        files: &[ROOT, LOADER, FRAMES, SCANNER, OWNER_TABLE, DEBTS, TABLE],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "Cargo.lock",
            line: 0,
            says: "is not there or does not read, and a format's libraries are its packages",
        }]),
    },
    Breaker {
        name: "a debt of a library no format names",
        files: &[
            ROOT,
            LOCK,
            LOADER,
            FRAMES,
            SCANNER,
            OWNER_TABLE,
            TABLE,
            (
                "ci/format-dependents.tsv",
                concat!(
                    "# kind: exceptions\n# columns:\tlibrary\tdependent\twhy\n",
                    "png\tatomos-scanner\tuntil: 2027-01-31\trow: M0.317\tits pages\n",
                    "fdeflate\tatomos-scanner\tuntil: 2027-01-31\trow: M0.317\tits pages\n",
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/format-dependents.tsv",
            line: 4,
            says: "names the library fdeflate, which is no format's of ci/formats.tsv",
        }]),
    },
    Breaker {
        name: "a debt of the owner",
        files: &[
            ROOT,
            LOCK,
            LOADER,
            FRAMES,
            SCANNER,
            OWNER_TABLE,
            TABLE,
            (
                "ci/format-dependents.tsv",
                concat!(
                    "# kind: exceptions\n# columns:\tlibrary\tdependent\twhy\n",
                    "png\tatomos-scanner\tuntil: 2027-01-31\trow: M0.317\tits pages\n",
                    "png\tatomos-loader\tuntil: 2027-01-31\trow: M0.317\tits own\n",
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/format-dependents.tsv",
            line: 4,
            says: "names atomos-loader, an owner of png, which owes nothing",
        }]),
    },
    Breaker {
        name: "a debt paid and its row kept",
        files: &[
            ROOT,
            LOCK,
            LOADER,
            FRAMES,
            SCANNER_PAID,
            OWNER_TABLE,
            DEBTS,
            TABLE,
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/format-dependents.tsv",
            line: 3,
            says: "names atomos-scanner, which depends on png no longer",
        }]),
    },
    Breaker {
        name: "a debt of a crate that is not of the workspace",
        files: &[
            ROOT,
            LOCK,
            LOADER,
            FRAMES,
            SCANNER,
            OWNER_TABLE,
            TABLE,
            (
                "ci/format-dependents.tsv",
                concat!(
                    "# kind: exceptions\n# columns:\tlibrary\tdependent\twhy\n",
                    "png\tatomos-scanner\tuntil: 2027-01-31\trow: M0.317\tits pages\n",
                    "png\tatomos-gone\tuntil: 2027-01-31\trow: M0.317\tremoved\n",
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/format-dependents.tsv",
            line: 4,
            says: "names atomos-gone, which is no crate of the workspace",
        }]),
    },
    Breaker {
        name: "a debt written twice",
        files: &[
            ROOT,
            LOCK,
            LOADER,
            FRAMES,
            SCANNER,
            OWNER_TABLE,
            TABLE,
            (
                "ci/format-dependents.tsv",
                concat!(
                    "# kind: exceptions\n# columns:\tlibrary\tdependent\twhy\n",
                    "png\tatomos-scanner\tuntil: 2027-01-31\trow: M0.317\tits pages\n",
                    "png\tatomos-scanner\tuntil: 2027-01-31\trow: M0.317\tagain\n",
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/format-dependents.tsv",
            line: 4,
            says: "names png and atomos-scanner a second time",
        }]),
    },
    Breaker {
        name: "a debt that names no crate",
        files: &[
            ROOT,
            LOCK,
            LOADER,
            FRAMES,
            SCANNER,
            OWNER_TABLE,
            TABLE,
            (
                "ci/format-dependents.tsv",
                concat!(
                    "# kind: exceptions\n# columns:\tlibrary\tdependent\twhy\n",
                    "png\tatomos-scanner\tuntil: 2027-01-31\trow: M0.317\tits pages\n",
                    "png\tthe viewer\tuntil: 2027-01-31\trow: M0.317\tits pictures\n",
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/format-dependents.tsv",
            line: 4,
            says: "names \"the viewer\" where a crate's name stands",
        }]),
    },
    Breaker {
        name: "debts that declare other columns",
        files: &[
            ROOT,
            LOCK,
            LOADER,
            FRAMES,
            SCANNER,
            OWNER_TABLE,
            TABLE,
            (
                "ci/format-dependents.tsv",
                "# kind: exceptions\n# columns:\tdependent\twhy\natomos-scanner\tuntil: \
                 2027-01-31\trow: M0.317\tits pages\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/format-dependents.tsv",
            line: 0,
            says: "declares `dependent why`, and the rules over the formats read `library dependent why`",
        }]),
    },
];

/// The passers of C-FORMATS-1.
pub(super) const OWNERS_PASSERS: &[Case] = &[
    Case {
        name: "each library its owner's, a foreign crate building on it, a reference of tests \
               and a debt owed",
        files: &[
            ROOT,
            LOCK,
            LOADER,
            FRAMES,
            SCANNER,
            OWNER_TABLE,
            DEBTS,
            TABLE,
        ],
        links: &[],
    },
    Case {
        name: "the fuzz project in tests, a target of its row writing its inputs by the library",
        files: &[
            ROOT,
            LOCK,
            LOADER,
            FRAMES,
            SCANNER,
            OWNER_TABLE,
            DEBTS,
            TABLE_OF_FUZZ,
            FUZZ_TAKING_PNG,
            DECODE_WRITTEN_BY_PNG,
            READ,
        ],
        links: &[],
    },
    Case {
        name: "a library one format reads and another writes, each through its owner",
        files: &[
            ROOT,
            LOCK,
            LOADER,
            FRAMES_LINKING_PNG,
            SCANNER,
            OWNER_TABLE,
            DEBTS,
            SPLIT_TABLE,
        ],
        links: &[],
    },
    Case {
        name: "formats of atomos's own code alone, and no debts",
        files: &[
            ROOT,
            LOCK,
            LOADER,
            FRAMES_WITHOUT_PNG,
            SCANNER_PAID,
            OWNER_TABLE,
            (
                "ci/formats.tsv",
                concat!(
                    "# kind: data\n# columns:\tformat\towner\taccess\tlibraries\tfuzz\t\
                     [foreign:]\t[tests:]\t[standard:]\t[versions:]\twhy\n",
                    "PNG's framing\tatomos-frames\treads and writes\t-\tread_png\tdecision 0251\n"
                ),
            ),
        ],
        links: &[],
    },
];

/// The breakers of C-FORMATS-2.
pub(super) const FUZZ_BREAKERS: &[Breaker] = &[
    Breaker {
        name: "the table missing",
        files: &[FUZZ, DECODE, READ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/formats.tsv",
            line: 0,
            says: "is not there, and every format read names the fuzz targets that read it",
        }]),
    },
    Breaker {
        name: "the fuzz project's manifest missing",
        files: &[TABLE, DECODE, READ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "fuzz/Cargo.toml",
            line: 0,
            says: "is not there or does not read, and a format's fuzz targets are its [[bin]]s",
        }]),
    },
    Breaker {
        name: "a format read that names no fuzz target",
        files: &[
            (
                "ci/formats.tsv",
                concat!(
                    "# kind: data\n# columns:\tformat\towner\taccess\tlibraries\tfuzz\t\
                     [foreign:]\t[tests:]\t[standard:]\t[versions:]\twhy\n",
                    "PNG's pixels\tatomos-loader\treads\tpng\t-\tdecision 0247\n"
                ),
            ),
            FUZZ,
            DECODE,
            READ,
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/formats.tsv",
            line: 3,
            says: "says atomos-loader reads PNG's pixels, and names no fuzz target that reads it",
        }]),
    },
    Breaker {
        name: "a target that is no [[bin]] of the fuzz project",
        files: &[
            (
                "ci/formats.tsv",
                concat!(
                    "# kind: data\n# columns:\tformat\towner\taccess\tlibraries\tfuzz\t\
                     [foreign:]\t[tests:]\t[standard:]\t[versions:]\twhy\n",
                    "PNG's pixels\tatomos-loader\treads\tpng\tdecode_png,decode_apng\tdecision \
                     0247\n"
                ),
            ),
            FUZZ,
            DECODE,
            READ,
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/formats.tsv",
            line: 3,
            says: "names the fuzz target decode_apng, which fuzz/Cargo.toml has no [[bin]] of at",
        }]),
    },
    Breaker {
        name: "a target whose [[bin]] is at another path",
        files: &[
            TABLE,
            (
                "fuzz/Cargo.toml",
                "[package]\nname = \"atomos-fuzz\"\n\n[[bin]]\nname = \"decode_png\"\npath = \
                 \"targets/decode.rs\"\n\n[[bin]]\nname = \"read_png\"\npath = \
                 \"targets/read_png.rs\"\n",
            ),
            DECODE,
            READ,
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/formats.tsv",
            line: 3,
            says: "names the fuzz target decode_png, which fuzz/Cargo.toml has no [[bin]] of at",
        }]),
    },
    Breaker {
        name: "a target that names no crate of its owner",
        files: &[
            TABLE,
            FUZZ,
            (
                "fuzz/targets/decode_png.rs",
                "fn main() {\n    let _ = png::Decoder::new(&[][..]);\n}\n",
            ),
            READ,
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/formats.tsv",
            line: 3,
            says: "names the fuzz target decode_png, whose source fuzz/targets/decode_png.rs names no",
        }]),
    },
    Breaker {
        name: "a target whose source is not there",
        files: &[TABLE, FUZZ, READ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/formats.tsv",
            line: 3,
            says: "names the fuzz target decode_png, whose source fuzz/targets/decode_png.rs is not there",
        }]),
    },
    Breaker {
        name: "a target whose source is no Rust",
        files: &[
            TABLE,
            FUZZ,
            ("fuzz/targets/decode_png.rs", "fn main() { \"unended }\n"),
            READ,
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "fuzz/targets/decode_png.rs",
            line: 0,
            says: "is no Rust the rule can read (line 1, column 13",
        }]),
    },
];

/// The passers of C-FORMATS-2.
pub(super) const FUZZ_PASSERS: &[Case] = &[
    Case {
        name: "every format read with a target of the fuzz project that names its owner",
        files: &[TABLE, FUZZ, DECODE, READ],
        links: &[],
    },
    Case {
        name: "a format written alone, with no target",
        files: &[
            (
                "ci/formats.tsv",
                concat!(
                    "# kind: data\n# columns:\tformat\towner\taccess\tlibraries\tfuzz\t\
                     [foreign:]\t[tests:]\t[standard:]\t[versions:]\twhy\n",
                    "WebP\tatomos-site\twrites\timage-webp\t-\tdecision 0070\n"
                ),
            ),
            FUZZ,
        ],
        links: &[],
    },
];
