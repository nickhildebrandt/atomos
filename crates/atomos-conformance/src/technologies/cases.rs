// SPDX-License-Identifier: Apache-2.0

//! The breakers and passers of C-TECHNOLOGIES-1 and C-FORMATS-2: a tree of
//! three crates -- a picture loader that owns PNG's pixels through the
//! `png` crate, a crate that owns PNG's framing in its own code and takes
//! `png` as its tests' reference, and a scanner that still decodes PNG
//! itself, a debt -- with the lock, the owner table and the fuzz project
//! they are read against; a second tree of an event loop that replaces
//! `mio`, which a foreign crate still builds on, through a module of its
//! crate, with a primitive of the owner table and its layer of the register
//! of technology choices, and of a user-interface toolkit that replaces
//! `glib`, which a shell still owes; a third of the compressions' two
//! owners, the decoder and the encoder of deflate through `flate2`, whose
//! fence a crate outside them breaks; and each breaker one of those trees
//! with one thing wrong.

use crate::Case;
use crate::{Breaker, Cases, Expected};

/// The technology table's head, as the repository's writes it.
macro_rules! columns {
    () => {
        "# kind: data\n# columns:\ttechnology\towner\taccess\tlibraries\tfuzz\t[kind:]\t\
         [layer:]\t[replaced:]\t[foreign:]\t[users:]\t[tests:]\t[primitives:]\t[review:]\t\
         [standard:]\t[versions:]\twhy\n"
    };
}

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
    "ci/technologies.tsv",
    concat!(
        columns!(),
        "PNG's pixels\tatomos-loader\treads\tpng\tdecode_png\tforeign: apng\ttests: \
         atomos-frames\tdecision 0247\n",
        "PNG's framing\tatomos-frames\treads and writes\t-\tread_png\treview: a reader by hand\tdecision 0251\n",
    ),
);

/// The format table of a library one row reads and another writes: the
/// loader reads PNG's pixels through `png`, the framing's crate writes PNG
/// through it.
const SPLIT_TABLE: (&str, &str) = (
    "ci/technologies.tsv",
    concat!(
        columns!(),
        "PNG's pixels\tatomos-loader\treads\tpng\tdecode_png\tforeign: apng\tdecision 0247\n",
        "PNG written\tatomos-frames\twrites\tpng\t-\tdecision 0296\n",
    ),
);

/// The debts: the scanner's.
const DEBTS: (&str, &str) = (
    "ci/technology-dependents.tsv",
    concat!(
        "# kind: exceptions\n# columns:\tpackage\tdependent\twhy\n",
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
    "ci/technologies.tsv",
    concat!(
        columns!(),
        "PNG's pixels\tatomos-loader\treads\tpng\tdecode_png\tforeign: apng\ttests: \
         atomos-frames,atomos-fuzz\tdecision 0247\n",
        "PNG's framing\tatomos-frames\treads and writes\t-\tread_png\treview: a reader by hand\tdecision 0251\n",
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

/// A workspace of the compressions' owners: deflate read by the one
/// decoder and written by the one encoder, both through `flate2`.
const DEFLATE_ROOT: (&str, &str) = (
    "Cargo.toml",
    "[workspace]\nmembers = [\"crates/*\"]\n\n[workspace.dependencies]\nflate2 = \"1.1.10\"\n\
     atomos-archive-decoder = { path = \"crates/atomos-archive-decoder\" }\n",
);

/// Its lock: `flate2`.
const DEFLATE_LOCK: (&str, &str) = (
    "Cargo.lock",
    "version = 4\n\n[[package]]\nname = \"flate2\"\nversion = \"1.1.10\"\n",
);

/// The decoder, through `flate2`.
const DECODER: (&str, &str) = (
    "crates/atomos-archive-decoder/Cargo.toml",
    "[package]\nname = \"atomos-archive-decoder\"\n\n[dependencies]\nflate2 = { workspace = \
     true }\n",
);

/// The encoder, through `flate2`.
const ENCODER: (&str, &str) = (
    "crates/atomos-archive-encoder/Cargo.toml",
    "[package]\nname = \"atomos-archive-encoder\"\n\n[dependencies]\nflate2 = { workspace = \
     true }\n",
);

/// The deflate rows: read by the decoder, written by the encoder.
const DEFLATE_TABLE: (&str, &str) = (
    "ci/technologies.tsv",
    concat!(
        columns!(),
        "deflate\tatomos-archive-decoder\treads\tflate2\tdecode_deflate\tstandard: RFC 1951\t\
         decision 0135\n",
        "deflate written\tatomos-archive-encoder\twrites\tflate2\t-\tstandard: RFC 1951\t\
         decision 0135\n",
    ),
);

/// A crate that reads gzip through the decoder.
const FEEDS: (&str, &str) = (
    "crates/atomos-feeds/Cargo.toml",
    "[package]\nname = \"atomos-feeds\"\n\n[dependencies]\natomos-archive-decoder = { \
     workspace = true }\n",
);

/// The same crate taking `flate2` itself to name its `GzDecoder`: outside
/// the two owners, no debt owed.
const FEEDS_TAKING_FLATE2: (&str, &str) = (
    "crates/atomos-feeds/Cargo.toml",
    "[package]\nname = \"atomos-feeds\"\n\n[dependencies]\nflate2 = { workspace = true }\n",
);

/// Its code, naming the decoder `flate2` holds.
const FEEDS_GZ_DECODER: (&str, &str) = (
    "crates/atomos-feeds/src/lib.rs",
    "pub fn read(bytes: &[u8]) -> impl std::io::Read + '_ {\n    \
     flate2::read::GzDecoder::new(bytes)\n}\n",
);

/// The second tree's root manifest.
const LOOP_ROOT: (&str, &str) = ("Cargo.toml", "[workspace]\nmembers = [\"crates/*\"]\n");

/// The second tree's lock: `mio`, which `calloop` builds on, and `glib`.
const LOOP_LOCK: (&str, &str) = (
    "Cargo.lock",
    "version = 4\n\n[[package]]\nname = \"mio\"\nversion = \"1.0.0\"\n\n[[package]]\nname = \
     \"calloop\"\nversion = \"0.14.0\"\ndependencies = [\n \"mio\",\n]\n\n[[package]]\nname = \
     \"glib\"\nversion = \"0.21.0\"\n",
);

/// The event loop's crate, which replaces `mio` and the toolkit.
const LOOP: (&str, &str) = (
    "crates/atomos-loop/Cargo.toml",
    "[package]\nname = \"atomos-loop\"\n",
);

/// The event loop's crate, linking the package it replaces.
const LOOP_LINKING_MIO: (&str, &str) = (
    "crates/atomos-loop/Cargo.toml",
    "[package]\nname = \"atomos-loop\"\n\n[dependencies]\nmio = \"1.0.0\"\n",
);

/// The module of the event loop's crate that owns the signals.
const SIGNALS: (&str, &str) = ("crates/atomos-loop/src/signals.rs", "//! The signals.\n");

/// The shell, which still owes the toolkit it takes.
const SHELL: (&str, &str) = (
    "crates/atomos-shell/Cargo.toml",
    "[package]\nname = \"atomos-shell\"\n\n[dependencies]\nglib = \"0.21.0\"\n",
);

/// The shell, its debt paid.
const SHELL_PAID: (&str, &str) = (
    "crates/atomos-shell/Cargo.toml",
    "[package]\nname = \"atomos-shell\"\n",
);

/// A new crate taking the toolkit, which no row lets in.
const NEW_APP: (&str, &str) = (
    "crates/atomos-clock/Cargo.toml",
    "[package]\nname = \"atomos-clock\"\n\n[dependencies]\nglib = \"0.21.0\"\n",
);

/// The register of technology choices, with its one layer.
const REGISTER: (&str, &str) = (
    "docs/planning/performance.md",
    "# Performance\n\n## Technology choices\n\n| Layer | Choice | Chosen by | Alternatives \
     compared | Open gap, carried by | Looked at |\n| --- | --- | --- | --- | --- | --- |\n| \
     Kernel interfaces | epoll | decision 0149 | io_uring | none | 2026-12-20 |\n",
);

/// The second tree's owner table: the event loop's primitive, granted to
/// its module and naming the technology back.
const LOOP_OWNERS: (&str, &str) = (
    "ci/owners.tsv",
    "# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\nmethod\tstd::thread::sleep\t\
     crates/atomos-loop/src/signals.rs\teverywhere\ta pause waits for an event \
     (ci/technologies.tsv: event loop)\n",
);

/// The second tree's technology table.
const LOOP_TABLE: (&str, &str) = (
    "ci/technologies.tsv",
    concat!(
        columns!(),
        "event loop\tatomos-loop::signals\t-\t-\t-\tkind: engine\tlayer: Kernel interfaces\t\
         replaced: mio\tforeign: calloop\tprimitives: method std::thread::sleep\tdecision 0149\n",
        "user-interface toolkit\tatomos-loop\t-\t-\t-\tkind: library\treplaced: glib\t\
         decision 0393\n",
    ),
);

/// The second tree's debts: the shell's.
const LOOP_DEBTS: (&str, &str) = (
    "ci/technology-dependents.tsv",
    concat!(
        "# kind: exceptions\n# columns:\tpackage\tdependent\twhy\n",
        "glib\tatomos-shell\tuntil: 2027-01-25\trow: M22.577\tthe shell's port\n",
    ),
);

/// The second tree, its technology table changed to `table`.
macro_rules! loop_tree {
    ($table:expr) => {
        &[
            LOOP_ROOT,
            LOOP_LOCK,
            LOOP,
            SIGNALS,
            SHELL,
            REGISTER,
            LOOP_OWNERS,
            LOOP_DEBTS,
            $table,
        ]
    };
}

/// The breakers of C-TECHNOLOGIES-1.
pub(super) const OWNERS_BREAKERS: &[Breaker] = &[
    Breaker {
        name: "a crate outside the two owners of deflate naming flate2's GzDecoder",
        files: &[
            DEFLATE_ROOT,
            DEFLATE_LOCK,
            DECODER,
            ENCODER,
            FEEDS_TAKING_FLATE2,
            FEEDS_GZ_DECODER,
            OWNER_TABLE,
            DEFLATE_TABLE,
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/technologies.tsv",
            line: 3,
            says: "names flate2, on which atomos-feeds depends: deflate is atomos-archive-decoder's alone, so atomos-feeds takes it from atomos-archive-decoder -- or owes it, a row of ci/technology-dependents.tsv",
        }]),
    },
    Breaker {
        name: "a crate outside the owners depending on the library with no debt",
        files: &[
            ROOT,
            LOCK,
            LOADER,
            FRAMES,
            SCANNER,
            OWNER_TABLE,
            (
                "ci/technology-dependents.tsv",
                "# kind: exceptions\n# columns:\tpackage\tdependent\twhy\n",
            ),
            TABLE,
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/technologies.tsv",
            line: 3,
            says: "names png, on which atomos-scanner depends: PNG's pixels is atomos-loader's alone, so atomos-scanner takes it from atomos-loader -- or owes it, a row of ci/technology-dependents.tsv",
        }]),
    },
    Breaker {
        name: "the table missing",
        files: &[ROOT, LOCK, LOADER, FRAMES, SCANNER, OWNER_TABLE, DEBTS],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/technologies.tsv",
            line: 0,
            says: "is not there, and every core technology's one owner is read from it",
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
                "ci/technologies.tsv",
                "# kind: data\n# columns:\tformat\towner\twhy\nPNG's pixels\tatomos-loader\t\
                 decision 0247\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/technologies.tsv",
            line: 0,
            says: "declares `format owner why`, and the rules over the technologies read `technology owner access libraries fuzz",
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
                path: "ci/technologies.tsv",
                line: 3,
                says: "names the owner atomos-loader, which is no crate of the workspace",
            },
            Expected {
                path: "ci/technologies.tsv",
                line: 3,
                says: "names atomos-frames in `tests:`, which is no crate of the workspace",
            },
            Expected {
                path: "ci/technologies.tsv",
                line: 4,
                says: "names the owner atomos-frames, which is no crate of the workspace",
            },
            Expected {
                path: "ci/technology-dependents.tsv",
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
                "ci/technologies.tsv",
                concat!(
                    columns!(),
                    "PNG's pixels\tatomos-viewer\treads\tpng\tdecode_png\tdecision 0247\n"
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "ci/technologies.tsv",
                line: 3,
                says: "names the owner atomos-viewer, which is no crate of the workspace",
            },
            Expected {
                path: "ci/technologies.tsv",
                line: 3,
                says: "names png, on which atomos-frames depends: PNG's pixels is atomos-viewer's alone, so atomos-frames takes it from atomos-viewer -- or owes it, a row of ci/technology-dependents.tsv",
            },
            Expected {
                path: "ci/technologies.tsv",
                line: 3,
                says: "names png, on which atomos-loader depends: PNG's pixels is atomos-viewer's alone, so atomos-loader takes it from atomos-viewer -- or owes it, a row of ci/technology-dependents.tsv",
            },
        ]),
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
            path: "ci/technologies.tsv",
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
            path: "ci/technologies.tsv",
            line: 3,
            says: "names png, which ci/owners.tsv refuses too",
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
                "ci/technologies.tsv",
                concat!(
                    columns!(),
                    "PNG's pixels\tatomos-loader\treads\tpng,lodepng\tdecode_png\tdecision 0247\n"
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "ci/technologies.tsv",
                line: 3,
                says: "names lodepng, which is no package of Cargo.lock",
            },
            Expected {
                path: "ci/technologies.tsv",
                line: 3,
                says: "names png, on which atomos-frames depends: PNG's pixels is atomos-loader's alone, so atomos-frames takes it from atomos-loader -- or owes it, a row of ci/technology-dependents.tsv",
            },
        ]),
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
                "ci/technologies.tsv",
                concat!(
                    columns!(),
                    "PNG's pixels\tatomos-loader\treads\tpng\tdecode_png\tforeign: \
                     atomos-frames\tdecision 0247\n"
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "ci/technologies.tsv",
                line: 3,
                says: "names atomos-frames, a crate of the workspace, where a foreign crate stands",
            },
            Expected {
                path: "ci/technologies.tsv",
                line: 3,
                says: "names png, on which atomos-frames depends: PNG's pixels is atomos-loader's alone, so atomos-frames takes it from atomos-loader -- or owes it, a row of ci/technology-dependents.tsv",
            },
        ]),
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
                "ci/technologies.tsv",
                concat!(
                    columns!(),
                    "PNG's pixels\tatomos-loader\treads\tpng\tdecode_png\tforeign: mng\t\
                     decision 0247\n"
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "ci/technologies.tsv",
                line: 3,
                says: "names mng, which is no package of Cargo.lock",
            },
            Expected {
                path: "ci/technologies.tsv",
                line: 3,
                says: "names png, on which atomos-frames depends: PNG's pixels is atomos-loader's alone, so atomos-frames takes it from atomos-loader -- or owes it, a row of ci/technology-dependents.tsv",
            },
        ]),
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
                "ci/technologies.tsv",
                concat!(
                    columns!(),
                    "PNG's pixels\tatomos-loader\treads\tpng\tdecode_png\tforeign: fdeflate\t\
                     decision 0247\n"
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "ci/technologies.tsv",
                line: 3,
                says: "names the foreign crate fdeflate, which the lock says depends on no package of the row",
            },
            Expected {
                path: "ci/technologies.tsv",
                line: 3,
                says: "names png, on which atomos-frames depends: PNG's pixels is atomos-loader's alone, so atomos-frames takes it from atomos-loader -- or owes it, a row of ci/technology-dependents.tsv",
            },
        ]),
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
            path: "ci/technologies.tsv",
            line: 3,
            says: "names atomos-frames in `tests:`, whose built code depends on a package of the row",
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
            path: "ci/technologies.tsv",
            line: 3,
            says: "names atomos-frames in `tests:`, whose tests depend on no package of the row",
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
                "ci/technologies.tsv",
                concat!(
                    columns!(),
                    "PNG's pixels\tatomos-loader\treads\tpng\tdecode_png\ttests: atomos-gone\t\
                     decision 0247\n"
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "ci/technologies.tsv",
                line: 3,
                says: "names atomos-gone in `tests:`, which is no crate of the workspace",
            },
            Expected {
                path: "ci/technologies.tsv",
                line: 3,
                says: "names png, on which atomos-frames depends: PNG's pixels is atomos-loader's alone, so atomos-frames takes it from atomos-loader -- or owes it, a row of ci/technology-dependents.tsv",
            },
        ]),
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
            path: "ci/technologies.tsv",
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
            path: "ci/technologies.tsv",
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
            path: "ci/technologies.tsv",
            line: 3,
            says: "names the package png, on which the fuzz project atomos-fuzz depends, and no row of it",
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
                "ci/technologies.tsv",
                concat!(
                    columns!(),
                    "PNG's pixels\tatomos-loader\treads\tpng\tdecode_png\tdecision 0247\n",
                    "APNG\tatomos-frames\treads\tpng\tread_png\tanother\n"
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "ci/technologies.tsv",
                line: 4,
                says: "names the library png, which line 3 names to read too",
            },
            Expected {
                path: "ci/technologies.tsv",
                line: 3,
                says: "names png, on which atomos-frames depends: PNG's pixels is atomos-loader's alone, so atomos-frames takes it from atomos-loader -- or owes it, a row of ci/technology-dependents.tsv",
            },
        ]),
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
                "ci/technologies.tsv",
                concat!(
                    columns!(),
                    "PNG written\tatomos-loader\twrites\tpng\t-\tdecision 0296\n",
                    "APNG\tatomos-frames\treads and writes\tpng\tread_png\tanother\n"
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "ci/technologies.tsv",
                line: 4,
                says: "names the library png, which line 3 names to write too",
            },
            Expected {
                path: "ci/technologies.tsv",
                line: 3,
                says: "names png, on which atomos-frames depends: PNG written is atomos-loader's alone, so atomos-frames takes it from atomos-loader -- or owes it, a row of ci/technology-dependents.tsv",
            },
        ]),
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
            path: "ci/technologies.tsv",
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
                "ci/technologies.tsv",
                concat!(
                    columns!(),
                    "PNG's pixels\tatomos-loader\treads\tpng\tdecode_png\tforeign: apng\ttests: \
                     atomos-frames\tdecision 0247\x1b[0m\n",
                    "PNG's framing\tatomos-frames\treads and writes\t-\tread_png\treview: a reader by hand\tdecision 0251\n",
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "ci/technologies.tsv",
                line: 3,
                says: "holds a control character, which the files it is written into could not hold",
            },
            Expected {
                path: "ci/technology-dependents.tsv",
                line: 3,
                says: "names the package png, which is no technology's of ci/technologies.tsv",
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
                "ci/technology-dependents.tsv",
                concat!(
                    "# kind: exceptions\n# columns:\tpackage\tdependent\twhy\n",
                    "png\tatomos-scanner\tuntil: 2027-01-31\trow: M0.317\tits pages\n",
                    "png\tatomos-frames\tuntil: 2027-01-31\trow: M0.317\tits own\n",
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/technology-dependents.tsv",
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
                "ci/technologies.tsv",
                concat!(
                    columns!(),
                    "PNG's pixels\tatomos-loader\tdecodes\tpng\tdecode_png\tdecision 0247\n"
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/technologies.tsv",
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
                "ci/technologies.tsv",
                concat!(
                    columns!(),
                    "PNG's pixels\tthe loader\treads\tpng\tdecode_png\tdecision 0247\n"
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/technologies.tsv",
            line: 3,
            says: "names the owner \"the loader\", which is no crate's name nor a module of one",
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
                "ci/technologies.tsv",
                concat!(
                    columns!(),
                    "PNG's pixels\tatomos-loader\treads\tpng\tdecode-png\tdecision 0247\n"
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/technologies.tsv",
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
            says: "is not there, and a technology's packages are the lock's",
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
                "ci/technology-dependents.tsv",
                concat!(
                    "# kind: exceptions\n# columns:\tpackage\tdependent\twhy\n",
                    "png\tatomos-scanner\tuntil: 2027-01-31\trow: M0.317\tits pages\n",
                    "fdeflate\tatomos-scanner\tuntil: 2027-01-31\trow: M0.317\tits pages\n",
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/technology-dependents.tsv",
            line: 4,
            says: "names the package fdeflate, which is no technology's of ci/technologies.tsv",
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
                "ci/technology-dependents.tsv",
                concat!(
                    "# kind: exceptions\n# columns:\tpackage\tdependent\twhy\n",
                    "png\tatomos-scanner\tuntil: 2027-01-31\trow: M0.317\tits pages\n",
                    "png\tatomos-loader\tuntil: 2027-01-31\trow: M0.317\tits own\n",
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/technology-dependents.tsv",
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
            path: "ci/technology-dependents.tsv",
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
                "ci/technology-dependents.tsv",
                concat!(
                    "# kind: exceptions\n# columns:\tpackage\tdependent\twhy\n",
                    "png\tatomos-scanner\tuntil: 2027-01-31\trow: M0.317\tits pages\n",
                    "png\tatomos-gone\tuntil: 2027-01-31\trow: M0.317\tremoved\n",
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/technology-dependents.tsv",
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
                "ci/technology-dependents.tsv",
                concat!(
                    "# kind: exceptions\n# columns:\tpackage\tdependent\twhy\n",
                    "png\tatomos-scanner\tuntil: 2027-01-31\trow: M0.317\tits pages\n",
                    "png\tatomos-scanner\tuntil: 2027-01-31\trow: M0.317\tagain\n",
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/technology-dependents.tsv",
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
                "ci/technology-dependents.tsv",
                concat!(
                    "# kind: exceptions\n# columns:\tpackage\tdependent\twhy\n",
                    "png\tatomos-scanner\tuntil: 2027-01-31\trow: M0.317\tits pages\n",
                    "png\tthe viewer\tuntil: 2027-01-31\trow: M0.317\tits pictures\n",
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/technology-dependents.tsv",
            line: 4,
            says: "names \"the viewer\" where a crate's name stands",
        }]),
    },
    Breaker {
        name: "a second linker of a library, refused with the technology's one crate",
        files: &[
            ROOT,
            LOCK,
            LOADER,
            FRAMES,
            SCANNER,
            OWNER_TABLE,
            DEBTS,
            TABLE,
            (
                "crates/atomos-viewer/Cargo.toml",
                "[package]\nname = \"atomos-viewer\"\n\n[dependencies]\npng = \"0.18.0\"\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/technologies.tsv",
            line: 3,
            says: "names png, on which atomos-viewer depends: PNG's pixels is atomos-loader's alone, so atomos-viewer takes it from atomos-loader -- or owes it, a row of ci/technology-dependents.tsv",
        }]),
    },
    Breaker {
        name: "a new crate taking the toolkit a technology replaces, refused with its one crate",
        files: &[
            LOOP_ROOT,
            LOOP_LOCK,
            LOOP,
            SIGNALS,
            SHELL,
            NEW_APP,
            REGISTER,
            LOOP_OWNERS,
            LOOP_DEBTS,
            LOOP_TABLE,
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/technologies.tsv",
            line: 4,
            says: "names glib, on which atomos-clock depends: user-interface toolkit is atomos-loop's alone, so atomos-clock takes it from atomos-loop -- or owes it, a row of ci/technology-dependents.tsv",
        }]),
    },
    Breaker {
        name: "an owner linking a package it replaces",
        files: &[
            LOOP_ROOT,
            LOOP_LOCK,
            LOOP_LINKING_MIO,
            SIGNALS,
            SHELL,
            REGISTER,
            LOOP_OWNERS,
            LOOP_DEBTS,
            LOOP_TABLE,
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "ci/technologies.tsv",
                line: 3,
                says: "names the replaced package mio, on which its owner atomos-loop's built code depends",
            },
            Expected {
                path: "ci/technologies.tsv",
                line: 3,
                says: "names mio, on which atomos-loop depends: event loop is atomos-loop::signals's alone, so atomos-loop takes it from atomos-loop -- or owes it, a row of ci/technology-dependents.tsv",
            },
        ]),
    },
    Breaker {
        name: "a debt of a replaced package paid and its row kept",
        files: &[
            LOOP_ROOT,
            LOOP_LOCK,
            LOOP,
            SIGNALS,
            SHELL_PAID,
            REGISTER,
            LOOP_OWNERS,
            LOOP_DEBTS,
            LOOP_TABLE,
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/technology-dependents.tsv",
            line: 3,
            says: "names atomos-shell, which depends on glib no longer",
        }]),
    },
    Breaker {
        name: "a replaced package the owner table refuses too",
        files: &[
            LOOP_ROOT,
            LOOP_LOCK,
            LOOP,
            SIGNALS,
            SHELL,
            REGISTER,
            (
                "ci/owners.tsv",
                "# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\nmethod\t\
                 std::thread::sleep\tcrates/atomos-loop/src/signals.rs\teverywhere\ta pause \
                 (ci/technologies.tsv: event loop)\ncrate\tmio\t-\t-\tno reactor\n",
            ),
            LOOP_DEBTS,
            LOOP_TABLE,
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/technologies.tsv",
            line: 3,
            says: "names mio, which ci/owners.tsv refuses too",
        }]),
    },
    Breaker {
        name: "a foreign crate of a replaced package that builds on none of the row",
        files: loop_tree!((
            "ci/technologies.tsv",
            concat!(
                columns!(),
                "event loop\tatomos-loop::signals\t-\t-\t-\tkind: engine\tlayer: Kernel \
                 interfaces\treplaced: mio\tforeign: calloop,glib\tprimitives: method \
                 std::thread::sleep\tdecision 0149\n",
                "user-interface toolkit\tatomos-loop\t-\t-\t-\tkind: library\treplaced: glib\t\
                 decision 0393\n",
            ),
        )),
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/technologies.tsv",
            line: 3,
            says: "names the foreign crate glib, which the lock says depends on no package of the row",
        }]),
    },
    Breaker {
        name: "a layer the register of technology choices has not",
        files: loop_tree!((
            "ci/technologies.tsv",
            concat!(
                columns!(),
                "event loop\tatomos-loop::signals\t-\t-\t-\tkind: engine\tlayer: Telepathy\t\
                 replaced: mio\tforeign: calloop\tprimitives: method std::thread::sleep\t\
                 decision 0149\n",
                "user-interface toolkit\tatomos-loop\t-\t-\t-\tkind: library\treplaced: glib\t\
                 decision 0393\n",
            ),
        )),
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/technologies.tsv",
            line: 3,
            says: "names the layer \"Telepathy\", which is no layer of docs/planning/performance.md's register of technology choices",
        }]),
    },
    Breaker {
        name: "a layer named and the register of technology choices missing",
        files: &[
            LOOP_ROOT,
            LOOP_LOCK,
            LOOP,
            SIGNALS,
            SHELL,
            LOOP_OWNERS,
            LOOP_DEBTS,
            LOOP_TABLE,
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "docs/planning/performance.md",
                line: 0,
                says: "is not there, and a technology's layer is one of its register",
            },
            Expected {
                path: "ci/technologies.tsv",
                line: 3,
                says: "names the layer \"Kernel interfaces\", which is no layer of docs/planning/performance.md's register of technology choices",
            },
        ]),
    },
    Breaker {
        name: "an owner's module its crate does not hold",
        files: loop_tree!((
            "ci/technologies.tsv",
            concat!(
                columns!(),
                "event loop\tatomos-loop::timers\t-\t-\t-\tkind: engine\tlayer: Kernel \
                 interfaces\treplaced: mio\tforeign: calloop\tprimitives: method \
                 std::thread::sleep\tdecision 0149\n",
                "user-interface toolkit\tatomos-loop\t-\t-\t-\tkind: library\treplaced: glib\t\
                 decision 0393\n",
            ),
        )),
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/technologies.tsv",
            line: 3,
            says: "names the owner atomos-loop::timers, a module atomos-loop does not hold, at crates/atomos-loop/src/timers.rs or crates/atomos-loop/src/timers/mod.rs",
        }]),
    },
    Breaker {
        name: "a primitive that is no row of the owner table",
        files: &[
            LOOP_ROOT,
            LOOP_LOCK,
            LOOP,
            SIGNALS,
            SHELL,
            REGISTER,
            OWNER_TABLE,
            LOOP_DEBTS,
            LOOP_TABLE,
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/technologies.tsv",
            line: 3,
            says: "names the primitive method std::thread::sleep, which is no row of ci/owners.tsv",
        }]),
    },
    Breaker {
        name: "a primitive whose row of the owner table names no technology back",
        files: &[
            LOOP_ROOT,
            LOOP_LOCK,
            LOOP,
            SIGNALS,
            SHELL,
            REGISTER,
            (
                "ci/owners.tsv",
                "# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\nmethod\t\
                 std::thread::sleep\tcrates/atomos-loop/src/signals.rs\teverywhere\ta pause \
                 waits for an event\n",
            ),
            LOOP_DEBTS,
            LOOP_TABLE,
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/technologies.tsv",
            line: 3,
            says: "names the primitive method std::thread::sleep, whose row of ci/owners.tsv does not name the technology back: end its reason with (ci/technologies.tsv: event loop)",
        }]),
    },
    Breaker {
        name: "a primitive granted to another crate's files alone",
        files: &[
            LOOP_ROOT,
            LOOP_LOCK,
            LOOP,
            SIGNALS,
            SHELL,
            REGISTER,
            (
                "ci/owners.tsv",
                "# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\nmethod\t\
                 std::thread::sleep\tcrates/atomos-shell/src/lib.rs\teverywhere\ta pause \
                 (ci/technologies.tsv: event loop)\n",
            ),
            LOOP_DEBTS,
            LOOP_TABLE,
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/technologies.tsv",
            line: 3,
            says: "names the primitive method std::thread::sleep, whose row of ci/owners.tsv grants files and none of atomos-loop::signals",
        }]),
    },
    Breaker {
        name: "a row of the owner table naming back a technology that does not name it",
        files: &[
            LOOP_ROOT,
            LOOP_LOCK,
            LOOP,
            SIGNALS,
            SHELL,
            REGISTER,
            (
                "ci/owners.tsv",
                "# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\nmethod\t\
                 std::thread::sleep\tcrates/atomos-loop/src/signals.rs\teverywhere\ta pause \
                 (ci/technologies.tsv: event loop)\nmethod\tstd::thread::park\t-\teverywhere\t\
                 a park (ci/technologies.tsv: event loop)\n",
            ),
            LOOP_DEBTS,
            LOOP_TABLE,
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/owners.tsv",
            line: 4,
            says: "names the technology \"event loop\" back, whose row of ci/technologies.tsv does not name method std::thread::park among its primitives",
        }]),
    },
    Breaker {
        name: "a row that says no way a second implementation is caught",
        files: loop_tree!((
            "ci/technologies.tsv",
            concat!(
                columns!(),
                "event loop\tatomos-loop::signals\t-\t-\t-\tkind: engine\tlayer: Kernel \
                 interfaces\treplaced: mio\tforeign: calloop\tprimitives: method \
                 std::thread::sleep\tdecision 0149\n",
                "user-interface toolkit\tatomos-loop\t-\t-\t-\tkind: library\treplaced: glib\t\
                 decision 0393\n",
                "timers\tatomos-loop\t-\t-\t-\tkind: engine\tdecision 0149\n",
            ),
        )),
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/technologies.tsv",
            line: 5,
            says: "says no way a second engine is caught",
        }]),
    },
    Breaker {
        name: "a user of a library whose built code takes none of the row",
        files: &[
            ROOT,
            LOCK,
            LOADER,
            FRAMES,
            SCANNER,
            OWNER_TABLE,
            DEBTS,
            (
                "ci/technologies.tsv",
                concat!(
                    columns!(),
                    "PNG's pixels\tatomos-loader\t-\tpng\t-\tkind: library\tforeign: apng\t\
                     users: atomos-frames\ttests: atomos-frames\tdecision 0247\n",
                    "PNG's framing\tatomos-frames\treads and writes\t-\tread_png\treview: a \
                     reader by hand\tdecision 0251\n",
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/technologies.tsv",
            line: 3,
            says: "names atomos-frames in `users:`, which is the owner or no crate of the workspace whose built code depends on a library of the row",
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
                "ci/technology-dependents.tsv",
                "# kind: exceptions\n# columns:\tdependent\twhy\natomos-scanner\tuntil: \
                 2027-01-31\trow: M0.317\tits pages\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "ci/technology-dependents.tsv",
                line: 0,
                says: "declares `dependent why`, and the rules over the technologies read `package dependent why`: declare those columns",
            },
            Expected {
                path: "ci/technologies.tsv",
                line: 3,
                says: "names png, on which atomos-scanner depends: PNG's pixels is atomos-loader's alone, so atomos-scanner takes it from atomos-loader -- or owes it, a row of ci/technology-dependents.tsv",
            },
        ]),
    },
];

/// The passers of C-TECHNOLOGIES-1.
pub(super) const OWNERS_PASSERS: &[Case] = &[
    Case {
        name: "deflate read by its decoder and written by its encoder, a crate reading it \
               through the decoder",
        files: &[
            DEFLATE_ROOT,
            DEFLATE_LOCK,
            DECODER,
            ENCODER,
            FEEDS,
            OWNER_TABLE,
            DEFLATE_TABLE,
        ],
        links: &[],
    },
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
                "ci/technologies.tsv",
                concat!(
                    columns!(),
                    "PNG's framing\tatomos-frames\treads and writes\t-\tread_png\treview: a reader by hand\tdecision 0251\n"
                ),
            ),
        ],
        links: &[],
    },
    Case {
        name: "a library taken as its interface by a user beside its owner",
        files: &[
            ROOT,
            LOCK,
            LOADER,
            FRAMES,
            SCANNER,
            OWNER_TABLE,
            (
                "ci/technologies.tsv",
                concat!(
                    columns!(),
                    "PNG's pixels\tatomos-loader\t-\tpng\t-\tkind: library\tforeign: apng\t\
                     users: atomos-scanner\ttests: atomos-frames\tdecision 0247\n",
                    "PNG's framing\tatomos-frames\treads and writes\t-\tread_png\treview: a \
                     reader by hand\tdecision 0251\n",
                ),
            ),
        ],
        links: &[],
    },
    Case {
        name: "an engine through a module of its crate replacing a package a foreign crate \
               builds on, with its primitive and its layer, and a toolkit replaced and owed",
        files: loop_tree!(LOOP_TABLE),
        links: &[],
    },
    Case {
        name: "a technology of the cryptography fence, its reason citing it",
        files: loop_tree!((
            "ci/technologies.tsv",
            concat!(
                columns!(),
                "event loop\tatomos-loop::signals\t-\t-\t-\tkind: engine\tlayer: Kernel \
                 interfaces\treplaced: mio\tforeign: calloop\tprimitives: method \
                 std::thread::sleep\tdecision 0149\n",
                "user-interface toolkit\tatomos-loop\t-\t-\t-\tkind: library\treplaced: glib\t\
                 decision 0393\n",
                "cryptography\tatomos-loop\t-\t-\t-\tkind: library\tdecision 0074; its \
                 packages are held by C-CRYPTO-1\n",
            ),
        )),
        links: &[],
    },
    Case {
        name: "a toolkit atomos is still building, owned by no crate yet, replaced and owed",
        files: loop_tree!((
            "ci/technologies.tsv",
            concat!(
                columns!(),
                "event loop\tatomos-loop::signals\t-\t-\t-\tkind: engine\tlayer: Kernel \
                 interfaces\treplaced: mio\tforeign: calloop\tprimitives: method \
                 std::thread::sleep\tdecision 0149\n",
                "user-interface toolkit\t-\t-\t-\t-\tkind: library\treplaced: glib\t\
                 decision 0393, the plan uikit\n",
            ),
        )),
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
            path: "ci/technologies.tsv",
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
                "ci/technologies.tsv",
                concat!(
                    columns!(),
                    "PNG's pixels\tatomos-loader\treads\tpng\t-\tdecision 0247\n"
                ),
            ),
            FUZZ,
            DECODE,
            READ,
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/technologies.tsv",
            line: 3,
            says: "says atomos-loader reads PNG's pixels, and names no fuzz target that reads it",
        }]),
    },
    Breaker {
        name: "a target that is no [[bin]] of the fuzz project",
        files: &[
            (
                "ci/technologies.tsv",
                concat!(
                    columns!(),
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
            path: "ci/technologies.tsv",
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
            path: "ci/technologies.tsv",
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
            path: "ci/technologies.tsv",
            line: 3,
            says: "names the fuzz target decode_png, whose source fuzz/targets/decode_png.rs names no",
        }]),
    },
    Breaker {
        name: "a target whose source is not there",
        files: &[TABLE, FUZZ, READ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/technologies.tsv",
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
                "ci/technologies.tsv",
                concat!(
                    columns!(),
                    "WebP\tatomos-site\twrites\timage-webp\t-\tdecision 0070\n"
                ),
            ),
            FUZZ,
        ],
        links: &[],
    },
];
