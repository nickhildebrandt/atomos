// SPDX-License-Identifier: Apache-2.0

//! C-ORIGIN-1's breakers and passers: a workspace of an own crate, a ported
//! one and two crates that adopt one upstream between them, and each way the
//! record can disagree with itself.

use crate::{Breaker, Case, Cases, Expected};

/// An own crate's manifest.
const OWN: (&str, &str) = (
    "crates/atomos-own/Cargo.toml",
    "[package]\nname = \"atomos-own\"\n\n[package.metadata.atomos.origin]\nkind = \"own\"\n",
);

/// A ported crate's manifest.
const PORTED: (&str, &str) = (
    "crates/atomos-port/Cargo.toml",
    "[package]\nname = \"atomos-port\"\n\n[package.metadata.atomos.origin]\nkind = \"ported\"\n\n[[package.metadata.atomos.origin.upstream]]\nfollows = \"48.7\"\nlicence = \"GPL-2.0-or-later\"\nname = \"gnome-shell\"\nsource = \"git+https://git.example/GNOME/gnome-shell\"\nversion = \"48.7\"\n",
);

/// Its attribution, the head the manifest's.
const PORTED_ATTRIBUTION: (&str, &str) = (
    "crates/atomos-port/ATTRIBUTION.md",
    "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| gnome-shell | git+https://git.example/GNOME/gnome-shell | 48.7 | 48.7 | GPL-2.0-or-later |\n\nA port.\n",
);

/// The first adopting crate's manifest.
const FIRST: (&str, &str) = (
    "crates/atomos-a/Cargo.toml",
    "[package]\nname = \"atomos-a\"\n\n[package.metadata.atomos.origin]\nkind = \"adopted\"\n\n[[package.metadata.atomos.origin.upstream]]\nchecksum = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\nfollows = \"1.0.1\"\nlicence = \"MIT\"\nname = \"up\"\nsource = \"crates.io\"\nversion = \"1.0.0\"\n",
);

/// Its attribution: one file following upstream's, one its own, and the
/// unit of upstream neither crate took.
const FIRST_ATTRIBUTION: (&str, &str) = (
    "crates/atomos-a/ATTRIBUTION.md",
    "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| up | crates.io | 1.0.0 | 1.0.1 | MIT |\n\n## Files\n\n- `up:src/a.rs` -> `src/a.rs`\n- own -> `src/lib.rs`\n\n## Not taken\n\n- `up:src/c/` -- nothing of atomos reaches it\n",
);

/// Its sources.
const FIRST_SOURCES: [(&str, &str); 2] = [
    ("crates/atomos-a/src/lib.rs", "mod a;\n"),
    ("crates/atomos-a/src/a.rs", "\n"),
];

/// The second adopting crate's manifest: the same upstream, declared alike.
const SECOND: (&str, &str) = (
    "crates/atomos-b/Cargo.toml",
    "[package]\nname = \"atomos-b\"\n\n[package.metadata.atomos.origin]\nkind = \"adopted\"\n\n[[package.metadata.atomos.origin.upstream]]\nchecksum = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\nfollows = \"1.0.1\"\nlicence = \"MIT\"\nname = \"up\"\nsource = \"crates.io\"\nversion = \"1.0.0\"\n",
);

/// Its attribution: its own part of the upstream.
const SECOND_ATTRIBUTION: (&str, &str) = (
    "crates/atomos-b/ATTRIBUTION.md",
    "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| up | crates.io | 1.0.0 | 1.0.1 | MIT |\n\n## Files\n\n- `up:src/b.rs` -> `src/lib.rs`\n",
);

/// Its source.
const SECOND_SOURCE: (&str, &str) = ("crates/atomos-b/src/lib.rs", "\n");

/// What both follow: the union of their lists.
const KEPT: (&str, &str) = (
    "ci/adopted/up.sha256",
    "0000000000000000000000000000000000000000000000000000000000000000  src/a.rs\n1111111111111111111111111111111111111111111111111111111111111111  src/b.rs\n",
);

/// The units of upstream's src/: the two files followed, a directory not
/// taken.
const UNITS: (&str, &str) = ("ci/adopted/up.units", "src/a.rs\nsrc/b.rs\nsrc/c/\n");

/// The whole workspace, in the record's agreement.
const WHOLE: &[(&str, &str)] = &[
    OWN,
    PORTED,
    PORTED_ATTRIBUTION,
    FIRST,
    FIRST_ATTRIBUTION,
    FIRST_SOURCES[0],
    FIRST_SOURCES[1],
    SECOND,
    SECOND_ATTRIBUTION,
    SECOND_SOURCE,
    KEPT,
    UNITS,
];

/// The trees the rule must pass.
pub(super) const PASSERS: &[Case] = &[
    Case {
        name: "an own crate, a ported one and two that adopt one upstream between them",
        files: WHOLE,
        links: &[],
    },
    Case {
        name: "Git upstreams of adopted code, one at a commit with its release nearest below, one \
               followed in files beside its src/",
        files: &[
            (
                "crates/atomos-w/Cargo.toml",
                "[package]\nname = \"atomos-w\"\n\n[package.metadata.atomos.origin]\nkind = \"adopted\"\n\n[[package.metadata.atomos.origin.upstream]]\nchecksum = \"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"\nfollows = \"c132890145517efe8a114767357afa392b7862dc\"\nlicence = \"MIT\"\nname = \"smithay\"\npublished = \"0.7.0\"\nsource = \"git+https://github.com/Smithay/smithay\"\nversion = \"c132890145517efe8a114767357afa392b7862dc\"\n\n[[package.metadata.atomos.origin.upstream]]\nfollows = \"1.26.0\"\nlicence = \"MIT\"\nname = \"wayland\"\nsource = \"git+https://git.example/wayland/wayland\"\nversion = \"1.26.0\"\n",
            ),
            (
                "crates/atomos-w/ATTRIBUTION.md",
                "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| smithay | git+https://github.com/Smithay/smithay | c132890145517efe8a114767357afa392b7862dc | c132890145517efe8a114767357afa392b7862dc | MIT |\n| wayland | git+https://git.example/wayland/wayland | 1.26.0 | 1.26.0 | MIT |\n\n## Files\n\n- `smithay:src/wayland/socket.rs` -> `src/socket.rs` -- the listening socket\n- `wayland:protocol/wayland.dtd` -> `src/socket.rs` -- the protocol's form\n- `wayland:src/scanner.c` -> `src/socket.rs` -- the scanner's rules\n- own -> `src/lib.rs`\n\n## Not taken\n\n- `wayland:protocol/wayland.xml` -- the core protocol, generated elsewhere\n",
            ),
            ("crates/atomos-w/src/lib.rs", "mod socket;\n"),
            ("crates/atomos-w/src/socket.rs", "\n"),
            (
                "ci/adopted/smithay.sha256",
                "0000000000000000000000000000000000000000000000000000000000000000  src/wayland/socket.rs\n",
            ),
            ("ci/adopted/smithay.units", "src/wayland/socket.rs\n"),
            (
                "ci/adopted/wayland.sha256",
                "1111111111111111111111111111111111111111111111111111111111111111  protocol/wayland.dtd\n2222222222222222222222222222222222222222222222222222222222222222  src/scanner.c\n",
            ),
            (
                "ci/adopted/wayland.units",
                "protocol/wayland.dtd\nprotocol/wayland.xml\nsrc/scanner.c\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "a manifest that is no TOML, which the table of crates (§5) finds",
        files: &[("crates/atomos-own/Cargo.toml", "[package\n")],
        links: &[],
    },
];

/// The trees the rule must find.
pub(super) const BREAKERS: &[Breaker] = &[
    Breaker {
        name: "a crate that declares a kind of no name the declaration has",
        files: &[(
            "crates/atomos-own/Cargo.toml",
            "[package]\nname = \"atomos-own\"\n\n[package.metadata.atomos.origin]\nkind = \"forked\"\n",
        )],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-own/Cargo.toml",
            line: 4,
            says: "kind \"forked\" is none of own, adopted, ported, studied and generated",
        }]),
    },
    Breaker {
        name: "an ATTRIBUTION.md without a table",
        files: &[
            PORTED,
            (
                "crates/atomos-port/ATTRIBUTION.md",
                "# Attribution\n\nA port.\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-port/ATTRIBUTION.md",
            line: 0,
            says: "has no table, not the head of the template, | Upstream | Source | Version | Follows |",
        }]),
    },
    Breaker {
        name: "a head that lacks an upstream of the manifest",
        files: &[
            (
                "crates/atomos-port/Cargo.toml",
                "[package]\nname = \"atomos-port\"\n\n[package.metadata.atomos.origin]\nkind = \"studied\"\n\n[[package.metadata.atomos.origin.upstream]]\nlicence = \"GPL-2.0-or-later\"\nname = \"gnome-shell\"\nsource = \"git+https://git.example/GNOME/gnome-shell\"\nversion = \"48.7\"\n\n[[package.metadata.atomos.origin.upstream]]\nlicence = \"GPL-2.0-or-later\"\nname = \"mutter\"\nsource = \"git+https://git.example/GNOME/mutter\"\nversion = \"48.7\"\n",
            ),
            (
                "crates/atomos-port/ATTRIBUTION.md",
                "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| gnome-shell | git+https://git.example/GNOME/gnome-shell | 48.7 | - | GPL-2.0-or-later |\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-port/ATTRIBUTION.md",
            line: 0,
            says: "the head lacks the manifest's upstream | mutter | git+https://git.example/GNOME/mutter |",
        }]),
    },
    Breaker {
        name: "a crate that declares no origin",
        files: &[(
            "crates/atomos-own/Cargo.toml",
            "[package]\nname = \"atomos-own\"\n",
        )],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-own/Cargo.toml",
            line: 0,
            says: "declares no [package.metadata.atomos.origin]",
        }]),
    },
    Breaker {
        name: "a ported crate without its ATTRIBUTION.md",
        files: &[PORTED],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-port/Cargo.toml",
            line: 4,
            says: "crates/atomos-port/ATTRIBUTION.md is missing",
        }]),
    },
    Breaker {
        name: "a head that says another version than the manifest",
        files: &[
            PORTED,
            (
                "crates/atomos-port/ATTRIBUTION.md",
                "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| gnome-shell | git+https://git.example/GNOME/gnome-shell | 48.6 | 48.7 | GPL-2.0-or-later |\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-port/ATTRIBUTION.md",
            line: 5,
            says: "the head says | gnome-shell | git+https://git.example/GNOME/gnome-shell | 48.6 | 48.7 |",
        }]),
    },
    Breaker {
        name: "an ATTRIBUTION.md whose first table is not the head",
        files: &[
            PORTED,
            (
                "crates/atomos-port/ATTRIBUTION.md",
                "# Attribution\n\n| Project | Licence |\n| --- | --- |\n| gnome-shell | GPL-2.0-or-later |\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-port/ATTRIBUTION.md",
            line: 3,
            says: "has the columns Project | Licence, not the head of the template, | Upstream | Source |",
        }]),
    },
    Breaker {
        name: "a head with an upstream more than the manifest",
        files: &[
            PORTED,
            (
                "crates/atomos-port/ATTRIBUTION.md",
                "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| gnome-shell | git+https://git.example/GNOME/gnome-shell | 48.7 | 48.7 | GPL-2.0-or-later |\n| mutter | git+https://git.example/GNOME/mutter | 48.7 | 48.7 | GPL-2.0-or-later |\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-port/ATTRIBUTION.md",
            line: 6,
            says: "the head says | mutter | git+https://git.example/GNOME/mutter | 48.7 | 48.7 |",
        }]),
    },
    Breaker {
        name: "an adopted crate's file of src/ in no line of its list",
        files: &[
            FIRST,
            FIRST_ATTRIBUTION,
            FIRST_SOURCES[0],
            FIRST_SOURCES[1],
            ("crates/atomos-a/src/new.rs", "\n"),
            (
                "ci/adopted/up.sha256",
                "0000000000000000000000000000000000000000000000000000000000000000  src/a.rs\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-a/ATTRIBUTION.md",
                line: 0,
                says: "lists no line of crates/atomos-a/src/new.rs",
            },
            Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 4,
                says: "ci/adopted/up.units is missing",
            },
        ]),
    },
    Breaker {
        name: "an adopted crate without a file list",
        files: &[
            FIRST,
            (
                "crates/atomos-a/ATTRIBUTION.md",
                "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| up | crates.io | 1.0.0 | 1.0.1 | MIT |\n",
            ),
            FIRST_SOURCES[0],
            (
                "ci/adopted/up.sha256",
                "0000000000000000000000000000000000000000000000000000000000000000  src/a.rs\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-a/ATTRIBUTION.md",
                line: 0,
                says: "has no `## Files`",
            },
            Expected {
                path: "ci/adopted/up.sha256",
                line: 1,
                says: "keeps up's src/a.rs, which no adopting crate's ATTRIBUTION.md lists",
            },
            Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 4,
                says: "ci/adopted/up.units is missing",
            },
        ]),
    },
    Breaker {
        name: "a file named both atomos's own and following an upstream file",
        files: &[
            FIRST,
            (
                "crates/atomos-a/ATTRIBUTION.md",
                "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| up | crates.io | 1.0.0 | 1.0.1 | MIT |\n\n## Files\n\n- `up:src/a.rs` -> `src/lib.rs`\n- own -> `src/lib.rs`\n",
            ),
            FIRST_SOURCES[0],
            (
                "ci/adopted/up.sha256",
                "0000000000000000000000000000000000000000000000000000000000000000  src/a.rs\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-a/ATTRIBUTION.md",
                line: 10,
                says: "names src/lib.rs as own and as following an upstream file",
            },
            Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 4,
                says: "ci/adopted/up.units is missing",
            },
        ]),
    },
    Breaker {
        name: "a line of the file list out of its form",
        files: &[
            FIRST,
            (
                "crates/atomos-a/ATTRIBUTION.md",
                "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| up | crates.io | 1.0.0 | 1.0.1 | MIT |\n\n## Files\n\n- `up:src/a.rs` -> `src/a.rs`\n- own -> `src/lib.rs`\n- src/x.rs comes from up\n",
            ),
            FIRST_SOURCES[0],
            FIRST_SOURCES[1],
            (
                "ci/adopted/up.sha256",
                "0000000000000000000000000000000000000000000000000000000000000000  src/a.rs\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-a/ATTRIBUTION.md",
                line: 11,
                says: "\"src/x.rs comes from up\" is no line of the file list",
            },
            Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 4,
                says: "ci/adopted/up.units is missing",
            },
        ]),
    },
    Breaker {
        name: "a line naming a file the crate does not have, of an upstream it does not declare",
        files: &[
            FIRST,
            (
                "crates/atomos-a/ATTRIBUTION.md",
                "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| up | crates.io | 1.0.0 | 1.0.1 | MIT |\n\n## Files\n\n- `up:src/a.rs` -> `src/a.rs`\n- `other:src/x.rs` -> `src/gone.rs`\n- own -> `src/lib.rs`\n",
            ),
            FIRST_SOURCES[0],
            FIRST_SOURCES[1],
            (
                "ci/adopted/up.sha256",
                "0000000000000000000000000000000000000000000000000000000000000000  src/a.rs\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-a/ATTRIBUTION.md",
                line: 10,
                says: "names src/gone.rs, which is no file of crates/atomos-a's src/",
            },
            Expected {
                path: "crates/atomos-a/ATTRIBUTION.md",
                line: 10,
                says: "names other, which is no upstream the manifest declares",
            },
            Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 4,
                says: "ci/adopted/up.units is missing",
            },
        ]),
    },
    Breaker {
        name: "an upstream file kept and listed by no adopting crate",
        files: &[
            FIRST,
            FIRST_ATTRIBUTION,
            FIRST_SOURCES[0],
            FIRST_SOURCES[1],
            KEPT,
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "ci/adopted/up.sha256",
                line: 2,
                says: "keeps up's src/b.rs, which no adopting crate's ATTRIBUTION.md lists",
            },
            Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 4,
                says: "ci/adopted/up.units is missing",
            },
        ]),
    },
    Breaker {
        name: "an upstream file listed and not kept",
        files: &[
            FIRST,
            FIRST_ATTRIBUTION,
            FIRST_SOURCES[0],
            FIRST_SOURCES[1],
            (
                "ci/adopted/up.sha256",
                "1111111111111111111111111111111111111111111111111111111111111111  src/b.rs\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "ci/adopted/up.sha256",
                line: 1,
                says: "keeps up's src/b.rs, which no adopting crate's ATTRIBUTION.md lists",
            },
            Expected {
                path: "crates/atomos-a/ATTRIBUTION.md",
                line: 9,
                says: "lists up:src/a.rs, which ci/adopted/up.sha256 does not keep",
            },
            Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 4,
                says: "ci/adopted/up.units is missing",
            },
        ]),
    },
    Breaker {
        name: "one upstream file listed by two crates",
        files: &[
            FIRST,
            FIRST_ATTRIBUTION,
            FIRST_SOURCES[0],
            FIRST_SOURCES[1],
            SECOND,
            (
                "crates/atomos-b/ATTRIBUTION.md",
                "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| up | crates.io | 1.0.0 | 1.0.1 | MIT |\n\n## Files\n\n- `up:src/a.rs` -> `src/lib.rs`\n",
            ),
            SECOND_SOURCE,
            (
                "ci/adopted/up.sha256",
                "0000000000000000000000000000000000000000000000000000000000000000  src/a.rs\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-b/ATTRIBUTION.md",
                line: 9,
                says: "lists up:src/a.rs, which crates/atomos-a/ATTRIBUTION.md lists too",
            },
            Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 4,
                says: "ci/adopted/up.units is missing",
            },
        ]),
    },
    Breaker {
        name: "one upstream declared two ways by the crates that adopt it",
        files: &[
            FIRST,
            FIRST_ATTRIBUTION,
            FIRST_SOURCES[0],
            FIRST_SOURCES[1],
            (
                "crates/atomos-b/Cargo.toml",
                "[package]\nname = \"atomos-b\"\n\n[package.metadata.atomos.origin]\nkind = \"adopted\"\n\n[[package.metadata.atomos.origin.upstream]]\nchecksum = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\nfollows = \"1.0.0\"\nlicence = \"MIT\"\nname = \"up\"\nsource = \"crates.io\"\nversion = \"1.0.0\"\n",
            ),
            (
                "crates/atomos-b/ATTRIBUTION.md",
                "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| up | crates.io | 1.0.0 | 1.0.0 | MIT |\n\n## Files\n\n- `up:src/b.rs` -> `src/lib.rs`\n",
            ),
            SECOND_SOURCE,
            KEPT,
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-b/Cargo.toml",
                line: 0,
                says: "declares up 1.0.0 of crates.io, following 1.0.0, under MIT, its .crate's SHA-256",
            },
            Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 4,
                says: "ci/adopted/up.units is missing",
            },
        ]),
    },
    Breaker {
        name: "an adopted upstream without its kept files",
        files: &[FIRST, FIRST_ATTRIBUTION, FIRST_SOURCES[0], FIRST_SOURCES[1]],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 4,
                says: "ci/adopted/up.sha256 is missing",
            },
            Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 4,
                says: "ci/adopted/up.units is missing",
            },
        ]),
    },
    Breaker {
        name: "a kept file out of its form",
        files: &[
            FIRST,
            FIRST_ATTRIBUTION,
            FIRST_SOURCES[0],
            FIRST_SOURCES[1],
            (
                "ci/adopted/up.sha256",
                "0000000000000000000000000000000000000000000000000000000000000000  src/a.rs\nsrc/b.rs\n",
            ),
            UNITS,
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/adopted/up.sha256",
            line: 2,
            says: "line 2 is no SHA-256, two spaces and a path",
        }]),
    },
    Breaker {
        name: "a kept file outside the upstream's root",
        files: &[
            FIRST,
            FIRST_ATTRIBUTION,
            FIRST_SOURCES[0],
            FIRST_SOURCES[1],
            (
                "ci/adopted/up.sha256",
                "0000000000000000000000000000000000000000000000000000000000000000  src/a.rs\n1111111111111111111111111111111111111111111111111111111111111111  ../b.rs\n",
            ),
            UNITS,
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/adopted/up.sha256",
            line: 2,
            says: "line 2 keeps ../b.rs, which is no file beneath the upstream's root",
        }]),
    },
    Breaker {
        name: "an adopted crate without its ATTRIBUTION.md",
        files: &[FIRST, FIRST_SOURCES[0], KEPT, UNITS],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 4,
                says: "crates/atomos-a/ATTRIBUTION.md is missing",
            },
            Expected {
                path: "ci/adopted/up.sha256",
                line: 1,
                says: "keeps up's src/a.rs, which no adopting crate's ATTRIBUTION.md lists",
            },
            Expected {
                path: "ci/adopted/up.sha256",
                line: 2,
                says: "keeps up's src/b.rs, which no adopting crate's ATTRIBUTION.md lists",
            },
            Expected {
                path: "ci/adopted/up.units",
                line: 3,
                says: "up's src/c/ is neither followed nor listed as not taken",
            },
        ]),
    },
    Breaker {
        name: "an adopted upstream without its units",
        files: &[
            FIRST,
            FIRST_SOURCES[0],
            FIRST_SOURCES[1],
            SECOND,
            SECOND_ATTRIBUTION,
            SECOND_SOURCE,
            KEPT,
            FIRST_ATTRIBUTION,
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/Cargo.toml",
            line: 4,
            says: "ci/adopted/up.units is missing",
        }]),
    },
    Breaker {
        name: "a unit neither followed nor said not taken",
        files: &[
            FIRST,
            FIRST_SOURCES[0],
            FIRST_SOURCES[1],
            SECOND,
            SECOND_ATTRIBUTION,
            SECOND_SOURCE,
            KEPT,
            FIRST_ATTRIBUTION,
            (
                "ci/adopted/up.units",
                "src/a.rs\nsrc/b.rs\nsrc/c/\nsrc/d.rs\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/adopted/up.units",
            line: 4,
            says: "up's src/d.rs is neither followed nor listed as not taken",
        }]),
    },
    Breaker {
        name: "a unit said not taken that holds a followed file",
        files: &[
            FIRST,
            FIRST_SOURCES[0],
            FIRST_SOURCES[1],
            SECOND,
            SECOND_ATTRIBUTION,
            SECOND_SOURCE,
            KEPT,
            UNITS,
            (
                "crates/atomos-a/ATTRIBUTION.md",
                "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| up | crates.io | 1.0.0 | 1.0.1 | MIT |\n\n## Files\n\n- `up:src/a.rs` -> `src/a.rs`\n- own -> `src/lib.rs`\n\n## Not taken\n\n- `up:src/c/` -- nothing of atomos reaches it\n- `up:src/a.rs` -- taken after all\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/ATTRIBUTION.md",
            line: 15,
            says: "lists up:src/a.rs as not taken, which holds a file ci/adopted/up.sha256 keeps",
        }]),
    },
    Breaker {
        name: "a unit said not taken that the upstream does not have",
        files: &[
            FIRST,
            FIRST_SOURCES[0],
            FIRST_SOURCES[1],
            SECOND,
            SECOND_ATTRIBUTION,
            SECOND_SOURCE,
            KEPT,
            UNITS,
            (
                "crates/atomos-a/ATTRIBUTION.md",
                "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| up | crates.io | 1.0.0 | 1.0.1 | MIT |\n\n## Files\n\n- `up:src/a.rs` -> `src/a.rs`\n- own -> `src/lib.rs`\n\n## Not taken\n\n- `up:src/c/` -- nothing of atomos reaches it\n- `up:src/gone/` -- never there\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/ATTRIBUTION.md",
            line: 15,
            says: "lists up:src/gone/ as not taken, which is no unit of ci/adopted/up.units",
        }]),
    },
    Breaker {
        name: "a unit said not taken by two crates",
        files: &[
            FIRST,
            FIRST_ATTRIBUTION,
            FIRST_SOURCES[0],
            FIRST_SOURCES[1],
            SECOND,
            (
                "crates/atomos-b/ATTRIBUTION.md",
                "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| up | crates.io | 1.0.0 | 1.0.1 | MIT |\n\n## Files\n\n- `up:src/b.rs` -> `src/lib.rs`\n\n## Not taken\n\n- `up:src/c/` -- nor here\n",
            ),
            SECOND_SOURCE,
            KEPT,
            UNITS,
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-b/ATTRIBUTION.md",
            line: 13,
            says: "lists up:src/c/ as not taken, which crates/atomos-a/ATTRIBUTION.md lists too",
        }]),
    },
    Breaker {
        name: "a unit said not taken without a reason, of an upstream not declared",
        files: &[
            FIRST,
            FIRST_SOURCES[0],
            FIRST_SOURCES[1],
            SECOND,
            SECOND_ATTRIBUTION,
            SECOND_SOURCE,
            KEPT,
            UNITS,
            (
                "crates/atomos-a/ATTRIBUTION.md",
                "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| up | crates.io | 1.0.0 | 1.0.1 | MIT |\n\n## Files\n\n- `up:src/a.rs` -> `src/a.rs`\n- own -> `src/lib.rs`\n\n## Not taken\n\n- `up:src/c/`\n- `other:src/x/` -- not ours\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-a/ATTRIBUTION.md",
                line: 14,
                says: "\"`up:src/c/`\" is no line of what was not taken",
            },
            Expected {
                path: "crates/atomos-a/ATTRIBUTION.md",
                line: 15,
                says: "says other was not taken, which is no upstream the manifest declares",
            },
            Expected {
                path: "ci/adopted/up.units",
                line: 3,
                says: "up's src/c/ is neither followed nor listed as not taken",
            },
        ]),
    },
    Breaker {
        name: "a kept file in no unit",
        files: &[
            FIRST,
            FIRST_SOURCES[0],
            FIRST_SOURCES[1],
            SECOND,
            SECOND_ATTRIBUTION,
            SECOND_SOURCE,
            KEPT,
            FIRST_ATTRIBUTION,
            ("ci/adopted/up.units", "src/a.rs\nsrc/c/\n"),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/adopted/up.sha256",
            line: 2,
            says: "keeps up's src/b.rs, which no line of ci/adopted/up.units holds",
        }]),
    },
    Breaker {
        name: "a unit inside another",
        files: &[
            FIRST,
            FIRST_SOURCES[0],
            FIRST_SOURCES[1],
            SECOND,
            SECOND_ATTRIBUTION,
            SECOND_SOURCE,
            KEPT,
            FIRST_ATTRIBUTION,
            (
                "ci/adopted/up.units",
                "src/a.rs\nsrc/b.rs\nsrc/c/\nsrc/c/d.rs\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/adopted/up.units",
            line: 4,
            says: "line 4: src/c/d.rs lies in src/c/, and no unit lies in another",
        }]),
    },
    Breaker {
        name: "a unit outside the upstream's root beside kept files out of their form",
        files: &[
            FIRST,
            FIRST_ATTRIBUTION,
            FIRST_SOURCES[0],
            FIRST_SOURCES[1],
            ("ci/adopted/up.sha256", "src/a.rs\n"),
            ("ci/adopted/up.units", "src/a.rs\n../b.rs\n"),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "ci/adopted/up.sha256",
                line: 1,
                says: "line 1 is no SHA-256, two spaces and a path",
            },
            Expected {
                path: "ci/adopted/up.units",
                line: 2,
                says: "line 2 names ../b.rs, which is no unit beneath the upstream's root",
            },
        ]),
    },
    Breaker {
        name: "the kept files of an upstream no crate adopts",
        files: &[
            OWN,
            (
                "ci/adopted/gone.sha256",
                "0000000000000000000000000000000000000000000000000000000000000000  src/a.rs\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/adopted/gone.sha256",
            line: 0,
            says: "is no upstream's record",
        }]),
    },
    Breaker {
        name: "the units of an upstream no crate adopts",
        files: &[OWN, ("ci/adopted/gone.units", "src/a.rs\n")],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/adopted/gone.units",
            line: 0,
            says: "is no upstream's record",
        }]),
    },
];
