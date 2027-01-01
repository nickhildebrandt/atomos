// SPDX-License-Identifier: Apache-2.0

//! C-ORIGIN-1's breakers and passers: a workspace of an own crate, a ported
//! one and two crates that adopt one upstream between them, one of crates
//! that adopt Git upstreams with a line in every section of the template,
//! and each way the record can disagree with itself or with the crate.

use crate::Case;
use crate::{Breaker, Cases, Expected};

/// An adopted crate's `ATTRIBUTION.md` of the upstream `up` in the whole
/// template: the head's row after `| up | crates.io | 1.0.0 |`, the lines
/// of `## Not taken` and of `## Files`, and, where given, the text of `##
/// What atomos changed` and the lines of `## Changes taken`, `## Upstream
/// tests` and `## Names`; a section of lines given none says `None.`.
macro_rules! record {
    ($follows:literal, $not_taken:literal, $files:literal) => {
        record!(
            $follows,
            "It holds what it holds.\n",
            "None.\n",
            "- `up` documentation examples: 0 -- upstream has none\n",
            "None.\n",
            $not_taken,
            $files
        )
    };
    (
        $follows:literal,
        $changed:literal,
        $changes:literal,
        $tests:literal,
        $names:literal,
        $not_taken:literal,
        $files:literal
    ) => {
        concat!(
            "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| up | crates.io | 1.0.0 | ",
            $follows,
            " | MIT |\n\nAdopted for a test.\n\n## Licence\n\nMIT, its notice word for word.\n\n## What atomos changed\n\n",
            $changed,
            "\n## Changes taken\n\n",
            $changes,
            "\n## Upstream tests\n\n",
            $tests,
            "\n## Names\n\n",
            $names,
            "\n## Not taken\n\n",
            $not_taken,
            "\n## Files\n\n",
            $files
        )
    };
}

/// The first adopting crate's record of the whole workspace, but for the
/// sections given: what atomos changed, the changes taken, the upstream
/// tests and the names.
macro_rules! first_record {
    ($changed:literal, $changes:literal, $tests:literal, $names:literal) => {
        record!(
            "1.0.1",
            $changed,
            $changes,
            $tests,
            $names,
            "- `up:src/c/` -- the c module; atomos-c serves what it did\n",
            "- `up:src/a.rs` -> `src/a.rs` -- unchanged but for names\n- own -> `src/lib.rs`\n"
        )
    };
}

/// The whole workspace but for the first adopting crate's record and its
/// two sources, `src/lib.rs` and `src/a.rs`.
macro_rules! adopting {
    ($attribution:expr, $lib:expr, $a:expr) => {
        &[
            OWN,
            PORTED,
            PORTED_ATTRIBUTION,
            FIRST,
            ("crates/atomos-a/ATTRIBUTION.md", $attribution),
            ("crates/atomos-a/src/lib.rs", $lib),
            ("crates/atomos-a/src/a.rs", $a),
            SECOND,
            SECOND_ATTRIBUTION,
            SECOND_SOURCE,
            KEPT,
            UNITS,
        ]
    };
}

/// The first adopting crate's `src/lib.rs`, of atomos's own.
const LIB: &str = "//! atomos's own.\n//!\n//! The crate.\n\nmod a;\n";

/// Its `src/a.rs`, which follows upstream's.
const A: &str = "//! Follows `up`: `src/a.rs`; the fix of up issue 5.\n\n/// The a, as pdf.js issue 1 (<https://github.com/mozilla/pdf.js/issues/1>) reads it.\npub struct A;\n\n#[test]\nfn holds() {}\n";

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
    first_record!(
        "It holds what it holds.\n",
        "- `up` issue 5, commit `abcdef1` -> `src/a.rs` -- the fix of the a\n",
        "- `up:src/a.rs` `holds` -> `src/a.rs` `holds` -- the one test\n- `up:tests/all.rs` -- not ported: it tests the c module, not taken\n- `up` documentation examples: 1 -- a doc test of `A`\n",
        "- `up:src/a.rs` `Old` -> `src/a.rs` `A`\n- `up:src/a.rs` `keep` -- kept: a wire format names it\n"
    ),
);

/// Its sources.
const FIRST_SOURCES: [(&str, &str); 2] = [
    ("crates/atomos-a/src/lib.rs", LIB),
    ("crates/atomos-a/src/a.rs", A),
];

/// The second adopting crate's manifest: the same upstream, declared alike.
const SECOND: (&str, &str) = (
    "crates/atomos-b/Cargo.toml",
    "[package]\nname = \"atomos-b\"\n\n[package.metadata.atomos.origin]\nkind = \"adopted\"\n\n[[package.metadata.atomos.origin.upstream]]\nchecksum = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\nfollows = \"1.0.1\"\nlicence = \"MIT\"\nname = \"up\"\nsource = \"crates.io\"\nversion = \"1.0.0\"\n",
);

/// Its attribution: its own part of the upstream.
const SECOND_ATTRIBUTION: (&str, &str) = (
    "crates/atomos-b/ATTRIBUTION.md",
    record!(
        "1.0.1",
        "None.\n",
        "- `up:src/b.rs` -> `src/lib.rs` -- the b alone: atomos-b needs no more\n"
    ),
);

/// Its source.
const SECOND_SOURCE: (&str, &str) = (
    "crates/atomos-b/src/lib.rs",
    "//! Follows `up`: `src/b.rs`; the b alone.\n",
);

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

/// A crate that adopts two Git upstreams, Smithay at a commit and
/// libwayland at a tag.
const W_MANIFEST: (&str, &str) = (
    "crates/atomos-w/Cargo.toml",
    "[package]\nname = \"atomos-w\"\n\n[package.metadata.atomos.origin]\nkind = \"adopted\"\n\n[[package.metadata.atomos.origin.upstream]]\nchecksum = \"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"\nfollows = \"c132890145517efe8a114767357afa392b7862dc\"\nlicence = \"MIT\"\nname = \"smithay\"\npublished = \"0.7.0\"\nsource = \"git+https://github.com/Smithay/smithay\"\nversion = \"c132890145517efe8a114767357afa392b7862dc\"\n\n[[package.metadata.atomos.origin.upstream]]\nfollows = \"1.26.0\"\nlicence = \"MIT\"\nname = \"wayland\"\nsource = \"git+https://git.example/wayland/wayland\"\nversion = \"1.26.0\"\n",
);

/// Its record, a line in every section.
const W_ATTRIBUTION: (&str, &str) = (
    "crates/atomos-w/ATTRIBUTION.md",
    "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| smithay | git+https://github.com/Smithay/smithay | c132890145517efe8a114767357afa392b7862dc | c132890145517efe8a114767357afa392b7862dc | MIT |\n| wayland | git+https://git.example/wayland/wayland | 1.26.0 | 1.26.0 | MIT |\n\nAdopted for a test.\n\n## Licence\n\n### Smithay\n\nMIT.\n\n### libwayland\n\nMIT.\n\n## What atomos changed\n\nThe socket is bound once.\n\n## Changes taken\n\n- `smithay` pull request 12, commit `c1328901` -> `src/socket.rs` -- a second bind refused\n\n## Upstream tests\n\n- `smithay:src/wayland/socket.rs` `binds` -> `src/socket.rs` `binds_once` -- the one test\n- `smithay:tests/server.rs` -- not ported: the server is another crate's\n- `smithay` documentation examples: 2 -- not ported: of the server alone\n- `wayland` documentation examples: 0 -- C has none\n\n## Names\n\n- `smithay:src/wayland/socket.rs` `ListeningSocket::bind` -> `src/socket.rs` `Socket::bind_once`\n- `wayland:src/scanner.c` `main` -- kept: the C program's entry\n\n## Not taken\n\n- `wayland:protocol/wayland.xml` -- the core protocol, which another crate generates\n\n## Files\n\n- `smithay:src/wayland/socket.rs` -> `src/socket.rs` -- bound once: a second bind is refused; not-needed: upstream binds once since\n- `wayland:protocol/wayland.dtd` -> `src/socket.rs` -- unchanged but for names and format\n- `wayland:src/scanner.c` -> `src/socket.rs` -- the scanner's rules alone: the rest is the generator's\n- own -> `src/lib.rs` -- the root\n",
);

/// Its file that follows three upstream files.
const W_SOCKET: (&str, &str) = (
    "crates/atomos-w/src/socket.rs",
    "//! Follows `smithay`: `src/wayland/socket.rs`; `wayland`: `protocol/wayland.dtd`,\n//! `src/scanner.c`; bound once, as smithay pull request 12 binds.\n//!\n//! The socket.\n\n/// The socket.\npub struct Socket;\n\nimpl Socket {\n    /// Binds it once.\n    pub fn bind_once() {}\n}\n\n#[test]\nfn binds_once() {}\n",
);

/// A crate that cut its file from Smithay's file the first lists.
const V_MANIFEST: (&str, &str) = (
    "crates/atomos-v/Cargo.toml",
    "[package]\nname = \"atomos-v\"\n\n[package.metadata.atomos.origin]\nkind = \"adopted\"\n\n[[package.metadata.atomos.origin.upstream]]\nchecksum = \"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"\nfollows = \"c132890145517efe8a114767357afa392b7862dc\"\nlicence = \"MIT\"\nname = \"smithay\"\npublished = \"0.7.0\"\nsource = \"git+https://github.com/Smithay/smithay\"\nversion = \"c132890145517efe8a114767357afa392b7862dc\"\n",
);

/// Its record: the one file cut, and nothing else of upstream's.
const V_ATTRIBUTION: (&str, &str) = (
    "crates/atomos-v/ATTRIBUTION.md",
    "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| smithay | git+https://github.com/Smithay/smithay | c132890145517efe8a114767357afa392b7862dc | c132890145517efe8a114767357afa392b7862dc | MIT |\n\n## Licence\n\nMIT.\n\n## What atomos changed\n\nThe bind alone.\n\n## Changes taken\n\nNone.\n\n## Upstream tests\n\nNone.\n\n## Names\n\nNone.\n\n## Not taken\n\nNone.\n\n## Files\n\n- `smithay:src/wayland/socket.rs` (listed by atomos-w) -> `src/lib.rs` -- the bind alone: nothing else is needed here\n",
);

/// Its one file.
const V_SOURCE: (&str, &str) = (
    "crates/atomos-v/src/lib.rs",
    "//! Follows `smithay`: `src/wayland/socket.rs`; the socket's place\n//! alone.\n",
);

/// An adopted program's manifest.
const P_MANIFEST: (&str, &str) = (
    "crates/atomos-p/Cargo.toml",
    "[package]\nname = \"atomos-p\"\n\n[package.metadata.atomos.origin]\nkind = \"adopted\"\n\n[[package.metadata.atomos.origin.upstream]]\nfollows = \"4.10.0\"\nlicence = \"GPL-2.0-only\"\nname = \"prog\"\nsource = \"git+https://git.example/prog/prog\"\nversion = \"4.10.0\"\n",
);

/// Its record: its licence and its data's directory upstream's bytes, by
/// their digests, a file of the directory changed on a line of its own.
const P_ATTRIBUTION: (&str, &str) = (
    "crates/atomos-p/ATTRIBUTION.md",
    "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| prog | git+https://git.example/prog/prog | 4.10.0 | 4.10.0 | GPL-2.0-only |\n\nAdopted for a test.\n\n## Licence\n\nGPL-2.0-only.\n\n## What atomos changed\n\nIts system's directory.\n\n## Changes taken\n\nNone.\n\n## Upstream tests\n\n- `prog:tests/checks/a.p` -> `tests/checks/a.p` -- kept\n- `prog` documentation examples: 0 -- upstream has none\n\n## Names\n\nNone.\n\n## Not taken\n\nNone.\n\n## Files\n\n- `prog:COPYING` -> `COPYING` -- unchanged, digest `a10fb7840e881bb77b854adaad0b4bbe1469286f8e146f9076ebdf737c2bddcb`\n- `prog:share/` -> `share/` -- unchanged, digest `946208abff03fd1c98a90079d6ce257b24c585785db5aad945ac9b81090510a2`\n- `prog:share/system.p` -> `share/system.p` -- its directory: the system's\n- `prog:src/main.rs` -> `src/main.rs` -- unchanged but for format\n- `prog:tests/checks/a.p` -> `tests/checks/a.p` -- unchanged but for format\n",
);

/// Its files, each as the record says.
const P_FILES: [(&str, &str); 6] = [
    ("crates/atomos-p/COPYING", "the licence\n"),
    ("crates/atomos-p/share/config.p", "set a\n"),
    ("crates/atomos-p/share/deep/b.p", "set b\n"),
    ("crates/atomos-p/share/system.p", "dir /system\n"),
    (
        "crates/atomos-p/src/main.rs",
        "//! Follows `prog`: `src/main.rs`; laid out by rustfmt.\n",
    ),
    ("crates/atomos-p/tests/checks/a.p", "check a\n"),
];

/// What the program follows: every file its lines name, those below its
/// directory of upstream's bytes one by one.
const P_KEPT: (&str, &str) = (
    "ci/adopted/prog.sha256",
    "0000000000000000000000000000000000000000000000000000000000000000  COPYING\n1111111111111111111111111111111111111111111111111111111111111111  share/config.p\n2222222222222222222222222222222222222222222222222222222222222222  share/deep/b.p\n3333333333333333333333333333333333333333333333333333333333333333  share/system.p\n4444444444444444444444444444444444444444444444444444444444444444  src/main.rs\n5555555555555555555555555555555555555555555555555555555555555555  tests/checks/a.p\n",
);

/// Its units.
const P_UNITS: (&str, &str) = ("ci/adopted/prog.units", "COPYING\nshare/\nsrc/\ntests/\n");

/// The program whole, in its record's agreement.
const PROGRAM: &[(&str, &str)] = &[
    P_MANIFEST,
    P_ATTRIBUTION,
    P_FILES[0],
    P_FILES[1],
    P_FILES[2],
    P_FILES[3],
    P_FILES[4],
    P_FILES[5],
    P_KEPT,
    P_UNITS,
];

/// The trees the rule must pass.
pub(super) const PASSERS: &[Case] = &[
    Case {
        name: "an own crate, a ported one and two that adopt one upstream between them",
        files: WHOLE,
        links: &[],
    },
    Case {
        name: "Git upstreams of adopted code, one at a commit with its release nearest below, \
               every section's lines resolved, and a file cut from one another crate lists",
        files: &[
            W_MANIFEST,
            W_ATTRIBUTION,
            (
                "crates/atomos-w/src/lib.rs",
                "//! atomos's own.\n\nmod socket;\n",
            ),
            W_SOCKET,
            V_MANIFEST,
            V_ATTRIBUTION,
            V_SOURCE,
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
        name: "an adopted program whose data, tests and licence beside its src/ follow upstream \
               files, a directory of upstream's bytes but for a file of its own line",
        files: PROGRAM,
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
        name: "a file below a directory of upstream's bytes changed by one byte",
        files: &[
            P_MANIFEST,
            P_ATTRIBUTION,
            P_FILES[0],
            ("crates/atomos-p/share/config.p", "set b\n"),
            P_FILES[2],
            P_FILES[3],
            P_FILES[4],
            P_FILES[5],
            P_KEPT,
            P_UNITS,
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-p/ATTRIBUTION.md",
            line: 37,
            says: "says share/ is upstream's bytes by the digest 946208abff03fd1c98a90079d6ce257b24c585785db5aad945ac9b81090510a2, but its files digest to",
        }]),
    },
    Breaker {
        name: "a file come below a directory of upstream's bytes",
        files: &[
            P_MANIFEST,
            P_ATTRIBUTION,
            P_FILES[0],
            P_FILES[1],
            P_FILES[2],
            P_FILES[3],
            P_FILES[4],
            P_FILES[5],
            ("crates/atomos-p/share/new.p", "set c\n"),
            P_KEPT,
            P_UNITS,
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-p/ATTRIBUTION.md",
                line: 37,
                says: "says share/ is upstream's bytes by the digest 946208abff03fd1c98a90079d6ce257b24c585785db5aad945ac9b81090510a2, but its files digest to",
            },
            Expected {
                path: "crates/atomos-p/ATTRIBUTION.md",
                line: 37,
                says: "lists prog:share/new.p, which ci/adopted/prog.sha256 does not keep",
            },
        ]),
    },
    Breaker {
        name: "a directory listed with a relation other than upstream's bytes",
        files: &[
            P_MANIFEST,
            (
                "crates/atomos-p/ATTRIBUTION.md",
                "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| prog | git+https://git.example/prog/prog | 4.10.0 | 4.10.0 | GPL-2.0-only |\n\n## Files\n\n- `prog:share/` -> `share/` -- unchanged but for format\n",
            ),
            P_FILES[1],
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-p/ATTRIBUTION.md",
                line: 0,
                says: "has no `## Licence`, which the record of adopted code has",
            },
            Expected {
                path: "crates/atomos-p/ATTRIBUTION.md",
                line: 0,
                says: "has no `## What atomos changed`, which the record of adopted code has",
            },
            Expected {
                path: "crates/atomos-p/ATTRIBUTION.md",
                line: 0,
                says: "has no `## Changes taken`, which the record of adopted code has",
            },
            Expected {
                path: "crates/atomos-p/ATTRIBUTION.md",
                line: 0,
                says: "has no `## Upstream tests`, which the record of adopted code has",
            },
            Expected {
                path: "crates/atomos-p/ATTRIBUTION.md",
                line: 0,
                says: "has no `## Names`, which the record of adopted code has",
            },
            Expected {
                path: "crates/atomos-p/ATTRIBUTION.md",
                line: 0,
                says: "has no `## Not taken`, which the record of adopted code has",
            },
            Expected {
                path: "crates/atomos-p/ATTRIBUTION.md",
                line: 9,
                says: "names the directory share/, which a line lists only as upstream's bytes, `unchanged, digest <SHA-256>`, against an upstream directory it lists itself",
            },
            Expected {
                path: "crates/atomos-p/ATTRIBUTION.md",
                line: 0,
                says: "does not count prog's documentation examples: `## Upstream tests` has a line `` - `prog` documentation examples: <N> -- <their fate> ``",
            },
            Expected {
                path: "crates/atomos-p/Cargo.toml",
                line: 4,
                says: "ci/adopted/prog.sha256 is missing: the SHA-256 of every file of prog the code follows",
            },
            Expected {
                path: "crates/atomos-p/Cargo.toml",
                line: 4,
                says: "ci/adopted/prog.units is missing: every unit of prog at the version followed, a file or a directory ending in /, by its path from prog's root, one a line -- of",
            },
        ]),
    },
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
                "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| up | crates.io | 1.0.0 | 1.0.1 | MIT |\n\n## Licence\n\nMIT.\n\n## What atomos changed\n\nIt holds.\n\n## Changes taken\n\nNone.\n\n## Upstream tests\n\nNone.\n\n## Names\n\nNone.\n\n## Not taken\n\nNone.\n",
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
                path: "crates/atomos-a/ATTRIBUTION.md",
                line: 0,
                says: "has no `## Files`: adopted code lists every file of its src/, against the upstream file it follows or as own",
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
                record!(
                    "1.0.1",
                    "None.\n",
                    "- `up:src/a.rs` -> `src/lib.rs` -- unchanged but for names\n- own -> `src/lib.rs`\n"
                ),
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
                line: 36,
                says: "names src/lib.rs as own and as following an upstream file",
            },
            Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 1,
                says: "opens its documentation with \"atomos's own.\", not the origin crates/atomos-a/ATTRIBUTION.md's `## Files` derives: Follows `up`: `src/a.rs`; <what atomos",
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
                record!(
                    "1.0.1",
                    "None.\n",
                    "- `up:src/a.rs` -> `src/a.rs` -- unchanged but for names\n- own -> `src/lib.rs`\n- src/x.rs comes from up\n"
                ),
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
                line: 37,
                says: "\"src/x.rs comes from up\" is no line of `## Files`: `<upstream>:<path>` -> `<file>` -- unchanged but for <names, format, bounds>, or -- <what changed>: <why>, a",
            },
            Expected {
                path: "crates/atomos-a/src/a.rs",
                line: 1,
                says: "cites up issue 5, which no line of crates/atomos-a/ATTRIBUTION.md's `## Changes taken` names",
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
                record!(
                    "1.0.1",
                    "None.\n",
                    "- `up:src/a.rs` -> `src/a.rs` -- unchanged but for names\n- `other:src/x.rs` -> `src/gone.rs` -- unchanged but for names\n- own -> `src/lib.rs`\n"
                ),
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
                line: 36,
                says: "names src/gone.rs, which is no file of crates/atomos-a",
            },
            Expected {
                path: "crates/atomos-a/ATTRIBUTION.md",
                line: 36,
                says: "names other, which is no upstream the manifest declares",
            },
            Expected {
                path: "crates/atomos-a/src/a.rs",
                line: 1,
                says: "cites up issue 5, which no line of crates/atomos-a/ATTRIBUTION.md's `## Changes taken` names",
            },
            Expected {
                path: "crates/atomos-a/ATTRIBUTION.md",
                line: 0,
                says: "does not count other's documentation examples: `## Upstream tests` has a line `` - `other` documentation examples: <N> -- <their fate> ``",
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
                line: 38,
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
                record!(
                    "1.0.1",
                    "None.\n",
                    "- `up:src/a.rs` -> `src/lib.rs` -- unchanged but for names\n"
                ),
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
                path: "crates/atomos-b/src/lib.rs",
                line: 1,
                says: "opens its documentation with \"Follows `up`: `src/b.rs`; the b alone.\", not the origin crates/atomos-b/ATTRIBUTION.md's `## Files` derives: Follows `up`:",
            },
            Expected {
                path: "crates/atomos-b/ATTRIBUTION.md",
                line: 35,
                says: "lists up:src/a.rs, which crates/atomos-a/ATTRIBUTION.md lists too: each part of an upstream is said by one crate",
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
                record!(
                    "1.0.0",
                    "None.\n",
                    "- `up:src/b.rs` -> `src/lib.rs` -- unchanged but for names\n"
                ),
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
                record!(
                    "1.0.1",
                    "- `up:src/c/` -- nothing of atomos reaches it\n- `up:src/a.rs` -- taken after all\n",
                    "- `up:src/a.rs` -> `src/a.rs` -- unchanged but for names\n- own -> `src/lib.rs`\n"
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-a/src/a.rs",
                line: 1,
                says: "cites up issue 5, which no line of crates/atomos-a/ATTRIBUTION.md's `## Changes taken` names",
            },
            Expected {
                path: "crates/atomos-a/ATTRIBUTION.md",
                line: 32,
                says: "lists up:src/a.rs as not taken, which holds a file ci/adopted/up.sha256 keeps",
            },
        ]),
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
                record!(
                    "1.0.1",
                    "- `up:src/c/` -- nothing of atomos reaches it\n- `up:src/gone/` -- never there\n",
                    "- `up:src/a.rs` -> `src/a.rs` -- unchanged but for names\n- own -> `src/lib.rs`\n"
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-a/src/a.rs",
                line: 1,
                says: "cites up issue 5, which no line of crates/atomos-a/ATTRIBUTION.md's `## Changes taken` names",
            },
            Expected {
                path: "crates/atomos-a/ATTRIBUTION.md",
                line: 32,
                says: "lists up:src/gone/ as not taken, which is no unit of ci/adopted/up.units",
            },
        ]),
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
                record!(
                    "1.0.1",
                    "- `up:src/c/` -- nor here\n",
                    "- `up:src/b.rs` -> `src/lib.rs` -- unchanged but for names\n"
                ),
            ),
            SECOND_SOURCE,
            KEPT,
            UNITS,
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-b/ATTRIBUTION.md",
            line: 31,
            says: "lists up:src/c/ as not taken, which crates/atomos-a/ATTRIBUTION.md lists too: each part of an upstream is said by one crate",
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
                record!(
                    "1.0.1",
                    "- `up:src/c/`\n- `other:src/x/` -- not ours\n",
                    "- `up:src/a.rs` -> `src/a.rs` -- unchanged but for names\n- own -> `src/lib.rs`\n"
                ),
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-a/ATTRIBUTION.md",
                line: 31,
                says: "\"`up:src/c/`\" is no line of `## Not taken`: `<upstream>:<unit>` -- why it was not taken",
            },
            Expected {
                path: "crates/atomos-a/ATTRIBUTION.md",
                line: 32,
                says: "says other was not taken, which is no upstream the manifest declares",
            },
            Expected {
                path: "crates/atomos-a/src/a.rs",
                line: 1,
                says: "cites up issue 5, which no line of crates/atomos-a/ATTRIBUTION.md's `## Changes taken` names",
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
    Breaker {
        name: "a record with a section of no name of the template",
        files: adopting!(
            first_record!(
                "It holds.\n",
                "- `up` issue 5, commit `abcdef1` -> `src/a.rs` -- the fix\n\n## Read\n\nMore.\n",
                "- `up` documentation examples: 1 -- a doc test\n",
                "None.\n"
            ),
            LIB,
            A
        ),
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/ATTRIBUTION.md",
            line: 21,
            says: "has the heading \"Read\", which is no section of the template: its title, then `## Licence`, `## What atomos changed`, `## Changes taken`, `## Upstream tests`,",
        }]),
    },
    Breaker {
        name: "a record with a section out of the template's order",
        files: adopting!(
            first_record!(
                "It holds.\n",
                "- `up` issue 5, commit `abcdef1` -> `src/a.rs` -- the fix\n",
                "- `up` documentation examples: 1 -- a doc test\n",
                "None.\n\n## Licence\n\nAgain.\n"
            ),
            LIB,
            A
        ),
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/ATTRIBUTION.md",
            line: 29,
            says: "has `## Licence` out of the template's order: `## Licence`, `## What atomos changed`, `## Changes taken`, `## Upstream tests`, `## Names`, `## Not taken`, `##",
        }]),
    },
    Breaker {
        name: "a record without a section its kind has",
        files: adopting!(
            "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| up | crates.io | 1.0.0 | 1.0.1 | MIT |\n\n## Licence\n\nMIT.\n\n## What atomos changed\n\nIt holds.\n\n## Changes taken\n\n- `up` issue 5, commit `abcdef1` -> `src/a.rs` -- the fix\n\n## Upstream tests\n\n- `up` documentation examples: 1 -- a doc test\n\n## Not taken\n\n- `up:src/c/` -- the c module; atomos-c serves what it did\n\n## Files\n\n- `up:src/a.rs` -> `src/a.rs` -- unchanged but for names\n- own -> `src/lib.rs`\n",
            LIB,
            A
        ),
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/ATTRIBUTION.md",
            line: 0,
            says: "has no `## Names`, which the record of adopted code has",
        }]),
    },
    Breaker {
        name: "a section of lines that holds none and does not say so",
        files: adopting!(
            first_record!(
                "It holds.\n",
                "- `up` issue 5, commit `abcdef1` -> `src/a.rs` -- the fix\n",
                "- `up` documentation examples: 1 -- a doc test\n",
                "Nothing.\n"
            ),
            LIB,
            A
        ),
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/ATTRIBUTION.md",
            line: 25,
            says: "`## Names` holds no line and does not say \"None.\"",
        }]),
    },
    Breaker {
        name: "a section of prose that says nothing",
        files: adopting!(
            first_record!(
                "",
                "- `up` issue 5, commit `abcdef1` -> `src/a.rs` -- the fix\n",
                "- `up` documentation examples: 1 -- a doc test\n",
                "None.\n"
            ),
            LIB,
            A
        ),
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/ATTRIBUTION.md",
            line: 13,
            says: "`## What atomos changed` says nothing",
        }]),
    },
    Breaker {
        name: "a date in what atomos changed",
        files: adopting!(
            first_record!(
                "Read on 2026-12-20.\n",
                "- `up` issue 5, commit `abcdef1` -> `src/a.rs` -- the fix\n",
                "- `up` documentation examples: 1 -- a doc test\n",
                "None.\n"
            ),
            LIB,
            A
        ),
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/ATTRIBUTION.md",
            line: 15,
            says: "says 2026-12-20 in `## What atomos changed`, which says what holds now: the history is git's",
        }]),
    },
    Breaker {
        name: "a line of the file list without its relation",
        files: adopting!(
            record!(
                "1.0.1",
                "It holds.\n",
                "- `up` issue 5, commit `abcdef1` -> `src/a.rs` -- the fix\n",
                "- `up` documentation examples: 1 -- a doc test\n",
                "None.\n",
                "- `up:src/c/` -- the c module; atomos-c serves what it did\n",
                "- `up:src/a.rs` -> `src/a.rs` -- the a\n- own -> `src/lib.rs`\n"
            ),
            LIB,
            A
        ),
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-a/ATTRIBUTION.md",
                line: 35,
                says: "\"`up:src/a.rs` -> `src/a.rs` -- the a\" is no line of `## Files`: `<upstream>:<path>` -> `<file>` -- unchanged but for <names, format, bounds>, or -- <what",
            },
            Expected {
                path: "crates/atomos-a/ATTRIBUTION.md",
                line: 0,
                says: "lists no line of crates/atomos-a/src/a.rs: name the upstream file it follows, or own if no line of it was translated",
            },
            Expected {
                path: "ci/adopted/up.sha256",
                line: 1,
                says: "keeps up's src/a.rs, which no adopting crate's ATTRIBUTION.md lists",
            },
        ]),
    },
    Breaker {
        name: "a citation of an upstream's change that no line of the changes taken names",
        files: adopting!(
            first_record!(
                "It holds.\n",
                "None.\n",
                "- `up` documentation examples: 1 -- a doc test\n",
                "None.\n"
            ),
            LIB,
            A
        ),
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/src/a.rs",
            line: 1,
            says: "cites up issue 5, which no line of crates/atomos-a/ATTRIBUTION.md's `## Changes taken` names",
        }]),
    },
    Breaker {
        name: "a citation whose line of the changes taken does not name the citing file",
        files: adopting!(
            first_record!(
                "It holds.\n",
                "- `up` issue 5, commit `abcdef1` -> `src/lib.rs` -- the fix\n",
                "- `up` documentation examples: 1 -- a doc test\n",
                "None.\n"
            ),
            LIB,
            A
        ),
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/src/a.rs",
            line: 1,
            says: "cites up issue 5, whose line of crates/atomos-a/ATTRIBUTION.md's `## Changes taken` (line 19) does not name src/a.rs",
        }]),
    },
    Breaker {
        name: "a citation in another form than the one",
        files: adopting!(
            FIRST_ATTRIBUTION.1,
            "//! atomos's own.\n\n// main's #5 and PR 6.\nmod a;\n",
            A
        ),
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 3,
                says: "cites \"#5\": an upstream's change is cited as `<upstream> issue <N>` or `<upstream> pull request <N>`, another project's with `(<address>)` after it",
            },
            Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 3,
                says: "cites \"PR 6\": an upstream's change is cited as `<upstream> issue <N>` or `<upstream> pull request <N>`, another project's with `(<address>)` after it",
            },
        ]),
    },
    Breaker {
        name: "another project's issue and bug cited without their addresses",
        files: adopting!(
            FIRST_ATTRIBUTION.1,
            "//! atomos's own.\n\n// As pdf.js issue 7 and Mozilla bug 8 read it.\nmod a;\n",
            A
        ),
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 3,
                says: "cites pdf.js issue 7 without its address: an upstream's change is cited as `<upstream> issue 7` (the upstreams are up), another project's with `(<address>)`",
            },
            Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 3,
                says: "cites a bug without its address: another project's bug is cited with `(<address>)` after it",
            },
        ]),
    },
    Breaker {
        name: "a change of an upstream the crate does not declare",
        files: adopting!(
            first_record!(
                "It holds.\n",
                "- `up` issue 5, commit `abcdef1` -> `src/a.rs` -- the fix\n- `other` pull request 9 -> `src/a.rs` -- not ours\n",
                "- `up` documentation examples: 1 -- a doc test\n",
                "None.\n"
            ),
            LIB,
            A
        ),
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/ATTRIBUTION.md",
            line: 20,
            says: "names other, which is no upstream the manifest declares",
        }]),
    },
    Breaker {
        name: "a change naming a file the crate does not have",
        files: adopting!(
            first_record!(
                "It holds.\n",
                "- `up` issue 5, commit `abcdef1` -> `src/a.rs` -- the fix\n- `up` pull request 9 -> `src/gone.rs` -- the fix\n",
                "- `up` documentation examples: 1 -- a doc test\n",
                "None.\n"
            ),
            LIB,
            A
        ),
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/ATTRIBUTION.md",
            line: 20,
            says: "names src/gone.rs as following up pull request 9, which is no file of crates/atomos-a's src/ or tests/",
        }]),
    },
    Breaker {
        name: "a change naming a file outside the crate's src/ and tests/",
        files: adopting!(
            first_record!(
                "It holds.\n",
                "- `up` issue 5, commit `abcdef1` -> `src/a.rs` -- the fix\n- `up` pull request 9 -> `Cargo.toml` -- the fix\n",
                "- `up` documentation examples: 1 -- a doc test\n",
                "None.\n"
            ),
            LIB,
            A
        ),
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/ATTRIBUTION.md",
            line: 20,
            says: "names Cargo.toml as following up pull request 9, which is no file of crates/atomos-a's src/ or tests/",
        }]),
    },
    Breaker {
        name: "a ported upstream test naming a test its file does not declare",
        files: adopting!(
            first_record!(
                "It holds.\n",
                "- `up` issue 5, commit `abcdef1` -> `src/a.rs` -- the fix\n",
                "- `up:src/a.rs` `holds` -> `src/a.rs` `gone`\n- `up` documentation examples: 1 -- a doc test\n",
                "None.\n"
            ),
            LIB,
            A
        ),
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/ATTRIBUTION.md",
            line: 23,
            says: "names the test gone, which src/a.rs does not declare",
        }]),
    },
    Breaker {
        name: "a ported upstream test naming a file the crate does not have",
        files: adopting!(
            first_record!(
                "It holds.\n",
                "- `up` issue 5, commit `abcdef1` -> `src/a.rs` -- the fix\n",
                "- `up:src/a.rs` `holds` -> `tests/gone.rs`\n- `up` documentation examples: 1 -- a doc test\n",
                "None.\n"
            ),
            LIB,
            A
        ),
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/ATTRIBUTION.md",
            line: 23,
            says: "names tests/gone.rs, which is no file of crates/atomos-a",
        }]),
    },
    Breaker {
        name: "an upstream test of an upstream the crate does not declare",
        files: adopting!(
            first_record!(
                "It holds.\n",
                "- `up` issue 5, commit `abcdef1` -> `src/a.rs` -- the fix\n",
                "- `other:tests/x.rs` -- not ported: not ours\n- `up` documentation examples: 1 -- a doc test\n",
                "None.\n"
            ),
            LIB,
            A
        ),
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/ATTRIBUTION.md",
            line: 23,
            says: "names other, which is no upstream the manifest declares",
        }]),
    },
    Breaker {
        name: "an upstream's documentation examples not counted",
        files: adopting!(
            first_record!(
                "It holds.\n",
                "- `up` issue 5, commit `abcdef1` -> `src/a.rs` -- the fix\n",
                "- `up:src/a.rs` `holds` -> `src/a.rs` `holds`\n",
                "None.\n"
            ),
            LIB,
            A
        ),
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/ATTRIBUTION.md",
            line: 0,
            says: "does not count up's documentation examples: `## Upstream tests` has a line `` - `up` documentation examples: <N> -- <their fate> ``",
        }]),
    },
    Breaker {
        name: "an upstream's documentation examples counted twice",
        files: adopting!(
            first_record!(
                "It holds.\n",
                "- `up` issue 5, commit `abcdef1` -> `src/a.rs` -- the fix\n",
                "- `up` documentation examples: 1 -- a doc test\n- `up` documentation examples: 2 -- two\n",
                "None.\n"
            ),
            LIB,
            A
        ),
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/ATTRIBUTION.md",
            line: 24,
            says: "counts up's documentation examples twice",
        }]),
    },
    Breaker {
        name: "a name whose atomos side its file does not declare",
        files: adopting!(
            first_record!(
                "It holds.\n",
                "- `up` issue 5, commit `abcdef1` -> `src/a.rs` -- the fix\n",
                "- `up` documentation examples: 1 -- a doc test\n",
                "- `up:src/a.rs` `Old` -> `src/a.rs` `Gone`\n"
            ),
            LIB,
            A
        ),
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/ATTRIBUTION.md",
            line: 27,
            says: "says Old became Gone, which src/a.rs does not declare",
        }]),
    },
    Breaker {
        name: "a name whose two files no line of the files pairs",
        files: adopting!(
            first_record!(
                "It holds.\n",
                "- `up` issue 5, commit `abcdef1` -> `src/a.rs` -- the fix\n",
                "- `up` documentation examples: 1 -- a doc test\n",
                "- `up:src/a.rs` `Old` -> `src/lib.rs` `a`\n"
            ),
            LIB,
            A
        ),
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/ATTRIBUTION.md",
            line: 27,
            says: "pairs up:src/a.rs with src/lib.rs, which no line of `## Files` pairs",
        }]),
    },
    Breaker {
        name: "a kept name of an upstream file no line of the files lists",
        files: adopting!(
            first_record!(
                "It holds.\n",
                "- `up` issue 5, commit `abcdef1` -> `src/a.rs` -- the fix\n",
                "- `up` documentation examples: 1 -- a doc test\n",
                "- `up:src/z.rs` `z` -- kept: the C interface\n"
            ),
            LIB,
            A
        ),
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/ATTRIBUTION.md",
            line: 27,
            says: "keeps a name of up:src/z.rs, which no line of `## Files` names",
        }]),
    },
    Breaker {
        name: "a name of an upstream the crate does not declare",
        files: adopting!(
            first_record!(
                "It holds.\n",
                "- `up` issue 5, commit `abcdef1` -> `src/a.rs` -- the fix\n",
                "- `up` documentation examples: 1 -- a doc test\n",
                "- `other:src/a.rs` `x` -> `src/a.rs` `A`\n"
            ),
            LIB,
            A
        ),
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/ATTRIBUTION.md",
            line: 27,
            says: "names other, which is no upstream the manifest declares",
        }]),
    },
    Breaker {
        name: "a file whose documentation states another origin than its lines",
        files: adopting!(
            FIRST_ATTRIBUTION.1,
            "//! Follows `up`: `src/a.rs`.\n\nmod a;\n",
            "//! Follows `up`: `src/b.rs`; the fix of up issue 5.\n"
        ),
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-a/ATTRIBUTION.md",
                line: 23,
                says: "names the test holds, which src/a.rs does not declare",
            },
            Expected {
                path: "crates/atomos-a/ATTRIBUTION.md",
                line: 29,
                says: "says Old became A, which src/a.rs does not declare",
            },
            Expected {
                path: "crates/atomos-a/src/a.rs",
                line: 1,
                says: "opens its documentation with \"Follows `up`: `src/b.rs`; the fix of up issue 5.\", not the origin crates/atomos-a/ATTRIBUTION.md's `## Files` derives: Follows",
            },
            Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 1,
                says: "opens its documentation with \"Follows `up`: `src/a.rs`.\", not the origin crates/atomos-a/ATTRIBUTION.md's `## Files` derives: atomos's own.",
            },
        ]),
    },
    Breaker {
        name: "a file without documentation to state its origin",
        files: adopting!(FIRST_ATTRIBUTION.1, "mod a;\n", A),
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-a/src/lib.rs",
            line: 0,
            says: "opens with no //! paragraph; the first is to say its origin, as crates/atomos-a/ATTRIBUTION.md's `## Files` derives it: atomos's own.",
        }]),
    },
    Breaker {
        name: "a file cut from one another crate does not list",
        files: &[
            W_MANIFEST,
            W_ATTRIBUTION,
            (
                "crates/atomos-w/src/lib.rs",
                "//! atomos's own.\n\nmod socket;\n",
            ),
            W_SOCKET,
            V_MANIFEST,
            (
                "crates/atomos-v/ATTRIBUTION.md",
                "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| smithay | git+https://github.com/Smithay/smithay | c132890145517efe8a114767357afa392b7862dc | c132890145517efe8a114767357afa392b7862dc | MIT |\n\n## Licence\n\nMIT.\n\n## What atomos changed\n\nThe bind alone.\n\n## Changes taken\n\nNone.\n\n## Upstream tests\n\nNone.\n\n## Names\n\nNone.\n\n## Not taken\n\nNone.\n\n## Files\n\n- `smithay:src/wayland/socket.rs` (listed by atomos-x) -> `src/lib.rs` -- the bind alone: nothing else is needed here\n",
            ),
            V_SOURCE,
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
        expects: Cases::of(&[Expected {
            path: "crates/atomos-v/ATTRIBUTION.md",
            line: 33,
            says: "cuts a file from smithay:src/wayland/socket.rs as listed by atomos-x, whose ATTRIBUTION.md lists no such line",
        }]),
    },
];
