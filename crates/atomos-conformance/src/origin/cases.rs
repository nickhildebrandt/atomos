// SPDX-License-Identifier: Apache-2.0

//! C-ORIGIN-1's breakers and passers: a workspace of an own crate, a ported
//! one and two crates that adopt one upstream between them, one of crates
//! that adopt Git upstreams with a line in every section of the template,
//! and each way the record can disagree with itself or with the crate;
//! and the crates of ported apps and a studied one, each file stating its
//! origin, one app at one point.

use crate::Case;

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
            PORTED_SOURCES[0],
            PORTED_SOURCES[1],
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

/// Its attribution, the head the manifest's, its file list total over its
/// `src/`.
const PORTED_ATTRIBUTION: (&str, &str) = (
    "crates/atomos-port/ATTRIBUTION.md",
    "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| gnome-shell | git+https://git.example/GNOME/gnome-shell | 48.7 | 48.7 | GPL-2.0-or-later |\n\nA port.\n\n## Licence\n\nGPL-2.0-or-later, upstream's notice.\n\n## What atomos changed\n\nThe model alone, without a toolkit.\n\n## Not taken\n\nNone.\n\n## Files\n\n- `gnome-shell:js/ui/panel.js` -> `src/lib.rs` -- the panel's model, its drawing left out: no toolkit\n- `gnome-shell:js/ui/panelMenu.js` -> `src/lib.rs` -- its menus' model: as the panel's\n- own -> `src/tests.rs`\n",
);

/// Its sources, each opening with its origin.
const PORTED_SOURCES: [(&str, &str); 2] = [
    (
        "crates/atomos-port/src/lib.rs",
        "// SPDX-License-Identifier: GPL-3.0-or-later\n\n//! Follows `gnome-shell`: `js/ui/panel.js`,\n//! `js/ui/panelMenu.js`; the model alone, ported to Rust.\n//!\n//! The panel.\n\nmod tests;\n",
    ),
    ("crates/atomos-port/src/tests.rs", "//! atomos's own.\n"),
];

/// The app's crate, porting GNOME Clocks.
const ONE: &str = "[package]\nname = \"atomos-one\"\n\n[package.metadata.atomos]\ndomain = \"desktop/apps/one\"\n\n[package.metadata.atomos.origin]\nkind = \"ported\"\n\n[[package.metadata.atomos.origin.upstream]]\nfollows = \"51.0\"\nlicence = \"GPL-2.0-or-later\"\nname = \"gnome-clocks\"\nsource = \"git+https://git.example/GNOME/gnome-clocks\"\nversion = \"51.0\"\n";

/// The app's model, of the same domain and upstream.
const ONE_MODEL: &str = "[package]\nname = \"atomos-one-model\"\n\n[package.metadata.atomos]\ndomain = \"desktop/apps/one\"\n\n[package.metadata.atomos.origin]\nkind = \"ported\"\n\n[[package.metadata.atomos.origin.upstream]]\nfollows = \"51.0\"\nlicence = \"GPL-2.0-or-later\"\nname = \"gnome-clocks\"\nsource = \"git+https://git.example/GNOME/gnome-clocks\"\nversion = \"51.0\"\n";

/// The two crates of one app, both at one point, each file stating its
/// origin.
const ONE_APP: &[(&str, &str)] = &[
    ("crates/atomos-one/Cargo.toml", ONE),
    (
        "crates/atomos-one/ATTRIBUTION.md",
        "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| gnome-clocks | git+https://git.example/GNOME/gnome-clocks | 51.0 | 51.0 | GPL-2.0-or-later |\n\n## Licence\n\nGPL-2.0-or-later, upstream's notice.\n\n## What atomos changed\n\nThe model alone, without a toolkit.\n\n## Not taken\n\nNone.\n\n## Files\n\n- own -> `src/lib.rs`\n",
    ),
    ("crates/atomos-one/src/lib.rs", "//! atomos's own.\n"),
    ("crates/atomos-one-model/Cargo.toml", ONE_MODEL),
    (
        "crates/atomos-one-model/ATTRIBUTION.md",
        "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| gnome-clocks | git+https://git.example/GNOME/gnome-clocks | 51.0 | 51.0 | GPL-2.0-or-later |\n\n## Licence\n\nGPL-2.0-or-later, upstream's notice.\n\n## What atomos changed\n\nThe model alone, without a toolkit.\n\n## Not taken\n\nNone.\n\n## Files\n\n- `gnome-clocks:src/alarm-item.vala` -> `src/lib.rs` -- the alarm's model: no toolkit\n",
    ),
    (
        "crates/atomos-one-model/src/lib.rs",
        "//! Follows `gnome-clocks`: `src/alarm-item.vala`; the model, ported to Rust.\n",
    ),
];

/// A studied crate's manifest.
const STUDIED: (&str, &str) = (
    "crates/atomos-study/Cargo.toml",
    "[package]\nname = \"atomos-study\"\n\n[package.metadata.atomos.origin]\nkind = \"studied\"\n\n[[package.metadata.atomos.origin.upstream]]\nlicence = \"GPL-2.0-or-later\"\nname = \"dbus\"\nsource = \"git+https://git.example/dbus/dbus\"\nversion = \"1.16.0\"\n",
);

/// Its attribution, the head alone.
const STUDIED_ATTRIBUTION: (&str, &str) = (
    "crates/atomos-study/ATTRIBUTION.md",
    "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| dbus | git+https://git.example/dbus/dbus | 1.16.0 | - | GPL-2.0-or-later |\n\nStudied.\n",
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
    PORTED_SOURCES[0],
    PORTED_SOURCES[1],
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
    Case {
        name: "the two crates of one ported app at one point, each file stating its origin",
        files: ONE_APP,
        links: &[],
    },
    Case {
        name: "a studied crate's files, one atomos's own, one following its upstream",
        files: &[
            STUDIED,
            STUDIED_ATTRIBUTION,
            (
                "crates/atomos-study/src/lib.rs",
                "//! atomos's own.\n\nmod policy;\n",
            ),
            (
                "crates/atomos-study/src/policy.rs",
                "// SPDX-License-Identifier: Apache-2.0\n\n//! Follows `dbus`: `bus/policy.c`; its rules\n//! read anew, none of its code.\n",
            ),
            // A file of src/ that is no Rust: no origin line asked of it.
            (
                "crates/atomos-study/src/policy.proptest-regressions",
                "# Seeds for failure cases proptest has generated in the past.\n",
            ),
        ],
        links: &[],
    },
];

/// The trees the rule must find.
pub(super) const BREAKERS: &[Case] = &[
    Case {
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
    },
    Case {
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
    },
    Case {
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
    },
    Case {
        name: "a crate that declares a kind of no name the declaration has",
        files: &[(
            "crates/atomos-own/Cargo.toml",
            "[package]\nname = \"atomos-own\"\n\n[package.metadata.atomos.origin]\nkind = \"forked\"\n",
        )],
        links: &[],
    },
    Case {
        name: "an ATTRIBUTION.md without a table",
        files: &[
            PORTED,
            (
                "crates/atomos-port/ATTRIBUTION.md",
                "# Attribution\n\nA port.\n",
            ),
        ],
        links: &[],
    },
    Case {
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
    },
    Case {
        name: "a crate that declares no origin",
        files: &[(
            "crates/atomos-own/Cargo.toml",
            "[package]\nname = \"atomos-own\"\n",
        )],
        links: &[],
    },
    Case {
        name: "a ported crate without its ATTRIBUTION.md",
        files: &[PORTED],
        links: &[],
    },
    Case {
        name: "a head that says another version than the manifest",
        files: &[
            PORTED,
            (
                "crates/atomos-port/ATTRIBUTION.md",
                "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| gnome-shell | git+https://git.example/GNOME/gnome-shell | 48.6 | 48.7 | GPL-2.0-or-later |\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "an ATTRIBUTION.md whose first table is not the head",
        files: &[
            PORTED,
            (
                "crates/atomos-port/ATTRIBUTION.md",
                "# Attribution\n\n| Project | Licence |\n| --- | --- |\n| gnome-shell | GPL-2.0-or-later |\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "a head with an upstream more than the manifest",
        files: &[
            PORTED,
            (
                "crates/atomos-port/ATTRIBUTION.md",
                "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| gnome-shell | git+https://git.example/GNOME/gnome-shell | 48.7 | 48.7 | GPL-2.0-or-later |\n| mutter | git+https://git.example/GNOME/mutter | 48.7 | 48.7 | GPL-2.0-or-later |\n",
            ),
        ],
        links: &[],
    },
    Case {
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
    },
    Case {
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
    },
    Case {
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
    },
    Case {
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
    },
    Case {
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
    },
    Case {
        name: "an upstream file kept and listed by no adopting crate",
        files: &[
            FIRST,
            FIRST_ATTRIBUTION,
            FIRST_SOURCES[0],
            FIRST_SOURCES[1],
            KEPT,
        ],
        links: &[],
    },
    Case {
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
    },
    Case {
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
    },
    Case {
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
    },
    Case {
        name: "an adopted upstream without its kept files",
        files: &[FIRST, FIRST_ATTRIBUTION, FIRST_SOURCES[0], FIRST_SOURCES[1]],
        links: &[],
    },
    Case {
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
    },
    Case {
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
    },
    Case {
        name: "an adopted crate without its ATTRIBUTION.md",
        files: &[FIRST, FIRST_SOURCES[0], KEPT, UNITS],
        links: &[],
    },
    Case {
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
    },
    Case {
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
    },
    Case {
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
    },
    Case {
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
    },
    Case {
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
    },
    Case {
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
    },
    Case {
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
    },
    Case {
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
    },
    Case {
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
    },
    Case {
        name: "the kept files of an upstream no crate adopts",
        files: &[
            OWN,
            (
                "ci/adopted/gone.sha256",
                "0000000000000000000000000000000000000000000000000000000000000000  src/a.rs\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "the units of an upstream no crate adopts",
        files: &[OWN, ("ci/adopted/gone.units", "src/a.rs\n")],
        links: &[],
    },
    Case {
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
    },
    Case {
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
    },
    Case {
        name: "a record without a section its kind has",
        files: adopting!(
            "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| up | crates.io | 1.0.0 | 1.0.1 | MIT |\n\n## Licence\n\nMIT.\n\n## What atomos changed\n\nIt holds.\n\n## Changes taken\n\n- `up` issue 5, commit `abcdef1` -> `src/a.rs` -- the fix\n\n## Upstream tests\n\n- `up` documentation examples: 1 -- a doc test\n\n## Not taken\n\n- `up:src/c/` -- the c module; atomos-c serves what it did\n\n## Files\n\n- `up:src/a.rs` -> `src/a.rs` -- unchanged but for names\n- own -> `src/lib.rs`\n",
            LIB,
            A
        ),
        links: &[],
    },
    Case {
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
    },
    Case {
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
    },
    Case {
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
    },
    Case {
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
    },
    Case {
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
    },
    Case {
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
    },
    Case {
        name: "a citation in another form than the one",
        files: adopting!(
            FIRST_ATTRIBUTION.1,
            "//! atomos's own.\n\n// main's #5 and PR 6.\nmod a;\n",
            A
        ),
        links: &[],
    },
    Case {
        name: "another project's issue and bug cited without their addresses",
        files: adopting!(
            FIRST_ATTRIBUTION.1,
            "//! atomos's own.\n\n// As pdf.js issue 7 and Mozilla bug 8 read it.\nmod a;\n",
            A
        ),
        links: &[],
    },
    Case {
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
    },
    Case {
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
    },
    Case {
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
    },
    Case {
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
    },
    Case {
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
    },
    Case {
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
    },
    Case {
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
    },
    Case {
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
    },
    Case {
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
    },
    Case {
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
    },
    Case {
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
    },
    Case {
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
    },
    Case {
        name: "a file whose documentation states another origin than its lines",
        files: adopting!(
            FIRST_ATTRIBUTION.1,
            "//! Follows `up`: `src/a.rs`.\n\nmod a;\n",
            "//! Follows `up`: `src/b.rs`; the fix of up issue 5.\n"
        ),
        links: &[],
    },
    Case {
        name: "a file without documentation to state its origin",
        files: adopting!(FIRST_ATTRIBUTION.1, "mod a;\n", A),
        links: &[],
    },
    Case {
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
    },
    Case {
        name: "a ported crate's file of src/ in no line of its list",
        files: &[
            PORTED,
            PORTED_ATTRIBUTION,
            PORTED_SOURCES[0],
            PORTED_SOURCES[1],
            ("crates/atomos-port/src/new.rs", "//! atomos's own.\n"),
        ],
        links: &[],
    },
    Case {
        name: "a ported crate without a file list",
        files: &[
            PORTED,
            (
                "crates/atomos-port/ATTRIBUTION.md",
                "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| gnome-shell | git+https://git.example/GNOME/gnome-shell | 48.7 | 48.7 | GPL-2.0-or-later |\n\nA port.\n\n## Licence\n\nGPL-2.0-or-later, upstream's notice.\n\n## What atomos changed\n\nThe model alone, without a toolkit.\n\n## Not taken\n\nNone.\n",
            ),
            PORTED_SOURCES[1],
        ],
        links: &[],
    },
    Case {
        name: "a ported file that names one of the two upstream files its lines derive",
        files: &[
            PORTED,
            PORTED_ATTRIBUTION,
            PORTED_SOURCES[1],
            (
                "crates/atomos-port/src/lib.rs",
                "//! Follows `gnome-shell`: `js/ui/panel.js`; the model.\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "a ported file that follows upstream files and says nothing of what atomos changed",
        files: &[
            PORTED,
            PORTED_ATTRIBUTION,
            PORTED_SOURCES[1],
            (
                "crates/atomos-port/src/lib.rs",
                "//! Follows `gnome-shell`: `js/ui/panel.js`, `js/ui/panelMenu.js`.\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "a ported file of atomos's own whose documentation says where upstream's code is",
        files: &[
            PORTED,
            PORTED_ATTRIBUTION,
            PORTED_SOURCES[0],
            (
                "crates/atomos-port/src/tests.rs",
                "//! The tests of GNOME Shell 48.7's panel.\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "a studied crate's file that opens with no origin",
        files: &[
            STUDIED,
            STUDIED_ATTRIBUTION,
            (
                "crates/atomos-study/src/lib.rs",
                "//! The policy of dbus 1.16.\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "a studied crate's file that follows an upstream its manifest does not declare",
        files: &[
            STUDIED,
            STUDIED_ATTRIBUTION,
            (
                "crates/atomos-study/src/lib.rs",
                "//! Follows `dbus-broker`: `src/bus/policy.c`; read anew.\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "two crates of one app that follow one upstream at two points",
        files: &[
            ONE_APP[0],
            ONE_APP[1],
            ONE_APP[2],
            (
                "crates/atomos-one-model/Cargo.toml",
                "[package]\nname = \"atomos-one-model\"\n\n[package.metadata.atomos]\ndomain = \"desktop/apps/one\"\n\n[package.metadata.atomos.origin]\nkind = \"ported\"\n\n[[package.metadata.atomos.origin.upstream]]\nfollows = \"52.0\"\nlicence = \"GPL-2.0-or-later\"\nname = \"gnome-clocks\"\nsource = \"git+https://git.example/GNOME/gnome-clocks\"\nversion = \"52.0\"\n",
            ),
            (
                "crates/atomos-one-model/ATTRIBUTION.md",
                "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| gnome-clocks | git+https://git.example/GNOME/gnome-clocks | 52.0 | 52.0 | GPL-2.0-or-later |\n\n## Licence\n\nGPL-2.0-or-later, upstream's notice.\n\n## What atomos changed\n\nThe model alone, without a toolkit.\n\n## Not taken\n\nNone.\n\n## Files\n\n- `gnome-clocks:src/alarm-item.vala` -> `src/lib.rs` -- the alarm's model: no toolkit\n",
            ),
            ONE_APP[5],
        ],
        links: &[],
    },
];
