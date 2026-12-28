// SPDX-License-Identifier: Apache-2.0

//! C-ORIGIN-1's breakers and passers: a workspace of an own crate, a ported
//! one and two crates that adopt one upstream between them, and each way the
//! record can disagree with itself.

use crate::Case;

/// An own crate's manifest.
const OWN: (&str, &str) = (
    "crates/atomos-own/Cargo.toml",
    "[package]\nname = \"atomos-own\"\n\n[package.metadata.atomos.origin]\nkind = \"own\"\n",
);

/// A ported crate's manifest.
const PORTED: (&str, &str) = (
    "crates/atomos-port/Cargo.toml",
    "[package]\nname = \"atomos-port\"\n\n[package.metadata.atomos.origin]\nkind = \"ported\"\n\n[[package.metadata.atomos.origin.upstream]]\nbinaries = [\"gnome-shell\"]\nfamily = \"GNOME\"\nfollows = \"48.7\"\nlicence = \"GPL-2.0-or-later\"\nname = \"gnome-shell\"\nsource = \"git+https://git.example/GNOME/gnome-shell\"\ntitle = \"GNOME Shell\"\nversion = \"48.7\"\n",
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
pub(super) const BREAKERS: &[Case] = &[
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
        name: "a ported crate that names no title of its upstream",
        files: &[
            (
                "crates/atomos-port/Cargo.toml",
                "[package]\nname = \"atomos-port\"\n\n[package.metadata.atomos.origin]\nkind = \"ported\"\n\n[[package.metadata.atomos.origin.upstream]]\nbinaries = [\"gnome-shell\"]\nfamily = \"GNOME\"\nfollows = \"48.7\"\nlicence = \"GPL-2.0-or-later\"\nname = \"gnome-shell\"\nsource = \"git+https://git.example/GNOME/gnome-shell\"\nversion = \"48.7\"\n",
            ),
            PORTED_ATTRIBUTION,
        ],
        links: &[],
    },
    Case {
        name: "a ported crate that names no program its upstream installs",
        files: &[
            (
                "crates/atomos-port/Cargo.toml",
                "[package]\nname = \"atomos-port\"\n\n[package.metadata.atomos.origin]\nkind = \"ported\"\n\n[[package.metadata.atomos.origin.upstream]]\nfamily = \"GNOME\"\nfollows = \"48.7\"\nlicence = \"GPL-2.0-or-later\"\nname = \"gnome-shell\"\nsource = \"git+https://git.example/GNOME/gnome-shell\"\ntitle = \"GNOME Shell\"\nversion = \"48.7\"\n",
            ),
            PORTED_ATTRIBUTION,
        ],
        links: &[],
    },
    Case {
        name: "a ported crate followed at a commit that says no day it was committed",
        files: &[
            (
                "crates/atomos-port/Cargo.toml",
                "[package]\nname = \"atomos-port\"\n\n[package.metadata.atomos.origin]\nkind = \"ported\"\n\n[[package.metadata.atomos.origin.upstream]]\nbinaries = [\"gnome-shell\"]\nfamily = \"GNOME\"\nfollows = \"119761e55a61a56d1098ef1bb402cd7da60bf3cf\"\nlicence = \"GPL-2.0-or-later\"\nname = \"gnome-shell\"\nsource = \"git+https://git.example/GNOME/gnome-shell\"\ntitle = \"GNOME Shell\"\nversion = \"119761e55a61a56d1098ef1bb402cd7da60bf3cf\"\n",
            ),
            (
                "crates/atomos-port/ATTRIBUTION.md",
                "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| gnome-shell | git+https://git.example/GNOME/gnome-shell | 119761e55a61a56d1098ef1bb402cd7da60bf3cf | 119761e55a61a56d1098ef1bb402cd7da60bf3cf | GPL-2.0-or-later |\n\nA port.\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "a ported crate whose description says a release of its upstream",
        files: &[
            (
                "crates/atomos-port/Cargo.toml",
                "[package]\nname = \"atomos-port\"\ndescription = \"GNOME Shell 48.7's panel, ported\"\n\n[package.metadata.atomos.origin]\nkind = \"ported\"\n\n[[package.metadata.atomos.origin.upstream]]\nbinaries = [\"gnome-shell\"]\nfamily = \"GNOME\"\nfollows = \"48.7\"\nlicence = \"GPL-2.0-or-later\"\nname = \"gnome-shell\"\nsource = \"git+https://git.example/GNOME/gnome-shell\"\ntitle = \"GNOME Shell\"\nversion = \"48.7\"\n",
            ),
            PORTED_ATTRIBUTION,
        ],
        links: &[],
    },
    Case {
        name: "a title that begins with a family its upstream does not declare",
        files: &[
            PORTED,
            PORTED_ATTRIBUTION,
            (
                "crates/atomos-port2/Cargo.toml",
                "[package]\nname = \"atomos-port2\"\n\n[package.metadata.atomos.origin]\nkind = \"ported\"\n\n[[package.metadata.atomos.origin.upstream]]\nbinaries = [\"mutter\"]\nfollows = \"48.7\"\nlicence = \"GPL-2.0-or-later\"\nname = \"mutter\"\nsource = \"git+https://git.example/GNOME/mutter\"\ntitle = \"GNOME Mutter\"\nversion = \"48.7\"\n",
            ),
            (
                "crates/atomos-port2/ATTRIBUTION.md",
                "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| mutter | git+https://git.example/GNOME/mutter | 48.7 | 48.7 | GPL-2.0-or-later |\n\nA port.\n",
            ),
        ],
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
                "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| up | crates.io | 1.0.0 | 1.0.1 | MIT |\n",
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
                "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| up | crates.io | 1.0.0 | 1.0.1 | MIT |\n\n## Files\n\n- `up:src/a.rs` -> `src/lib.rs`\n- own -> `src/lib.rs`\n",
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
    },
    Case {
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
                "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| up | crates.io | 1.0.0 | 1.0.1 | MIT |\n\n## Files\n\n- `up:src/a.rs` -> `src/lib.rs`\n",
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
                "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| up | crates.io | 1.0.0 | 1.0.0 | MIT |\n\n## Files\n\n- `up:src/b.rs` -> `src/lib.rs`\n",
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
                "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| up | crates.io | 1.0.0 | 1.0.1 | MIT |\n\n## Files\n\n- `up:src/a.rs` -> `src/a.rs`\n- own -> `src/lib.rs`\n\n## Not taken\n\n- `up:src/c/` -- nothing of atomos reaches it\n- `up:src/a.rs` -- taken after all\n",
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
                "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| up | crates.io | 1.0.0 | 1.0.1 | MIT |\n\n## Files\n\n- `up:src/a.rs` -> `src/a.rs`\n- own -> `src/lib.rs`\n\n## Not taken\n\n- `up:src/c/` -- nothing of atomos reaches it\n- `up:src/gone/` -- never there\n",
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
                "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| up | crates.io | 1.0.0 | 1.0.1 | MIT |\n\n## Files\n\n- `up:src/b.rs` -> `src/lib.rs`\n\n## Not taken\n\n- `up:src/c/` -- nor here\n",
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
                "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| up | crates.io | 1.0.0 | 1.0.1 | MIT |\n\n## Files\n\n- `up:src/a.rs` -> `src/a.rs`\n- own -> `src/lib.rs`\n\n## Not taken\n\n- `up:src/c/`\n- `other:src/x/` -- not ours\n",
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
];
