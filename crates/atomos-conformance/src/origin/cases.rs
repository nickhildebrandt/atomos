// SPDX-License-Identifier: Apache-2.0

//! C-ORIGIN-1's breakers and passers: a workspace of an own crate, a ported
//! one and two crates that adopt one upstream between them, and each way the
//! record can disagree with itself; and the crates of ported apps and a
//! studied one, each file stating its origin, one app at one point.

use crate::Case;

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
    "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| gnome-shell | git+https://git.example/GNOME/gnome-shell | 48.7 | 48.7 | GPL-2.0-or-later |\n\nA port.\n\n## Files\n\n- `gnome-shell:js/ui/panel.js` -> `src/lib.rs` -- the panel's model, its drawing left out: no toolkit\n- `gnome-shell:js/ui/panelMenu.js` -> `src/lib.rs` -- its menus' model: as the panel's\n- own -> `src/tests.rs`\n",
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
        "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| gnome-clocks | git+https://git.example/GNOME/gnome-clocks | 51.0 | 51.0 | GPL-2.0-or-later |\n\n## Files\n\n- own -> `src/lib.rs`\n",
    ),
    ("crates/atomos-one/src/lib.rs", "//! atomos's own.\n"),
    ("crates/atomos-one-model/Cargo.toml", ONE_MODEL),
    (
        "crates/atomos-one-model/ATTRIBUTION.md",
        "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| gnome-clocks | git+https://git.example/GNOME/gnome-clocks | 51.0 | 51.0 | GPL-2.0-or-later |\n\n## Files\n\n- `gnome-clocks:src/alarm-item.vala` -> `src/lib.rs` -- the alarm's model: no toolkit\n",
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
                "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| gnome-shell | git+https://git.example/GNOME/gnome-shell | 48.7 | 48.7 | GPL-2.0-or-later |\n\nA port.\n",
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
                "# Attribution\n\n| Upstream | Source | Version | Follows | Licence |\n| --- | --- | --- | --- | --- |\n| gnome-clocks | git+https://git.example/GNOME/gnome-clocks | 52.0 | 52.0 | GPL-2.0-or-later |\n\n## Files\n\n- `gnome-clocks:src/alarm-item.vala` -> `src/lib.rs` -- the alarm's model: no toolkit\n",
            ),
            ONE_APP[5],
        ],
        links: &[],
    },
];
