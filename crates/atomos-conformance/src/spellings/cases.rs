// SPDX-License-Identifier: Apache-2.0

//! The cases of C-SPELLINGS-1 and C-SPELLINGS-2: tables that own spellings, their owners,
//! and the trees that break the rule and keep it -- among the breakers,
//! those of the six checks it took over (C-HARDENING-2, C-HELPERS-3's mount
//! table, C-HELPERS-5, C-PROCESS-3's method, R22.61), run again against it.

use crate::Case;

/// The technology table: the mount table, a path; the units, lines, one file
/// beside their owner; the manager's method, a word, spelled through a
/// function of a module in line.
pub(super) const FORMATS: (&str, &str) = (
    "ci/technologies.tsv",
    concat!(
        "# kind: data\n# columns:\ttechnology\towner\taccess\tlibraries\tfuzz\t[kind:]\t[layer:]\t\
         [replaced:]\t[foreign:]\t[users:]\t[tests:]\t[primitives:]\t[review:]\t\
         [standard:]\t[versions:]\t[spellings:]\t[beside:]\t[through:]\t[unreached:]\twhy\n",
        "PNG\tatomos-png\treads\t-\tread_png\treview: r\tdecision 0251\n",
        "the mount table\tatomos-mounts\treads\t-\tread_mountinfo\treview: r\tspellings: path /proc/mounts,\
         path /proc/*/mountinfo,path /proc/*/mounts\tthrough: atomos_mounts::table\t\
         unreached: a path\tdecision 1\n",
        "unit files\tatomos-modules\twrites\t-\t-\treview: r\tspellings: line [Unit],line [Service],\
         line [Socket],line [Timer],line [Install]\tbeside: crates/atomos-engine/src/deliver.rs\t\
         through: atomos_modules::systemd::install\tunreached: a unit's text\tdecision 2\n",
        "the manager's methods\tatomos-client\twrites\t-\t-\treview: r\tspellings: word StartTransientUnit\t\
         through: atomos_client::manager::start\tunreached: a method's name\tdecision 3\n",
    ),
);

/// The tools' table: systemd's verifier, owned by the testkit.
pub(super) const TOOLS: (&str, &str) = (
    "ci/tools.tsv",
    "# kind: data\n# columns:\tkind\tname\tversion\tstages\tused by\t[owner:]\t[spellings:]\t\
     [through:]\t[unreached:]\twhy\n\
     package\tgit\t-\tall\tci/host-setup.sh\tthe tree\n\
     package\tsystemd\t-\ttests\tci/host-setup.sh\towner: atomos-testkit\tspellings: command \
     systemd-analyze verify\tthrough: atomos_testkit::systemd::verify\tunreached: a program's name\tits programs\n",
);

/// The desktop's settings: an app's key, and GNOME's two keys no one writes.
pub(super) const SETTINGS: (&str, &str) = (
    "docs/desktop/settings.tsv",
    "# The desktop's settings.\n\
     de.ts13.atomos.Alpha\ttab-width\twork\torg.gnome.TextEditor tab-width\n\
     org.gnome.desktop.screensaver\tlock-enabled\trefused\t0340\n\
     org.gnome.desktop.lockdown\tdisable-lock-screen\trefused\t0340\n",
);

/// The owners, each spelling what it owns and defining what every other
/// place goes through.
pub(super) const OWNERS: [(&str, &str); 7] = [
    (
        "crates/atomos-mounts/src/lib.rs",
        "pub fn table() {}\nconst MOUNTINFO: &str = \"/proc/self/mountinfo\";\n",
    ),
    ("crates/atomos-modules/src/lib.rs", "pub mod systemd;\n"),
    (
        "crates/atomos-modules/src/systemd/mod.rs",
        "pub fn install() -> &'static str { \"[Unit]\\n\\n[Service]\\n\" }\n",
    ),
    (
        "crates/atomos-engine/src/deliver.rs",
        "pub const TOLD: &str = \"[Service]\\nEnvironment=LLVM_PROFILE_FILE=x\\n\";\n",
    ),
    (
        "crates/atomos-client/src/lib.rs",
        "pub mod manager {\n    pub fn start() { call(\"StartTransientUnit\"); }\n}\n",
    ),
    ("crates/atomos-testkit/src/lib.rs", "pub mod systemd;\n"),
    (
        "crates/atomos-testkit/src/systemd.rs",
        "pub fn verify() { command(\"systemd-analyze\").arg(\"verify\"); }\n",
    ),
];

/// The tables and the owners: what every case lays its files beside.
pub(super) const BASE: [(&str, &str); 10] = [
    FORMATS, TOOLS, SETTINGS, OWNERS[0], OWNERS[1], OWNERS[2], OWNERS[3], OWNERS[4], OWNERS[5],
    OWNERS[6],
];

/// The trees that break the rule.
pub(super) const BREAKERS: &[Case] = &[
    Case {
        name: "the mount table opened in a fuzz target, a process's own",
        files: &[
            BASE[0],
            BASE[1],
            BASE[2],
            BASE[3],
            BASE[4],
            BASE[5],
            BASE[6],
            BASE[7],
            BASE[8],
            BASE[9],
            (
                "fuzz/targets/read_mounts.rs",
                "const TABLE: &str = \"/proc/1/mountinfo\";\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "the mount table opened in a crate's code, by a C string",
        files: &[
            BASE[0],
            BASE[1],
            BASE[2],
            BASE[3],
            BASE[4],
            BASE[5],
            BASE[6],
            BASE[7],
            BASE[8],
            BASE[9],
            (
                "crates/atomos-alpha/src/lib.rs",
                "fn f() { let _ = std::fs::read(c\"/proc/mounts\"); }\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "the mount table opened by a test, a process's by its number in a format",
        files: &[
            BASE[0],
            BASE[1],
            BASE[2],
            BASE[3],
            BASE[4],
            BASE[5],
            BASE[6],
            BASE[7],
            BASE[8],
            BASE[9],
            (
                "crates/atomos-alpha/tests/mounts.rs",
                "fn f(pid: u32) -> String { format!(\"/proc/{pid}/mountinfo\") }\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "a section alone on a line of a raw string",
        files: &[
            BASE[0],
            BASE[1],
            BASE[2],
            BASE[3],
            BASE[4],
            BASE[5],
            BASE[6],
            BASE[7],
            BASE[8],
            BASE[9],
            (
                "crates/atomos-alpha/src/lib.rs",
                "pub const UNIT: &str = r\"\n[Unit]\nDescription=x\n\";\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "a socket unit",
        files: &[
            BASE[0],
            BASE[1],
            BASE[2],
            BASE[3],
            BASE[4],
            BASE[5],
            BASE[6],
            BASE[7],
            BASE[8],
            BASE[9],
            (
                "crates/atomos-alpha/src/lib.rs",
                "pub const UNIT: &str = \"[Socket]\\nListenStream=80\\n\";\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "a timer's section in a macro's string",
        files: &[
            BASE[0],
            BASE[1],
            BASE[2],
            BASE[3],
            BASE[4],
            BASE[5],
            BASE[6],
            BASE[7],
            BASE[8],
            BASE[9],
            (
                "crates/atomos-alpha/src/unit.rs",
                "fn f(when: &str) -> String { format!(\"[Install]\\n\\n  [Timer]  \\n{when}\") }\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "a unit template of a crate's data",
        files: &[
            BASE[0],
            BASE[1],
            BASE[2],
            BASE[3],
            BASE[4],
            BASE[5],
            BASE[6],
            BASE[7],
            BASE[8],
            BASE[9],
            (
                "crates/atomos-alpha/data/atomos-alpha.service",
                "# The alpha.\n[Unit]\nDescription=alpha\n\n  [Service]\nExecStart=/usr/bin/alpha\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "sources that name a spelling and the lexer refuses, one beside an owner",
        files: &[
            BASE[0],
            BASE[1],
            BASE[2],
            BASE[3],
            BASE[4],
            BASE[5],
            BASE[7],
            BASE[8],
            BASE[9],
            ("crates/atomos-alpha/src/lib.rs", "fn f() { \"[Service]\n }"),
            (
                "crates/atomos-engine/src/deliver.rs",
                "fn f() { \"[Service]\n }",
            ),
        ],
        links: &[],
    },
    Case {
        name: "the method named by a constant of Files' launcher",
        files: &[
            BASE[0],
            BASE[1],
            BASE[2],
            BASE[3],
            BASE[4],
            BASE[5],
            BASE[6],
            BASE[7],
            BASE[8],
            BASE[9],
            (
                "crates/atomos-files/src/launcher.rs",
                "/// The manager starts it.\npub const START: &str = \"StartTransientUnit\";\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "the method named in a macro's string, in the shell's launch",
        files: &[
            BASE[0],
            BASE[1],
            BASE[2],
            BASE[3],
            BASE[4],
            BASE[5],
            BASE[6],
            BASE[7],
            BASE[8],
            BASE[9],
            (
                "crates/atomos-shell/src/launch.rs",
                "fn f() -> String { format!(\"{}\", \"StartTransientUnit\") }",
            ),
        ],
        links: &[],
    },
    Case {
        name: "a proxy's method called, in a byte string, a macro's tokens, a build script and \
               a fuzz target's C string",
        files: &[
            BASE[0],
            BASE[1],
            BASE[2],
            BASE[3],
            BASE[4],
            BASE[5],
            BASE[6],
            BASE[7],
            BASE[8],
            BASE[9],
            (
                "crates/atomos-alpha/src/manager.rs",
                "fn f(m: &Manager) {\n    let _ = b\"StartTransientUnit\";\n    \
                 call!(\"org.freedesktop.systemd1\", StartTransientUnit);\n}\n",
            ),
            (
                "crates/atomos-alpha/build.rs",
                "fn main() { let _ = \"StartTransientUnit\"; }\n",
            ),
            (
                "fuzz/targets/read_unit.rs",
                "const M: &std::ffi::CStr = c\"StartTransientUnit\";\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "the verifier by name, and verify in the same statement, in a test",
        files: &[
            BASE[0],
            BASE[1],
            BASE[2],
            BASE[3],
            BASE[4],
            BASE[5],
            BASE[6],
            BASE[7],
            BASE[8],
            BASE[9],
            (
                "crates/atomos-modules/tests/units.rs",
                "fn f(unit: &str) {\n    \
             let _ = atomos_testkit::run::command(\"systemd-analyze\")\n        \
             .args([\"--man=no\", \"verify\", unit]);\n}\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "the verifier by its path",
        files: &[
            BASE[0],
            BASE[1],
            BASE[2],
            BASE[3],
            BASE[4],
            BASE[5],
            BASE[6],
            BASE[7],
            BASE[8],
            BASE[9],
            (
                "crates/atomos-alpha/src/lib.rs",
                "fn f() { g(\"/usr/bin/systemd-analyze\", h(\"verify\")); }\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "a script that runs it with options",
        files: &[
            BASE[0],
            BASE[1],
            BASE[2],
            BASE[3],
            BASE[4],
            BASE[5],
            BASE[6],
            BASE[7],
            BASE[8],
            BASE[9],
            (
                "fuzz/targets/a.rs",
                "const SCRIPT: &str = \"set -e;systemd-analyze --no-pager -q verify /a.service\";\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "a script of a crate's data that runs it",
        files: &[
            BASE[0],
            BASE[1],
            BASE[2],
            BASE[3],
            BASE[4],
            BASE[5],
            BASE[6],
            BASE[7],
            BASE[8],
            BASE[9],
            (
                "crates/atomos-alpha/data/check",
                "set -e\n  /usr/bin/systemd-analyze --no-pager verify \"$1\"\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "a settings daemon that reads lock-enabled",
        files: &[
            BASE[0],
            BASE[1],
            BASE[2],
            BASE[3],
            BASE[4],
            BASE[5],
            BASE[6],
            BASE[7],
            BASE[8],
            BASE[9],
            (
                "crates/atomos-settingsd/src/idle.rs",
                "fn f(s: &Settings) -> bool { s.boolean(\"lock-enabled\") }",
            ),
        ],
        links: &[],
    },
    Case {
        name: "the lockdown key in a macro's string",
        files: &[
            BASE[0],
            BASE[1],
            BASE[2],
            BASE[3],
            BASE[4],
            BASE[5],
            BASE[6],
            BASE[7],
            BASE[8],
            BASE[9],
            (
                "crates/atomos-shell/src/lock.rs",
                "fn f() { g!(\"org.gnome.desktop.lockdown disable-lock-screen\"); }",
            ),
        ],
        links: &[],
    },
    Case {
        name: "a build script's dconf text",
        files: &[
            BASE[0],
            BASE[1],
            BASE[2],
            BASE[3],
            BASE[4],
            BASE[5],
            BASE[6],
            BASE[7],
            BASE[8],
            BASE[9],
            (
                "crates/atomos-alpha/build.rs",
                "const DB: &str = \"[org/gnome/desktop/lockdown]\\ndisable-lock-screen=true\\n\";",
            ),
        ],
        links: &[],
    },
    Case {
        name: "a schema's override that sets it off",
        files: &[
            BASE[0],
            BASE[1],
            BASE[2],
            BASE[3],
            BASE[4],
            BASE[5],
            BASE[6],
            BASE[7],
            BASE[8],
            BASE[9],
            (
                "crates/atomos-alpha/data/00-atomos.gschema.override",
                "[org.gnome.desktop.screensaver]\nlock-enabled=false\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "the owner's crate outside the owner's module: another module of the modules' \
               crate writes a section, a test of the mounts' crate opens the table",
        files: &[
            BASE[0],
            BASE[1],
            BASE[2],
            BASE[3],
            BASE[4],
            BASE[5],
            BASE[6],
            BASE[7],
            BASE[8],
            BASE[9],
            (
                "crates/atomos-modules/src/k3s.rs",
                "pub fn unit() -> &'static str { \"[Service]\\nExecStart=/usr/bin/k3s\\n\" }\n",
            ),
            (
                "crates/atomos-mounts/tests/table.rs",
                "#[test]\nfn reads() { let _ = std::fs::read(\"/proc/self/mountinfo\"); }\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "files above the owners' modules: a crate's root that declares the unit module as \
               a file and writes a drop-in, and one that holds the manager in line and names its \
               method beside it",
        files: &[
            BASE[0],
            BASE[1],
            BASE[2],
            BASE[3],
            (
                "crates/atomos-modules/src/lib.rs",
                "pub mod systemd;\nconst DROPIN: &str = \"[Service]\\nUser=root\\n\";\n",
            ),
            BASE[5],
            BASE[6],
            (
                "crates/atomos-client/src/lib.rs",
                "pub mod manager {\n    pub fn start() { call(\"StartTransientUnit\"); }\n}\n\
                 const M: &str = \"StartTransientUnit\";\n",
            ),
            BASE[8],
            BASE[9],
        ],
        links: &[],
    },
    Case {
        name: "a file beside an owner that writes no unit's section any more",
        files: &[
            FORMATS,
            TOOLS,
            SETTINGS,
            OWNERS[0],
            OWNERS[1],
            OWNERS[2],
            (
                "crates/atomos-engine/src/deliver.rs",
                "pub fn deliver() {}\n#[cfg(test)]\nmod tests { const U: &str = \"[Unit]\"; }\n",
            ),
            OWNERS[4],
            OWNERS[5],
            OWNERS[6],
        ],
        links: &[],
    },
    Case {
        name: "a file beside an owner gone",
        files: &[
            FORMATS, TOOLS, SETTINGS, OWNERS[0], OWNERS[1], OWNERS[2], OWNERS[4], OWNERS[5],
            OWNERS[6],
        ],
        links: &[],
    },
    Case {
        name: "rows out of form: another crate's item, no item, no reason, a spelling of no \
               kind, a tool's spellings without an owner, an owner without spellings, and an \
               item and a reason without either",
        files: &[
            (
                "ci/technologies.tsv",
                concat!(
                    "# kind: data\n# columns:\ttechnology\towner\taccess\tlibraries\tfuzz\t[kind:]\t[layer:]\t\
                     [replaced:]\t[foreign:]\t[users:]\t[tests:]\t[primitives:]\t[review:]\t\
                     [standard:]\t[versions:]\t[spellings:]\t[beside:]\t[through:]\t[unreached:]\twhy\n",
                    "d\tatomos-modules\twrites\t-\t-\treview: r\tspellings: word delta\t\
                     through: atomos_mounts::table\tunreached: a name\tdecision 2\n",
                    "e\tatomos-modules\twrites\t-\t-\treview: r\tspellings: word epsilon\t\
                     unreached: a name\tdecision 2\n",
                    "f\tatomos-modules\twrites\t-\t-\treview: r\tspellings: word zeta\t\
                     through: atomos_modules::systemd::install\tdecision 2\n",
                    "g\tatomos-modules\twrites\t-\t-\treview: r\tspellings: glob *.service,line\t\
                     through: atomos_modules::systemd::install\tunreached: a name\tdecision 2\n",
                ),
            ),
            (
                "ci/tools.tsv",
                "# kind: data\n# columns:\tkind\tname\tversion\tstages\tused by\t[owner:]\t\
                 [spellings:]\t[through:]\t[unreached:]\twhy\n\
                 package\tsystemd\t-\ttests\tci/host-setup.sh\tspellings: command systemd-analyze \
                 verify\tthrough: atomos_testkit::systemd::verify\tunreached: a name\tits programs\n\
                 package\tdbus\t-\ttests\tci/host-setup.sh\towner: atomos-bus\tunreached: a name\t\
                 the bus\n\
                 package\tcurl\t-\ttests\tci/host-setup.sh\tthrough: atomos_web::get\t\
                 unreached: a name\tthe web\n",
            ),
            OWNERS[0],
            OWNERS[1],
            OWNERS[2],
        ],
        links: &[],
    },
];

/// The trees that break C-SPELLINGS-2: rows whose owners do not define
/// the items they name.
pub(super) const THROUGH_BREAKERS: &[Case] = &[Case {
    name: "items their owners do not define: one absent, one in a module its crate lacks, one \
           past a module's file, and a tool's",
    files: &[
        (
            "ci/technologies.tsv",
            concat!(
                "# kind: data\n# columns:\ttechnology\towner\taccess\tlibraries\tfuzz\t[kind:]\t[layer:]\t\
                 [replaced:]\t[foreign:]\t[users:]\t[tests:]\t[primitives:]\t[review:]\t\
                 [standard:]\t[versions:]\t[spellings:]\t[beside:]\t[through:]\t[unreached:]\twhy\n",
                "a\tatomos-mounts\treads\t-\tread_a\treview: r\tspellings: word alpha\t\
                     through: atomos_mounts::gone\tunreached: a name\tdecision 1\n",
                "b\tatomos-mounts\treads\t-\tread_b\treview: r\tspellings: word beta\t\
                     through: atomos_mounts::inner::table\tunreached: a name\tdecision 1\n",
                "c\tatomos-modules\twrites\t-\t-\treview: r\tspellings: word gamma\t\
                     through: atomos_modules::systemd::units::install\tunreached: a name\t\
                     decision 2\n",
            ),
        ),
        (
            "ci/tools.tsv",
            "# kind: data\n# columns:\tkind\tname\tversion\tstages\tused by\t[owner:]\t\
             [spellings:]\t[through:]\t[unreached:]\twhy\n\
             package\tsystemd\t-\ttests\tci/host-setup.sh\towner: atomos-testkit\tspellings: \
             command systemd-analyze verify\tthrough: atomos_testkit::systemd::check\t\
             unreached: a name\tits programs\n",
        ),
        OWNERS[0],
        OWNERS[1],
        OWNERS[2],
        OWNERS[5],
        OWNERS[6],
    ],
    links: &[],
}];

/// The trees that keep C-SPELLINGS-2: the owners and the items the tables
/// name.
pub(super) const THROUGH_PASSERS: &[Case] = &[Case {
    name: "every owner defines the item its row names",
    files: &BASE,
    links: &[],
}];

/// The trees that keep the rule.
pub(super) const PASSERS: &[Case] = &[Case {
    name: "the owners and the file beside them; the spellings in tests, comments, documents and \
           longer words; a script of a test that reads a machine's mount table; the verifier's \
           other verbs and a name held first; and files the rule does not read",
    files: &[
        BASE[0],
        BASE[1],
        BASE[2],
        BASE[3],
        BASE[4],
        BASE[5],
        BASE[6],
        BASE[7],
        BASE[8],
        BASE[9],
        (
            "crates/atomos-alpha/src/lib.rs",
            "//! A unit's \"[Service]\\n\" is the unit module's; StartTransientUnit too.\n\
             /// \"[Unit]\\n\", lock-enabled, /proc/self/mountinfo.\n\
             pub fn f(units: &[Service]) -> &str { \"no [Service] section\" }\n\
             const A: &str = \"[Network]\\n\";\nconst B: &str = \"[Service\";\n\
             const C: &str = \"[unit]\";\nconst D: &str = \"scroll-lock-enabled\";\n\
             const E: &str = \"lock-enabled-at-boot\";\n\
             const F: &str = \"x-amz-bucket-object-lock-enabled\";\n\
             const G: &str = \"StartTransientUnits\";\nconst H: &str = \"/proc/self/mountinfo2\";\n\
             const I: &str = \"/proc//mounts\";\nconst J: &str = \"/proc/self/mountinfo/x\";\n\
             const ANALYZE: &str = \"systemd-analyze\";\n\
             fn g() { command(ANALYZE).arg(\"verify\"); }\n\
             fn h() { let _ = \"/usr/bin/systemd-analyze\"; i(\"verify\"); }\n\
             const K: &str = \"systemd-analyze verify: failed\";\n\
             const L: &str = \"systemd-analyze security a.service\";\n\
             const M: &str = \"my-systemd-analyze verify a\";\n\
             const N: &str = \"systemd-analyze - verify a\";\n\
             const O: &str = \"systemd-analyzeverify a\";\n\
             #[cfg(test)]\nmod tests { const U: &str = \"[Unit]\\n\"; const K: &str = \"lock-enabled\"; }\n",
        ),
        (
            "crates/atomos-alpha/tests/unit.rs",
            "const U: &str = \"[Unit]\\nDescription=x\\n\";\n\
             fn f() { set(\"org.gnome.desktop.screensaver\", \"lock-enabled\", false); }\n\
             fn g() { let _ = (\"StartTransientUnit\", start_transient_unit); }\n\
             const PROBE: &str = \"grep ' /home' /proc/self/mountinfo; true\";\n",
        ),
        (
            "crates/atomos-alpha/data/style.css",
            ".lock { color: red; } /* the [Service] section's colour */\n",
        ),
        ("crates/atomos-alpha/README.md", "[Unit]\nlock-enabled\n"),
        ("ci/jobs/atomos-job.service", "[Unit]\n[Service]\n"),
    ],
    links: &[],
}];
