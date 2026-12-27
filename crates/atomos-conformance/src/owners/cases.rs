// SPDX-License-Identifier: Apache-2.0

//! The cases of the owner table's rule ([`super::RULE`]): the trees it
//! must find, each with the findings it must make of it, and the trees it
//! must pass, with the files they share.

use super::{CLIPPY, DENY, EVASIONS, GROUP_LIFTS, HIDDEN_CLIPPY, TABLE, THIS_FILE, dependencies};
use crate::{Breaker, Case, Cases, Expected};

/// A table of one granted refusal and one crate, the passers' and most
/// breakers'.
pub(super) const PASSING_TABLE: &str = "# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\n# The table's own.\n\n# The one way.\nmethod\tstd::process::Command::new\tcrates/atomos-alpha/src/run.rs\teverywhere\tone way to start a program\nmacro\tlog::warn\t-\twhere-depended\tthe catalogue\ncrate\tzbus\t-\t-\tthe own client\ncrate\tzeroize\tatomos-secret,atomos-beta\t-\tone secret type\n";

/// [`PASSING_TABLE`] under a header that declares four columns, `resolves`
/// left out, where its reader reads five.
pub(super) const OTHER_COLUMNS: &str = "# kind: data\n# columns:\tkind\titem\towners\twhy\n# The table's own.\n\n# The one way.\nmethod\tstd::process::Command::new\tcrates/atomos-alpha/src/run.rs\teverywhere\tone way to start a program\nmacro\tlog::warn\t-\twhere-depended\tthe catalogue\ncrate\tzbus\t-\t-\tthe own client\ncrate\tzeroize\tatomos-secret,atomos-beta\t-\tone secret type\n";

/// What [`PASSING_TABLE`] generates in `clippy.toml`, below a line of the
/// file's own.
pub(super) const PASSING_CLIPPY: &str = "doc-valid-idents = [\"OpenPGP\"]\n\n# BEGIN ci/owners.tsv: written by `cargo xtask ci --fix` -- change the table, never these lines\ndisallowed-methods = [\n    # The one way.\n    { path = \"std::process::Command::new\", reason = \"one way to start a program\" },\n]\n\ndisallowed-types = []\n\ndisallowed-macros = [\n    { path = \"log::warn\", reason = \"the catalogue\", allow-invalid = true },\n]\n# END ci/owners.tsv\n";

/// What [`PASSING_TABLE`] generates in `deny.toml`, within `[bans]`.
pub(super) const PASSING_DENY: &str = "[bans]\nwildcards = \"deny\"\n# BEGIN ci/owners.tsv: written by `cargo xtask ci --fix` -- change the table, never these lines\ndeny = [\n    { crate = \"zbus\", reason = \"the own client\" },\n    { crate = \"zeroize\", wrappers = [\"atomos-secret\", \"atomos-beta\"], reason = \"one secret type\" },\n]\n# END ci/owners.tsv\n";

/// A table that grants the tester's machine `Command::new`, the launcher
/// and the supervisor `pidfd_spawn`, and no file `libc::system`.
pub(super) const STARTING_TABLE: &str = "# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\n\nmethod\tstd::process::Command::new\tcrates/atomos-cli/src/testing/qemu.rs\teverywhere\tthe machine's programs\nmethod\tlibc::system\t-\twhere-depended\ta shell\nmethod\tatomos_syscall::spawn::pidfd_spawn\tcrates/atomos-compositor/src/shell/supervisor.rs,crates/atomos-confinement/src/launch.rs\twhere-depended\tthe helpers and the components\ncrate\tzbus\t-\t-\tthe own client\ncrate\tzeroize\tatomos-secret,atomos-beta\t-\tone secret type\n";

/// What [`STARTING_TABLE`] generates in `clippy.toml`; its crates are
/// [`PASSING_TABLE`]'s, and generate [`PASSING_DENY`].
pub(super) const STARTING_CLIPPY: &str = "# BEGIN ci/owners.tsv: written by `cargo xtask ci --fix` -- change the table, never these lines\ndisallowed-methods = [\n    { path = \"std::process::Command::new\", reason = \"the machine's programs\" },\n    { path = \"libc::system\", reason = \"a shell\", allow-invalid = true },\n    { path = \"atomos_syscall::spawn::pidfd_spawn\", reason = \"the helpers and the components\", allow-invalid = true },\n]\n\ndisallowed-types = []\n\ndisallowed-macros = []\n# END ci/owners.tsv\n";

/// The tester's machine (\u{a7}15.9).
pub(super) const MACHINE: &str = "crates/atomos-cli/src/testing/qemu.rs";

/// The helpers' launcher.
pub(super) const LAUNCHER: &str = "crates/atomos-confinement/src/launch.rs";

/// The compositor's supervisor of the shell's components.
pub(super) const SUPERVISOR: &str = "crates/atomos-compositor/src/shell/supervisor.rs";

/// The machine starting two of its three programs, each by its constant.
pub(super) const MACHINE_STARTS: &str = "use std::process::Command;\n\nuse atomos_qemu::QEMU;\n\n#[expect(clippy::disallowed_methods, reason = \"the machine\")]\nfn qemu() -> Command {\n    Command::new(QEMU)\n}\n\n#[expect(clippy::disallowed_methods, reason = \"its TPM\")]\nfn emulated() {\n    let _ = std::process::Command::new(atomos_qemu::SWTPM).spawn();\n}\n";

/// The launcher calling the primitive it is granted, among words that
/// name no row: a local `system`, `Arc::clone`, a method's `clone`.
pub(super) const LAUNCHER_STARTS: &str = "use std::sync::Arc;\n\nuse atomos_syscall::spawn;\n\n#[expect(clippy::disallowed_methods, reason = \"the one primitive\")]\nfn started_here(map: &Arc<u8>) {\n    let _ = spawn::pidfd_spawn();\n    let system = Arc::clone(map);\n    let _ = system.clone();\n}\n\nfn elsewhere() {\n    let _ = std::process::Command::new(\"refused by Clippy, not this rule\");\n}\n";

/// The supervisor calling the primitive under another name, and naming a
/// row in a macro's tokens outside its lift.
pub(super) const SUPERVISOR_STARTS: &str = "use atomos_syscall::spawn::pidfd_spawn as start;\n\nimpl Supervisor {\n    #[expect(clippy::disallowed_methods, reason = \"a component\")]\n    fn spawn(&self) {\n        let _ = start();\n    }\n\n    fn said(&self) {\n        tracing::info!(\"{:?}\", libc::system as usize);\n    }\n}\n";

/// The launcher starting a shell, by `Command::new` and by `libc::system`,
/// inside the lift that grants it `pidfd_spawn`.
pub(super) const LAUNCHER_SHELL: &str = "use atomos_syscall::spawn;\n\n#[expect(clippy::disallowed_methods, reason = \"the one primitive\")]\nfn started_here() {\n    let _ = spawn::pidfd_spawn();\n    let _ = std::process::Command::new(\"/bin/sh\");\n    let _ = unsafe { libc::system(c\"true\".as_ptr()) };\n}\n";

/// The supervisor starting a shell inside its lift: `Command::new` under
/// another name, `libc::system` by a glob inside a macro's tokens.
pub(super) const SUPERVISOR_SHELL: &str = "use std::process::Command as Shell;\n\nuse libc::*;\n\nimpl Supervisor {\n    #[expect(clippy::disallowed_methods, reason = \"a component\")]\n    fn spawn(&self) {\n        let _ = atomos_syscall::spawn::pidfd_spawn();\n        let _ = Shell::new(\"/bin/sh\");\n        let _ = format!(\"{:?}\", system as usize);\n    }\n}\n";

/// The machine starting a fourth program.
pub(super) const MACHINE_SHELL: &str = "use std::process::Command;\n\nuse atomos_qemu::QEMU;\n\n#[expect(clippy::disallowed_methods, reason = \"the machine\")]\nfn qemu() -> Command {\n    let _ = Command::new(\"/bin/sh\");\n    Command::new(QEMU)\n}\n";

/// The root's manifest, naming a crate of the workspace by its path.
pub(super) const ROOT_MANIFEST: &str = "[workspace]\nmembers = [\"crates/*\"]\n\n[workspace.dependencies]\natomos-alpha = { path = \"crates/atomos-alpha\", version = \"0.1.0\" }\n";

/// A crate's manifest, its library's path no dependency.
pub(super) const ALPHA_MANIFEST: &str =
    "[package]\nname = \"atomos-alpha\"\n\n[lib]\npath = \"src/lib.rs\"\n";

/// The fuzz targets' manifest, a crate of the workspace by its path and a
/// target's path no dependency.
pub(super) const FUZZ_MANIFEST: &str = "[dependencies]\natomos-alpha = { path = \"../crates/atomos-alpha\" }\n\n[[bin]]\nname = \"read\"\npath = \"targets/read.rs\"\n";

/// A fuzz target whose `main` reads its input itself, with no loop of
/// AFL's: on the stack its runner left.
pub(super) const UNHARNESSED: &str = "fn exercise(_: &[u8]) {}\nfn main() {\n    let mut data = Vec::new();\n    let _ = std::io::Read::read_to_end(&mut std::io::stdin(), &mut data);\n    exercise(&data);\n}\n";

/// A fuzz target whose `main` is one call of the harness.
pub(super) const HARNESSED: &str =
    "fn exercise(_: &[u8]) {}\nfn main() {\n    atomos_fuzz::run(exercise);\n}\n";

/// The granted file, which lifts the lint where it starts its program.
pub(super) const GRANTED: &str =
    "#[expect(clippy::disallowed_methods, reason = \"the one way\")]\nfn run() {}\n";

/// [`PASSING_TABLE`] and a pause granted by a ledger's column.
pub(super) const LEDGER_TABLE: &str = "# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\n# The table's own.\n\n# The one way.\nmethod\tstd::process::Command::new\tcrates/atomos-alpha/src/run.rs\teverywhere\tone way to start a program\nmacro\tlog::warn\t-\twhere-depended\tthe catalogue\ncrate\tzbus\t-\t-\tthe own client\ncrate\tzeroize\tatomos-secret,atomos-beta\t-\tone secret type\nmethod\tstd::thread::sleep\tci/pauses.tsv:path\teverywhere\ta pause waits for an event\n";

/// What [`LEDGER_TABLE`] generates in `clippy.toml`.
pub(super) const LEDGER_CLIPPY: &str = "# BEGIN ci/owners.tsv: written by `cargo xtask ci --fix` -- change the table, never these lines\ndisallowed-methods = [\n    # The one way.\n    { path = \"std::process::Command::new\", reason = \"one way to start a program\" },\n    { path = \"std::thread::sleep\", reason = \"a pause waits for an event\" },\n]\n\ndisallowed-types = []\n\ndisallowed-macros = [\n    { path = \"log::warn\", reason = \"the catalogue\", allow-invalid = true },\n]\n# END ci/owners.tsv\n";

/// The ledger [`LEDGER_TABLE`] grants by.
pub(super) const LEDGER: &str = "ci/pauses.tsv";

/// A ledger of one pause, in the file [`WAITED`] holds.
pub(super) const PAUSES: &str = "# kind: data\n# columns:\tpath\tfunction\twhy\ncrates/atomos-alpha/src/wait.rs\tsettled\tthe kernel says nothing\n";

/// The file the ledger names.
pub(super) const WAITING: &str = "crates/atomos-alpha/src/wait.rs";

/// A pause the ledger grants, its lift on the statement.
pub(super) const WAITED: &str = "fn settled() {\n    #[expect(clippy::disallowed_methods, reason = \"debt (ci/pauses.tsv): the kernel says nothing\")]\n    std::thread::sleep(std::time::Duration::from_millis(1));\n}\n";

/// Three types, each granted to one file: the two stacks to two
/// template's widgets' modules, a weak reference, by its own module's
/// path, to the worker.
pub(super) const TYPES_TABLE: &str = "# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\n\ntype\tgtk4::Stack\tcrates/atomos-alpha/src/window/imp.rs\twhere-depended\ta template's stack\ntype\tlibadwaita::ViewStack\tcrates/atomos-beta/src/window/imp.rs\twhere-depended\ta template's stack\ntype\tglib::object::SendWeakRef\tcrates/atomos-desktop-kit/src/worker.rs\twhere-depended\ta worker holds no GObject\n";

/// What [`TYPES_TABLE`] generates in `clippy.toml`.
pub(super) const TYPES_CLIPPY: &str = "# BEGIN ci/owners.tsv: written by `cargo xtask ci --fix` -- change the table, never these lines\ndisallowed-methods = []\n\ndisallowed-types = [\n    { path = \"gtk4::Stack\", reason = \"a template's stack\", allow-invalid = true },\n    { path = \"libadwaita::ViewStack\", reason = \"a template's stack\", allow-invalid = true },\n    { path = \"glib::object::SendWeakRef\", reason = \"a worker holds no GObject\", allow-invalid = true },\n]\n\ndisallowed-macros = []\n# END ci/owners.tsv\n";

/// What [`TYPES_TABLE`], which refuses no crate, generates in `deny.toml`.
pub(super) const TYPES_DENY: &str = "[bans]\n# BEGIN ci/owners.tsv: written by `cargo xtask ci --fix` -- change the table, never these lines\ndeny = [\n]\n# END ci/owners.tsv\n";

/// A workspace that names `gtk4` `gtk` and `libadwaita` `adw`.
pub(super) const TYPES_ROOT: &str = "[workspace]\nmembers = [\"crates/*\"]\n\n[workspace.dependencies]\ngtk = { package = \"gtk4\", version = \"0.11\" }\nadw = { package = \"libadwaita\", version = \"0.9\" }\nglib = \"0.22\"\n";

/// The module granted `gtk4::Stack`.
pub(super) const TYPES_ALPHA: &str = "crates/atomos-alpha/src/window/imp.rs";

/// It lifts the lint whole, and names beside its stack the other stack
/// -- as a type, by its constructor and by a qualified path -- and the
/// weak reference, imported at its crate's root and by its own path.
pub(super) const TYPES_ALPHA_FILE: &str = "//! The window's subclass.\n\n#![expect(clippy::disallowed_types, reason = \"the template's stack\")]\n\nuse glib::SendWeakRef;\n\npub struct Window {\n    pub(super) stack: TemplateChild<gtk::Stack>,\n    pub(super) pages: TemplateChild<adw::ViewStack>,\n    pub(super) held: Option<SendWeakRef<glib::Object>>,\n    pub(super) kept: Option<glib::object::SendWeakRef<glib::Object>>,\n}\n\nfn made() -> (gtk::Stack, gtk::Widget, gtk::Widget) {\n    let made = adw::ViewStack::new().upcast();\n    (gtk::Stack::new(), made, <adw::ViewStack>::new().upcast())\n}\n";

/// The module granted `libadwaita::ViewStack`.
pub(super) const TYPES_BETA: &str = "crates/atomos-beta/src/window/imp.rs";

/// It names its stack under the workspace's name of its crate.
pub(super) const TYPES_BETA_FILE: &str = "//! The window's subclass.\n\n#![expect(clippy::disallowed_types, reason = \"the template's stack\")]\n\npub struct Window {\n    pub(super) pages: TemplateChild<adw::ViewStack>,\n}\n";

/// The worker.
pub(super) const TYPES_WORKER: &str = "crates/atomos-desktop-kit/src/worker.rs";

/// It names its weak reference where it lifts the lint.
pub(super) const TYPES_WORKER_FILE: &str = "#[expect(clippy::disallowed_types, reason = \"the one use\")]\nfn proved(_: glib::SendWeakRef<glib::Object>) {}\n";

/// The module granted `gtk4::Stack` naming its stack alone.
pub(super) const TYPES_ALPHA_OWN: &str = "//! The window's subclass.\n\n#![expect(clippy::disallowed_types, reason = \"the template's stack\")]\n\npub struct Window {\n    pub(super) stack: TemplateChild<gtk::Stack>,\n}\n";

/// The trees the rule must find.
pub(super) const BREAKERS: &[Breaker] = &[
    Breaker {
        name: "a fuzz target whose main reads its input itself, with no loop of AFL's",
        files: &[
            (TABLE, PASSING_TABLE),
            (CLIPPY, PASSING_CLIPPY),
            (DENY, PASSING_DENY),
            ("crates/atomos-alpha/src/run.rs", GRANTED),
            ("fuzz/targets/read.rs", UNHARNESSED),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "fuzz/targets/read.rs",
            line: 2,
            says: "is a fuzz target whose main is not one call of the harness",
        }]),
    },
    Breaker {
        name: "a fuzz target whose main calls the harness and does more",
        files: &[
            (TABLE, PASSING_TABLE),
            (CLIPPY, PASSING_CLIPPY),
            (DENY, PASSING_DENY),
            ("crates/atomos-alpha/src/run.rs", GRANTED),
            (
                "fuzz/targets/read.rs",
                "fn exercise(_: &[u8]) {}\nfn main() {\n    let _ = 1;\n    atomos_fuzz::run(exercise);\n}\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "fuzz/targets/read.rs",
            line: 2,
            says: "is a fuzz target whose main is not one call of the harness",
        }]),
    },
    Breaker {
        name: "a fuzz target with no main, and one calling the harness by another name",
        files: &[
            (TABLE, PASSING_TABLE),
            (CLIPPY, PASSING_CLIPPY),
            (DENY, PASSING_DENY),
            ("crates/atomos-alpha/src/run.rs", GRANTED),
            ("fuzz/targets/read.rs", "fn exercise(_: &[u8]) {}\n"),
            (
                "fuzz/targets/write.rs",
                "use atomos_fuzz::run;\nfn exercise(_: &[u8]) {}\nfn main() {\n    run(exercise);\n}\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "fuzz/targets/read.rs",
                line: 1,
                says: "is a fuzz target whose main is not one call of the harness",
            },
            Expected {
                path: "fuzz/targets/write.rs",
                line: 3,
                says: "is a fuzz target whose main is not one call of the harness",
            },
        ]),
    },
    Breaker {
        name: "an entry written into clippy.toml by hand",
        files: &[
            (TABLE, PASSING_TABLE),
            (
                CLIPPY,
                "# BEGIN ci/owners.tsv: written by `cargo xtask ci --fix` -- change the table, never these lines\ndisallowed-methods = [\n    { path = \"std::env::temp_dir\", reason = \"by hand\" },\n]\n# END ci/owners.tsv\n",
            ),
            (DENY, PASSING_DENY),
            ("crates/atomos-alpha/src/run.rs", GRANTED),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: CLIPPY,
            line: 3,
            says: "is not what ci/owners.tsv generates",
        }]),
    },
    Breaker {
        name: "deny.toml without the table's region",
        files: &[
            (TABLE, PASSING_TABLE),
            (CLIPPY, PASSING_CLIPPY),
            (DENY, "[bans]\ndeny = []\n"),
            ("crates/atomos-alpha/src/run.rs", GRANTED),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: DENY,
            line: 0,
            says: "holds no one region of the owner table's entries",
        }]),
    },
    Breaker {
        name: "deny.toml missing",
        files: &[
            (TABLE, PASSING_TABLE),
            (CLIPPY, PASSING_CLIPPY),
            ("crates/atomos-alpha/src/run.rs", GRANTED),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: DENY,
            line: 0,
            says: "is not there, and the owner table's refusals are read from it",
        }]),
    },
    Breaker {
        name: "the table missing",
        files: &[(CLIPPY, PASSING_CLIPPY), (DENY, PASSING_DENY)],
        links: &[],
        expects: Cases::of(&[Expected {
            path: TABLE,
            line: 0,
            says: "is not there, and the owner table's refusals are read from it",
        }]),
    },
    Breaker {
        name: "a lift in a file no row grants",
        files: &[
            (TABLE, PASSING_TABLE),
            (CLIPPY, PASSING_CLIPPY),
            (DENY, PASSING_DENY),
            ("crates/atomos-alpha/src/run.rs", GRANTED),
            (
                "crates/atomos-beta/src/lib.rs",
                "fn f() {\n    #[expect(clippy::disallowed_methods, reason = \"mine\")]\n    let _ = 1;\n}\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-beta/src/lib.rs",
            line: 2,
            says: "lifts clippy::disallowed_methods, which no row of ci/owners.tsv grants this file",
        }]),
    },
    Breaker {
        name: "a lift of another kind's lint in a file its kind does not grant",
        files: &[
            (TABLE, PASSING_TABLE),
            (CLIPPY, PASSING_CLIPPY),
            (DENY, PASSING_DENY),
            (
                "crates/atomos-alpha/src/run.rs",
                "#[expect(clippy::disallowed_methods, reason = \"the one way\")]\n#[expect(clippy::disallowed_types, reason = \"also\")]\nfn run() {}\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-alpha/src/run.rs",
            line: 2,
            says: "lifts clippy::disallowed_types, which no row of ci/owners.tsv grants this file",
        }]),
    },
    Breaker {
        name: "a lift under cfg_attr, and one inside a macro's tokens, of a fuzz target",
        files: &[
            (TABLE, PASSING_TABLE),
            (CLIPPY, PASSING_CLIPPY),
            (DENY, PASSING_DENY),
            ("crates/atomos-alpha/src/run.rs", GRANTED),
            (
                "fuzz/targets/read.rs",
                "#![cfg_attr(test, expect(clippy::disallowed_macros, reason = \"x\"))]\nmacro_rules! m { () => { #[expect(clippy::disallowed_methods, reason = \"y\")] fn g() {} }; }\nfn exercise(_: &[u8]) {}\nfn main() {\n    atomos_fuzz::run(exercise);\n}\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "fuzz/targets/read.rs",
                line: 1,
                says: "lifts clippy::disallowed_macros, which no row of ci/owners.tsv grants this file",
            },
            Expected {
                path: "fuzz/targets/read.rs",
                line: 2,
                says: "lifts clippy::disallowed_methods, which no row of ci/owners.tsv grants this file",
            },
        ]),
    },
    Breaker {
        name: "a granted file that lifts nothing",
        files: &[
            (TABLE, PASSING_TABLE),
            (CLIPPY, PASSING_CLIPPY),
            (DENY, PASSING_DENY),
            ("crates/atomos-alpha/src/run.rs", "fn run() {}\n"),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: TABLE,
            line: 6,
            says: "grants crates/atomos-alpha/src/run.rs clippy::disallowed_methods, and the file lifts it nowhere",
        }]),
    },
    Breaker {
        name: "a granted file that is not there",
        files: &[
            (TABLE, PASSING_TABLE),
            (CLIPPY, PASSING_CLIPPY),
            (DENY, PASSING_DENY),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: TABLE,
            line: 6,
            says: "grants crates/atomos-alpha/src/run.rs, which is not there",
        }]),
    },
    Breaker {
        name: "rows that are no rows",
        files: &[
            (
                TABLE,
                "# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\n\n\
                 method\tstd::process::Command::new\t-\teverywhere\n\
                 function\ta::b\t-\teverywhere\twhy\n\
                 method\tnot a path\t-\teverywhere\twhy\n\
                 crate\tTokio\t-\t-\twhy\n\
                 method\ta::b\tsrc/lib.txt\teverywhere\twhy\n\
                 crate\ttokio\tSome One\t-\twhy\n\
                 method\ta::b\t-\tsometimes\twhy\n\
                 crate\ttokio\t-\teverywhere\twhy\n\
                 method\ta::b\t-\teverywhere\t \n\
                 crate\ttokio\t-\t-\twhy\n\
                 crate\ttokio\t-\t-\tagain\n",
            ),
            (CLIPPY, PASSING_CLIPPY),
            (DENY, PASSING_DENY),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "ci/owners.tsv",
                line: 4,
                says: "has no column `why`: write it, a tab before it; a row is five columns, a tab between each: kind, item, owners, resolves, why",
            },
            Expected {
                path: TABLE,
                line: 5,
                says: "names the kind \"function\", which is none of method, type, macro and crate",
            },
            Expected {
                path: TABLE,
                line: 6,
                says: "names \"not a path\", which is no path of Rust's",
            },
            Expected {
                path: TABLE,
                line: 7,
                says: "names \"Tokio\", which is no crate's name",
            },
            Expected {
                path: TABLE,
                line: 8,
                says: "grants \"src/lib.txt\", which is no Rust file's path",
            },
            Expected {
                path: TABLE,
                line: 9,
                says: "grants \"Some One\", which is no crate's name",
            },
            Expected {
                path: TABLE,
                line: 10,
                says: "says it resolves \"sometimes\"",
            },
            Expected {
                path: TABLE,
                line: 11,
                says: "says it resolves \"everywhere\"",
            },
            Expected {
                path: "ci/owners.tsv",
                line: 12,
                says: "has the column `why` empty",
            },
            Expected {
                path: TABLE,
                line: 14,
                says: "is a second row of the crate tokio",
            },
        ]),
    },
    Breaker {
        name: "a lift of the refusals' group, Clippy's and rustc's",
        files: &[
            (TABLE, PASSING_TABLE),
            (CLIPPY, PASSING_CLIPPY),
            (DENY, PASSING_DENY),
            ("crates/atomos-alpha/src/run.rs", GRANTED),
            ("crates/atomos-beta/src/lib.rs", GROUP_LIFTS),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-beta/src/lib.rs",
                line: 1,
                says: "lifts clippy::style, the group that holds the owner table's refusals",
            },
            Expected {
                path: "crates/atomos-beta/src/lib.rs",
                line: 2,
                says: "lifts warnings, the group that holds the owner table's refusals",
            },
            Expected {
                path: "crates/atomos-beta/src/lib.rs",
                line: 4,
                says: "lifts clippy::all, the group that holds the owner table's refusals",
            },
        ]),
    },
    Breaker {
        name: "a Clippy configuration of a crate's own, and one hidden at the root",
        files: &[
            (TABLE, PASSING_TABLE),
            (CLIPPY, PASSING_CLIPPY),
            (DENY, PASSING_DENY),
            ("crates/atomos-alpha/src/run.rs", GRANTED),
            ("crates/atomos-beta/clippy.toml", ""),
            (HIDDEN_CLIPPY, ""),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-beta/clippy.toml",
                line: 0,
                says: "is a Clippy configuration of its own",
            },
            Expected {
                path: HIDDEN_CLIPPY,
                line: 0,
                says: "is a Clippy configuration of its own",
            },
        ]),
    },
    Breaker {
        name: "Cargo's configuration pointing Clippy at another",
        files: &[
            (TABLE, PASSING_TABLE),
            (CLIPPY, PASSING_CLIPPY),
            (DENY, PASSING_DENY),
            ("crates/atomos-alpha/src/run.rs", GRANTED),
            (
                ".cargo/config.toml",
                "[env]\nCLIPPY_CONF_DIR = \"crates/atomos-beta\"\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: ".cargo/config.toml",
            line: 2,
            says: "names a variable of Clippy's",
        }]),
    },
    Breaker {
        name: "a lowering by warn, lints named by a macro's variable, and raw identifiers",
        files: &[
            (TABLE, PASSING_TABLE),
            (CLIPPY, PASSING_CLIPPY),
            (DENY, PASSING_DENY),
            ("crates/atomos-alpha/src/run.rs", GRANTED),
            ("crates/atomos-beta/src/lib.rs", EVASIONS),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-beta/src/lib.rs",
                line: 1,
                says: "lifts warnings, the group that holds the owner table's refusals",
            },
            Expected {
                path: "crates/atomos-beta/src/lib.rs",
                line: 2,
                says: "names a lint by a macro's variable",
            },
            Expected {
                path: "crates/atomos-beta/src/lib.rs",
                line: 3,
                says: "names a lint by a macro's variable",
            },
            Expected {
                path: "crates/atomos-beta/src/lib.rs",
                line: 4,
                says: "lifts clippy::disallowed_methods, which no row of ci/owners.tsv grants this file",
            },
            Expected {
                path: "crates/atomos-beta/src/lib.rs",
                line: 6,
                says: "lifts warnings, the group that holds the owner table's refusals",
            },
            Expected {
                path: "crates/atomos-beta/src/lib.rs",
                line: 6,
                says: "lifts clippy::style, the group that holds the owner table's refusals",
            },
        ]),
    },
    Breaker {
        name: "a build script that sets Clippy's configuration for its crate",
        files: &[
            (TABLE, PASSING_TABLE),
            (CLIPPY, PASSING_CLIPPY),
            (DENY, PASSING_DENY),
            ("crates/atomos-alpha/src/run.rs", GRANTED),
            (
                "crates/atomos-beta/build.rs",
                "fn main() {\n    println!(\"cargo::rustc-env=CLIPPY_CONF_DIR=/tmp\");\n}\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-beta/build.rs",
            line: 2,
            says: "names CLIPPY_CONF_DIR, which points Clippy at another configuration",
        }]),
    },
    Breaker {
        name: "Command::new and libc::system inside the launcher's lift of pidfd_spawn",
        files: &[
            (TABLE, STARTING_TABLE),
            (CLIPPY, STARTING_CLIPPY),
            (DENY, PASSING_DENY),
            (MACHINE, MACHINE_STARTS),
            (LAUNCHER, LAUNCHER_SHELL),
            (SUPERVISOR, SUPERVISOR_STARTS),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: LAUNCHER,
                line: 6,
                says: "names std::process::Command::new where it lifts clippy::disallowed_methods, and ci/owners.tsv's row of it does not grant",
            },
            Expected {
                path: LAUNCHER,
                line: 7,
                says: "names libc::system where it lifts clippy::disallowed_methods, and ci/owners.tsv's row of it does not grant",
            },
        ]),
    },
    Breaker {
        name: "Command::new and libc::system inside the supervisor's lift of pidfd_spawn",
        files: &[
            (TABLE, STARTING_TABLE),
            (CLIPPY, STARTING_CLIPPY),
            (DENY, PASSING_DENY),
            (MACHINE, MACHINE_STARTS),
            (LAUNCHER, LAUNCHER_STARTS),
            (SUPERVISOR, SUPERVISOR_SHELL),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: SUPERVISOR,
                line: 9,
                says: "names std::process::Command::new where it lifts clippy::disallowed_methods, and ci/owners.tsv's row of it does not grant",
            },
            Expected {
                path: SUPERVISOR,
                line: 10,
                says: "names libc::system where it lifts clippy::disallowed_methods, and ci/owners.tsv's row of it does not grant",
            },
        ]),
    },
    Breaker {
        name: "another type of a row, imported and under its crate's workspace name, in a \
               module lifted whole for the stack it is granted",
        files: &[
            (TABLE, TYPES_TABLE),
            (CLIPPY, TYPES_CLIPPY),
            (DENY, TYPES_DENY),
            (dependencies::ROOT, TYPES_ROOT),
            (TYPES_ALPHA, TYPES_ALPHA_FILE),
            (TYPES_BETA, TYPES_BETA_FILE),
            (TYPES_WORKER, TYPES_WORKER_FILE),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-alpha/src/window/imp.rs",
                line: 5,
                says: "names glib::object::SendWeakRef where it lifts clippy::disallowed_types, and ci/owners.tsv's row of it does not grant this file",
            },
            Expected {
                path: "crates/atomos-alpha/src/window/imp.rs",
                line: 9,
                says: "names libadwaita::ViewStack where it lifts clippy::disallowed_types, and ci/owners.tsv's row of it does not grant this file",
            },
            Expected {
                path: "crates/atomos-alpha/src/window/imp.rs",
                line: 10,
                says: "names glib::object::SendWeakRef where it lifts clippy::disallowed_types, and ci/owners.tsv's row of it does not grant this file",
            },
            Expected {
                path: "crates/atomos-alpha/src/window/imp.rs",
                line: 11,
                says: "names glib::object::SendWeakRef where it lifts clippy::disallowed_types, and ci/owners.tsv's row of it does not grant this file",
            },
            Expected {
                path: "crates/atomos-alpha/src/window/imp.rs",
                line: 15,
                says: "names libadwaita::ViewStack where it lifts clippy::disallowed_types, and ci/owners.tsv's row of it does not grant this file",
            },
            Expected {
                path: "crates/atomos-alpha/src/window/imp.rs",
                line: 16,
                says: "names libadwaita::ViewStack where it lifts clippy::disallowed_types, and ci/owners.tsv's row of it does not grant this file",
            },
        ]),
    },
    Breaker {
        name: "a program the tester's machine starts that is none of its three",
        files: &[
            (TABLE, STARTING_TABLE),
            (CLIPPY, STARTING_CLIPPY),
            (DENY, PASSING_DENY),
            (MACHINE, MACHINE_SHELL),
            (LAUNCHER, LAUNCHER_STARTS),
            (SUPERVISOR, SUPERVISOR_STARTS),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: MACHINE,
            line: 7,
            says: "starts a program by std::process::Command::new that is none of QEMU, SWTPM, SWTPM_SETUP",
        }]),
    },
    Breaker {
        name: "a lift in a file no row of the ledger names",
        files: &[
            (TABLE, LEDGER_TABLE),
            (CLIPPY, LEDGER_CLIPPY),
            (DENY, PASSING_DENY),
            ("crates/atomos-alpha/src/run.rs", GRANTED),
            (LEDGER, PAUSES),
            (WAITING, WAITED),
            ("crates/atomos-beta/src/wait.rs", WAITED),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-beta/src/wait.rs",
                line: 2,
                says: "lifts clippy::disallowed_methods, which no row of ci/owners.tsv grants this file",
            },
            Expected {
                path: "crates/atomos-beta/src/wait.rs",
                line: 3,
                says: "names std::thread::sleep where it lifts clippy::disallowed_methods, and ci/owners.tsv's row of it does not grant",
            },
        ]),
    },
    Breaker {
        name: "a row of the ledger whose file lifts nothing",
        files: &[
            (TABLE, LEDGER_TABLE),
            (CLIPPY, LEDGER_CLIPPY),
            (DENY, PASSING_DENY),
            ("crates/atomos-alpha/src/run.rs", GRANTED),
            (LEDGER, PAUSES),
            (WAITING, "fn settled() {}\n"),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/pauses.tsv",
            line: 3,
            says: "names crates/atomos-alpha/src/wait.rs, which ci/owners.tsv's row 10 grants clippy::disallowed_methods by this list, and the file lifts it nowhere",
        }]),
    },
    Breaker {
        name: "a file granted a pause it makes nowhere it lifts the lint",
        files: &[
            (
                TABLE,
                "# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\n# The table's own.\n\n# The one way.\nmethod\tstd::process::Command::new\tcrates/atomos-alpha/src/run.rs\teverywhere\tone way to start a program\nmacro\tlog::warn\t-\twhere-depended\tthe catalogue\ncrate\tzbus\t-\t-\tthe own client\ncrate\tzeroize\tatomos-secret,atomos-beta\t-\tone secret type\nmethod\tstd::thread::sleep\tci/pauses.tsv:path,crates/atomos-alpha/src/run.rs\teverywhere\ta pause waits for an event\n",
            ),
            (CLIPPY, LEDGER_CLIPPY),
            (DENY, PASSING_DENY),
            (
                "crates/atomos-alpha/src/run.rs",
                "#[expect(clippy::disallowed_methods, reason = \"the one way\")]\nfn run() {\n    let _ = std::process::Command::new(\"true\");\n}\n",
            ),
            (LEDGER, PAUSES),
            (WAITING, WAITED),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: TABLE,
            line: 10,
            says: "grants crates/atomos-alpha/src/run.rs std::thread::sleep, and its lifts of clippy::disallowed_methods name it nowhere",
        }]),
    },
    Breaker {
        name: "a ledger that is not there, and a column a ledger does not declare",
        files: &[
            (
                TABLE,
                "# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\n\nmethod\tstd::thread::sleep\tci/pauses.tsv:path,ci/polls.tsv:file\teverywhere\ta pause waits for an event\n",
            ),
            (
                CLIPPY,
                "# BEGIN ci/owners.tsv: written by `cargo xtask ci --fix` -- change the table, never these lines\ndisallowed-methods = [\n    { path = \"std::thread::sleep\", reason = \"a pause waits for an event\" },\n]\n\ndisallowed-types = []\n\ndisallowed-macros = []\n# END ci/owners.tsv\n",
            ),
            (
                DENY,
                "# BEGIN ci/owners.tsv: written by `cargo xtask ci --fix` -- change the table, never these lines\ndeny = [\n]\n# END ci/owners.tsv\n",
            ),
            ("ci/polls.tsv", PAUSES),
            (WAITING, WAITED),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: TABLE,
                line: 4,
                says: "grants by ci/pauses.tsv, which is not there",
            },
            Expected {
                path: TABLE,
                line: 4,
                says: "grants by ci/polls.tsv's column file, which the list does not declare",
            },
            Expected {
                path: WAITING,
                line: 2,
                says: "lifts clippy::disallowed_methods, which no row of ci/owners.tsv grants this file",
            },
            Expected {
                path: WAITING,
                line: 3,
                says: "names std::thread::sleep where it lifts clippy::disallowed_methods, and ci/owners.tsv's row of it does not grant",
            },
        ]),
    },
    Breaker {
        name: "path dependencies outside the workspace's crates",
        files: &[
            (TABLE, PASSING_TABLE),
            (CLIPPY, PASSING_CLIPPY),
            (DENY, PASSING_DENY),
            ("crates/atomos-alpha/src/run.rs", GRANTED),
            ("crates/atomos-alpha/Cargo.toml", ALPHA_MANIFEST),
            (
                "fuzz/Cargo.toml",
                "[dependencies]\natomos-alpha = { path = \"../crates/atomos-alpha\" }\nelsewhere = { path = \"../../elsewhere\" }\n",
            ),
            (
                "crates/atomos-beta/Cargo.toml",
                "[dependencies.beyond]\npath = \"/opt/beyond\"\n",
            ),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-beta/Cargo.toml",
                line: 2,
                says: "depends on the path /opt/beyond, which is no crate of the workspace",
            },
            Expected {
                path: "fuzz/Cargo.toml",
                line: 3,
                says: "depends on the path ../../elsewhere, which is no crate of the workspace",
            },
        ]),
    },
    Breaker {
        name: "a table whose header declares other columns",
        files: &[
            (TABLE, OTHER_COLUMNS),
            (CLIPPY, PASSING_CLIPPY),
            (DENY, PASSING_DENY),
            ("crates/atomos-alpha/src/run.rs", GRANTED),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "ci/owners.tsv",
            line: 0,
            says: "declares the columns `kind item owners why`, where its reader reads `kind item owners resolves why`",
        }]),
    },
];

/// The trees the rule must pass.
pub(super) const PASSERS: &[Case] = &[
    Case {
        name: "the launcher, the supervisor and the machine naming what they are granted, \
               path dependencies on the workspace's crates",
        files: &[
            (TABLE, STARTING_TABLE),
            (CLIPPY, STARTING_CLIPPY),
            (DENY, PASSING_DENY),
            (MACHINE, MACHINE_STARTS),
            (LAUNCHER, LAUNCHER_STARTS),
            (SUPERVISOR, SUPERVISOR_STARTS),
            (dependencies::ROOT, ROOT_MANIFEST),
            ("crates/atomos-alpha/Cargo.toml", ALPHA_MANIFEST),
            ("fuzz/Cargo.toml", FUZZ_MANIFEST),
            ("fuzz/targets/read.rs", HARNESSED),
            (
                "fuzz/targets/read_with.rs",
                "fn key() -> u8 { 1 }\nfn exercise(_: &u8, _: &[u8]) {}\n/// One call.\nfn main() {\n    atomos_fuzz::run_with(key, exercise)\n}\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "two modules lifted whole for the stacks they are granted, each under its \
               crate's workspace name, and the worker's weak reference",
        files: &[
            (TABLE, TYPES_TABLE),
            (CLIPPY, TYPES_CLIPPY),
            (DENY, TYPES_DENY),
            (dependencies::ROOT, TYPES_ROOT),
            (TYPES_ALPHA, TYPES_ALPHA_OWN),
            (TYPES_BETA, TYPES_BETA_FILE),
            (TYPES_WORKER, TYPES_WORKER_FILE),
        ],
        links: &[],
    },
    Case {
        name: "the entries the table generates, its one grant lifted where it is granted",
        files: &[
            (TABLE, PASSING_TABLE),
            (CLIPPY, PASSING_CLIPPY),
            (DENY, PASSING_DENY),
            ("crates/atomos-alpha/src/run.rs", GRANTED),
            (
                "crates/atomos-beta/src/lib.rs",
                "//! clippy::disallowed_methods, in a comment, lifts nothing.\nconst S: &str = \"clippy::disallowed_types\";\n#[expect(clippy::unwrap_used, reason = \"another lint\")]\nfn f() {}\nmacro_rules! lint { ($name:ident) => { clippy::$name }; }\n",
            ),
            (
                "crates/atomos-beta/README.md",
                "#[expect(clippy::disallowed_methods)]\n",
            ),
            (
                "crates/atomos-gamma/src/lib.rs",
                "//! warnings, a word.\nfn f() {\n    let warnings = 1;\n    let _ = warnings;\n}\n#[expect(rustdoc::warnings, reason = \"another tool's\")]\nfn g() {}\n",
            ),
            (
                ".cargo/config.toml",
                "[build]\nrustflags = [\"-C\", \"target-cpu=x86-64-v3\"]\n",
            ),
            (THIS_FILE, "const VARIABLE: &str = \"CLIPPY_CONF_DIR\";\n"),
        ],
        links: &[],
    },
    Case {
        name: "a pause granted by the ledger's row of its file",
        files: &[
            (TABLE, LEDGER_TABLE),
            (CLIPPY, LEDGER_CLIPPY),
            (DENY, PASSING_DENY),
            ("crates/atomos-alpha/src/run.rs", GRANTED),
            (LEDGER, PAUSES),
            (WAITING, WAITED),
        ],
        links: &[],
    },
];
