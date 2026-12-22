// SPDX-License-Identifier: Apache-2.0

//! §15.15: in the workspace's own tasks, one module starts a program.
//!
//! The CI's driver must start cargo, Git and the tools of the stages; §3
//! forbids starting a program, and the owner's exception of 2026-12-20
//! (decision 0200) lets exactly one module do it, `atomos_ci::process`,
//! which starts each program in a process group of its own, its input
//! closed, in a fixed environment and to a deadline. This rule holds the
//! rest of the four crates to that: no code outside their tests names a way
//! to start a program -- `std::process::Command` and its `CommandExt`,
//! however it is imported or renamed, and the `fork`, `exec` and `spawn`
//! families, `system` and the raw `syscall` of the C library, of `nix` and
//! of atomos's own system calls (`atomos_syscall` and every crate of its
//! name), the names of the system calls among them. A path inside a
//! macro's tokens is read too, as the tokens it is written in, and a path
//! a macro assembles from its variable -- `std::process::$t` -- is refused,
//! being no path the rule can read.
//!
//! Code is the crates' own wherever Cargo compiles it into them: every
//! file under `src/` -- a module under `src/tests/` too -- and the build
//! script; only `tests/`, `benches/` and `examples/` beside `src/` are the
//! tests. What the compiler takes from elsewhere is refused where the rule
//! could not read it: a symbolic link, which Cargo follows unread; an
//! `include!` and a `#[path]` module of a file that is no Rust of the
//! crates the rule reads, of a path a macro makes, or of a module's path
//! under an inline module.
//!
//! The tests of the four crates are held to the testkit's one way (§7, the
//! rule Clippy holds the whole workspace to by `disallowed-methods`, read
//! here in stage 1 as well): a test makes a program's command through
//! `atomos_testkit::run::command` or `run::cleared`, which give it no bus
//! of the machine's, never by `std::process::Command::new`, which passes the
//! test's environment on -- in a file of `tests/`, `benches/` or
//! `examples/`, in a test module or test function of a file under `src/`,
//! and in the one module's tests. Everything else a test may do with a
//! command the testkit made -- `CommandExt` among it -- is its own.
//!
//! What it cannot see, said: a program started by a function of another
//! crate that does it for the caller -- the crates' dependencies are held
//! by the `deps` stage and review, not by a reading of their names.

use std::collections::{BTreeMap, BTreeSet};

use syn::visit::Visit;

use crate::syntax::{self, is_production, is_test, within_crate};
use crate::{Case, Class, Finding, Rule, Set, Tree};

/// The paragraph.
const PARAGRAPH: &str = "\u{a7}15.15";

/// The crates the exception is about.
const PLACES: &[&str] = &[
    "crates/atomos-ci/",
    "crates/atomos-conformance/",
    "crates/atomos-manual-build/",
    "crates/atomos-xtask/",
];

/// The one module that may start a program.
const THE_MODULE: &str = "crates/atomos-ci/src/process.rs";

/// The calls that start a program, or make a process that may become one,
/// by their names in the C library, `nix` and atomos's own system calls --
/// a system call's own name, `SYS_execve`, is the call's after `SYS_` --
/// and `syscall`, the raw system call, which may be any of them.
const STARTERS: &[&str] = &[
    "clone",
    "clone3",
    "execl",
    "execle",
    "execlp",
    "execv",
    "execve",
    "execveat",
    "execvp",
    "execvpe",
    "fexecve",
    "fork",
    "popen",
    "posix_spawn",
    "posix_spawnp",
    "syscall",
    "system",
    "vfork",
];

/// Whether `name` is of [`STARTERS`], or a system call's name of one.
fn is_starter(name: &str) -> bool {
    STARTERS.contains(&name.strip_prefix("SYS_").unwrap_or(name))
}

/// Whether a path from `first` is a crate's whose calls are the system's:
/// the C library, `nix`, and atomos's own system calls, `atomos_syscall`
/// and every crate of its name.
fn is_foreign(first: &str) -> bool {
    matches!(first, "libc" | "nix") || first.starts_with("atomos_syscall")
}

/// Whether the path `full` names a way to start a program: `Command` or
/// `CommandExt` after a `process`, or a starter of a foreign crate.
fn starts(full: &[String]) -> bool {
    full.iter()
        .skip_while(|segment| *segment != "process")
        .skip(1)
        .any(|segment| segment == "Command" || segment == "CommandExt")
        || (full.first().is_some_and(|first| is_foreign(first))
            && full.last().is_some_and(|last| is_starter(last)))
}

/// Whether the path `full` makes a command of the standard library's:
/// `Command::new` after a `process`.
fn makes(full: &[String]) -> bool {
    full.windows(3)
        .any(|three| three[0] == "process" && three[1] == "Command" && three[2] == "new")
}

/// What a finding says of a path `named` in a test that makes a command
/// with the test's environment.
fn making(named: &str) -> String {
    format!(
        "names {named} in a test, which passes the test's environment on, the machine's buses \
         among it; a test makes a program's command through atomos_testkit::run::command \
         (\u{a7}7): ask it"
    )
}

/// What a finding says of a path `named` that starts a program.
fn starting(named: &str) -> String {
    format!(
        "names {named}, which starts a program; only atomos_ci::process starts one (\u{a7}3, \u{a7}15.15): \
         ask it"
    )
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    paragraph: PARAGRAPH,
    holds: "in the workspace's own tasks, only atomos_ci::process starts a program, and a \
            test makes a program's command only through atomos_testkit::run",
    // A security invariant (measurement 0182): no unaudited way to start a
    // program, the property of §3 itself.
    class: Class::Security,
    set: Set::Lint,
    places: PLACES,
    check,
    breakers: &[
        Case {
            name: "Command named in full",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "fn f() { let _ = std::process::Command::new(\"git\"); }",
            )],
            links: &[],
        },
        Case {
            name: "Command imported under another name",
            files: &[(
                "crates/atomos-xtask/src/main.rs",
                "use std::process::Command as C;\nfn f() { C::new(\"git\").status(); }",
            )],
            links: &[],
        },
        Case {
            name: "the module imported and Command named through it",
            files: &[(
                "crates/atomos-conformance/src/lib.rs",
                "use std::process::{self as p};\nfn f() { p::Command::new(\"git\"); }",
            )],
            links: &[],
        },
        Case {
            name: "the standard library renamed",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "use std as s;\nfn f() { s::process::Command::new(\"git\"); }",
            )],
            links: &[],
        },
        Case {
            name: "every name of the process module imported",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "use std::process::*;\nfn f() { let _ = Command::new(\"git\"); }",
            )],
            links: &[],
        },
        Case {
            name: "the C library's system",
            files: &[(
                "crates/atomos-manual-build/src/main.rs",
                "fn f() { libc::system(c\"ls\".as_ptr()); }",
            )],
            links: &[],
        },
        Case {
            name: "exec imported from the Unix extension",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "use std::os::unix::process::CommandExt;\nfn f() {}",
            )],
            links: &[],
        },
        Case {
            name: "Command inside a macro's tokens",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "fn f() { run!(std::process::Command::new(\"git\")); }",
            )],
            links: &[],
        },
        Case {
            name: "a renamed Command inside a macro's tokens",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "use std::process::Command as C;\nfn f() { run!(C::new(\"git\")); }",
            )],
            links: &[],
        },
        Case {
            name: "code under cfg(not(test))",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "#[cfg(not(test))]\nfn f() { std::process::Command::new(\"git\"); }",
            )],
            links: &[],
        },
        Case {
            name: "a file that does not parse",
            files: &[("crates/atomos-ci/src/plan.rs", "fn f( {")],
            links: &[],
        },
        Case {
            name: "exec of atomos's own system calls",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "fn f() { atomos_syscall::process::execv(c\"/bin/sh\", &[]); }",
            )],
            links: &[],
        },
        Case {
            name: "exec of a crate of atomos_syscall's name, renamed",
            files: &[(
                "crates/atomos-xtask/src/main.rs",
                "use atomos_syscall_core as s;\nfn f() { s::process::execv(p, a); }",
            )],
            links: &[],
        },
        Case {
            name: "the raw system call, by its number's name",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "fn f() { let _ = (libc::SYS_execve, nix::libc::SYS_fork); }",
            )],
            links: &[],
        },
        Case {
            name: "the raw system call itself",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "use libc as c;\nfn f() { c::syscall(59, 0, 0, 0); }",
            )],
            links: &[],
        },
        Case {
            name: "every name of the C library imported",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "use libc::*;\nfn f() { execv(p, a); }",
            )],
            links: &[],
        },
        Case {
            name: "a module under src/tests",
            files: &[(
                "crates/atomos-ci/src/tests/plan.rs",
                "fn f() { std::process::Command::new(\"git\"); }",
            )],
            links: &[],
        },
        Case {
            name: "a module under src/examples",
            files: &[(
                "crates/atomos-xtask/src/examples/run.rs",
                "fn f() { std::process::Command::new(\"git\"); }",
            )],
            links: &[],
        },
        Case {
            name: "a module under src/benches",
            files: &[(
                "crates/atomos-conformance/src/benches/run.rs",
                "fn f() { std::process::Command::new(\"git\"); }",
            )],
            links: &[],
        },
        Case {
            name: "a symbolic link among the source",
            files: &[],
            links: &["crates/atomos-ci/src/plan.rs"],
        },
        Case {
            name: "a symbolic link to a directory of modules",
            files: &[],
            links: &["crates/atomos-manual-build/src/manual"],
        },
        Case {
            name: "an include of a file that is no Rust",
            files: &[
                (
                    "crates/atomos-ci/src/plan.rs",
                    "fn f() { include!(\"plan.txt\"); }",
                ),
                (
                    "crates/atomos-ci/src/plan.txt",
                    "std::process::Command::new(\"git\")",
                ),
            ],
            links: &[],
        },
        Case {
            name: "an include of a crate's Rust the rule does not read",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "fn f() { std::include!(\"../../atomos-cli/benches/run.rs\"); }",
            )],
            links: &[],
        },
        Case {
            name: "an include of a path a macro makes",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "include!(concat!(env!(\"OUT_DIR\"), \"/plan.rs\"));",
            )],
            links: &[],
        },
        Case {
            name: "an include of a test's Rust",
            files: &[
                (
                    "crates/atomos-ci/src/plan.rs",
                    "include!(\"../tests/run.rs\");",
                ),
                ("crates/atomos-ci/tests/run.rs", "fn f() {}"),
            ],
            links: &[],
        },
        Case {
            name: "an include of the one module",
            files: &[("crates/atomos-ci/src/plan.rs", "include!(\"process.rs\");")],
            links: &[],
        },
        Case {
            name: "an include of an absolute path",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "include!(\"/tmp/plan.rs\");",
            )],
            links: &[],
        },
        Case {
            name: "an include that climbs above the root",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "include!(\"../../../../plan.rs\");",
            )],
            links: &[],
        },
        Case {
            name: "an include inside a macro's tokens",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "fn f() { run!(include!(\"plan.rs\")); }",
            )],
            links: &[],
        },
        Case {
            name: "a module taken from a file that is no Rust",
            files: &[(
                "crates/atomos-ci/src/lib.rs",
                "#[path = \"plan.txt\"]\nmod plan;",
            )],
            links: &[],
        },
        Case {
            name: "a module's path under an inline module",
            files: &[
                (
                    "crates/atomos-ci/src/lib.rs",
                    "mod outer { #[path = \"plan.rs\"] mod plan; }",
                ),
                ("crates/atomos-ci/src/plan.rs", "fn f() {}"),
            ],
            links: &[],
        },
        Case {
            name: "a module's path on an inline module",
            files: &[(
                "crates/atomos-ci/src/lib.rs",
                "#[path = \"elsewhere\"]\nmod outer { mod plan; }",
            )],
            links: &[],
        },
        Case {
            name: "a module's path that is no literal",
            files: &[("crates/atomos-ci/src/lib.rs", "#[path(plan)]\nmod plan;")],
            links: &[],
        },
        Case {
            name: "a module's path set under cfg_attr",
            files: &[(
                "crates/atomos-ci/src/lib.rs",
                "#[cfg_attr(unix, path = \"plan.rs\")]\nmod plan;",
            )],
            links: &[],
        },
        Case {
            name: "Command assembled by a macro after the process module",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "macro_rules! m { ($t:ident) => { std::process::$t::new(\"git\") }; }",
            )],
            links: &[],
        },
        Case {
            name: "the process module assembled by a macro",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "macro_rules! m { ($m:ident) => { ::std::$m::Command::new(\"git\") }; }",
            )],
            links: &[],
        },
        Case {
            name: "Command after a macro's variable",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "macro_rules! m { ($p:ident) => { $p::Command::new(\"git\") }; }",
            )],
            links: &[],
        },
        Case {
            name: "exec after a macro's variable",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "macro_rules! m { ($c:ident) => { $c::process::execv(p, a) }; }",
            )],
            links: &[],
        },
        Case {
            name: "a test of the crate's tests making std's command",
            files: &[(
                "crates/atomos-ci/tests/run.rs",
                "use std::process::Command;\nfn f() { Command::new(\"git\"); }",
            )],
            links: &[],
        },
        Case {
            name: "a test module making std's command",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "#[cfg(test)]\nmod tests { #[test] fn f() { std::process::Command::new(\"git\"); } }",
            )],
            links: &[],
        },
        Case {
            name: "a test function outside a test module making std's command",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "#[test]\nfn f() { std::process::Command::new(\"git\"); }",
            )],
            links: &[],
        },
        Case {
            name: "a test of the one module making std's command in a macro's tokens",
            files: &[(
                THE_MODULE,
                "#[cfg(test)]\nmod tests {\n    use std::process::*;\n    \
                 #[test] fn f() { run!(Command::new(\"git\")); }\n}",
            )],
            links: &[],
        },
    ],
    passers: &[
        Case {
            name: "the module itself",
            files: &[(
                THE_MODULE,
                "use std::process::Command;\nfn f() { Command::new(\"git\"); }",
            )],
            links: &[],
        },
        Case {
            name: "a test of the crate through the testkit",
            files: &[
                (
                    "crates/atomos-ci/src/plan.rs",
                    "#[cfg(test)]\nmod tests {\n    use std::process::Command;\n    \
                     use std::os::unix::process::CommandExt as _;\n    \
                     #[test] fn f() { let mut c: Command = atomos_testkit::run::command(\"git\"); \
                     c.process_group(0); }\n}",
                ),
                (
                    "crates/atomos-ci/tests/run.rs",
                    "use atomos_testkit::run;\nfn f() { run::cleared(\"git\"); \
                     atomos_ci::process::Program::new(\"git\"); }",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the names that start nothing",
            files: &[(
                "crates/atomos-xtask/src/main.rs",
                "use std::process::ExitCode;\nuse clap::Command;\nfn f() -> ExitCode { \
                 let _ = \"std::process::Command::new\"; let _ = Command::new(\"ci\"); \
                 std::process::exit(0) }",
            )],
            links: &[],
        },
        Case {
            name: "another crate",
            files: &[(
                "crates/atomos-cli/src/main.rs",
                "fn f() { std::process::Command::new(\"git\"); }",
            )],
            links: &[],
        },
        Case {
            name: "an include and a module of the crates' own Rust",
            files: &[
                (
                    "crates/atomos-ci/src/lib.rs",
                    "include!(\"generated.rs\");\n#[path = \"./other/../named.rs\"]\nmod named;\n\
                     #[cfg(unix)]\n#[cfg_attr(unix, allow(dead_code))]\nmod inline { mod plan; }\n\
                     #[cfg_attr(unix, inline)]\nfn f() {}",
                ),
                ("crates/atomos-ci/src/generated.rs", "fn g() {}"),
                ("crates/atomos-ci/src/named.rs", "fn h() {}"),
                (
                    "crates/atomos-ci/src/data.rs",
                    "const STYLE: &str = include_str!(\"../data/style.css\");",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a macro that assembles nothing that starts a program",
            files: &[(
                "crates/atomos-ci/src/plan.rs",
                "macro_rules! m {\n    ($t:ident) => { $t::new() };\n    ($v:expr) => { \
                 std::convert::identity($v) };\n    ($c:ident, $x:expr) => { $c::clone(&$x) };\n    \
                 ($m:ident) => { crate::$m::run() };\n}",
            )],
            links: &[],
        },
        Case {
            name: "a symbolic link among the tests",
            files: &[],
            links: &[
                "crates/atomos-ci/tests/data/fixture.rs",
                "crates/atomos-xtask/benches/data",
                "crates/atomos-conformance/examples/run.rs",
                "crates/atomos-cli/src/linked.rs",
            ],
        },
        Case {
            name: "what is not Rust",
            files: &[("crates/atomos-ci/data/plan.txt", "std::process::Command")],
            links: &[],
        },
    ],
};

/// Every place in the four crates' code, outside their tests and the one
/// module, that names a way to start a program, and every way the compiler
/// takes code the rule does not read.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings: Vec<Finding> = tree
        .links_under(PLACES)
        .filter(|link| {
            !["tests/", "benches/", "examples/"]
                .iter()
                .any(|tests| within_crate(link).starts_with(tests))
        })
        .map(|link| Finding {
            path: link.to_owned(),
            line: 0,
            column: 0,
            rule: PARAGRAPH,
            message: "is a symbolic link, which Cargo follows and the rule does not: what it \
                      points at would be compiled unread; write the file itself"
                .to_owned(),
        })
        .collect();
    // The files a module or an `include!` may be taken from: those the rule
    // reads itself.
    let readable: BTreeSet<&str> = tree
        .under(PLACES)
        .map(|(path, _)| path)
        .filter(|path| *path != THE_MODULE && is_production(path))
        .collect();
    for (path, bytes) in tree.under(PLACES) {
        let product = is_production(path);
        let tested = !product && is_test_file(path);
        if !product && !tested {
            continue;
        }
        match syntax::read(path, bytes, PARAGRAPH) {
            Err(finding) => findings.push(finding),
            Ok(file) => {
                let mut readings = vec![Reading::Tests { whole: tested }];
                if product && path != THE_MODULE {
                    readings.insert(0, Reading::Product);
                }
                for reading in readings {
                    let mut reader = Reader {
                        file: path,
                        readable: &readable,
                        reading,
                        within: 0,
                        inline: 0,
                        aliases: BTreeMap::new(),
                        glob: false,
                        foreign_glob: false,
                        places: Vec::new(),
                    };
                    reader.imports(&file.items);
                    reader.visit_file(&file);
                    findings.extend(reader.places.into_iter().map(|(line, column, message)| {
                        Finding {
                            path: path.to_owned(),
                            line,
                            column,
                            rule: PARAGRAPH,
                            message,
                        }
                    }));
                }
            }
        }
    }
    findings
}

/// Whether `path` is Rust of a crate's tests: a file of its `tests/`,
/// `benches/` or `examples/`.
fn is_test_file(path: &str) -> bool {
    std::path::Path::new(path)
        .extension()
        .is_some_and(|extension| extension == "rs")
        && ["tests/", "benches/", "examples/"]
            .iter()
            .any(|tests| within_crate(path).starts_with(tests))
}

/// What a file is read for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reading {
    /// The crates' own code, outside the tests: every way to start a
    /// program (§15.15).
    Product,
    /// The tests' code -- the whole file where `whole`, its test items
    /// otherwise: a command made other than by the testkit (§7).
    Tests {
        /// Whether the whole file is a test's.
        whole: bool,
    },
}

/// Where `target`, a path written in the file at `file`, leads from its
/// directory, as the compiler joins it; `None` for an absolute one, or one
/// that climbs above the repository's root.
fn joined(file: &str, target: &str) -> Option<String> {
    if target.starts_with('/') {
        return None;
    }
    let mut segments: Vec<&str> = file.split('/').collect();
    segments.pop();
    for segment in target.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop()?;
            }
            name => segments.push(name),
        }
    }
    Some(segments.join("/"))
}

/// What a file names, read.
struct Reader<'a> {
    /// The file, from the repository's root.
    file: &'a str,
    /// The files the rule reads, which a module or an `include!` may be
    /// taken from.
    readable: &'a BTreeSet<&'a str>,
    /// What the file is read for.
    reading: Reading,
    /// How many test items the visit is in.
    within: usize,
    /// How many inline modules the visit is in.
    inline: usize,
    /// Each name an import binds, and the path it stands for.
    aliases: BTreeMap<String, Vec<String>>,
    /// Whether every name of a process module is imported.
    glob: bool,
    /// Whether every name of a foreign crate's module is imported.
    foreign_glob: bool,
    /// The places that break the rule: line, column, and what is wrong
    /// there.
    places: Vec<(usize, usize, String)>,
}

impl Reader<'_> {
    /// The imports of `items` and of the modules among them: outside the
    /// tests for the product's reading, all of them for the tests'.
    fn imports(&mut self, items: &[syn::Item]) {
        for item in items {
            match item {
                syn::Item::Use(import) if self.reads(&import.attrs) => {
                    self.import(&import.tree, &mut Vec::new());
                }
                syn::Item::ExternCrate(external) if self.reads(&external.attrs) => {
                    if let Some((_, alias)) = &external.rename {
                        self.aliases
                            .insert(alias.to_string(), vec![external.ident.to_string()]);
                    }
                }
                syn::Item::Mod(module) if self.reads(&module.attrs) => {
                    if let Some((_, items)) = &module.content {
                        self.imports(items);
                    }
                }
                _ => {}
            }
        }
    }

    /// The names one import binds, under the path `above` it.
    fn import(&mut self, tree: &syn::UseTree, above: &mut Vec<String>) {
        match tree {
            syn::UseTree::Path(path) => {
                above.push(path.ident.to_string());
                self.import(&path.tree, above);
                above.pop();
            }
            syn::UseTree::Name(name) => {
                let mut full = above.clone();
                if name.ident != "self" {
                    full.push(name.ident.to_string());
                }
                let bound = full.last().cloned().unwrap_or_default();
                self.aliases.insert(bound, full);
            }
            syn::UseTree::Rename(rename) => {
                let mut full = above.clone();
                if rename.ident != "self" {
                    full.push(rename.ident.to_string());
                }
                self.aliases.insert(rename.rename.to_string(), full);
            }
            syn::UseTree::Glob(_) => {
                self.glob |= above.last().is_some_and(|last| last == "process");
                self.foreign_glob |= above.first().is_some_and(|first| is_foreign(first));
            }
            syn::UseTree::Group(group) => {
                for tree in &group.items {
                    self.import(tree, above);
                }
            }
        }
    }

    /// Whether an item of `attributes` is read: every one for the tests'
    /// reading, the product's own for the product's.
    fn reads(&self, attributes: &[syn::Attribute]) -> bool {
        self.reading != Reading::Product || !is_test(attributes)
    }

    /// `segments` with its first resolved through the imports, as far as
    /// they go.
    fn resolved(&self, segments: &[String]) -> Vec<String> {
        let mut full = segments.to_vec();
        for _ in 0..8 {
            let Some(first) = full.first() else { break };
            match self.aliases.get(first) {
                Some(path) if path.first() != Some(first) || path.len() > 1 => {
                    full.splice(0..1, path.iter().cloned());
                }
                _ => break,
            }
        }
        full
    }

    /// What `segments` name that starts a program, if anything.
    fn starter(&self, segments: &[String]) -> Option<String> {
        let full = self.resolved(segments);
        let globbed = (self.glob && full.first().is_some_and(|first| first == "Command"))
            || (self.foreign_glob && matches!(full.as_slice(), [only] if is_starter(only)));
        (starts(&full) || globbed).then(|| full.join("::"))
    }

    /// `message` noted at `span`.
    fn found(&mut self, span: proc_macro2::Span, message: String) {
        let (line, column) = syntax::place(span);
        self.places.push((line, column, message));
    }

    /// A path at `span` naming `segments`, noted where it starts a program
    /// -- in a test, where it makes std's command.
    fn note(&mut self, segments: &[String], span: proc_macro2::Span) {
        match self.reading {
            Reading::Product => {
                if let Some(named) = self.starter(segments) {
                    self.found(span, starting(&named));
                }
            }
            Reading::Tests { whole } => {
                let full = self.resolved(segments);
                let globbed =
                    self.glob && full.starts_with(&["Command".to_owned(), "new".to_owned()]);
                if (whole || self.within > 0) && (makes(&full) || globbed) {
                    self.found(span, making(&full.join("::")));
                }
            }
        }
    }

    /// Code the compiler takes from `target`, as the file at `span` says
    /// with `how`, noted unless it is a file the rule reads itself: `None`
    /// for a path the rule cannot follow.
    fn follow(&mut self, how: &str, target: Option<String>, span: proc_macro2::Span) {
        if self.reading != Reading::Product {
            return;
        }
        let message = match target {
            Some(target)
                if joined(self.file, &target)
                    .is_some_and(|path| self.readable.contains(path.as_str())) =>
            {
                return;
            }
            Some(target) => format!(
                "{how} {target:?}, which is no Rust of the crates the rule reads: the compiler \
                 would take code from it unread; write it as a module of the crate"
            ),
            None => format!(
                "{how} a path the rule cannot follow -- one a macro makes, or a module's under \
                 an inline module; write it as a module of the crate"
            ),
        };
        self.found(span, message);
    }

    /// A run of a path's segments a macro's tokens spell, ended: noted
    /// where it starts a program. A run that starts with the macro's
    /// variable -- `$p::Command` -- is the caller's path, which the rule
    /// cannot read: noted where what follows the variable starts one --
    /// but for `clone`, which `Clone`'s method shares.
    fn ended(&mut self, run: &mut Vec<String>, span: proc_macro2::Span, variable: bool) {
        let ended = std::mem::take(run);
        if !variable {
            self.note(&ended, span);
        } else if self.reading == Reading::Product
            && ended.iter().skip(1).any(|segment| {
                segment == "Command"
                    || segment == "CommandExt"
                    || (segment != "clone" && is_starter(segment))
            })
        {
            self.found(span, starting(&format!("${}", ended.join("::"))));
        }
    }

    /// A path `run` continued by a macro's variable -- `std::process::$t`
    /// -- noted where it is the standard library's, a foreign crate's, or a
    /// process module's: what it names is assembled where the macro is
    /// used, and the rule cannot read it.
    fn assembled(&mut self, run: &[String], span: proc_macro2::Span) {
        if self.reading != Reading::Product {
            return;
        }
        let full = self.resolved(run);
        let rooted = full
            .first()
            .is_some_and(|first| matches!(first.as_str(), "std" | "core") || is_foreign(first))
            || full.iter().any(|segment| segment == "process");
        if rooted {
            let message = format!(
                "assembles a path from a macro's variable after {}::, which the rule cannot \
                 read; name the path whole",
                full.join("::")
            );
            self.found(span, message);
        }
    }

    /// The paths a macro's tokens spell -- `a::b::c` runs of identifiers --
    /// each noted; a path continued by the macro's variable, and an
    /// `include!` among them, which the rule cannot follow, too.
    fn tokens(&mut self, stream: proc_macro2::TokenStream) {
        let mut run: Vec<String> = Vec::new();
        let mut start = proc_macro2::Span::call_site();
        let mut colons = 0;
        // Whether the last token was `$`, and whether the run starts with
        // the variable it marks.
        let mut dollar = false;
        let mut variable = false;
        for token in stream {
            match token {
                proc_macro2::TokenTree::Ident(ident) => {
                    if colons != 2 && !run.is_empty() {
                        self.ended(&mut run, start, variable);
                    }
                    if run.is_empty() {
                        start = ident.span();
                        variable = dollar;
                    }
                    run.push(ident.to_string());
                    colons = 0;
                    dollar = false;
                }
                proc_macro2::TokenTree::Punct(punct) if punct.as_char() == ':' => colons += 1,
                proc_macro2::TokenTree::Punct(punct) if punct.as_char() == '$' => {
                    if colons == 2 && !run.is_empty() {
                        self.assembled(&run, start);
                    }
                    self.ended(&mut run, start, variable);
                    colons = 0;
                    dollar = true;
                }
                other => {
                    if matches!(&other, proc_macro2::TokenTree::Punct(punct) if punct.as_char() == '!')
                        && run.last().is_some_and(|last| last == "include")
                    {
                        self.follow("includes", None, start);
                    }
                    self.ended(&mut run, start, variable);
                    colons = 0;
                    dollar = false;
                    if let proc_macro2::TokenTree::Group(group) = other {
                        self.tokens(group.stream());
                    }
                }
            }
        }
        self.ended(&mut run, start, variable);
    }
}

impl Reader<'_> {
    /// An item of `attributes` visited by `visit` where it is read, a test
    /// item counted as one while it is.
    fn entered(&mut self, attributes: &[syn::Attribute], visit: impl FnOnce(&mut Self)) {
        let test = is_test(attributes);
        if self.reading == Reading::Product && test {
            return;
        }
        self.within += usize::from(test);
        visit(self);
        self.within -= usize::from(test);
    }
}

/// The text of a string literal `expression` is, if it is one.
fn literal(expression: &syn::Expr) -> Option<String> {
    match expression {
        syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Str(text),
            ..
        }) => Some(text.value()),
        _ => None,
    }
}

impl<'ast> Visit<'ast> for Reader<'_> {
    fn visit_item(&mut self, item: &'ast syn::Item) {
        let attributes = match item {
            syn::Item::Fn(item) => &item.attrs,
            syn::Item::Mod(item) => &item.attrs,
            syn::Item::Impl(item) => &item.attrs,
            syn::Item::Use(item) => &item.attrs,
            syn::Item::Const(item) => &item.attrs,
            syn::Item::Static(item) => &item.attrs,
            syn::Item::Struct(item) => &item.attrs,
            syn::Item::Enum(item) => &item.attrs,
            syn::Item::Trait(item) => &item.attrs,
            syn::Item::Macro(item) => &item.attrs,
            _ => return syn::visit::visit_item(self, item),
        };
        self.entered(attributes, |reader| syn::visit::visit_item(reader, item));
    }

    fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
        self.entered(&function.attrs, |reader| {
            syn::visit::visit_impl_item_fn(reader, function);
        });
    }

    fn visit_item_use(&mut self, import: &'ast syn::ItemUse) {
        if self.reading != Reading::Product {
            return;
        }
        let mut paths = Vec::new();
        flattened(&import.tree, &mut Vec::new(), &mut paths);
        for path in paths {
            // An import is read as written, not through the imports.
            let full: Vec<String> = path.iter().map(|(segment, _)| segment.clone()).collect();
            if starts(&full) {
                // Where the path starts: a path that starts a program has
                // two segments at least.
                let start = path
                    .first()
                    .map_or(proc_macro2::Span::call_site(), |(_, span)| *span);
                self.found(start, starting(&full.join("::")));
            }
        }
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        let segments: Vec<String> = path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect();
        let span = path
            .leading_colon
            .as_ref()
            .map(|colons| colons.spans[0])
            .or_else(|| path.segments.first().map(|segment| segment.ident.span()))
            .unwrap_or_else(proc_macro2::Span::call_site);
        self.note(&segments, span);
        syn::visit::visit_path(self, path);
    }

    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        for attribute in &module.attrs {
            let span = attribute.pound_token.span;
            if attribute.path().is_ident("path") {
                // Under an inline module, or on one, a module's path is
                // read from a directory the inline modules name: not
                // followed.
                let target = match &attribute.meta {
                    syn::Meta::NameValue(pair) => literal(&pair.value),
                    _ => None,
                }
                .filter(|_| self.inline == 0 && module.content.is_none());
                self.follow("takes its module from", target, span);
            } else if attribute.path().is_ident("cfg_attr")
                && let syn::Meta::List(list) = &attribute.meta
                && list.tokens.clone().into_iter().any(|token| {
                    matches!(token, proc_macro2::TokenTree::Ident(ident) if ident == "path")
                })
            {
                self.follow("takes its module from", None, span);
            }
        }
        let inline = module.content.is_some();
        self.inline += usize::from(inline);
        syn::visit::visit_item_mod(self, module);
        self.inline -= usize::from(inline);
    }

    fn visit_macro(&mut self, invoked: &'ast syn::Macro) {
        if invoked
            .path
            .segments
            .last()
            .is_some_and(|segment| segment.ident == "include")
        {
            let target = invoked.parse_body::<syn::Expr>().ok();
            let span = invoked
                .path
                .segments
                .first()
                .map_or_else(proc_macro2::Span::call_site, |segment| segment.ident.span());
            self.follow("includes", target.as_ref().and_then(literal), span);
        }
        self.tokens(invoked.tokens.clone());
        syn::visit::visit_macro(self, invoked);
    }
}

/// A path an import names, each segment where it is written.
type Written = Vec<(String, proc_macro2::Span)>;

/// Every path an import names, written out: `a::{b, c as d}` is `a::b` and
/// `a::c`.
fn flattened(tree: &syn::UseTree, above: &mut Written, paths: &mut Vec<Written>) {
    match tree {
        syn::UseTree::Path(path) => {
            above.push((path.ident.to_string(), path.ident.span()));
            flattened(&path.tree, above, paths);
            above.pop();
        }
        syn::UseTree::Name(syn::UseName { ident, .. })
        | syn::UseTree::Rename(syn::UseRename { ident, .. }) => {
            let mut full = above.clone();
            full.push((ident.to_string(), ident.span()));
            paths.push(full);
        }
        syn::UseTree::Glob(_) => paths.push(above.clone()),
        syn::UseTree::Group(group) => {
            for tree in &group.items {
                flattened(tree, above, paths);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::RULE;
    use crate::Tree;

    #[test]
    fn a_finding_names_its_place_and_what_it_names() {
        let found = (RULE.check)(&RULE.breakers[1].tree());
        let said: Vec<String> = found.iter().map(ToString::to_string).collect();
        assert_eq!(
            said,
            [
                "crates/atomos-xtask/src/main.rs:1:5: names std::process::Command, which starts a \
                 program; only atomos_ci::process starts one (\u{a7}3, \u{a7}15.15): ask it (\u{a7}15.15)",
                "crates/atomos-xtask/src/main.rs:2:10: names std::process::Command::new, which \
                 starts a program; only atomos_ci::process starts one (\u{a7}3, \u{a7}15.15): ask it (\u{a7}15.15)",
            ]
        );
    }

    #[test]
    fn every_kind_of_item_and_import_is_read() {
        let mut tree = Tree::new();
        tree.insert(
            "crates/atomos-ci/src/b.rs",
            "extern crate alloc;\nmod elsewhere;\nuse std::process::{self};\n\
             #[inline] fn f() {}\n#[doc = \"c\"] const C: u8 = 0;\n\
             #[doc = \"s\"] static S: u8 = 0;\n#[derive(Debug)] struct T;\n\
             #[derive(Debug)] enum E {}\n#[doc = \"t\"] trait U {}\n\
             #[doc = \"m\"] macro_rules! m { () => {} }\n\
             #[doc = \"i\"] impl T { fn g() { m!(a b); } #[test] fn h() { process::Command::new(\"x\"); } }\n\
             #[cfg(test)] impl T { fn k() { process::Command::new(\"x\"); } }\n\
             #[doc = \"u\"] use libc::fork;\n\
             fn l() { ::std::process::Command::new(\"x\"); }\n\
             union V { a: u8 }\n",
        );
        let found: Vec<(usize, usize)> = (RULE.check)(&tree)
            .iter()
            .map(|finding| (finding.line, finding.column))
            .collect();
        // The product's: `use libc::fork` where `libc` starts, and the
        // path from its leading colons. Then the tests': the test function's
        // command and the test impl's, each where its path starts.
        assert_eq!(found, [(13, 18), (14, 10), (11, 60), (12, 32)]);
    }

    #[test]
    fn an_import_that_names_itself_resolves_to_nothing_further() {
        let mut tree = Tree::new();
        tree.insert(
            "crates/atomos-ci/src/a.rs",
            "use process;\nuse self::x as x;\nextern crate core as c;\nfn f() { process::Exit; x::y; c::z; }\nmod m { use std::process::Command as D; }",
        );
        let found = (RULE.check)(&tree);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].line, 5);
    }

    /// What each breaker past the first eleven is found for: its name, and
    /// how the finding's message starts.
    const FOUND_FOR: &[(&str, &str)] = &[
        (
            "exec of atomos's own system calls",
            "names atomos_syscall::process::execv,",
        ),
        (
            "exec of a crate of atomos_syscall's name, renamed",
            "names atomos_syscall_core::process::execv,",
        ),
        (
            "the raw system call, by its number's name",
            "names libc::SYS_execve,",
        ),
        ("the raw system call itself", "names libc::syscall,"),
        ("every name of the C library imported", "names execv,"),
        (
            "a module under src/tests",
            "names std::process::Command::new,",
        ),
        (
            "a module under src/examples",
            "names std::process::Command::new,",
        ),
        (
            "a module under src/benches",
            "names std::process::Command::new,",
        ),
        ("a symbolic link among the source", "is a symbolic link,"),
        (
            "a symbolic link to a directory of modules",
            "is a symbolic link,",
        ),
        (
            "an include of a file that is no Rust",
            "includes \"plan.txt\",",
        ),
        (
            "an include of a crate's Rust the rule does not read",
            "includes \"../../atomos-cli/benches/run.rs\",",
        ),
        (
            "an include of a path a macro makes",
            "includes a path the rule cannot follow",
        ),
        (
            "an include of a test's Rust",
            "includes \"../tests/run.rs\",",
        ),
        ("an include of the one module", "includes \"process.rs\","),
        (
            "an include of an absolute path",
            "includes \"/tmp/plan.rs\",",
        ),
        (
            "an include that climbs above the root",
            "includes \"../../../../plan.rs\",",
        ),
        (
            "an include inside a macro's tokens",
            "includes a path the rule cannot follow",
        ),
        (
            "a module taken from a file that is no Rust",
            "takes its module from \"plan.txt\",",
        ),
        (
            "a module's path under an inline module",
            "takes its module from a path the rule cannot follow",
        ),
        (
            "a module's path on an inline module",
            "takes its module from a path the rule cannot follow",
        ),
        (
            "a module's path that is no literal",
            "takes its module from a path the rule cannot follow",
        ),
        (
            "a module's path set under cfg_attr",
            "takes its module from a path the rule cannot follow",
        ),
        (
            "Command assembled by a macro after the process module",
            "assembles a path from a macro's variable after std::process::,",
        ),
        (
            "the process module assembled by a macro",
            "assembles a path from a macro's variable after std::,",
        ),
        (
            "Command after a macro's variable",
            "names $p::Command::new,",
        ),
        ("exec after a macro's variable", "names $c::process::execv,"),
        (
            "a test of the crate's tests making std's command",
            "names std::process::Command::new in a test,",
        ),
        (
            "a test module making std's command",
            "names std::process::Command::new in a test,",
        ),
        (
            "a test function outside a test module making std's command",
            "names std::process::Command::new in a test,",
        ),
        (
            "a test of the one module making std's command in a macro's tokens",
            "names Command::new in a test,",
        ),
    ];

    #[test]
    fn each_breaker_is_found_for_what_it_breaks_not_for_being_unread() {
        for breaker in RULE.breakers {
            let found = (RULE.check)(&breaker.tree());
            let unread = found
                .iter()
                .any(|finding| finding.message.starts_with("is no Rust the rule can read"));
            assert_eq!(
                unread,
                breaker.name == "a file that does not parse",
                "{}: {found:?}",
                breaker.name
            );
        }
        assert_eq!(RULE.breakers.len(), 11 + FOUND_FOR.len());
        for (breaker, (name, starts)) in RULE.breakers[11..].iter().zip(FOUND_FOR) {
            assert_eq!(breaker.name, *name);
            let found = (RULE.check)(&breaker.tree());
            assert!(
                found
                    .iter()
                    .any(|finding| finding.message.starts_with(starts)),
                "{name}: {found:?}"
            );
        }
    }

    #[test]
    fn a_link_a_module_and_an_include_are_found_where_they_are_written() {
        let mut tree = Tree::new();
        tree.insert(
            "crates/atomos-ci/src/lib.rs",
            "fn f() {}\n  #[path = \"x.txt\"] mod x;\nfn g() { m!(include!(\"y\")); }\n",
        );
        tree.insert_link("crates/atomos-ci/build.rs");
        let found: Vec<(String, usize, usize)> = (RULE.check)(&tree)
            .into_iter()
            .map(|finding| (finding.path, finding.line, finding.column))
            .collect();
        assert_eq!(
            found,
            [
                ("crates/atomos-ci/build.rs".to_owned(), 0, 0),
                ("crates/atomos-ci/src/lib.rs".to_owned(), 2, 3),
                ("crates/atomos-ci/src/lib.rs".to_owned(), 3, 13),
            ]
        );
    }
}
