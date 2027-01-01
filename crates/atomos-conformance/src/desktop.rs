// SPDX-License-Identifier: Apache-2.0

//! The atomos Desktop's rules over what the index holds.
//!
//! - **The rulebook's §23**: every app built on the kit -- a crate whose
//!   own `[dependencies]` name `atomos-desktop-kit`, the test kit aside --
//!   is held to the interaction patterns by the test kit's call,
//!   `atomos_desktop_testkit::conformance::violations`, and to the smallest
//!   size in each language it ships by its second,
//!   `atomos_desktop_testkit::conformance::every_language` (R23.7), which
//!   its tests make, so that no app picks the checks it passes and no new
//!   app is left out. The session's components on the kit that are no apps are named
//!   ([`COMPONENTS`]), each with why. And Help opens the manual where a
//!   desktop session's module lays it: the kit, which depends on nothing of
//!   atomos (decision 0103), and the configuration name the directory each,
//!   and name the same one.
//! - **The rulebook's R9.5**: every app ships the desktop's languages, the
//!   one list `atomos_gettext::languages` keeps (D-20261227-2016):
//!   its `po/LINGUAS`, read by the one reader of the list, names exactly
//!   them in their order, and its `po/` holds a catalogue of each of them
//!   and of no other language.
//! - **The rulebook's R13.4**: a program on GTK -- a crate whose own
//!   `[dependencies]` name GTK or libadwaita, with a binary's root of
//!   Cargo's (`src/main.rs`, `src/bin/`) -- makes the kit's writer of GLib's
//!   messages, `atomos_desktop_kit::journal::library::install`, the first
//!   statement of its `main`, so that what GTK and the libraries under it
//!   say is an entry of the program's journal from the first message on
//!   (decision 0256). A crate that names GTK only for its tests is no
//!   program on GTK.
//! - **The rulebook's R23.13**: the compositor alone keeps a window's
//!   place, size and state (decision 0361): no app's settings schema --
//!   a `crates/<app>/data/*.gschema.xml` -- holds a key of its window's
//!   size ([`SIZE_KEYS`]), GNOME's names for them.

use crate::{
    Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree, syntax,
    workspace,
};

/// The id of [`CONFORMANCE_RULE`] (decision 0279).
const CONFORMANCE: &str = "R15.3";

/// The id of [`LANGUAGES_RULE`] (decision 0279).
const LANGUAGES: &str = "R9.5";

/// The rulebook's R13.4.
const INSTALLED: &str = "R13.4";

/// GTK and libadwaita, by their packages' names: a program that links
/// either logs through GLib.
const ON_GTK: [&str; 2] = ["gtk4", "libadwaita"];

/// The call a program on GTK makes first in `main`, by its path's words.
const INSTALL: [&str; 4] = ["atomos_desktop_kit", "journal", "library", "install"];
/// The rulebook's R23.13.
const WINDOW_STATE: &str = "R23.13";

/// The keys GNOME's apps keep their window's size in, which the compositor
/// keeps of every window now.
const SIZE_KEYS: [&str; 3] = ["window-width", "window-height", "window-maximized"];

/// The kit, whose apps the rule finds by their dependency on it.
const KIT: &str = "atomos-desktop-kit";

/// The test kit, which depends on the kit and is no app.
const TEST_KIT: &str = "crates/atomos-desktop-testkit";

/// The session's components on the kit that are no apps, by their
/// directories: the polkit agent has no window of an app's, no menu, no
/// entry and no help (decision 0244); the apps' microphones are a library
/// of the Sound Recorder's and the Camera's, with no window, whose own
/// conformance calls hold the windows that show them (decision 0266); the
/// greeter is the login screen, which has none either, and the login client
/// is no program but the prompt the greeter and the lock screen show.
const COMPONENTS: [&str; 4] = [
    "crates/atomos-polkit-agent",
    "crates/atomos-microphones",
    "crates/atomos-greeter",
    "crates/atomos-login-client",
];

/// The calls an app's tests make, each with what it holds the app to.
const CALLS: [(&str, &str); 2] = [
    (
        "conformance::violations(",
        "the rulebook's interaction patterns",
    ),
    (
        "conformance::every_language(",
        "the smallest size in each language it ships (R23.7)",
    ),
];

/// Where the kit's Help opens the manual, and its line's beginning.
const HELP: (&str, &str) = (
    "crates/atomos-desktop-kit/src/help.rs",
    "pub const DIRECTORY: &str = \"",
);

/// Where a desktop session's module lays the manual, and its line's
/// beginning.
const LAID: (&str, &str) = (
    "crates/atomos-config/src/schema/desktop.rs",
    "pub const MANUAL: &str = \"",
);

/// The directory a constant of the line beginning `start`, closed by `";`,
/// names in the file at `path`.
fn constant(tree: &Tree, (path, start): (&str, &str)) -> String {
    tree.file(path)
        .map(String::from_utf8_lossy)
        .and_then(|text| {
            text.lines().find_map(|line| {
                line.strip_prefix(start)
                    .and_then(|rest| rest.strip_suffix("\";"))
                    .map(str::to_owned)
            })
        })
        .unwrap_or_default()
}

/// Every app on the kit whose tests make no conformance call, and the
/// manual's directory if the kit and the session name two.
fn conformance(tree: &Tree) -> Vec<Finding> {
    let workspace = workspace::read(tree);
    let mut findings = Vec::new();
    for member in &workspace.members {
        let on_kit = workspace
            .linked(member)
            .iter()
            .any(|(kind, package)| *kind == "normal" && package == KIT);
        if !on_kit
            || member.directory == TEST_KIT
            || COMPONENTS.contains(&member.directory.as_str())
        {
            continue;
        }
        let tests = format!("{}/tests/", member.directory);
        for (call, holds) in CALLS {
            let made = tree
                .under(&[tests.as_str()])
                .any(|(_, bytes)| String::from_utf8_lossy(bytes).contains(call));
            if !made {
                findings.push(Finding {
                    path: member.path(),
                    line: 0,
                    column: 0,
                    rule: CONFORMANCE,
                    message: format!(
                        "{} is an app on the desktop's kit, and its tests make no \
                         atomos_desktop_testkit::{} call, which holds it to {holds}: call it \
                         on the app's main views in its window tests, and assert the list empty \
                         -- or the exact departures a later step removes, said beside it",
                        member.directory,
                        call.trim_end_matches('(')
                    ),
                });
            }
        }
    }
    let (kit, laid) = (constant(tree, HELP), constant(tree, LAID));
    if kit.is_empty() || kit != laid {
        findings.push(Finding {
            path: HELP.0.to_owned(),
            line: 0,
            column: 0,
            rule: CONFORMANCE,
            message: format!(
                "the desktop's Help opens the manual at '{kit}' (atomos-desktop-kit's \
                 help::DIRECTORY), and a desktop session lays it at '{laid}' (atomos-config's \
                 schema::desktop::MANUAL): name one directory in both"
            ),
        });
    }
    findings
}

/// Whether `source`, a path from a crate's `src/`, is a binary's root as
/// Cargo finds one: `main.rs`, `bin/<name>.rs` or `bin/<name>/main.rs`.
fn is_binary_root(source: &str) -> bool {
    match source.strip_prefix("bin/") {
        None => source == "main.rs",
        Some(binary) => match binary.split_once('/') {
            None => syntax::has_extension(binary, "rs"),
            Some((_, file)) => file == "main.rs",
        },
    }
}

/// Whether `statement` is the call of the kit's writer of GLib's messages,
/// by its whole path.
fn installs(statement: &syn::Stmt) -> bool {
    let syn::Stmt::Expr(syn::Expr::Call(call), _) = statement else {
        return false;
    };
    matches!(&*call.func, syn::Expr::Path(function) if function.qself.is_none()
        && function.path.leading_colon.is_none()
        && function
            .path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .eq(INSTALL))
}

/// Every binary's root of a program on GTK whose `main` does not install
/// the kit's writer of GLib's messages first.
fn installed(tree: &Tree) -> Vec<Finding> {
    let workspace = workspace::read(tree);
    let mut findings = Vec::new();
    for member in &workspace.members {
        let on_gtk = workspace
            .linked(member)
            .iter()
            .any(|(kind, package)| *kind == "normal" && ON_GTK.contains(&package.as_str()));
        if !on_gtk {
            continue;
        }
        let source = format!("{}/src/", member.directory);
        let places = [source.as_str()];
        let roots = tree.under(&places).filter(|(path, _)| {
            path.strip_prefix(source.as_str())
                .is_some_and(is_binary_root)
        });
        for (path, bytes) in roots {
            let file = match syntax::read(path, bytes, INSTALLED) {
                Ok(file) => file,
                Err(unread) => {
                    findings.push(unread);
                    continue;
                }
            };
            let main = file.items.iter().find_map(|item| match item {
                syn::Item::Fn(function) if function.sig.ident == "main" => Some(function),
                _ => None,
            });
            if main.is_some_and(|main| main.block.stmts.first().is_some_and(installs)) {
                continue;
            }
            let (line, column) = main.map_or((0, 0), |main| syntax::place(main.sig.ident.span()));
            findings.push(Finding {
                path: path.to_owned(),
                line,
                column,
                rule: INSTALLED,
                message: format!(
                    "is a program of {}, which links GTK, and its main does not call \
                     atomos_desktop_kit::journal::library::install first: make \
                     `atomos_desktop_kit::journal::library::install(atomos_journal::Process);` \
                     its first statement, so that what GTK and the libraries under it say is an \
                     entry of the program's journal (decision 0256)",
                    member.name
                ),
            });
        }
    }
    findings
}

/// The app whose `po/<name>` `path` is, the name matching `name`: its
/// crate's folder, `crates/<app>/po/<name>` before the move and
/// `crates/<place>/<app>/po/<name>` after it.
fn in_po(path: &str, name: impl Fn(&str) -> bool) -> Option<&str> {
    let app = crate::domains::in_crate(path)?;
    let file = app.within.strip_prefix("po/")?;
    (!file.contains('/') && name(file)).then_some(app.folder)
}

/// An app's `po/` directory, as the tree holds it.
#[derive(Default)]
struct Po<'a> {
    /// Its `LINGUAS`: the path and the text.
    linguas: Option<(&'a str, String)>,
    /// Its catalogues: each path and the language its stem names.
    catalogues: Vec<(&'a str, &'a str)>,
}

/// Every app's `po/LINGUAS` that names otherwise than the desktop's
/// languages in their order, or is missing beside catalogues; every
/// catalogue of a language the desktop does not speak; and every language
/// of the desktop's an app has no catalogue of.
fn languages(tree: &Tree) -> Vec<Finding> {
    let desktop: Vec<&str> = atomos_gettext::languages::catalogued().collect();
    let mut apps: std::collections::BTreeMap<&str, Po<'_>> = std::collections::BTreeMap::new();
    for (path, bytes) in tree.under(&["crates/"]) {
        if let Some(app) = in_po(path, |file| file == "LINGUAS") {
            apps.entry(app).or_default().linguas =
                Some((path, String::from_utf8_lossy(bytes).into_owned()));
        } else if let Some(app) = in_po(path, |file| crate::syntax::has_extension(file, "po")) {
            let language = path
                .rsplit('/')
                .next()
                .and_then(|file| file.strip_suffix(".po"))
                .unwrap_or_default();
            apps.entry(app)
                .or_default()
                .catalogues
                .push((path, language));
        }
    }
    let finding = |path: &str, message: String| Finding {
        path: path.to_owned(),
        line: 0,
        column: 0,
        rule: LANGUAGES,
        message,
    };
    let mut findings = Vec::new();
    for (app, po) in apps {
        let bless =
            format!("write it with `cargo xtask build golden --package {app} --test translations`");
        match &po.linguas {
            None => findings.push(finding(
                po.catalogues.first().map_or(app, |(path, _)| path),
                format!(
                    "{app} has catalogues and no po/LINGUAS, the list of the desktop's languages \
                     it ships: {bless}"
                ),
            )),
            Some((path, text)) => {
                let listed = atomos_gettext::languages::listed(text);
                if listed != desktop {
                    findings.push(finding(
                        path,
                        format!(
                            "names {listed:?}, where every app ships the desktop's languages, \
                             {desktop:?} (atomos_gettext::languages, D-20261227-2016): {bless}"
                        ),
                    ));
                }
                for language in desktop.iter().filter(|language| {
                    !po.catalogues
                        .iter()
                        .any(|(_, catalogued)| catalogued == *language)
                }) {
                    findings.push(finding(
                        path,
                        format!(
                            "{app} has no catalogue of {language}, a language of the desktop's: \
                             translate every message into it, po/{language}.po"
                        ),
                    ));
                }
            }
        }
        for (path, language) in &po.catalogues {
            if !desktop.contains(language) {
                findings.push(finding(
                    path,
                    format!(
                        "is a catalogue of {language:?}, which the desktop does not speak \
                         (atomos_gettext::languages, D-20261227-2016): delete it"
                    ),
                ));
            }
        }
    }
    findings
}

/// Whether `path` is an app's settings schema: a
/// `crates/<app>/data/<name>.gschema.xml`.
fn is_schema(path: &str) -> bool {
    path.strip_prefix("crates/")
        .and_then(|rest| rest.split_once("/data/"))
        .is_some_and(|(app, file)| {
            !app.contains('/') && !file.contains('/') && file.ends_with(".gschema.xml")
        })
}

/// Every key of an app's settings schema that keeps its window's size.
fn window_state(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(&["crates/"]).filter(|(path, _)| is_schema(path)) {
        let text = String::from_utf8_lossy(bytes);
        for (number, line) in text.lines().enumerate() {
            for key in SIZE_KEYS {
                let Some(column) = line.find(&format!("name=\"{key}\"")) else {
                    continue;
                };
                if !line.contains("<key") {
                    continue;
                }
                findings.push(Finding {
                    path: path.to_owned(),
                    line: number + 1,
                    column: column + 1,
                    rule: WINDOW_STATE,
                    message: format!(
                        "the key {key} keeps the app's window's size in its settings, which the \
                         compositor keeps of every window (decision 0361): take the key out, and \
                         let the window open at its default size"
                    ),
                });
            }
        }
    }
    findings
}

/// The kit's two constants, naming one directory.
const CONSTANTS: [(&str, &str); 2] = [
    (
        HELP.0,
        "//! Help.\npub const DIRECTORY: &str = \"/usr/share/doc/atomos/html\";\n",
    ),
    (
        LAID.0,
        "//! The desktop.\npub const MANUAL: &str = \"/usr/share/doc/atomos/html\";\n",
    ),
];

/// A workspace of the kit, its test kit, an app, the polkit agent and the
/// greeter.
const ON_THE_KIT: [(&str, &str); 6] = [
    (
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/atomos-desktop-kit\", \"crates/atomos-desktop-testkit\", \
         \"crates/atomos-alpha\", \"crates/atomos-polkit-agent\", \"crates/atomos-greeter\"]\n",
    ),
    (
        "crates/atomos-desktop-kit/Cargo.toml",
        "[package]\nname = \"atomos-desktop-kit\"\n",
    ),
    (
        "crates/atomos-desktop-testkit/Cargo.toml",
        "[package]\nname = \"atomos-desktop-testkit\"\n[dependencies]\natomos-desktop-kit.workspace = true\n",
    ),
    (
        "crates/atomos-alpha/Cargo.toml",
        "[package]\nname = \"atomos-alpha\"\n[dependencies]\natomos-desktop-kit = { workspace = true }\n\
         [dev-dependencies]\natomos-desktop-testkit = { workspace = true }\n",
    ),
    (
        "crates/atomos-polkit-agent/Cargo.toml",
        "[package]\nname = \"atomos-polkit-agent\"\n[dependencies]\natomos-desktop-kit = { workspace = true }\n",
    ),
    (
        "crates/atomos-greeter/Cargo.toml",
        "[package]\nname = \"atomos-greeter\"\n[dependencies]\natomos-desktop-kit = { workspace = true }\n",
    ),
];

/// The rulebook's §23.
pub(crate) const CONFORMANCE_RULE: Rule = Rule {
    id: CONFORMANCE,
    statement: "every app on the desktop's kit is held to the rulebook by the test kit's \
            conformance calls, and Help opens the manual where a desktop session lays it",
    verifies: &["REQ-CI-48"],
    // Positive (decision 0279): every app of the workspace matched to each
    // call its tests make; two constants matched to each other.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: &["Cargo.toml", "crates/"],
    reads: Reads::Text,
    check: conformance,
    breakers: Cases::of(&[
        Breaker {
            name: "an app whose tests make no conformance call",
            files: &[
                ON_THE_KIT[0],
                ON_THE_KIT[1],
                ON_THE_KIT[2],
                ON_THE_KIT[3],
                ON_THE_KIT[4],
                ON_THE_KIT[5],
                CONSTANTS[0],
                CONSTANTS[1],
                (
                    "crates/atomos-alpha/tests/window.rs",
                    "// conformance is asked elsewhere\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/Cargo.toml",
                    line: 0,
                    says: "is an app on the desktop's kit, and its tests make no",
                },
                Expected {
                    path: "crates/atomos-alpha/Cargo.toml",
                    line: 0,
                    says: "crates/atomos-alpha is an app on the desktop's kit, and its tests make no atomos_desktop_testkit::conformance::every_language call, which holds it to the",
                },
            ]),
        },
        Breaker {
            name: "Help and the session naming two directories",
            files: &[
                CONSTANTS[0],
                (
                    LAID.0,
                    "pub const MANUAL: &str = \"/usr/share/doc/atomos\";\n",
                ),
                ("Cargo.toml", "[workspace]\nmembers = []\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-desktop-kit/src/help.rs",
                line: 0,
                says: "the desktop's Help opens the manual at '/usr/share/doc/atomos/html' (atomos-desktop-kit's help::DIRECTORY), and a desktop session lays it at",
            }]),
        },
        Breaker {
            name: "an app whose tests hold it to the patterns and to no language",
            files: &[
                ON_THE_KIT[0],
                ON_THE_KIT[1],
                ON_THE_KIT[2],
                ON_THE_KIT[3],
                ON_THE_KIT[4],
                ON_THE_KIT[5],
                CONSTANTS[0],
                CONSTANTS[1],
                (
                    "crates/atomos-alpha/tests/window.rs",
                    "let found = atomos_desktop_testkit::conformance::violations(&window);\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/Cargo.toml",
                line: 0,
                says: "crates/atomos-alpha is an app on the desktop's kit, and its tests make no atomos_desktop_testkit::conformance::every_language call, which holds it to the",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "an app that makes both calls in a test of a module of its own; the test kit, \
               the polkit agent and the greeter, which are no apps",
        files: &[
            ON_THE_KIT[0],
            ON_THE_KIT[1],
            ON_THE_KIT[2],
            ON_THE_KIT[3],
            ON_THE_KIT[4],
            ON_THE_KIT[5],
            CONSTANTS[0],
            CONSTANTS[1],
            (
                "crates/atomos-alpha/tests/window/conformance.rs",
                "let found = atomos_desktop_testkit::conformance::violations(&window);\n\
                 let spoken = atomos_desktop_testkit::conformance::every_language(&PROGRAM);\n",
            ),
        ],
        links: &[],
    }]),
};

/// A workspace whose root names GTK and libadwaita under names of its
/// own, as atomos's does, with a program on each, a program that names GTK
/// only for its tests, and two crates more on GTK.
const ON_GTK_WORKSPACE: [(&str, &str); 6] = [
    (
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/atomos-alpha\", \"crates/atomos-beta\", \
         \"crates/atomos-gamma\", \"crates/atomos-delta\", \"crates/atomos-epsilon\"]\n\
         [workspace.dependencies]\n\
         adw = { package = \"libadwaita\", version = \"0.9\" }\n\
         gtk = { package = \"gtk4\", version = \"0.11\" }\n",
    ),
    (
        "crates/atomos-alpha/Cargo.toml",
        "[package]\nname = \"atomos-alpha\"\n[dependencies]\ngtk = { workspace = true }\n",
    ),
    (
        "crates/atomos-beta/Cargo.toml",
        "[package]\nname = \"atomos-beta\"\n[dependencies]\nadw.workspace = true\n",
    ),
    (
        "crates/atomos-gamma/Cargo.toml",
        "[package]\nname = \"atomos-gamma\"\n[dev-dependencies]\ngtk = { workspace = true }\n",
    ),
    (
        "crates/atomos-delta/Cargo.toml",
        "[package]\nname = \"atomos-delta\"\n[dependencies]\ngtk = { workspace = true }\n",
    ),
    (
        "crates/atomos-epsilon/Cargo.toml",
        "[package]\nname = \"atomos-epsilon\"\n[dependencies]\ngtk = { workspace = true }\n",
    ),
];

/// The rulebook's R13.4.
pub(crate) const INSTALLED_RULE: Rule = Rule {
    id: INSTALLED,
    statement: "every program on GTK installs the kit's writer of GLib's messages first in its main",
    verifies: &[],
    // Positive (decision 0279): each program on GTK matched to the one
    // call its main makes first.
    class: Class::Positive,
    set: Set::Lint,
    // A program's finding rests on its manifest's dependencies as well.
    reach: Reach::Tree,
    places: &["Cargo.toml", "crates/"],
    reads: Reads::Rust,
    check: installed,
    breakers: Cases::of(&[Breaker {
        name: "a program on GTK installing it second; one on libadwaita whose binary of \
               src/bin calls another install; one whose main is not in its root; one whose \
               root is no Rust the rule reads",
        files: &[
            ON_GTK_WORKSPACE[0],
            ON_GTK_WORKSPACE[1],
            ON_GTK_WORKSPACE[2],
            ON_GTK_WORKSPACE[3],
            ON_GTK_WORKSPACE[4],
            ON_GTK_WORKSPACE[5],
            ("crates/atomos-epsilon/src/main.rs", "fn main( {\n"),
            (
                "crates/atomos-alpha/src/main.rs",
                "fn main() {\n    let _ = 1;\n    \
                 atomos_desktop_kit::journal::library::install(atomos_journal::Process);\n}\n",
            ),
            (
                "crates/atomos-beta/src/main.rs",
                "fn main() {\n    atomos_desktop_kit::journal::library::install(atomos_journal::Process);\n}\n",
            ),
            (
                "crates/atomos-beta/src/bin/second.rs",
                "fn main() {\n    other::install(atomos_journal::Process);\n}\n",
            ),
            ("crates/atomos-delta/src/main.rs", "mod run;\n"),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-alpha/src/main.rs",
                line: 1,
                says: "is a program of atomos-alpha, which links GTK, and its main does not call atomos_desktop_kit::journal::library::install first: make",
            },
            Expected {
                path: "crates/atomos-beta/src/bin/second.rs",
                line: 1,
                says: "is a program of atomos-beta, which links GTK, and its main does not call atomos_desktop_kit::journal::library::install first: make",
            },
            Expected {
                path: "crates/atomos-delta/src/main.rs",
                line: 0,
                says: "is a program of atomos-delta, which links GTK, and its main does not call atomos_desktop_kit::journal::library::install first: make",
            },
            Expected {
                path: "crates/atomos-epsilon/src/main.rs",
                line: 0,
                says: "is no Rust the rule can read (line 1, column 10: cannot parse string into token stream; the compiler refuses it too)",
            },
        ]),
    }]),
    passers: Cases::of(&[Case {
        name: "programs on GTK and libadwaita installing it first; a program naming GTK only \
               for its tests, and a library on GTK, neither installing it",
        files: &[
            ON_GTK_WORKSPACE[0],
            ON_GTK_WORKSPACE[1],
            ON_GTK_WORKSPACE[2],
            ON_GTK_WORKSPACE[3],
            ON_GTK_WORKSPACE[4],
            ON_GTK_WORKSPACE[5],
            (
                "crates/atomos-alpha/src/main.rs",
                "fn main() -> std::process::ExitCode {\n    \
                 atomos_desktop_kit::journal::library::install(atomos_journal::Process);\n    \
                 std::process::ExitCode::SUCCESS\n}\n",
            ),
            (
                "crates/atomos-beta/src/bin/second/main.rs",
                "fn main() {\n    atomos_desktop_kit::journal::library::install(atomos_journal::Process);\n}\n",
            ),
            ("crates/atomos-gamma/src/main.rs", "fn main() {}\n"),
            ("crates/atomos-delta/src/lib.rs", "pub fn draw() {}\n"),
            ("crates/atomos-delta/src/window/main.rs", "fn main() {}\n"),
        ],
        links: &[],
    }]),
};

/// The desktop's languages, as the one list says them, one a line as
/// blessing writes them: the cases' `LINGUAS`.
const DESKTOP_LINGUAS: &str = "# SPDX-License-Identifier: GPL-3.0-or-later\n# @generated\n\
                               de\nfr\nes\npt\npt_BR\nit\nnl\nda\nsv\nnb\nfi\npl\ncs\nhu\nro\n\
                               sl\nsk\nuk\nel\nbg\nlt\nlv\nhr\net\n";

/// An app's catalogues of every language of the desktop's.
const DESKTOP_CATALOGUES: [(&str, &str); 24] = [
    ("crates/atomos-alpha/po/de.po", ""),
    ("crates/atomos-alpha/po/fr.po", ""),
    ("crates/atomos-alpha/po/es.po", ""),
    ("crates/atomos-alpha/po/pt.po", ""),
    ("crates/atomos-alpha/po/pt_BR.po", ""),
    ("crates/atomos-alpha/po/it.po", ""),
    ("crates/atomos-alpha/po/nl.po", ""),
    ("crates/atomos-alpha/po/da.po", ""),
    ("crates/atomos-alpha/po/sv.po", ""),
    ("crates/atomos-alpha/po/nb.po", ""),
    ("crates/atomos-alpha/po/fi.po", ""),
    ("crates/atomos-alpha/po/pl.po", ""),
    ("crates/atomos-alpha/po/cs.po", ""),
    ("crates/atomos-alpha/po/hu.po", ""),
    ("crates/atomos-alpha/po/ro.po", ""),
    ("crates/atomos-alpha/po/sl.po", ""),
    ("crates/atomos-alpha/po/sk.po", ""),
    ("crates/atomos-alpha/po/uk.po", ""),
    ("crates/atomos-alpha/po/el.po", ""),
    ("crates/atomos-alpha/po/bg.po", ""),
    ("crates/atomos-alpha/po/lt.po", ""),
    ("crates/atomos-alpha/po/lv.po", ""),
    ("crates/atomos-alpha/po/hr.po", ""),
    ("crates/atomos-alpha/po/et.po", ""),
];

/// The rulebook's R9.5.
pub(crate) const LANGUAGES_RULE: Rule = Rule {
    id: LANGUAGES,
    statement: "every app ships exactly the desktop's languages, the one list \
            atomos_gettext::languages keeps: its po/LINGUAS names them in their order, and its \
            po/ holds a catalogue of each and of no other language",
    verifies: &[],
    // Positive (decision 0279): each app's list and catalogues matched to
    // the desktop's one list.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: &["crates/"],
    reads: Reads::Text,
    check: languages,
    breakers: Cases::of(&[
        Breaker {
            name: "an app whose list names a language of its own and leaves one of the desktop's \
                   out, with a catalogue of a language the desktop does not speak and none of \
                   one it speaks",
            files: &[
                (
                    "crates/atomos-alpha/po/LINGUAS",
                    "# SPDX-License-Identifier: GPL-3.0-or-later\nde fr ja\n",
                ),
                ("crates/atomos-alpha/po/de.po", ""),
                ("crates/atomos-alpha/po/ja.po", ""),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/po/LINGUAS",
                    line: 0,
                    says: "names [\"de\", \"fr\", \"ja\"], where every app ships the desktop's languages, [\"de\", \"fr\", \"es\", \"pt\", \"pt_BR\", \"it\", \"nl\", \"da\", \"sv\", \"nb\", \"fi\", \"pl\", \"cs\",",
                },
                Expected {
                    path: "crates/atomos-alpha/po/LINGUAS",
                    line: 0,
                    says: "atomos-alpha has no catalogue of fr, a language of the desktop's: translate every message into it, po/fr.po",
                },
                Expected {
                    path: "crates/atomos-alpha/po/LINGUAS",
                    line: 0,
                    says: "atomos-alpha has no catalogue of es, a language of the desktop's: translate every message into it, po/es.po",
                },
                Expected {
                    path: "crates/atomos-alpha/po/LINGUAS",
                    line: 0,
                    says: "atomos-alpha has no catalogue of pt, a language of the desktop's: translate every message into it, po/pt.po",
                },
                Expected {
                    path: "crates/atomos-alpha/po/LINGUAS",
                    line: 0,
                    says: "atomos-alpha has no catalogue of pt_BR, a language of the desktop's: translate every message into it, po/pt_BR.po",
                },
                Expected {
                    path: "crates/atomos-alpha/po/LINGUAS",
                    line: 0,
                    says: "atomos-alpha has no catalogue of it, a language of the desktop's: translate every message into it, po/it.po",
                },
                Expected {
                    path: "crates/atomos-alpha/po/LINGUAS",
                    line: 0,
                    says: "atomos-alpha has no catalogue of nl, a language of the desktop's: translate every message into it, po/nl.po",
                },
                Expected {
                    path: "crates/atomos-alpha/po/LINGUAS",
                    line: 0,
                    says: "atomos-alpha has no catalogue of da, a language of the desktop's: translate every message into it, po/da.po",
                },
                Expected {
                    path: "crates/atomos-alpha/po/LINGUAS",
                    line: 0,
                    says: "atomos-alpha has no catalogue of sv, a language of the desktop's: translate every message into it, po/sv.po",
                },
                Expected {
                    path: "crates/atomos-alpha/po/LINGUAS",
                    line: 0,
                    says: "atomos-alpha has no catalogue of nb, a language of the desktop's: translate every message into it, po/nb.po",
                },
                Expected {
                    path: "crates/atomos-alpha/po/LINGUAS",
                    line: 0,
                    says: "atomos-alpha has no catalogue of fi, a language of the desktop's: translate every message into it, po/fi.po",
                },
                Expected {
                    path: "crates/atomos-alpha/po/LINGUAS",
                    line: 0,
                    says: "atomos-alpha has no catalogue of pl, a language of the desktop's: translate every message into it, po/pl.po",
                },
                Expected {
                    path: "crates/atomos-alpha/po/LINGUAS",
                    line: 0,
                    says: "atomos-alpha has no catalogue of cs, a language of the desktop's: translate every message into it, po/cs.po",
                },
                Expected {
                    path: "crates/atomos-alpha/po/LINGUAS",
                    line: 0,
                    says: "atomos-alpha has no catalogue of hu, a language of the desktop's: translate every message into it, po/hu.po",
                },
                Expected {
                    path: "crates/atomos-alpha/po/LINGUAS",
                    line: 0,
                    says: "atomos-alpha has no catalogue of ro, a language of the desktop's: translate every message into it, po/ro.po",
                },
                Expected {
                    path: "crates/atomos-alpha/po/LINGUAS",
                    line: 0,
                    says: "atomos-alpha has no catalogue of sl, a language of the desktop's: translate every message into it, po/sl.po",
                },
                Expected {
                    path: "crates/atomos-alpha/po/LINGUAS",
                    line: 0,
                    says: "atomos-alpha has no catalogue of sk, a language of the desktop's: translate every message into it, po/sk.po",
                },
                Expected {
                    path: "crates/atomos-alpha/po/LINGUAS",
                    line: 0,
                    says: "atomos-alpha has no catalogue of uk, a language of the desktop's: translate every message into it, po/uk.po",
                },
                Expected {
                    path: "crates/atomos-alpha/po/LINGUAS",
                    line: 0,
                    says: "atomos-alpha has no catalogue of el, a language of the desktop's: translate every message into it, po/el.po",
                },
                Expected {
                    path: "crates/atomos-alpha/po/LINGUAS",
                    line: 0,
                    says: "atomos-alpha has no catalogue of bg, a language of the desktop's: translate every message into it, po/bg.po",
                },
                Expected {
                    path: "crates/atomos-alpha/po/LINGUAS",
                    line: 0,
                    says: "atomos-alpha has no catalogue of lt, a language of the desktop's: translate every message into it, po/lt.po",
                },
                Expected {
                    path: "crates/atomos-alpha/po/LINGUAS",
                    line: 0,
                    says: "atomos-alpha has no catalogue of lv, a language of the desktop's: translate every message into it, po/lv.po",
                },
                Expected {
                    path: "crates/atomos-alpha/po/LINGUAS",
                    line: 0,
                    says: "atomos-alpha has no catalogue of hr, a language of the desktop's: translate every message into it, po/hr.po",
                },
                Expected {
                    path: "crates/atomos-alpha/po/LINGUAS",
                    line: 0,
                    says: "atomos-alpha has no catalogue of et, a language of the desktop's: translate every message into it, po/et.po",
                },
                Expected {
                    path: "crates/atomos-alpha/po/ja.po",
                    line: 0,
                    says: "is a catalogue of \"ja\", which the desktop does not speak (atomos_gettext::languages, D-20261227-2016): delete it",
                },
            ]),
        },
        Breaker {
            name: "an app with catalogues and no list",
            files: &[("crates/atomos-alpha/po/de.po", "")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/po/de.po",
                line: 0,
                says: "atomos-alpha has catalogues and no po/LINGUAS, the list of the desktop's languages it ships: write it with `cargo xtask build golden --package atomos-alpha --test translations`",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "an app shipping the desktop's languages, the list read past its comments, and a \
               test's fixture of other languages",
        files: &[
            ("crates/atomos-alpha/po/LINGUAS", DESKTOP_LINGUAS),
            DESKTOP_CATALOGUES[0],
            DESKTOP_CATALOGUES[1],
            DESKTOP_CATALOGUES[2],
            DESKTOP_CATALOGUES[3],
            DESKTOP_CATALOGUES[4],
            DESKTOP_CATALOGUES[5],
            DESKTOP_CATALOGUES[6],
            DESKTOP_CATALOGUES[7],
            DESKTOP_CATALOGUES[8],
            DESKTOP_CATALOGUES[9],
            DESKTOP_CATALOGUES[10],
            DESKTOP_CATALOGUES[11],
            DESKTOP_CATALOGUES[12],
            DESKTOP_CATALOGUES[13],
            DESKTOP_CATALOGUES[14],
            DESKTOP_CATALOGUES[15],
            DESKTOP_CATALOGUES[16],
            DESKTOP_CATALOGUES[17],
            DESKTOP_CATALOGUES[18],
            DESKTOP_CATALOGUES[19],
            DESKTOP_CATALOGUES[20],
            DESKTOP_CATALOGUES[21],
            DESKTOP_CATALOGUES[22],
            DESKTOP_CATALOGUES[23],
            ("crates/atomos-alpha/po/atomos-alpha.pot", ""),
            ("crates/atomos-alpha/po/untranslated.tsv", ""),
            ("crates/atomos-alpha/tests/fixture/po/LINGUAS", "eo\n"),
            ("crates/atomos-alpha/tests/fixture/po/eo.po", ""),
        ],
        links: &[],
    }]),
};

/// The rulebook's R23.13.
pub(crate) const WINDOW_STATE_RULE: Rule = Rule {
    id: WINDOW_STATE,
    statement: "no app's settings schema keeps its window's size: the compositor keeps every \
            window's place, size and state",
    verifies: &[],
    // Positive (decision 0279): every key of each app's schema matched to
    // the keys the compositor alone keeps.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: &["crates/"],
    reads: Reads::Text,
    check: window_state,
    breakers: Cases::of(&[Breaker {
        name: "an app's schema keeping its window's width, height and maximised state",
        files: &[(
            "crates/atomos-alpha/data/de.ts13.atomos.Alpha.gschema.xml",
            "<schemalist>\n  <schema id=\"de.ts13.atomos.Alpha\">\n    \
             <key name=\"window-width\" type=\"i\"><default>800</default></key>\n    \
             <key name=\"window-height\" type=\"i\"><default>600</default></key>\n    \
             <key name=\"window-maximized\" type=\"b\"><default>false</default></key>\n  \
             </schema>\n</schemalist>\n",
        )],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-alpha/data/de.ts13.atomos.Alpha.gschema.xml",
                line: 3,
                says: "the key window-width keeps the app's window's size in its settings, which the compositor keeps of every window (decision 0361): take the key out, and let the",
            },
            Expected {
                path: "crates/atomos-alpha/data/de.ts13.atomos.Alpha.gschema.xml",
                line: 4,
                says: "the key window-height keeps the app's window's size in its settings, which the compositor keeps of every window (decision 0361): take the key out, and let the",
            },
            Expected {
                path: "crates/atomos-alpha/data/de.ts13.atomos.Alpha.gschema.xml",
                line: 5,
                says: "the key window-maximized keeps the app's window's size in its settings, which the compositor keeps of every window (decision 0361): take the key out, and let",
            },
        ]),
    }]),
    passers: Cases::of(&[Case {
        name: "an app's schema of other keys, one naming the window's size in its summary, and \
               a test's fixture",
        files: &[
            (
                "crates/atomos-alpha/data/de.ts13.atomos.Alpha.gschema.xml",
                "<schemalist>\n  <schema id=\"de.ts13.atomos.Alpha\">\n    \
                 <key name=\"sort-order\" type=\"s\"><default>'name'</default>\n      \
                 <summary>Not the name=\"window-width\" the compositor keeps</summary></key>\n  \
                 </schema>\n</schemalist>\n",
            ),
            (
                "crates/atomos-alpha/tests/fixtures/settings/old.gschema.xml",
                "<key name=\"window-width\" type=\"i\"/>\n",
            ),
        ],
        links: &[],
    }]),
};

#[cfg(test)]
mod tests {
    use super::{CONFORMANCE_RULE, INSTALLED_RULE, LANGUAGES_RULE, Rule, WINDOW_STATE_RULE};

    /// Verifies: REQ-CI-48. Technique: partition. Oracle: specification.
    /// What the rules admit passes: an app on the kit that makes the call,
    /// one directory of the manual, and an app shipping the desktop's
    /// languages.
    #[test]
    fn what_the_rules_admit_passes() {
        for rule in [
            &CONFORMANCE_RULE,
            &LANGUAGES_RULE,
            &INSTALLED_RULE,
            &WINDOW_STATE_RULE,
        ] {
            for case in rule.passers.all() {
                let found = (rule.check)(&case.tree());
                assert!(found.is_empty(), "{}: {found:?}", case.name);
            }
        }
    }

    /// What `rule` says of its breaker `case`, a line each, in order.
    fn said(rule: &Rule, case: usize) -> Vec<String> {
        let mut said: Vec<String> = (rule.check)(&rule.breakers.all()[case].tree())
            .iter()
            .map(ToString::to_string)
            .collect();
        said.sort();
        said
    }

    /// Verifies: REQ-CI-48. Technique: partition. Oracle: specification
    /// (the desktop's rulebook, §23; decision 0103).
    /// The app without the calls is named with each call's remedy, the
    /// app with one call with the other's, the components that are no apps
    /// are not, and two directories of the manual are said with both.
    #[test]
    fn an_app_without_the_calls_and_two_directories_of_the_manual_are_said() {
        let languages = "crates/atomos-alpha/Cargo.toml:0:0: crates/atomos-alpha is an app on \
            the desktop's kit, and its tests make no \
            atomos_desktop_testkit::conformance::every_language call, which holds it to the \
            smallest size in each language it ships (R23.7): call it on the app's main views in \
            its window tests, and assert the list empty -- or the exact departures a later step \
            removes, said beside it (R15.3)";
        assert_eq!(
            said(&CONFORMANCE_RULE, 0),
            [
                languages,
                "crates/atomos-alpha/Cargo.toml:0:0: crates/atomos-alpha is an app on the \
              desktop's kit, and its tests make no atomos_desktop_testkit::conformance::violations \
              call, which holds it to the rulebook's interaction patterns: call it on the app's \
              main views in its window tests, and assert the list empty -- or the exact \
              departures a later step removes, said beside it (R15.3)"
            ]
        );
        assert_eq!(said(&CONFORMANCE_RULE, 2), [languages]);
        assert_eq!(
            said(&CONFORMANCE_RULE, 1),
            [
                "crates/atomos-desktop-kit/src/help.rs:0:0: the desktop's Help opens the manual at \
              '/usr/share/doc/atomos/html' (atomos-desktop-kit's help::DIRECTORY), and a desktop \
              session lays it at '/usr/share/doc/atomos' (atomos-config's \
              schema::desktop::MANUAL): name one directory in both (R15.3)"
            ]
        );
    }

    /// Verifies: REQ-CI-48. Technique: partition. Oracle: specification
    /// (the desktop's rulebook, R9.5; D-20261227-2016: the owner's 24
    /// languages beside the source, written out here, not read from the
    /// list the rule asks).
    /// A list naming a language of its own and leaving the desktop's out, a
    /// catalogue of another language, the desktop's languages without a
    /// catalogue, and catalogues without a list are each named.
    #[test]
    fn each_app_whose_languages_are_not_the_desktop_s_is_named() {
        let desktop = "[\"de\", \"fr\", \"es\", \"pt\", \"pt_BR\", \"it\", \"nl\", \"da\", \
                       \"sv\", \"nb\", \"fi\", \"pl\", \"cs\", \"hu\", \"ro\", \"sl\", \
                       \"sk\", \"uk\", \"el\", \"bg\", \"lt\", \"lv\", \"hr\", \"et\"]";
        let found = said(&LANGUAGES_RULE, 0);
        assert_eq!(found.len(), 25, "{found:?}");
        assert!(found.contains(&format!(
            "crates/atomos-alpha/po/LINGUAS:0:0: names [\"de\", \"fr\", \"ja\"], where every app \
             ships the desktop's languages, {desktop} (atomos_gettext::languages, \
             D-20261227-2016): write it with `cargo xtask build golden --package atomos-alpha \
             --test translations` (R9.5)"
        )));
        assert!(found.contains(
            &"crates/atomos-alpha/po/ja.po:0:0: is a catalogue of \"ja\", which the desktop does \
              not speak (atomos_gettext::languages, D-20261227-2016): delete it (R9.5)"
                .to_owned()
        ));
        for language in ["fr", "es", "et"] {
            assert!(
                found.contains(&format!(
                    "crates/atomos-alpha/po/LINGUAS:0:0: atomos-alpha has no catalogue of \
                     {language}, a language of the desktop's: translate every message into it, \
                     po/{language}.po (R9.5)"
                )),
                "{language}: {found:?}"
            );
        }
        assert!(
            !found
                .iter()
                .any(|line| line.contains("no catalogue of de,")),
            "{found:?}"
        );
        assert_eq!(
            said(&LANGUAGES_RULE, 1),
            [
                "crates/atomos-alpha/po/de.po:0:0: atomos-alpha has catalogues and no po/LINGUAS, \
                 the list of the desktop's languages it ships: write it with `cargo xtask build \
                 golden --package atomos-alpha --test translations` (R9.5)"
            ]
        );
    }

    /// Verifies: REQ-CI-48. Technique: partition. Oracle: specification
    /// (the desktop's rulebook, R13.4; decision 0256).
    /// A program on GTK that installs the writer second, a binary of
    /// `src/bin` on libadwaita that calls another `install`, a program
    /// whose `main` is not in its root, and one whose root is no Rust the
    /// rule reads are each named, at their `main` where there is one; the
    /// program on libadwaita that installs it first in `src/main.rs` is not.
    #[test]
    fn each_program_on_gtk_not_installing_the_writer_first_is_named() {
        let remedy = "which links GTK, and its main does not call \
                      atomos_desktop_kit::journal::library::install first: make \
                      `atomos_desktop_kit::journal::library::install(atomos_journal::Process);` \
                      its first statement, so that what GTK and the libraries under it say is an \
                      entry of the program's journal (decision 0256) (R13.4)";
        let said = said(&INSTALLED_RULE, 0);
        assert_eq!(
            said[..3],
            [
                format!(
                    "crates/atomos-alpha/src/main.rs:1:4: is a program of atomos-alpha, {remedy}"
                ),
                format!(
                    "crates/atomos-beta/src/bin/second.rs:1:4: is a program of atomos-beta, {remedy}"
                ),
                format!(
                    "crates/atomos-delta/src/main.rs:0:0: is a program of atomos-delta, {remedy}"
                ),
            ]
        );
        assert_eq!(said.len(), 4, "{said:#?}");
        assert!(
            said[3]
                .starts_with("crates/atomos-epsilon/src/main.rs:0:0: is no Rust the rule can read"),
            "{said:#?}"
        );
        assert!(said[3].ends_with("(R13.4)"), "{said:#?}");
    }

    /// Verifies: REQ-CI-48. Technique: partition. Oracle: specification
    /// (the desktop's rulebook, R23.13; decision 0361).
    /// Each key of a window's size in an app's schema is named where it
    /// stands; a summary that names one, and a test's fixture, are not.
    #[test]
    fn each_key_of_a_window_s_size_in_an_app_s_schema_is_named() {
        let schema = "crates/atomos-alpha/data/de.ts13.atomos.Alpha.gschema.xml";
        let remedy = "which the compositor keeps of every window (decision 0361): take the key \
                      out, and let the window open at its default size (R23.13)";
        assert_eq!(
            said(&WINDOW_STATE_RULE, 0),
            [
                format!(
                    "{schema}:3:10: the key window-width keeps the app's window's size in its \
                     settings, {remedy}"
                ),
                format!(
                    "{schema}:4:10: the key window-height keeps the app's window's size in its \
                     settings, {remedy}"
                ),
                format!(
                    "{schema}:5:10: the key window-maximized keeps the app's window's size in its \
                     settings, {remedy}"
                ),
            ]
        );
    }
}
