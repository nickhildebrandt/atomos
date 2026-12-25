// SPDX-License-Identifier: Apache-2.0

//! The atomos Desktop's rules over what the index holds.
//!
//! - **The rulebook's §23**: every app built on the kit -- a crate whose
//!   own `[dependencies]` name `atomos-desktop-kit`, the test kit aside --
//!   is held to the interaction patterns by the test kit's one call,
//!   `atomos_desktop_testkit::conformance::violations`, which its tests
//!   make, so that no app picks the checks it passes and no new app is left
//!   out. The session's components on the kit that are no apps are named
//!   ([`COMPONENTS`]), each with why. And Help opens the manual where a
//!   desktop session's module lays it: the kit, which depends on nothing of
//!   atomos (decision 0103), and the configuration name the directory each,
//!   and name the same one.
//! - **The rulebook's R9.5**: an app ships the languages its `po/LINGUAS`
//!   names. Where that list names none beside catalogues, the app's port
//!   document -- the one that begins "The porting specification of
//!   `<app>`" -- says so and why, in the words of [`SHIPPED_NONE`] followed
//!   by the reason; and says it only while it is so.
//! - **The rulebook's R23.13**: the compositor alone keeps a window's
//!   place, size and state (decision 0361): no app's settings schema --
//!   a `crates/<app>/data/*.gschema.xml` -- holds a key of its window's
//!   size ([`SIZE_KEYS`]), GNOME's names for them.

use crate::{Case, Class, Finding, Reach, Rule, Set, Tree, workspace};

/// The id of [`CONFORMANCE_RULE`] (decision 0279).
const CONFORMANCE: &str = "R15.3";

/// The id of [`SHIPPED_RULE`] (decision 0279).
const SHIPPED: &str = "R9.5";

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

/// The call an app's tests make.
const CALL: &str = "conformance::violations(";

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

/// The words a port document says that its app ships no language with,
/// followed by why.
pub(crate) const SHIPPED_NONE: &str = "`po/LINGUAS` names no language:";

/// The port documents.
const PORTS: &str = "docs/desktop/ports/";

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
        let calls = tree
            .under(&[tests.as_str()])
            .any(|(_, bytes)| String::from_utf8_lossy(bytes).contains(CALL));
        if !calls {
            findings.push(Finding {
                path: member.path(),
                line: 0,
                column: 0,
                rule: CONFORMANCE,
                message: format!(
                    "{} is an app on the desktop's kit, and its tests make no \
                     atomos_desktop_testkit::conformance::violations call: call it on the app's \
                     main window in its window tests, and assert the list empty -- or the exact \
                     departures a later step removes, said beside it",
                    member.directory
                ),
            });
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

/// The app whose `po/<name>` `path` is, the name matching `name`: its
/// crate's folder, `crates/<app>/po/<name>` before the move and
/// `crates/<place>/<app>/po/<name>` after it.
fn in_po(path: &str, name: impl Fn(&str) -> bool) -> Option<&str> {
    let app = crate::domains::in_crate(path)?;
    let file = app.within.strip_prefix("po/")?;
    (!file.contains('/') && name(file)).then_some(app.folder)
}

/// Every app shipping no language whose port document does not say why,
/// and every port document saying so of an app that ships some.
fn shipped(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    let documents: Vec<(&str, String)> = tree
        .under(&[PORTS])
        .filter(|(path, _)| {
            path.strip_prefix(PORTS)
                .is_some_and(|name| !name.contains('/') && crate::syntax::has_extension(name, "md"))
        })
        .map(|(path, bytes)| (path, String::from_utf8_lossy(bytes).into_owned()))
        .collect();
    let finding = |path: &str, message: String| Finding {
        path: path.to_owned(),
        line: 0,
        column: 0,
        rule: SHIPPED,
        message,
    };
    for (path, bytes) in tree.under(&["crates/"]) {
        let Some(app) = in_po(path, |file| file == "LINGUAS") else {
            continue;
        };
        let catalogues = tree
            .under(&["crates/"])
            .filter(|(path, _)| {
                in_po(path, |file| crate::syntax::has_extension(file, "po")) == Some(app)
            })
            .count();
        let languages: usize = String::from_utf8_lossy(bytes)
            .lines()
            .map(|line| {
                line.split('#')
                    .next()
                    .unwrap_or_default()
                    .split_whitespace()
                    .count()
            })
            .sum();
        let heading = format!("The porting specification of `{app}`");
        let document = documents.iter().find(|(_, text)| text.contains(&heading));
        let flat = document.map_or_else(String::new, |(_, text)| {
            let mut flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
            // White space at the end ends the last word too, as it ends
            // every word inside.
            flat.extend(
                text.chars()
                    .last()
                    .filter(|last| last.is_whitespace())
                    .map(|_| ' '),
            );
            flat
        });
        if languages > 0 {
            if let Some((path, _)) = document.filter(|_| flat.contains(SHIPPED_NONE)) {
                findings.push(finding(
                    path,
                    format!(
                        "says its po/LINGUAS names no language, and it names {languages}: take \
                         the sentence out, {app} ships its languages now"
                    ),
                ));
            }
            continue;
        }
        if catalogues == 0 {
            continue;
        }
        let said = flat
            .split(&format!("{SHIPPED_NONE} "))
            .skip(1)
            .any(|after| after.starts_with(|character: char| !character.is_whitespace()));
        match document {
            None => findings.push(finding(
                path,
                format!(
                    "{app} ships none of its {catalogues} catalogue(s), and no port document \
                     names it: write its port document (the playbook, step 0.2), and say there \
                     why no language ships: \"{SHIPPED_NONE} <why>\""
                ),
            )),
            Some((document, _)) if !said => findings.push(finding(
                path,
                format!(
                    "{app} ships none of its {catalogues} catalogue(s), and its port document \
                     does not say why: bless the translations once each message new in the port \
                     is listed in po/untranslated.tsv; or say in {document} why none ships: \
                     \"{SHIPPED_NONE} <why>\""
                ),
            )),
            Some(_) => {}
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
    paragraph: "R15.3",
    holds: "every app on the desktop's kit is held to the rulebook by the test kit's \
            conformance call, and Help opens the manual where a desktop session lays it",
    // Positive (decision 0279): every app of the workspace matched to a
    // call its tests make; two constants matched to each other.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: &["Cargo.toml", "crates/"],
    check: conformance,
    breakers: &[
        Case {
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
        },
        Case {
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
        },
    ],
    passers: &[Case {
        name: "an app that calls it in a test of a module of its own; the test kit, the \
               polkit agent and the greeter, which are no apps",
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
                "let found = atomos_desktop_testkit::conformance::violations(&window);\n",
            ),
        ],
        links: &[],
    }],
};

/// The rulebook's R9.5.
pub(crate) const SHIPPED_RULE: Rule = Rule {
    id: SHIPPED,
    paragraph: SHIPPED,
    holds: "an app that ships no language of its catalogues says why in its port document, \
            and only while it is so",
    // Positive (decision 0279): each app's list of languages matched to
    // what its port document says of it.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: &["crates/", PORTS],
    check: shipped,
    breakers: &[
        Case {
            name: "an app shipping none, its document saying so without why; another app whose \
                   reason Markdown wraps, and a test's fixture list",
            files: &[
                (
                    "crates/atomos-alpha/po/LINGUAS",
                    "# SPDX-License-Identifier: GPL-3.0-or-later\n",
                ),
                ("crates/atomos-alpha/po/de.po", ""),
                (
                    "crates/atomos-beta/po/LINGUAS",
                    "# SPDX-License-Identifier: GPL-3.0-or-later\n",
                ),
                ("crates/atomos-beta/po/de.po", ""),
                ("crates/atomos-alpha/tests/fixture/po/LINGUAS", ""),
                ("crates/atomos-alpha/tests/fixture/po/de.po", ""),
                (
                    "docs/desktop/ports/alpha.md",
                    "The porting specification of `atomos-alpha`.\n\n- `po/LINGUAS` names no\n  \
                     language: every catalogue is older than the port.\n",
                ),
                (
                    "docs/desktop/ports/beta.md",
                    "The porting specification of `atomos-beta`.\n\n- `po/LINGUAS` names no language:\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a port document saying none ships, beside a list naming one",
            files: &[
                ("crates/atomos-alpha/po/LINGUAS", "de\n"),
                ("crates/atomos-alpha/po/de.po", ""),
                (
                    "docs/desktop/ports/alpha.md",
                    "The porting specification of `atomos-alpha`.\n\n`po/LINGUAS` names no \
                     language: none is complete.\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "an app shipping none, with no port document",
            files: &[
                ("crates/atomos-alpha/po/LINGUAS", "\n"),
                ("crates/atomos-alpha/po/fr.po", ""),
                (
                    "docs/desktop/ports/beta.md",
                    "The porting specification of `atomos-beta`.\n",
                ),
            ],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "an app shipping its languages, one shipping none saying why, one with no catalogue",
        files: &[
            ("crates/atomos-alpha/po/LINGUAS", "# languages\nde fr\n"),
            ("crates/atomos-alpha/po/de.po", ""),
            ("crates/atomos-beta/po/LINGUAS", ""),
            ("crates/atomos-beta/po/de.po", ""),
            ("crates/atomos-gamma/po/LINGUAS", ""),
            (
                "docs/desktop/ports/beta.md",
                "The porting specification of `atomos-beta`.\n\n- `po/LINGUAS` names no\n  \
                 language: every catalogue is older than the port.\n",
            ),
            (
                "docs/desktop/ports/alpha.md",
                "The porting specification of `atomos-alpha`.\n",
            ),
        ],
        links: &[],
    }],
};

/// The rulebook's R23.13.
pub(crate) const WINDOW_STATE_RULE: Rule = Rule {
    id: WINDOW_STATE,
    paragraph: WINDOW_STATE,
    holds: "no app's settings schema keeps its window's size: the compositor keeps every \
            window's place, size and state",
    // Positive (decision 0279): every key of each app's schema matched to
    // the keys the compositor alone keeps.
    class: Class::Positive,
    set: Set::Lint,
    // Each finding is a key of the schema it lies in, judged by that file
    // alone.
    reach: Reach::File {
        kinds: &["xml"],
        context: &[],
    },
    places: &["crates/"],
    check: window_state,
    breakers: &[Case {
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
    }],
    passers: &[Case {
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
    }],
};

#[cfg(test)]
mod tests {
    use super::{CONFORMANCE_RULE, Rule, SHIPPED_RULE, WINDOW_STATE_RULE};

    /// Verifies: REQ-CI-48. Technique: partition. Oracle: specification.
    /// What the rules admit passes: an app on the kit that makes the call,
    /// one directory of the manual, and a port document whose sentence of
    /// why runs across its lines to the document's end.
    #[test]
    fn what_the_rules_admit_passes_a_sentence_read_across_its_lines() {
        for rule in [&CONFORMANCE_RULE, &SHIPPED_RULE, &WINDOW_STATE_RULE] {
            for case in rule.passers {
                let found = (rule.check)(&case.tree());
                assert!(found.is_empty(), "{}: {found:?}", case.name);
            }
        }
    }

    /// What `rule` says of its breaker `case`, a line each, in order.
    fn said(rule: &Rule, case: usize) -> Vec<String> {
        let mut said: Vec<String> = (rule.check)(&rule.breakers[case].tree())
            .iter()
            .map(ToString::to_string)
            .collect();
        said.sort();
        said
    }

    /// Verifies: REQ-CI-48. Technique: partition. Oracle: specification
    /// (the desktop's rulebook, §23; decision 0103).
    /// The app without the call is named with its remedy, the components
    /// that are no apps are not, and two directories of the manual are said
    /// with both.
    #[test]
    fn an_app_without_the_call_and_two_directories_of_the_manual_are_said() {
        assert_eq!(
            said(&CONFORMANCE_RULE, 0),
            [
                "crates/atomos-alpha/Cargo.toml:0:0: crates/atomos-alpha is an app on the \
              desktop's kit, and its tests make no atomos_desktop_testkit::conformance::violations \
              call: call it on the app's main window in its window tests, and assert the list \
              empty -- or the exact departures a later step removes, said beside it (R15.3)"
            ]
        );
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
    /// (the desktop's rulebook, R9.5).
    /// The app whose document gives no why, the document that says none
    /// ships of an app that ships one, and the app with no document are each
    /// named; a reason wrapped over two lines is read as one.
    #[test]
    fn each_app_whose_document_does_not_say_what_it_ships_is_named() {
        assert_eq!(
            said(&SHIPPED_RULE, 0),
            [
                "crates/atomos-beta/po/LINGUAS:0:0: atomos-beta ships none of its 1 catalogue(s), \
              and its port document does not say why: bless the translations once each message \
              new in the port is listed in po/untranslated.tsv; or say in \
              docs/desktop/ports/beta.md why none ships: \"`po/LINGUAS` names no language: \
              <why>\" (R9.5)"
            ]
        );
        assert_eq!(
            said(&SHIPPED_RULE, 1),
            [
                "docs/desktop/ports/alpha.md:0:0: says its po/LINGUAS names no language, and it \
              names 1: take the sentence out, atomos-alpha ships its languages now (R9.5)"
            ]
        );
        assert!(said(&SHIPPED_RULE, 2)[0].contains(
            "atomos-alpha ships none of its 1 catalogue(s), and no port document names it"
        ));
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
