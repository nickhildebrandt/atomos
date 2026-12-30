// SPDX-License-Identifier: Apache-2.0

//! A crate's folder (CONTRIBUTING §5d, "A crate's folder"; rules 4 and 7):
//! what stands in it, what its `src/` holds, and what under `crates/` lies
//! in no crate's folder. A property test's kept cases lie beside its file
//! (rule 51), held there by the lint stage's C-TESTCODE-5.
//!
//! A desktop component's catalogues, `po/`, are the component's: until the
//! move lifts them into the component's folder (roadmap M3.82), they stand
//! in its program's, and the entries' rule admits them in a crate of a
//! component alone. The component's folder and its crates' narrower
//! entries wait for the move ([`COMPONENT_ENTRIES`]), whose commit also
//! takes `po` out of [`ADMITTED_BEFORE_THE_MOVE`]. A library with a
//! message domain of its own -- a notation a component and the command
//! line both write by -- keeps that domain's catalogues in its folder,
//! `po/` beside the domain's template, `po/<package>.pot`: they are no
//! component's to lift.

use std::collections::BTreeMap;

use super::{CRATES, Crate, crates, owed};
use crate::domains;
use crate::manifests::{ROOT, finding, members, toml_of};
use crate::syntax;
use crate::{Admitted, Case, Class, Finding, Pending, Reach, Reads, Rule, Set, Tree};

/// The entries' rule's id.
const ENTRY: &str = "C-CRATES-9";

/// The component's rule's id.
const COMPONENT: &str = "C-CRATES-7";

/// What a crate's folder holds, as it needs them: its manifest, its code,
/// its tests, its build script, what it compiles in (rule 7) and what it
/// takes of another project. A property test's kept cases lie beside the
/// test's file, in `src/` or `tests/` (rule 51, C-TESTCODE-5).
const CRATE_ENTRIES: [&str; 6] = [
    "ATTRIBUTION.md",
    "Cargo.toml",
    "build.rs",
    "data",
    "src",
    "tests",
];

/// The inputs of a binding `cargo xtask build binding` generates, beside the
/// crate's root: the C header, the symbols it binds, the script that lays
/// the headers, and, where it has them, its owning types' list, its
/// header probe's and the folder of its subjects' own lists,
/// `bindings/<subject>.list` (decision 0422 sections 4 and 7.2; the
/// coordinator's amendment of the standard, 2026-12-30). A closed set: no
/// other generator's input stands there.
const BINDING_INPUTS: [&str; 6] = [
    "bindings",
    "bindings.h",
    "bindings.list",
    "generate",
    "handles.list",
    "probe.list",
];

/// The extension of a property test's kept cases beside its file (rule 51),
/// the one file of `src/` that is no Rust.
const KEPT_CASES: &str = ".proptest-regressions";

/// What a crate of a desktop component holds besides, until the move: the
/// component's catalogues.
const ADMITTED_BEFORE_THE_MOVE: [&str; 1] = ["po"];

/// What a program or a part of a component holds after the move: its
/// component's folder holds its data, catalogues and attribution.
const COMPONENT_CRATE_ENTRIES: [&str; 4] = ["Cargo.toml", "build.rs", "src", "tests"];

/// What the component's model holds besides: what only it compiles in.
const MODEL_ENTRIES: [&str; 1] = ["data"];

/// What a component's folder holds besides its crates.
const COMPONENT_FOLDER_ENTRIES: [&str; 5] =
    ["ATTRIBUTION.md", "data", "help", "po", "sandbox.toml"];

/// The breaches of the entries' rule the tree still holds.
pub(crate) const DEBTS: &[Admitted] = &[
    Admitted {
        subject: "crates/atomos-wayland-protocols/protocols",
        why: "the protocols' pinned XML, the generator's input: the move carries the folder \
              whole into the crate's new place and lays no data/protocols/; M3.369 moves it \
              there with its callers in the generator, atomos-manual-build, the scanner and \
              the shell",
        row: "M3.369",
        until: "2027-01-31",
        granted: None,
    },
    Admitted {
        subject: "crates/atomos-drawing-tablets/installed",
        why: "the udev rule that starts atomos-tablet-group and libinput's quirks, the files an \
              image installs, laid beside the crate's root before the rule met them; M3.369 \
              moves them into data/ with what names them: the carried test, ci/generated.tsv's \
              row and the program's and the attribution's words",
        row: "M3.369",
        until: "2027-01-31",
        granted: None,
    },
    Admitted {
        subject: "crates/atomos-icon-pack/theme",
        why: "GNOME's Adwaita release the pack is drawn from, laid beside the crate's root \
              before the rule met it; M3.369 moves it into data/ with what names it: cargo \
              xtask icons update and build generated icons, atomos-manual-build, \
              ci/generated.tsv's rows and the pack's list of what it leaves out",
        row: "M3.369",
        until: "2027-01-31",
        granted: None,
    },
    Admitted {
        subject: "crates/atomos-web-protocol/protocol.cddl",
        why: "the browser's seam protocol, the one schema atomos-cddl generates both sides from, \
              laid beside the crate's root before the rule stood; M22.701 moves it into data/ \
              with what names it: ci/generated.tsv's rows, the generated files' headers and \
              the conformance's check of them",
        row: "M22.701",
        until: "2027-01-31",
        granted: None,
    },
];

/// Every entry under `crates/` that lies in no folder the tree gives a
/// crate, each once, in order: a file or a folder beside the members'
/// folders, by its path from the repository's root -- `crates/atomos-old`
/// for the sources a crate left when its manifest went. The folders the
/// tree gives are every member's, every folder that holds a manifest (one
/// that is no member is §5's table's finding) and the folder of every
/// component a member declares (C-CRATES-7's); an entry is named at the
/// first segment of its path that leads to none of them.
fn strays(tree: &Tree) -> Vec<&str> {
    let Ok(root) = toml_of(tree, ROOT, ENTRY) else {
        // The root that cannot be read is §5d.2 domain's finding.
        return Vec::new();
    };
    let mut folders: Vec<String> = members(tree, &root, &mut Vec::new())
        .into_values()
        .map(|member| format!("{}/", member.directory.trim_end_matches('/')))
        .collect();
    folders.extend(
        tree.under(&[CRATES])
            .filter_map(|(path, _)| path.strip_suffix("Cargo.toml"))
            .map(str::to_owned),
    );
    folders.extend(
        domains::members_placed(tree)
            .0
            .iter()
            .filter_map(|(declared, _)| {
                let place = &declared.declaration.place;
                place.component().map(|_| format!("{CRATES}{place}/"))
            }),
    );
    let mut strays: Vec<&str> = Vec::new();
    for (path, _) in tree.under(&[CRATES]) {
        if folders
            .iter()
            .any(|folder| path.starts_with(folder.as_str()))
        {
            continue;
        }
        let mut start = CRATES.len();
        while let Some(offset) = path[start..].find('/') {
            let leads = &path[..=start + offset];
            if !folders.iter().any(|folder| folder.starts_with(leads)) {
                break;
            }
            start += offset + 1;
        }
        let entry = path[start..]
            .find('/')
            .map_or(path, |offset| &path[..start + offset]);
        strays.push(entry);
    }
    strays.sort_unstable();
    strays.dedup();
    strays
}

/// C-CRATES-9: a crate's folder holds its closed set of entries alone, its
/// `src/` its library's or its program's root and Rust alone.
fn entries(tree: &Tree) -> Vec<Finding> {
    owed(breaches(tree), DEBTS)
}

/// Every place of `tree` that breaks C-CRATES-9, debts or none, each with
/// its path as its subject.
pub(crate) fn breaches(tree: &Tree) -> Vec<(String, Finding)> {
    let mut found: Vec<(String, Finding)> = Vec::new();
    for member in crates(tree) {
        let component = member.declared.declaration.place.component().is_some();
        let own_domain = member.holds(&format!("po/{}.pot", member.declared.package));
        for entry in member.entries() {
            let admitted = CRATE_ENTRIES.contains(&entry)
                || BINDING_INPUTS.contains(&entry)
                || (component && ADMITTED_BEFORE_THE_MOVE.contains(&entry))
                || (own_domain && entry == "po");
            if !admitted {
                let subject = member.path(entry);
                let at = opened_at(tree, &subject);
                found.push((
                    subject,
                    finding(
                        &at,
                        0,
                        ENTRY,
                        format!(
                            "{entry} stands in {}'s folder, which holds {} alone, and a generated \
                             binding's inputs {}{}",
                            member.declared.package,
                            CRATE_ENTRIES.join(", "),
                            BINDING_INPUTS.join(", "),
                            if component {
                                " -- and po, a component's catalogues, until the move"
                            } else {
                                " -- and po, its own message domain's catalogues beside the \
                                 domain's template"
                            }
                        ),
                    ),
                ));
            }
        }
        if !member.holds("src/lib.rs") && !member.holds("src/main.rs") {
            // Said where the library's root belongs, the file a person
            // looks for.
            found.push((
                member.path("src"),
                finding(
                    &member.path("src/lib.rs"),
                    0,
                    ENTRY,
                    format!(
                        "{} has neither src/lib.rs nor src/main.rs: a library is src/lib.rs, a \
                         program src/main.rs",
                        member.declared.package
                    ),
                ),
            ));
        }
        for (within, _) in &member.files {
            let Some(source) = within.strip_prefix("src/") else {
                continue;
            };
            let kept = source.ends_with(KEPT_CASES);
            if source.starts_with("bin/") || !(syntax::is_rust(source) || kept) {
                let subject = member.path(within);
                found.push((subject.clone(), finding(
                    &subject,
                    0,
                    ENTRY,
                    format!(
                        "{within} is in src/, which holds the crate's one root and its modules, \
                         in Rust alone, and their property tests' kept cases: a program is \
                         src/main.rs, what the crate compiles in is in data/"
                    ),
                )));
            }
        }
    }
    for stray in strays(tree) {
        found.push((
            stray.to_owned(),
            finding(
                &opened_at(tree, stray),
                0,
                ENTRY,
                format!(
                    "{stray} lies under crates/ in no crate's folder: crates/ holds the members' \
                     folders, the folders of their domains and their components' alone"
                ),
            ),
        ));
    }
    for link in tree.links_under(&[CRATES]) {
        found.push((link.to_owned(), finding(
            link,
            0,
            ENTRY,
            format!(
                "{link} is a symbolic link: a crate's folder holds its own files alone, and what \
                 it takes of another crate it takes by a dependency"
            ),
        )));
    }
    found
}

/// Where a person opens what a breach at `entry` names: the entry itself
/// where it is a file, else the first file its folder holds -- a folder
/// names no file to open (C-CRATES-9's findings, [`crate::placed`]). The
/// breach keeps the entry as its subject, which its debt names.
fn opened_at(tree: &Tree, entry: &str) -> String {
    if tree.file(entry).is_some() {
        return entry.to_owned();
    }
    let folder = format!("{}/", entry.trim_end_matches('/'));
    let places = [folder.as_str()];
    tree.under(&places)
        .next()
        .map_or_else(|| entry.to_owned(), |(path, _)| path.to_owned())
}

/// The component's folder of `member`, `crates/<place>`, where its place
/// is a component's.
fn component_folder(member: &Crate<'_>) -> Option<String> {
    let place = &member.declared.declaration.place;
    place.component().map(|_| format!("{CRATES}{place}"))
}

/// C-CRATES-7: a component's folder holds its crates and its data,
/// catalogues, help, attribution and confinement alone; its program and
/// parts hold no data, catalogue or attribution of their own, its model
/// only the data it compiles in.
fn component_entries(tree: &Tree) -> Vec<Finding> {
    let members = crates(tree);
    let mut found = Vec::new();
    let mut components: BTreeMap<String, Vec<&Crate<'_>>> = BTreeMap::new();
    for member in &members {
        let Some(folder) = component_folder(member) else {
            continue;
        };
        let model = member.declared.package.ends_with("-model");
        for entry in member.entries() {
            let admitted = COMPONENT_CRATE_ENTRIES.contains(&entry)
                || BINDING_INPUTS.contains(&entry)
                || (model && MODEL_ENTRIES.contains(&entry));
            if !admitted {
                found.push(finding(
                    &member.path(entry),
                    0,
                    COMPONENT,
                    format!(
                        "{entry} stands in {}'s folder: a component's crate holds {}{}, and the \
                         component's folder {folder} its data, catalogues and attribution",
                        member.declared.package,
                        COMPONENT_CRATE_ENTRIES.join(", "),
                        if model {
                            ", and data, as its model"
                        } else {
                            ""
                        }
                    ),
                ));
            }
        }
        components.entry(folder).or_default().push(member);
    }
    for (folder, parts) in components {
        let prefix = format!("{folder}/");
        let places = [prefix.as_str()];
        let mut entries: Vec<&str> = tree
            .under(&places)
            .filter_map(|(path, _)| path.strip_prefix(prefix.as_str()))
            .map(|within| within.split('/').next().unwrap_or(within))
            .collect();
        entries.sort_unstable();
        entries.dedup();
        for entry in entries {
            let a_crate = parts
                .iter()
                .any(|member| member.directory().rsplit('/').next() == Some(entry));
            if !a_crate && !COMPONENT_FOLDER_ENTRIES.contains(&entry) {
                found.push(finding(
                    &format!("{prefix}{entry}"),
                    0,
                    COMPONENT,
                    format!(
                        "{entry} stands in the component's folder {folder}, which holds its \
                         crates and {} alone",
                        COMPONENT_FOLDER_ENTRIES.join(", ")
                    ),
                ));
            }
        }
    }
    found
}

/// The cases' workspace: one library in the flat tree.
const WORKSPACE: (&str, &str) = (ROOT, "[workspace]\nmembers = [\"crates/atomos-alpha\"]\n");

/// The library's manifest.
const ALPHA: (&str, &str) = (
    "crates/atomos-alpha/Cargo.toml",
    "[package]\nname = \"atomos-alpha\"\n\n[package.metadata.atomos]\ndomain = \"foundation\"\n",
);

/// The library's root.
const ALPHA_ROOT: (&str, &str) = ("crates/atomos-alpha/src/lib.rs", "pub mod reading;\n");

/// The library's module with a property test.
const ALPHA_READING: (&str, &str) = (
    "crates/atomos-alpha/src/reading/mod.rs",
    "pub fn read() {}\n\n#[cfg(test)]\nmod tests;\n",
);

/// The workspace of the flat tree with a program of a component.
const APP_WORKSPACE: (&str, &str) = (
    ROOT,
    "[workspace]\nmembers = [\"crates/atomos-alpha\", \"crates/atomos-dial\"]\n",
);

/// A component's program, in the flat tree.
const DIAL: (&str, &str) = (
    "crates/atomos-dial/Cargo.toml",
    "[package]\nname = \"atomos-dial\"\n\n[package.metadata.atomos]\ndomain = \"desktop/apps/dial\"\n",
);

/// The workspace of the moved tree, by its globs.
const MOVED_WORKSPACE: (&str, &str) = (
    ROOT,
    "[workspace]\nmembers = [\"crates/*/atomos-*\", \"crates/*/*/atomos-*\", \"crates/*/*/*/atomos-*\"]\n",
);

/// A component's program, in the moved tree.
const MOVED_DIAL: (&str, &str) = (
    "crates/desktop/apps/dial/atomos-dial/Cargo.toml",
    "[package]\nname = \"atomos-dial\"\n",
);

/// The program's root, in the moved tree.
const MOVED_DIAL_ROOT: (&str, &str) = (
    "crates/desktop/apps/dial/atomos-dial/src/main.rs",
    "fn main() {}\n",
);

/// A component's model, in the moved tree.
const MOVED_MODEL: (&str, &str) = (
    "crates/desktop/apps/dial/atomos-dial-model/Cargo.toml",
    "[package]\nname = \"atomos-dial-model\"\n",
);

/// The model's root, in the moved tree.
const MOVED_MODEL_ROOT: (&str, &str) = (
    "crates/desktop/apps/dial/atomos-dial-model/src/lib.rs",
    "pub mod messages;\n",
);

/// C-CRATES-9.
pub(crate) const ENTRIES: Rule = Rule {
    id: ENTRY,
    paragraph: "§5d, a crate's folder",
    holds: "a crate's folder holds Cargo.toml, src/ and as it needs them tests/, build.rs, data/ \
            and ATTRIBUTION.md alone, and its src/ its root and Rust alone, beside the kept cases \
            of its property tests",
    // Each folder's entries matched to the written set.
    class: Class::Positive,
    set: Set::Deps,
    reach: Reach::Tree,
    places: &[ROOT, CRATES],
    reads: Reads::Text,
    check: entries,
    breakers: &[
        Case {
            name: "a README beside the manifest",
            files: &[
                WORKSPACE,
                ALPHA,
                ALPHA_ROOT,
                ("crates/atomos-alpha/README.md", "# alpha\n"),
            ],
            links: &[],
        },
        Case {
            name: "a crate's catalogues in a crate of no component",
            files: &[
                WORKSPACE,
                ALPHA,
                ALPHA_ROOT,
                ("crates/atomos-alpha/po/LINGUAS", "de\n"),
            ],
            links: &[],
        },
        Case {
            name: "a README in a component's program",
            files: &[
                APP_WORKSPACE,
                ALPHA,
                ALPHA_ROOT,
                DIAL,
                ("crates/atomos-dial/src/main.rs", "fn main() {}\n"),
                ("crates/atomos-dial/README.md", "# dial\n"),
            ],
            links: &[],
        },
        Case {
            name: "a crate with no root",
            files: &[WORKSPACE, ALPHA, ("crates/atomos-alpha/src/reading.rs", "")],
            links: &[],
        },
        Case {
            name: "a second program under src/bin",
            files: &[
                WORKSPACE,
                ALPHA,
                ALPHA_ROOT,
                ("crates/atomos-alpha/src/bin/tool.rs", "fn main() {}\n"),
            ],
            links: &[],
        },
        Case {
            name: "data under src/",
            files: &[
                WORKSPACE,
                ALPHA,
                ALPHA_ROOT,
                ("crates/atomos-alpha/src/table.tsv", "a\tb\n"),
            ],
            links: &[],
        },
        Case {
            name: "proptest's own folder of kept cases, which no test reads",
            files: &[
                WORKSPACE,
                ALPHA,
                ALPHA_ROOT,
                ("crates/atomos-alpha/proptest-regressions/lib.txt", "cc 0\n"),
            ],
            links: &[],
        },
        Case {
            name: "the sources a crate left when its manifest went",
            files: &[
                WORKSPACE,
                ALPHA,
                ALPHA_ROOT,
                ("crates/atomos-old/src/lib.rs", "pub fn read() {}\n"),
                ("crates/atomos-old/src/reading.rs", "pub fn read() {}\n"),
            ],
            links: &[],
        },
        Case {
            name: "a file beside the crates' folders",
            files: &[
                WORKSPACE,
                ALPHA,
                ALPHA_ROOT,
                ("crates/README.md", "# crates\n"),
            ],
            links: &[],
        },
        Case {
            name: "a folder of no crate beside a crate of the moved tree",
            files: &[
                MOVED_WORKSPACE,
                (
                    "crates/foundation/atomos-alpha/Cargo.toml",
                    "[package]\nname = \"atomos-alpha\"\n",
                ),
                ("crates/foundation/atomos-alpha/src/lib.rs", ""),
                ("crates/foundation/notes/plan.md", ""),
            ],
            links: &[],
        },
        Case {
            name: "a link in a crate's folder",
            files: &[WORKSPACE, ALPHA, ALPHA_ROOT],
            links: &["crates/atomos-alpha/README.md"],
        },
    ],
    passers: &[
        Case {
            name: "every entry a crate may hold, a generated binding's inputs among them",
            files: &[
                WORKSPACE,
                ALPHA,
                ALPHA_ROOT,
                ALPHA_READING,
                ("crates/atomos-alpha/ATTRIBUTION.md", "# alpha\n"),
                ("crates/atomos-alpha/bindings.h", "#include <zlib.h>\n"),
                ("crates/atomos-alpha/bindings.list", "inflate\n"),
                ("crates/atomos-alpha/build.rs", "fn main() {}\n"),
                ("crates/atomos-alpha/data/table.tsv", "a\tb\n"),
                ("crates/atomos-alpha/generate", "#!/bin/sh\n"),
                ("crates/atomos-alpha/src/lib.proptest-regressions", "cc 0\n"),
                ("crates/atomos-alpha/tests/suite/main.rs", ""),
            ],
            links: &[],
        },
        Case {
            name: "a library's catalogues of its own message domain, beside its template",
            files: &[
                WORKSPACE,
                ALPHA,
                ALPHA_ROOT,
                ("crates/atomos-alpha/po/LINGUAS", "de\n"),
                (
                    "crates/atomos-alpha/po/atomos-alpha.pot",
                    "msgid \"\"\nmsgstr \"\"\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a component's program with its catalogues, before the move",
            files: &[
                APP_WORKSPACE,
                ALPHA,
                ALPHA_ROOT,
                DIAL,
                ("crates/atomos-dial/src/main.rs", "fn main() {}\n"),
                ("crates/atomos-dial/po/LINGUAS", "de\n"),
            ],
            links: &[],
        },
        Case {
            name: "a component's folder beside its program, in the moved tree",
            files: &[
                MOVED_WORKSPACE,
                MOVED_DIAL,
                MOVED_DIAL_ROOT,
                ("crates/desktop/apps/dial/po/LINGUAS", "de\n"),
                ("crates/desktop/apps/dial/data/style.css", ""),
            ],
            links: &[],
        },
    ],
};

/// C-CRATES-7, switched on by the move.
pub(crate) const COMPONENT_ENTRIES: Pending = Pending {
    rule: Rule {
        id: COMPONENT,
        paragraph: "§5d, a crate's folder",
        holds: "a component's folder holds its crates, data/, po/, help/, ATTRIBUTION.md and \
                sandbox.toml alone, its program and parts no data, catalogue or attribution of \
                their own, its model only the data it compiles in",
        // Each component's folder and crates matched to the written sets.
        class: Class::Positive,
        set: Set::Deps,
        reach: Reach::Tree,
        places: &[ROOT, CRATES],
        reads: Reads::Text,
        check: component_entries,
        breakers: &[
            Case {
                name: "a program's catalogues in its own folder",
                files: &[
                    MOVED_WORKSPACE,
                    MOVED_DIAL,
                    MOVED_DIAL_ROOT,
                    ("crates/desktop/apps/dial/atomos-dial/po/LINGUAS", "de\n"),
                ],
                links: &[],
            },
            Case {
                name: "a program's data in its own folder",
                files: &[
                    MOVED_WORKSPACE,
                    MOVED_DIAL,
                    MOVED_DIAL_ROOT,
                    ("crates/desktop/apps/dial/atomos-dial/data/style.css", ""),
                ],
                links: &[],
            },
            Case {
                name: "a model's catalogues in its own folder",
                files: &[
                    MOVED_WORKSPACE,
                    MOVED_MODEL,
                    MOVED_MODEL_ROOT,
                    (
                        "crates/desktop/apps/dial/atomos-dial-model/po/LINGUAS",
                        "de\n",
                    ),
                ],
                links: &[],
            },
            Case {
                name: "a notes file in the component's folder",
                files: &[
                    MOVED_WORKSPACE,
                    MOVED_DIAL,
                    MOVED_DIAL_ROOT,
                    ("crates/desktop/apps/dial/NOTES.md", ""),
                ],
                links: &[],
            },
        ],
        passers: &[Case {
            name: "a component as the standard lays it out, beside a crate of no component",
            files: &[
                MOVED_WORKSPACE,
                (
                    "crates/foundation/atomos-alpha/Cargo.toml",
                    "[package]\nname = \"atomos-alpha\"\n",
                ),
                ("crates/foundation/atomos-alpha/src/lib.rs", ""),
                ("crates/foundation/atomos-alpha/po/LINGUAS", "de\n"),
                MOVED_DIAL,
                MOVED_DIAL_ROOT,
                MOVED_MODEL,
                MOVED_MODEL_ROOT,
                (
                    "crates/desktop/apps/dial/atomos-dial-model/data/places.tsv",
                    "",
                ),
                ("crates/desktop/apps/dial/ATTRIBUTION.md", ""),
                ("crates/desktop/apps/dial/data/style.css", ""),
                ("crates/desktop/apps/dial/help/index.md", ""),
                ("crates/desktop/apps/dial/po/LINGUAS", "de\n"),
                ("crates/desktop/apps/dial/sandbox.toml", ""),
            ],
            links: &[],
        }],
    },
    row: "M3.82",
    until: "2027-01-31",
    granted: None,
    why: "a component's data, catalogues and attribution are in its program's folder until the \
          move lifts them into the component's",
};
