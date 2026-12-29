// SPDX-License-Identifier: Apache-2.0

//! §5: a command links no toolkit (decision 0409 point 7).
//!
//! A program of the role `command` of atomos's one table of programs --
//! its crate's `[package.metadata.atomos]` says `role = "command"` -- is
//! what a server carries alone, without the app that recommends it
//! (D-20261227-1526-25): it draws no window, so a toolkit in it is code no
//! machine runs and a library a server would have to carry. It is a
//! program of its app's component, in the desktop's domain, beside the
//! app, so no domain keeps it apart; the closure of what it links does.
//!
//! The rule follows, from every such crate, the normal dependencies of the
//! workspace's members, a target's among them, by the package each is
//! ([`workspace::Workspace::ways`]), breadth first -- what a build script
//! links is the build script's, what a test links the test's -- and holds
//! that no crate reached links a toolkit's crate ([`TOOLKIT`]: GTK's,
//! GDK's, GSK's, libadwaita's, GtkSourceView's, GLib's, GIO's, Pango's,
//! Cairo's, `GdkPixbuf`'s and Graphene's, their `-sys` crates among them, by
//! the names gtk-rs publishes them under) or a crate of atomos's own user
//! interface library ([`UI_LIBRARY`], decision 0393), nor a crate of
//! crates.io that brings one beneath it in the lock
//! ([`Graph::beneath`]). A crate of the workspace on them --
//! the desktop's app kit -- is reached and said by the same walk. Each edge
//! is said once, at the manifest of the crate that makes it, with a
//! shortest way from the command to it.

use crate::cargo_lock::Graph;
use crate::manifests::ROOT;
use crate::{Case, Class, Finding, Reach, Reads, Rule, Set, Tree, workspace};

/// The rule's id (decision 0279, section 1).
const ID: &str = "C-CRATES-6";

/// The role a command's crate declares.
const COMMAND: &str = "command";

/// The lock the crates of crates.io are followed in.
const LOCK: &str = "Cargo.lock";

/// The toolkit's crates, by the packages gtk-rs publishes them as: a
/// window's widgets and its drawing, the text and the pictures they draw,
/// and the object system and the I/O they stand on, each with its binding
/// of the C library (the own user interface library replaces them,
/// decision 0393).
const TOOLKIT: [&str; 29] = [
    "gtk4",
    "gtk4-sys",
    "gdk4",
    "gdk4-sys",
    "gdk4-wayland",
    "gdk4-wayland-sys",
    "gdk4-x11",
    "gdk4-x11-sys",
    "gsk4",
    "gsk4-sys",
    "libadwaita",
    "libadwaita-sys",
    "sourceview5",
    "sourceview5-sys",
    "glib",
    "glib-sys",
    "gobject-sys",
    "gio",
    "gio-sys",
    "pango",
    "pango-sys",
    "pangocairo",
    "pangocairo-sys",
    "cairo-rs",
    "cairo-sys-rs",
    "gdk-pixbuf",
    "gdk-pixbuf-sys",
    "graphene-rs",
    "graphene-sys",
];

/// The crates of atomos's own user interface library, every one decision
/// 0393 (§4, "The crates") names, whether it is in the tree yet or not: a
/// crate falls under the rule the day it lands -- a window's, never a
/// command's.
const UI_LIBRARY: [&str; 14] = [
    "atomos-application",
    "atomos-components",
    "atomos-display",
    "atomos-editing",
    "atomos-font-index",
    "atomos-icon-pack",
    "atomos-layout",
    "atomos-renderer",
    "atomos-scene",
    "atomos-semantics",
    "atomos-style",
    "atomos-text",
    "atomos-view",
    "atomos-view-testkit",
];

/// What `package` is that a command may not link, said as the finding
/// says it: a toolkit's crate, the library's, or a crate of crates.io that
/// brings a toolkit's beneath it in `graph`; none for any other.
fn refused(package: &str, graph: Option<&Graph>, member: bool) -> Option<String> {
    if TOOLKIT.contains(&package) {
        return Some("a toolkit's crate".to_owned());
    }
    if UI_LIBRARY.contains(&package) {
        return Some("a crate of atomos's own user interface library".to_owned());
    }
    let beneath = graph.filter(|_| !member)?.beneath(package);
    beneath
        .into_iter()
        .find(|beneath| TOOLKIT.contains(beneath))
        .map(|toolkit| format!("which brings {toolkit}, a toolkit's crate"))
}

/// A finding of the rule at `path`, line `line`.
fn finding(path: &str, line: usize, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    }
}

/// Every edge of a command's closure onto a crate it may not link
/// ([`refused`]).
fn check(tree: &Tree) -> Vec<Finding> {
    let workspace = workspace::read(tree);
    // A lock that cannot be read is the deps stage's finding, said there.
    let graph = Graph::of(tree, LOCK).and_then(Result::ok);
    let commands = workspace.members.iter().filter(|member| {
        member
            .metadata()
            .and_then(|facts| facts.get("role"))
            .and_then(toml::Value::as_str)
            == Some(COMMAND)
    });
    let mut findings = Vec::new();
    // The library's crates are said where they are linked, never walked.
    for (name, (way, member)) in workspace.ways(commands, |name| UI_LIBRARY.contains(&name)) {
        for (kind, package) in workspace.linked(member) {
            if kind != "normal" {
                continue;
            }
            let is_member = workspace.member(&package).is_some();
            let Some(what) = refused(&package, graph.as_ref(), is_member) else {
                continue;
            };
            findings.push(finding(
                &member.path(),
                0,
                format!(
                    "{name} links {package}, {what}, and a command links it ({}): a command \
                     draws no window and a server carries it alone (decision 0409 point 7); \
                     move what the command needs into a crate without the toolkit, which the \
                     app and the command share",
                    way.iter()
                        .copied()
                        .chain([package.as_str()])
                        .collect::<Vec<_>>()
                        .join(" -> ")
                ),
            ));
        }
    }
    findings
}

/// The root manifest and the members'.
const PLACES: &[&str] = &[ROOT, LOCK, "crates/"];

/// A workspace of a command, the library it shares with its app, the app
/// and the app's kit.
const ROOT_OF_FOUR: (&str, &str) = (
    ROOT,
    "[workspace]\nmembers = [\"crates/atomos-pack\", \"crates/atomos-pack-model\", \
     \"crates/atomos-files\", \"crates/atomos-desktop-kit\"]\n\n[workspace.dependencies]\n\
     atomos-pack-model = { path = \"crates/atomos-pack-model\" }\n\
     kit = { package = \"atomos-desktop-kit\", path = \"crates/atomos-desktop-kit\" }\n\
     gtk = { package = \"gtk4\", version = \"0.10\" }\nglib = \"0.21\"\nrelm4 = \"0.9\"\n\
     zstd = \"0.13\"\n",
);

/// The lock: a crate of crates.io on GTK, and one on a crate without it.
const LOCKED: (&str, &str) = (
    LOCK,
    "version = 4\n\n[[package]]\nname = \"atomos-pack\"\nversion = \"0.1.0\"\ndependencies = \
     [\n \"relm4\",\n \"zstd\",\n]\n\n[[package]]\nname = \"gtk4\"\nversion = \"0.10.0\"\n\
     source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\n\
     name = \"relm4\"\nversion = \"0.9.0\"\n\
     source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
     dependencies = [\n \"gtk4\",\n]\n\n[[package]]\nname = \"zstd\"\nversion = \"0.13.3\"\n\
     source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
     dependencies = [\n \"zstd-safe\",\n]\n\n[[package]]\nname = \"zstd-safe\"\n\
     version = \"7.2.4\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
);

/// The command, on the library it shares with its app.
const PACK: (&str, &str) = (
    "crates/atomos-pack/Cargo.toml",
    "[package]\nname = \"atomos-pack\"\n\n[package.metadata.atomos]\nrole = \"command\"\n\n\
     [dependencies]\natomos-pack-model = { workspace = true }\n",
);

/// The app, on the library and the kit.
const FILES: (&str, &str) = (
    "crates/atomos-files/Cargo.toml",
    "[package]\nname = \"atomos-files\"\n\n[package.metadata.atomos]\nrole = \"app\"\n\n\
     [dependencies]\natomos-pack-model = { workspace = true }\nkit = { workspace = true }\n",
);

/// The app's kit, on GTK.
const KIT: (&str, &str) = (
    "crates/atomos-desktop-kit/Cargo.toml",
    "[package]\nname = \"atomos-desktop-kit\"\n\n[dependencies]\ngtk = { workspace = true }\n",
);

/// The library the command and the app share, on nothing.
const MODEL: (&str, &str) = (
    "crates/atomos-pack-model/Cargo.toml",
    "[package]\nname = \"atomos-pack-model\"\n",
);

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    paragraph: "§5 a command links no toolkit",
    holds: "no program of the role command links a crate of GTK, GDK, GSK, libadwaita, \
            GtkSourceView, GLib, GIO, Pango, Cairo, GdkPixbuf or Graphene, or of atomos's own \
            user interface library, through whatever crate of the workspace or of crates.io \
            between",
    // Positive (decision 0279): the closure of every command, held to the
    // crates it may not reach.
    class: Class::Positive,
    spellings: &[crate::Spelling {
        text: "workspace",
        unreached: Some(crate::classes::CARGO),
    }],
    set: Set::Deps,
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Text,
    check,
    breakers: &[
        Case {
            name: "the toolkit reached through the app's kit by the library the command links",
            files: &[
                ROOT_OF_FOUR,
                PACK,
                FILES,
                KIT,
                (
                    "crates/atomos-pack-model/Cargo.toml",
                    "[package]\nname = \"atomos-pack-model\"\n\n[dependencies]\n\
                     kit = { workspace = true }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "GLib linked by the command itself, under a target's dependencies",
            files: &[
                ROOT_OF_FOUR,
                (
                    "crates/atomos-pack/Cargo.toml",
                    "[package]\nname = \"atomos-pack\"\n\n[package.metadata.atomos]\n\
                     role = \"command\"\n\n[target.'cfg(unix)'.dependencies]\n\
                     glib = { workspace = true }\n",
                ),
                FILES,
                KIT,
                MODEL,
            ],
            links: &[],
        },
        Case {
            name: "GTK beneath a crate of crates.io the command links, in the lock",
            files: &[
                ROOT_OF_FOUR,
                (
                    "crates/atomos-pack/Cargo.toml",
                    "[package]\nname = \"atomos-pack\"\n\n[package.metadata.atomos]\n\
                     role = \"command\"\n\n[dependencies]\nrelm4 = { workspace = true }\n",
                ),
                FILES,
                KIT,
                MODEL,
                LOCKED,
            ],
            links: &[],
        },
        Case {
            name: "a crate of the own user interface library linked by the command",
            files: &[
                (
                    ROOT,
                    "[workspace]\nmembers = [\"crates/atomos-pack\", \"crates/atomos-layout\"]\n",
                ),
                (
                    "crates/atomos-pack/Cargo.toml",
                    "[package]\nname = \"atomos-pack\"\n\n[package.metadata.atomos]\n\
                     role = \"command\"\n\n[dependencies]\n\
                     atomos-layout = { path = \"../atomos-layout\" }\n",
                ),
                (
                    "crates/atomos-layout/Cargo.toml",
                    "[package]\nname = \"atomos-layout\"\n\n[dependencies]\n\
                     glib = \"0.21\"\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a crate of the own user interface library on no toolkit, linked by the \
                   command",
            files: &[
                (
                    ROOT,
                    "[workspace]\nmembers = [\"crates/atomos-pack\", \
                     \"crates/atomos-components\"]\n",
                ),
                (
                    "crates/atomos-pack/Cargo.toml",
                    "[package]\nname = \"atomos-pack\"\n\n[package.metadata.atomos]\n\
                     role = \"command\"\n\n[dependencies]\n\
                     atomos-components = { path = \"../atomos-components\" }\n",
                ),
                (
                    "crates/atomos-components/Cargo.toml",
                    "[package]\nname = \"atomos-components\"\n",
                ),
            ],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "the command and its app on one library without the toolkit, the app on GTK, a \
               crate of crates.io without it, and the toolkit in the command's tests and build \
               script alone",
        files: &[
            ROOT_OF_FOUR,
            (
                "crates/atomos-pack/Cargo.toml",
                "[package]\nname = \"atomos-pack\"\n\n[package.metadata.atomos]\nrole = \"command\"\n\n\
                 [dependencies]\natomos-pack-model = { workspace = true }\n\
                 zstd = { workspace = true }\n\n\
                 [build-dependencies]\nglib = { workspace = true }\n\n\
                 [dev-dependencies]\nkit = { workspace = true }\n",
            ),
            FILES,
            KIT,
            MODEL,
            LOCKED,
        ],
        links: &[],
    }],
};

#[cfg(test)]
mod tests {
    use super::RULE;

    /// Verifies: REQ-DEP-297. Technique: partition, one breaker a way.
    /// Oracle: specification (decision 0409 point 7). Each edge onto a
    /// toolkit's crate or the own user interface library's a command
    /// reaches -- through a crate of the workspace, or beneath a crate of
    /// crates.io in the lock -- is said at the manifest that makes it, with
    /// the way from the command; nothing past a build script, a test or the
    /// library's crate is, nor a crate of crates.io without the toolkit.
    #[test]
    fn each_edge_a_command_may_not_reach_is_said_with_its_way() {
        let said = |case: usize| -> Vec<(String, String)> {
            (RULE.check)(&RULE.breakers[case].tree())
                .into_iter()
                .map(|finding| (finding.path, finding.message))
                .collect()
        };
        assert_eq!(
            said(0),
            [(
                "crates/atomos-desktop-kit/Cargo.toml".to_owned(),
                "atomos-desktop-kit links gtk4, a toolkit's crate, and a command links it \
                 (atomos-pack -> atomos-pack-model -> atomos-desktop-kit -> gtk4): a command \
                 draws no window and a server carries it alone (decision 0409 point 7); move \
                 what the command needs into a crate without the toolkit, which the app and \
                 the command share"
                    .to_owned()
            )]
        );
        let glib = said(1);
        assert_eq!(glib.len(), 1, "{glib:?}");
        assert_eq!(glib[0].0, "crates/atomos-pack/Cargo.toml");
        assert!(glib[0].1.contains("(atomos-pack -> glib)"), "{glib:?}");
        assert_eq!(
            said(2),
            [(
                "crates/atomos-pack/Cargo.toml".to_owned(),
                "atomos-pack links relm4, which brings gtk4, a toolkit's crate, and a command \
                 links it (atomos-pack -> relm4): a command draws no window and a server carries \
                 it alone (decision 0409 point 7); move what the command needs into a crate \
                 without the toolkit, which the app and the command share"
                    .to_owned()
            )]
        );
        // The library's crate is said where it is linked, and not walked:
        // its own GLib is no second finding.
        let library = said(3);
        assert_eq!(library.len(), 1, "{library:?}");
        assert!(
            library[0].1.starts_with(
                "atomos-pack links atomos-layout, a crate of atomos's own user interface \
                 library, and a command links it (atomos-pack -> atomos-layout)"
            ),
            "{library:?}"
        );
        // A crate of the library that links no toolkit is refused all the
        // same: the lock walk alone would never find it.
        assert_eq!(
            said(4),
            [(
                "crates/atomos-pack/Cargo.toml".to_owned(),
                "atomos-pack links atomos-components, a crate of atomos's own user interface \
                 library, and a command links it (atomos-pack -> atomos-components): a command \
                 draws no window and a server carries it alone (decision 0409 point 7); move \
                 what the command needs into a crate without the toolkit, which the app and \
                 the command share"
                    .to_owned()
            )]
        );
        assert_eq!((RULE.check)(&RULE.passers[0].tree()), []);
    }
}
