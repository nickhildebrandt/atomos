// SPDX-License-Identifier: Apache-2.0

//! §12d, no entry holds a person's content (REQ-SEC-250): no program of a
//! person's session says a path, a window's or a document's title, a
//! file's name or address, or a foreign library's text that names them, in
//! an entry of the journal.
//!
//! The journal is read by administrators, shipped off the machine and kept
//! for the security evidence's period; a document's name, a path below a
//! person's home, a window's title and a name the person gave are the
//! person's own, and stand in no entry at any priority (the owner's
//! D-20261225-0413 as the coordinator reads it for the journal). A program
//! says what happened -- that a document did not open, by the error's kind
//! -- never whose or which.
//!
//! [`RULE`]: in the code of every crate of the person's session -- a member
//! the domain table places in the desktop's apps or its session
//! (`desktop/apps/...`, `desktop/session/...`), by its folder or its
//! declaration ([`domains::declared`]) -- and of every crate that links
//! GLib, whatever its place -- the desktop kit and the desktop's other
//! libraries among them, whose code runs in the person's session too --,
//! its tests aside (an item, or a
//! function of an `impl`, a test's attribute marks, and a module's tests
//! kept in their own file, `tests.rs`), a call of a journal's writer
//! ([`Writer`]: every function or method named `say` -- `atomos_journal`'s,
//! a journal's, a service's own `say(journal, ...)` -- but its definition;
//! every `failed_if`, `atomos_journal`'s or the desktop kit's; a `failure`
//! named through a journal's module, as `atomos_journal::failure`; and a
//! method `record`, as a journal records an entry, or `atomos_journal`'s
//! own `record`) whose arguments
//!
//! - read one of [`REVEALING`]'s methods: `path.display()`,
//!   `window.title()`, `file.uri()`, `file.basename()`,
//!   `path.file_name()`, `name.to_string_lossy()`;
//! - capture one of [`CAPTURED`]'s names in a format string:
//!   `"{path}"`, `"{uri:?}"`, `"{name}"`, `"{title}"`;
//! - or hand one of those names to a format as an argument of its own:
//!   `format!("{}", path)`,
//!
//! written in the call or in a macro among its arguments. And in a crate
//! that links GLib -- a binding of GLib's family among its dependencies
//! ([`GLIB`]), or a member of the workspace that links it, as an app links
//! it through the desktop kit --, whose errors write into their message the
//! file they failed on, an error said in the journal is said by a
//! GLib-aware form, which says each of GLib's errors by its code's name
//! and withholds its text: `atomos_desktop_kit::journal::said` and
//! `failed_if` on the kit, `atomos_gstreamer::said` off it, both
//! `atomos_journal::foreign::said`. So a writer that
//!
//! - calls `atomos_error::said` or `said_by` among its arguments, by its
//!   path -- the crate's own name or one a `use` gave the crate -- or by
//!   the name a `use` gave the function;
//! - calls an error's `message()` among its arguments, GLib's own text;
//! - or is `atomos_journal`'s own `failed_if` or `failure`, by its path or
//!   by the name a `use` gave it, as a writer or among another's
//!   arguments,
//!
//! is a finding too: each says GLib's text whole. So is a glob of
//! `atomos_journal` or `atomos_error` in such a crate's file
//! (`use atomos_journal::*`), which takes those ways in by names the rule
//! cannot tell from a crate's own, and a `use` that hands one of the ways
//! on to other modules (`pub(crate) use atomos_error::said as whole`), in
//! whose files the rule cannot follow it. A `use` is read wherever the
//! file's code holds it, in a function's body too; one of its tests' is
//! not, nor does it name what the code beside the tests calls.
//!
//! The call is found in a macro's body too, as `glib::clone!` holds a
//! closure's, since the rule reads the file's tokens. Each finding is at
//! the method's name, the string, the argument or the call, and says what
//! the call writes and what to say instead. A value of a name the rule does
//! not know -- a bus's peer, a unit -- is named for what it is (`{peer}`,
//! `{unit}`), which is the reader's word too.
//!
//! The rule reads the plain case: the value written into the writer's call.
//! What it cannot see, which review holds and the desktop's QEMU round
//! (`a_document_s_name_is_in_no_entry_of_the_journal_however_it_is_handled`)
//! proves at run time for what it handles: a person's value under another
//! name, a line made into a variable before the call, and an error of
//! atomos's own whose text formats a path (an error keeps a path as a field
//! its text does not format, §12d). The typed fields that make it a
//! construction, diagnosticdetail's `field::Personal`, end this interim
//! rule's reach.

use std::collections::{BTreeMap, BTreeSet};

use proc_macro2::Span;
use syn::spanned::Spanned as _;
use syn::visit::{self, Visit};

use crate::flat::{self, Delimiter};
use crate::secrets::is_tests;
use crate::syntax::{self, is_production, place};
use crate::{
    Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree, domains,
    workspace,
};

/// The id of the rule (decision 0279), of §12d.
const ID: &str = "C-JOURNAL-3";

/// The workspace's manifest, whose members' places tell the crates of the
/// person's session, and the crates.
const PLACES: &[&str] = &["Cargo.toml", "crates/"];

/// The desktop's groups whose crates run in a person's session.
const SESSION: [&str; 2] = ["apps", "session"];

/// The bindings of GLib's family, by package: a crate that depends on one
/// links GLib.
const GLIB: [&str; 21] = [
    "cairo-rs",
    "gdk-pixbuf",
    "gdk4",
    "gdk4-wayland",
    "gio",
    "gio-unix",
    "glib",
    "glib-unix",
    "graphene-rs",
    "gsk4",
    "gstreamer",
    "gstreamer-app",
    "gstreamer-audio",
    "gstreamer-base",
    "gstreamer-pbutils",
    "gstreamer-video",
    "gtk4",
    "libadwaita",
    "pango",
    "sourceview5",
    "vte4",
];

/// The crates whose ways of saying an error whole a crate that links GLib
/// may not take in by a glob.
const WHOLE_CRATES: [&str; 2] = ["atomos_error", "atomos_journal"];

/// What a finding of an error said whole tells its reader to write instead.
const AWARE: &str = "a crate that links GLib says an error by a GLib-aware form: \
                     `atomos_desktop_kit::journal::said` or `failed_if` on the desktop kit, else \
                     `atomos_gstreamer::said` or `atomos_journal::foreign::said`";

/// The words a file must hold for a writer's call to stand in it: a file
/// that holds none is not read.
const WRITERS: [&[u8]; 4] = [b"say", b"failed_if", b"failure", b"record"];

/// The methods whose value is a person's content, and what it is, as a
/// finding says it.
const REVEALING: [(&str, &str); 6] = [
    ("display", "a path"),
    ("title", "a window's or a document's title"),
    ("uri", "a file's address"),
    ("basename", "a file's name"),
    ("file_name", "a file's name"),
    ("to_string_lossy", "a path's or a name's text"),
];

/// The names whose value is a person's content where a format captures
/// them, or takes them as an argument, and what it is, as a finding says
/// it.
const CAPTURED: [(&str, &str); 4] = [
    ("path", "a path"),
    ("uri", "a file's address"),
    ("name", "a name"),
    ("title", "a title"),
];

/// `atomos_error`'s ways of saying an error whole, which say GLib's text.
const WHOLE: [&str; 2] = ["said", "said_by"];

/// The method that hands an error of GLib's its own text, the file it
/// failed on with it: `glib::Error::message`.
const FOREIGN_TEXT: &str = "message";

/// `atomos_journal`'s writers that say an error whole, which say GLib's
/// text.
const JOURNAL_WHOLE: [&str; 2] = ["failed_if", "failure"];

/// The workspace's manifest the cases hold: an app on the kit, a service of
/// the session, a crate of the machine, an app after the move, the kit, a
/// library on GStreamer and a service of the session on it.
const ROOT: &str = "[workspace]\nmembers = [\"crates/atomos-viewer\", \"crates/atomos-trashd\", \
                    \"crates/atomos-printd\", \"crates/desktop/apps/viewer/atomos-shower\", \
                    \"crates/atomos-desktop-kit\", \"crates/atomos-bells\", \
                    \"crates/atomos-chimes\"]\n";

/// An app's manifest, placed by its declaration, on the kit and GTK, which
/// a manifest names by another key.
const VIEWER: &str = "[package]\nname = \"atomos-viewer\"\n\n[package.metadata.atomos]\ndomain = \
                      \"desktop/apps/viewer\"\n\n[dependencies]\natomos-desktop-kit = { \
                      workspace = true }\ngtk = { package = \"gtk4\", version = \"0.10\" }\n";

/// A session service's manifest, of no toolkit.
const TRASHD: &str = "[package]\nname = \"atomos-trashd\"\n\n[package.metadata.atomos]\ndomain = \
                      \"desktop/session/portal\"\n";

/// A machine's service's manifest, of no session.
const PRINTD: &str = "[package]\nname = \"atomos-printd\"\n\n[package.metadata.atomos]\ndomain = \
                      \"machine\"\n";

/// An app's manifest after the move, its folder its place, the kit among
/// its tests' dependencies alone.
const SHOWER: &str = "[package]\nname = \"atomos-shower\"\n\n[dev-dependencies]\n\
                      atomos-desktop-kit = { workspace = true }\n";

/// The desktop kit's manifest: a library of the desktop's, on GLib.
const KIT: &str = "[package]\nname = \"atomos-desktop-kit\"\n\n[package.metadata.atomos]\n\
                   domain = \"desktop/libraries\"\n\n[dependencies]\nglib = \"0.22\"\n";

/// A library of the desktop's on GStreamer, off the kit.
const BELLS: &str = "[package]\nname = \"atomos-bells\"\n\n[package.metadata.atomos]\n\
                     domain = \"desktop/libraries\"\n\n[dependencies]\ngstreamer = \"0.25\"\n";

/// A service of the session that links GLib through a library of the
/// workspace's alone.
const CHIMES: &str = "[package]\nname = \"atomos-chimes\"\n\n[package.metadata.atomos]\n\
                      domain = \"desktop/session/portal\"\n\n[dependencies]\natomos-bells = { \
                      path = \"../atomos-bells\" }\n";

/// An app's file as the cases write it.
const APP: &str = "crates/atomos-viewer/src/window.rs";

/// The session service's file as the cases write it.
const SERVICE: &str = "crates/atomos-trashd/src/service.rs";

/// The workspace of the cases, around the file each judges.
const WORKSPACE: [(&str, &str); 8] = [
    ("Cargo.toml", ROOT),
    ("crates/atomos-viewer/Cargo.toml", VIEWER),
    ("crates/atomos-trashd/Cargo.toml", TRASHD),
    ("crates/atomos-printd/Cargo.toml", PRINTD),
    (
        "crates/desktop/apps/viewer/atomos-shower/Cargo.toml",
        SHOWER,
    ),
    ("crates/atomos-desktop-kit/Cargo.toml", KIT),
    ("crates/atomos-bells/Cargo.toml", BELLS),
    ("crates/atomos-chimes/Cargo.toml", CHIMES),
];

/// §12d.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "no entry holds a person's content: a journal's writer in a crate of the person's \
            session or one that links GLib reads no path, title, file's name or address, \
            captures no path, uri, name or title, and in a crate that links GLib says an error \
            by a GLib-aware form alone",
    verifies: &[],
    // A security invariant (decision 0279): no person's content in an
    // entry of the journal, the property of §12d itself.
    class: Class::Security,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Rust,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "an app's path displayed in a warning, through atomos_journal's say",
            files: &[
                WORKSPACE[0],
                WORKSPACE[1],
                (
                    APP,
                    "fn opened(path: &Path) {\n    atomos_journal::say(Priority::Warning, \
                     &VIEWER_NOT_OPENED, format_args!(\"{} did not open\", \
                     path.display()));\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: APP,
                line: 2,
                says: "says a path in an entry of the journal by `display()`",
            }]),
        },
        Breaker {
            name: "a window's title as what failed, through the kit's failed_if",
            files: &[
                WORKSPACE[0],
                WORKSPACE[1],
                (
                    APP,
                    "fn closed(window: &Window, outcome: &Result<(), Error>) {\n    \
                     atomos_desktop_kit::journal::failed_if(outcome, Priority::Warning, \
                     &VIEWER_NOT_CLOSED, window.title().unwrap_or_default());\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: APP,
                line: 2,
                says: "says a window's or a document's title in an entry of the journal by `title()`",
            }]),
        },
        Breaker {
            name: "a file's address said in a closure a macro holds",
            files: &[
                WORKSPACE[0],
                WORKSPACE[1],
                (
                    APP,
                    "fn connect(button: &Button, file: &File) {\n    \
                     button.connect_clicked(glib::clone!(#[strong] file, move |_| {\n        \
                     atomos_journal::say(Priority::Info, &VIEWER_SENT, format_args!(\"sent \
                     {}\", file.uri()));\n    }));\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: APP,
                line: 3,
                says: "says a file's address in an entry of the journal by `uri()`",
            }]),
        },
        Breaker {
            name: "an app placed by its folder, its file's name as what failed",
            files: &[
                WORKSPACE[0],
                WORKSPACE[4],
                (
                    "crates/desktop/apps/viewer/atomos-shower/src/lib.rs",
                    "fn read(path: &Path) -> String {\n    atomos_journal::failure(\n        \
                     path.file_name().unwrap_or_default().to_string_lossy(),\n        \
                     &Unread,\n    )\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/desktop/apps/viewer/atomos-shower/src/lib.rs",
                    line: 3,
                    says: "says a file's name",
                },
                Expected {
                    path: "crates/desktop/apps/viewer/atomos-shower/src/lib.rs",
                    line: 3,
                    says: "says a path's or a name's text",
                },
            ]),
        },
        Breaker {
            name: "a session service's own say capturing a name and an address",
            files: &[
                WORKSPACE[0],
                WORKSPACE[2],
                (
                    SERVICE,
                    "fn trashed(journal: &mut impl Journal, app: &str, name: &str, \
                     uri: &str) {\n    say(journal, Priority::Info, \
                     format_args!(\"{app} trashed a file, as {name}\"));\n    \
                     atomos_journal::say(Priority::Info, &TRASHD_GONE, format_args!(\"{uri:?} \
                     is gone\"));\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: SERVICE,
                    line: 2,
                    says: "says a name in an entry of the journal by `{name}`",
                },
                Expected {
                    path: SERVICE,
                    line: 3,
                    says: "says a file's address in an entry of the journal by `{uri}`",
                },
            ]),
        },
        Breaker {
            name: "a journal's say and its record, handed a path as a format's argument",
            files: &[
                WORKSPACE[0],
                WORKSPACE[2],
                (
                    "crates/atomos-trashd/src/store.rs",
                    "fn read(&mut self, path: &Path) {\n    \
                     self.journal.say(Priority::Info, &TRASHD_READ, format!(\"read {}\", \
                     &path));\n    self.journal.record(&Entry::new(Priority::Info, \
                     &TRASHD_READ, &format!(\"read {}\", path)));\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-trashd/src/store.rs",
                    line: 2,
                    says: "says a path in an entry of the journal by the argument `path`",
                },
                Expected {
                    path: "crates/atomos-trashd/src/store.rs",
                    line: 3,
                    says: "says a path in an entry of the journal by the argument",
                },
            ]),
        },
        Breaker {
            name: "an app on the kit saying an error by atomos_error's said, by its path",
            files: &[
                WORKSPACE[0],
                WORKSPACE[1],
                (
                    APP,
                    "fn unread(error: &Error) {\n    atomos_journal::say(Priority::Warning, \
                     &VIEWER_NOT_READ, format_args!(\"a document could not be read: {}\", \
                     atomos_error::said(error)));\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: APP,
                line: 2,
                says: "says an error in an entry of the journal by `atomos_error::said`, which says an error of GLib's whole",
            }]),
        },
        Breaker {
            name: "an app on the kit saying an error by the names a use gave",
            files: &[
                WORKSPACE[0],
                WORKSPACE[1],
                (
                    APP,
                    "use atomos_error::{said as whole, said_by};\nuse \
                     atomos_journal::failed_if;\n\nfn unread(error: &Error, outcome: \
                     &Result<(), Error>) {\n    atomos_journal::say(Priority::Warning, \
                     &VIEWER_NOT_READ, whole(error));\n    \
                     atomos_journal::say(Priority::Warning, &VIEWER_NOT_READ, \
                     said_by(error, ToString::to_string));\n    failed_if(outcome, \
                     Priority::Warning, &VIEWER_NOT_READ, \"a document\");\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: APP,
                    line: 5,
                    says: "says an error in an entry of the journal by `atomos_error::said`",
                },
                Expected {
                    path: APP,
                    line: 6,
                    says: "says an error in an entry of the journal by `atomos_error::said_by`",
                },
                Expected {
                    path: APP,
                    line: 7,
                    says: "says an error in an entry of the journal by `atomos_journal::failed_if`",
                },
            ]),
        },
        Breaker {
            name: "an app on the kit hiding atomos_journal's failure in a say, a renamed \
                   failed_if and GLib's message",
            files: &[
                WORKSPACE[0],
                WORKSPACE[1],
                (
                    APP,
                    "use atomos_journal::{failed_if as reported, failure};\n\nfn \
                     unread(outcome: &Result<(), Error>, error: &glib::Error) {\n    \
                     atomos_journal::say(Priority::Warning, &VIEWER_NOT_READ, failure(\"a \
                     document\", error));\n    reported(outcome, Priority::Warning, \
                     &VIEWER_NOT_READ, \"a document\");\n    \
                     atomos_journal::say(Priority::Warning, &VIEWER_NOT_READ, \
                     error.message());\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: APP,
                    line: 4,
                    says: "says an error in an entry of the journal by `atomos_journal::failure`",
                },
                Expected {
                    path: APP,
                    line: 5,
                    says: "says an error in an entry of the journal by `atomos_journal::failed_if`",
                },
                Expected {
                    path: APP,
                    line: 6,
                    says: "says an error's own text in an entry of the journal by `message()`",
                },
            ]),
        },
        Breaker {
            name: "an app on the kit saying an error by atomos_journal's failed_if and failure",
            files: &[
                WORKSPACE[0],
                WORKSPACE[1],
                (
                    APP,
                    "fn unread(outcome: &Result<(), Error>, error: &Error) -> String {\n    \
                     atomos_journal::failed_if(outcome, Priority::Warning, \
                     &VIEWER_NOT_READ, \"a document could not be read\");\n    \
                     atomos_journal::failure(\"a document could not be read\", error)\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: APP,
                    line: 2,
                    says: "says an error in an entry of the journal by `atomos_journal::failed_if`",
                },
                Expected {
                    path: APP,
                    line: 3,
                    says: "says an error in an entry of the journal by `atomos_journal::failure`",
                },
            ]),
        },
        Breaker {
            name: "the desktop kit itself, a library on GLib, saying an error by atomos_error's \
                   said",
            files: &[
                WORKSPACE[0],
                WORKSPACE[5],
                (
                    "crates/atomos-desktop-kit/src/help.rs",
                    "fn unread(error: &Error) {\n    atomos_journal::say(Priority::Warning, \
                     &HELP_NOT_READ, atomos_error::said(error));\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-desktop-kit/src/help.rs",
                line: 2,
                says: "says an error in an entry of the journal by `atomos_error::said`",
            }]),
        },
        Breaker {
            name: "a library on GStreamer off the kit, and a session's service that links it, \
                   saying an error whole",
            files: &[
                WORKSPACE[0],
                WORKSPACE[6],
                WORKSPACE[7],
                (
                    "crates/atomos-bells/src/lib.rs",
                    "fn silent(error: &glib::Error) {\n    atomos_journal::say(Priority::Warning, \
                     &BELL_SILENT, atomos_error::said(error));\n}\n",
                ),
                (
                    "crates/atomos-chimes/src/main.rs",
                    "fn unheard(outcome: &Result<(), Error>) {\n    \
                     atomos_journal::failed_if(outcome, Priority::Warning, &CHIMES_UNHEARD, \
                     \"a chime\");\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-bells/src/lib.rs",
                    line: 2,
                    says: "says an error in an entry of the journal by `atomos_error::said`",
                },
                Expected {
                    path: "crates/atomos-chimes/src/main.rs",
                    line: 2,
                    says: "says an error in an entry of the journal by `atomos_journal::failed_if`",
                },
            ]),
        },
        Breaker {
            name: "atomos_journal and atomos_error said whole under the names a use gave the \
                   crates",
            files: &[
                WORKSPACE[0],
                WORKSPACE[1],
                (
                    APP,
                    "use atomos_error as errors;\nuse atomos_journal as journal;\nuse \
                     atomos_journal::{self as written};\n\nfn unread(error: &Error, outcome: \
                     &Result<(), Error>) {\n    journal::failed_if(outcome, Priority::Warning, \
                     &VIEWER_NOT_READ, \"a document\");\n    \
                     atomos_journal::say(Priority::Warning, &VIEWER_NOT_READ, \
                     errors::said(error));\n    atomos_journal::say(Priority::Warning, \
                     &VIEWER_NOT_READ, written::failure(\"a document\", error));\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: APP,
                    line: 6,
                    says: "says an error in an entry of the journal by `atomos_journal::failed_if`",
                },
                Expected {
                    path: APP,
                    line: 7,
                    says: "says an error in an entry of the journal by `atomos_error::said`",
                },
                Expected {
                    path: APP,
                    line: 8,
                    says: "says an error in an entry of the journal by `atomos_journal::failure`",
                },
            ]),
        },
        Breaker {
            name: "every name of atomos_error and atomos_journal taken in by a glob",
            files: &[
                WORKSPACE[0],
                WORKSPACE[1],
                (
                    APP,
                    "use atomos_error::*;\nuse atomos_journal::*;\n\nfn unread(error: &Error) \
                     {\n    say(Priority::Warning, &VIEWER_NOT_READ, failure(\"a document\", \
                     error));\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: APP,
                    line: 1,
                    says: "takes in every name of `atomos_error` by a glob, its ways of saying an error whole among them",
                },
                Expected {
                    path: APP,
                    line: 2,
                    says: "takes in every name of `atomos_journal` by a glob",
                },
            ]),
        },
        Breaker {
            name: "a way handed on to another module, one taken in a function's body, and \
                   atomos_journal's own record handed a path",
            files: &[
                WORKSPACE[0],
                WORKSPACE[1],
                (
                    APP,
                    "mod words {\n    pub(crate) use atomos_error::said as whole;\n}\n\nfn \
                     unread(error: &Error, path: &Path) {\n    use atomos_journal::failed_if;\n    \
                     failed_if(&Err(error), Priority::Warning, &VIEWER_NOT_READ, \"a \
                     document\");\n    atomos_journal::record(&Entry::new(Priority::Info, \
                     &VIEWER_READ, &format!(\"{}\", path.display())));\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: APP,
                    line: 7,
                    says: "says an error in an entry of the journal by `atomos_journal::failed_if`",
                },
                Expected {
                    path: APP,
                    line: 8,
                    says: "says a path in an entry of the journal by `display()`",
                },
                Expected {
                    path: APP,
                    line: 2,
                    says: "hands `atomos_error::said`, which says an error of GLib's whole, on by a `use` other modules reach",
                },
            ]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "an app that says what happened by the kit's said, and shows the person the file",
            files: &[
                WORKSPACE[0],
                WORKSPACE[1],
                (
                    APP,
                    "use atomos_desktop_kit::journal::said;\n\nfn opened(path: &Path, label: \
                     &Label, window: &Window, error: &Error) {\n    \
                     label.set_text(&path.display().to_string());\n    \
                     toast(window, &atomos_error::said(error));\n    \
                     toast(window, &error.message());\n    \
                     atomos_journal::say(Priority::Warning, unread.message(), \"a document did \
                     not open\");\n    \
                     atomos_journal::say(Priority::Warning, &VIEWER_NOT_OPENED, \
                     format_args!(\"a document did not open: {}\", said(error)));\n    \
                     atomos_journal::say(Priority::Warning, &VIEWER_NOT_OPENED, \
                     atomos_desktop_kit::journal::said(error));\n    \
                     atomos_desktop_kit::journal::failed_if(&Err(error), Priority::Warning, \
                     &VIEWER_NOT_OPENED, \"a document did not open\");\n}\n\n#[cfg(test)]\nmod \
                     tests {\n    use atomos_error::said;\n    use atomos_journal::*;\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a session service of no toolkit saying its own error whole",
            files: &[
                WORKSPACE[0],
                WORKSPACE[2],
                (
                    SERVICE,
                    "fn unread(error: &Error, outcome: &Result<(), Error>) {\n    \
                     atomos_journal::say(Priority::Warning, &TRASHD_NOT_READ, \
                     format_args!(\"the trash could not be read: {}\", \
                     atomos_error::said(error)));\n    atomos_journal::failed_if(outcome, \
                     Priority::Warning, &TRASHD_NOT_READ, \"the trash\");\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "an app whose tests alone are on the kit, saying an error whole",
            files: &[
                WORKSPACE[0],
                WORKSPACE[4],
                (
                    "crates/desktop/apps/viewer/atomos-shower/src/lib.rs",
                    "fn unread(error: &Error) {\n    atomos_journal::say(Priority::Warning, \
                     &SHOWER_NOT_READ, atomos_error::said(error));\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a machine's service, of no session, saying its own file",
            files: &[
                WORKSPACE[0],
                WORKSPACE[3],
                (
                    "crates/atomos-printd/src/main.rs",
                    "fn read(path: &Path) {\n    atomos_journal::say(Priority::Info, \
                     &PRINTD_READ, format_args!(\"read {}\", path.display()));\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "an app's tests: a module, a function of an impl, a tests.rs and its test target",
            files: &[
                WORKSPACE[0],
                WORKSPACE[1],
                (
                    APP,
                    "fn f() {}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn said() {\n        \
                     atomos_journal::say(Priority::Info, &M, format_args!(\"{}\", \
                     PATH.display()));\n    }\n}\n",
                ),
                (
                    "crates/atomos-viewer/tests/window.rs",
                    "#[test]\nfn said() {\n    atomos_journal::say(Priority::Info, &M, \
                     atomos_error::said(&ERROR));\n}\n",
                ),
                (
                    "crates/atomos-viewer/src/pipeline/tests.rs",
                    "#[test]\nfn said() {\n    atomos_journal::say(Priority::Info, &M, \
                     format_args!(\"{path}\"));\n}\n",
                ),
                (
                    "crates/atomos-viewer/src/pipeline/mod.rs",
                    "impl Pipeline {\n    #[cfg(test)]\n    fn said(path: &Path) {\n        \
                     atomos_journal::say(Priority::Info, &M, format_args!(\"{}\", \
                     path.display()));\n    }\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a reply named failed, a peer of the bus, an escaped brace and a name's length",
            files: &[
                WORKSPACE[0],
                WORKSPACE[2],
                (
                    SERVICE,
                    "fn left(journal: &mut impl Journal, peer: &str, name: &str) -> Reply {\n    \
                     say(journal, Priority::Info, format_args!(\"{peer} left the bus\"));\n    \
                     say(journal, Priority::Info, format_args!(\"{{name}} is {}\", \
                     name.len()));\n    fn say(journal: &mut impl Journal, priority: Priority, \
                     text: Arguments) {}\n    \
                     Reply::failed(&format!(\"{INTERFACE}.{name}\"), parameters)\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "libraries on GLib saying an error by the GLib-aware forms, and a glob of a \
                   catalogue",
            files: &[
                WORKSPACE[0],
                WORKSPACE[5],
                WORKSPACE[6],
                (
                    "crates/atomos-desktop-kit/src/help.rs",
                    "use atomos_journal::message::desktop::*;\n\nfn unread(error: &Error, \
                     outcome: &Result<(), Error>) {\n    atomos_journal::say(Priority::Warning, \
                     &HELP_NOT_READ, crate::journal::said(error));\n    \
                     crate::journal::failed_if(outcome, Priority::Warning, &HELP_NOT_READ, \
                     \"help\");\n}\n",
                ),
                (
                    "crates/atomos-bells/src/lib.rs",
                    "fn silent(error: &glib::Error) {\n    atomos_journal::say(Priority::Warning, \
                     &BELL_SILENT, atomos_gstreamer::said(error));\n    \
                     atomos_journal::say(Priority::Warning, &BELL_SILENT, \
                     atomos_journal::foreign::said(error, coded));\n}\n",
                ),
            ],
            links: &[],
        },
    ]),
};

/// The directories of the members of `tree` that link GLib: those with a
/// binding of [`GLIB`] among their dependencies, and those with a member
/// that links it, as an app links it through the desktop kit.
fn linking_glib(tree: &Tree) -> BTreeSet<String> {
    let workspace = workspace::read(tree);
    let mut linking: BTreeSet<&str> = BTreeSet::new();
    loop {
        let before = linking.len();
        for member in &workspace.members {
            let links = workspace.linked(member).iter().any(|(kind, package)| {
                *kind == "normal"
                    && (GLIB.contains(&package.as_str()) || linking.contains(package.as_str()))
            });
            if links {
                linking.insert(member.name.as_str());
            }
        }
        if linking.len() == before {
            break;
        }
    }
    workspace
        .members
        .iter()
        .filter(|member| linking.contains(member.name.as_str()))
        .map(|member| member.directory.clone())
        .collect()
}

/// The crates the rule reads in `tree`: each member's directory the domain
/// table places in the desktop's apps or its session, and each that links
/// GLib, with whether it does.
fn judged_crates(tree: &Tree) -> Vec<(String, bool)> {
    let glib = linking_glib(tree);
    let session: BTreeSet<String> = domains::declared(tree)
        .0
        .into_iter()
        .filter(|member| {
            let place = &member.declaration.place;
            place.domain().name == "desktop"
                && place
                    .group()
                    .is_some_and(|group| SESSION.contains(&group.name))
        })
        .map(|member| member.directory)
        .collect();
    session
        .union(&glib)
        .map(|directory| (format!("{directory}/"), glib.contains(directory)))
        .collect()
}

/// Every place in the code of a session's crate, or of one that links
/// GLib, that says a person's content.
fn check(tree: &Tree) -> Vec<Finding> {
    let crates = judged_crates(tree);
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(PLACES) {
        let Some((_, glib)) = crates
            .iter()
            .find(|(directory, _)| path.starts_with(directory.as_str()))
        else {
            continue;
        };
        if !is_production(path)
            || path.ends_with("/tests.rs")
            || !WRITERS.iter().any(|word| syntax::holds(bytes, word))
        {
            continue;
        }
        match judged(path, bytes, *glib) {
            Ok(found) => findings.extend(found),
            Err(unread) => findings.push(unread),
        }
    }
    findings
}

/// Where a file's tests lie: each test item's first and last place, nested
/// in a module's items and an `impl`'s functions too.
type Ranges = Vec<((usize, usize), (usize, usize))>;

/// The first and last place of `span`.
fn range(span: Span) -> ((usize, usize), (usize, usize)) {
    (
        (span.start().line, span.start().column),
        (span.end().line, span.end().column),
    )
}

/// The test items among `items`, and among the items of their modules and
/// the functions of their `impl`s.
fn tests_among(items: &[syn::Item], ranges: &mut Ranges) {
    for item in items {
        if is_tests(item) {
            ranges.push(range(item.span()));
        } else if let syn::Item::Mod(module) = item
            && let Some((_, inner)) = &module.content
        {
            tests_among(inner, ranges);
        } else if let syn::Item::Impl(block) = item {
            for function in &block.items {
                if let syn::ImplItem::Fn(function) = function
                    && syntax::is_test(&function.attrs)
                {
                    ranges.push(range(function.span()));
                }
            }
        }
    }
}

/// The names a file's `use`s give the ways of saying an error whole: of
/// `atomos_error`'s [`WHOLE`], and of `atomos_journal`'s [`JOURNAL_WHOLE`],
/// each with the way it names; the names they give `atomos_journal`'s
/// `record` and the two crates; where they take either crate in by a glob;
/// and where they hand a way on to other modules. Every `use` of the
/// file's code is read, in a function's body too, its tests' aside.
#[derive(Debug, Default)]
struct Imported {
    /// The names `atomos_error`'s ways go by in the file.
    error: BTreeMap<String, &'static str>,
    /// The names `atomos_journal`'s writers go by in the file.
    journal: BTreeMap<String, &'static str>,
    /// The names `atomos_journal`'s `record` goes by in the file.
    records: BTreeSet<String>,
    /// The names of [`WHOLE_CRATES`] in the file: their own, and each a
    /// `use` or an `extern crate` gave one.
    crates: BTreeMap<String, &'static str>,
    /// Each glob of one of [`WHOLE_CRATES`]: its star, and the crate.
    globs: Vec<(Span, &'static str)>,
    /// Each way handed on by a `use` another module reaches (`pub use`,
    /// `pub(crate) use`): its name's place, its crate and the way.
    handed_on: Vec<(Span, &'static str, &'static str)>,
}

/// The `use`s and `extern crate`s of a file's code, at any depth, its
/// tests' aside: each `use`'s tree, with whether another module reaches
/// it.
#[derive(Default)]
struct Uses<'file> {
    /// Each `use`'s tree, and whether it is visible beyond its module.
    trees: Vec<(&'file syn::UseTree, bool)>,
    /// Each `extern crate`.
    externs: Vec<&'file syn::ItemExternCrate>,
}

impl<'file> Visit<'file> for Uses<'file> {
    fn visit_item(&mut self, item: &'file syn::Item) {
        if is_tests(item) {
            return;
        }
        match item {
            syn::Item::Use(used) => self
                .trees
                .push((&used.tree, !matches!(used.vis, syn::Visibility::Inherited))),
            syn::Item::ExternCrate(external) => self.externs.push(external),
            _ => {}
        }
        visit::visit_item(self, item);
    }

    fn visit_impl_item_fn(&mut self, function: &'file syn::ImplItemFn) {
        if !syntax::is_test(&function.attrs) {
            visit::visit_impl_item_fn(self, function);
        }
    }
}

impl Imported {
    /// What the `use`s of `file` give: the crates' names first, which a
    /// path of a `use` may go through.
    fn of(file: &syn::File) -> Self {
        let mut uses = Uses::default();
        uses.visit_file(file);
        let mut imported = Self {
            crates: WHOLE_CRATES
                .iter()
                .map(|name| ((*name).to_owned(), *name))
                .collect(),
            ..Self::default()
        };
        for external in &uses.externs {
            if let Some((_, rename)) = &external.rename
                && let Some(named) = WHOLE_CRATES.iter().find(|name| external.ident == **name)
            {
                imported.crates.insert(rename.to_string(), *named);
            }
        }
        for (tree, _) in &uses.trees {
            imported.crate_renamed(tree, None);
        }
        for (tree, visible) in &uses.trees {
            imported.used(tree, &mut Vec::new(), *visible);
        }
        imported
    }

    /// The crate of [`WHOLE_CRATES`] `name` names in the file.
    fn crate_named(&self, name: &str) -> Option<&'static str> {
        self.crates.get(name).copied()
    }

    /// Adds the name `tree`, below the crate `above` where it is one of
    /// [`WHOLE_CRATES`], gives the crate: `use atomos_journal as journal`,
    /// `use atomos_journal::{self as journal}`.
    fn crate_renamed(&mut self, tree: &syn::UseTree, above: Option<&'static str>) {
        match tree {
            syn::UseTree::Rename(rename) => {
                let named = match above {
                    None => WHOLE_CRATES
                        .iter()
                        .find(|name| rename.ident == **name)
                        .copied(),
                    Some(named) => (rename.ident == "self").then_some(named),
                };
                if let Some(named) = named {
                    self.crates.insert(rename.rename.to_string(), named);
                }
            }
            syn::UseTree::Path(path) if above.is_none() => {
                if let Some(named) = WHOLE_CRATES.iter().find(|name| path.ident == **name) {
                    self.crate_renamed(&path.tree, Some(*named));
                }
            }
            syn::UseTree::Group(group) => {
                for inner in &group.items {
                    self.crate_renamed(inner, above);
                }
            }
            _ => {}
        }
    }

    /// Adds what `tree`, below the path `above`, gives, where `visible`
    /// tells that another module reaches it.
    fn used(&mut self, tree: &syn::UseTree, above: &mut Vec<String>, visible: bool) {
        match tree {
            syn::UseTree::Path(path) => {
                above.push(path.ident.to_string());
                self.used(&path.tree, above, visible);
                above.pop();
            }
            syn::UseTree::Name(name) => self.taken(above, &name.ident, &name.ident, visible),
            syn::UseTree::Rename(rename) => {
                self.taken(above, &rename.ident, &rename.rename, visible);
            }
            syn::UseTree::Group(group) => {
                for inner in &group.items {
                    self.used(inner, above, visible);
                }
            }
            syn::UseTree::Glob(glob) => {
                if let [crate_name] = above.as_slice()
                    && let Some(named) = self.crate_named(crate_name)
                {
                    self.globs.push((glob.star_token.span, named));
                }
            }
        }
    }

    /// Adds `item`, of the path `above`, taken in as `name`, where it is
    /// one of the ways or `atomos_journal`'s `record`, and handed on where
    /// `visible`.
    fn taken(&mut self, above: &[String], item: &syn::Ident, name: &syn::Ident, visible: bool) {
        let item = item.to_string();
        let [crate_name] = above else {
            return;
        };
        let named = self.crate_named(crate_name);
        if named == Some("atomos_journal") && item == "record" {
            self.records.insert(name.to_string());
        }
        let (held, ways) = match named {
            Some("atomos_error") => (&mut self.error, WHOLE),
            Some("atomos_journal") => (&mut self.journal, JOURNAL_WHOLE),
            _ => return,
        };
        if let Some(way) = ways.iter().find(|way| **way == item) {
            held.insert(name.to_string(), *way);
            if visible && let Some(named) = named {
                self.handed_on.push((name.span(), named, way));
            }
        }
    }
}

/// The findings in the file at `path`, of a crate that links GLib where
/// `glib` holds, or the finding that it is no Rust the rule can read.
fn judged(path: &str, bytes: &[u8], glib: bool) -> Result<Vec<Finding>, Finding> {
    let file = syntax::read(path, bytes, ID)?;
    let (_, tokens) = syntax::lexed(path, bytes, ID)?;
    let mut tests = Ranges::new();
    tests_among(&file.items, &mut tests);
    let reading = Reading {
        glib,
        imported: Imported::of(&file),
    };
    let mut found = Vec::new();
    reading.calls(tokens.stream(), &mut found);
    // A writer among another's arguments is read twice: each place once.
    let mut seen = BTreeSet::new();
    found.retain(|(at, by)| seen.insert((at.start().line, at.start().column, by.said())));
    let outside_the_tests = |start: (usize, usize)| {
        !tests
            .iter()
            .any(|(first, last)| *first <= start && start <= *last)
    };
    let finding = |(line, column), by: By| Finding {
        path: path.to_owned(),
        line,
        column,
        rule: ID,
        message: by.said(),
    };
    let globs = reading
        .imported
        .globs
        .iter()
        .filter(|(star, _)| glib && outside_the_tests(range(*star).0))
        .map(|(star, named)| finding(place(*star), By::Glob(named)));
    let handed_on = reading
        .imported
        .handed_on
        .iter()
        .filter(|(name, _, _)| glib && outside_the_tests(range(*name).0))
        .map(|(name, named, way)| finding(place(*name), By::HandedOn(named, way)));
    Ok(found
        .iter()
        .filter(|(at, _)| outside_the_tests((at.start().line, at.start().column)))
        .map(|(at, by)| finding(place(*at), *by))
        .chain(globs)
        .chain(handed_on)
        .collect())
}

/// How a call writes a person's content.
#[derive(Debug, Clone, Copy)]
enum By {
    /// A method of [`REVEALING`]'s, with what its value is.
    Method(&'static str, &'static str),
    /// A name of [`CAPTURED`]'s that a format string captures.
    Capture(&'static str, &'static str),
    /// A name of [`CAPTURED`]'s handed to a format as an argument.
    Argument(&'static str, &'static str),
    /// One of `atomos_error`'s [`WHOLE`], called in a writer's arguments in
    /// a crate on the kit.
    Whole(&'static str),
    /// One of `atomos_journal`'s [`JOURNAL_WHOLE`], called as the writer in
    /// a crate on the kit.
    JournalWhole(&'static str),
    /// [`FOREIGN_TEXT`] called in a writer's arguments in a crate that
    /// links GLib.
    ForeignText,
    /// A glob of one of [`WHOLE_CRATES`] in a crate that links GLib.
    Glob(&'static str),
    /// A way of one of [`WHOLE_CRATES`] handed on by a `use` other modules
    /// reach, in a crate that links GLib: its crate and the way.
    HandedOn(&'static str, &'static str),
}

impl By {
    /// The finding's message.
    fn said(self) -> String {
        let content = |what: &str, how: &str| {
            format!(
                "says {what} in an entry of the journal by {how}: no entry holds a person's \
                 content -- say what happened, by its kind or a count, never whose or which"
            )
        };
        match self {
            Self::Method(method, what) => content(what, &format!("`{method}()`")),
            Self::Capture(name, what) => content(what, &format!("`{{{name}}}`")),
            Self::Argument(name, what) => content(what, &format!("the argument `{name}`")),
            Self::Whole(way) => format!(
                "says an error in an entry of the journal by `atomos_error::{way}`, which says \
                 an error of GLib's whole, the file it failed on with it: {AWARE}"
            ),
            Self::ForeignText => format!(
                "says an error's own text in an entry of the journal by `message()`, GLib's \
                 words, the file it failed on with them: {AWARE}"
            ),
            Self::JournalWhole(way) => format!(
                "says an error in an entry of the journal by `atomos_journal::{way}`, which says \
                 an error of GLib's whole, the file it failed on with it: {AWARE}"
            ),
            Self::HandedOn(named, way) => format!(
                "hands `{named}::{way}`, which says an error of GLib's whole, on by a `use` \
                 other modules reach, which the rule cannot follow there: {AWARE}"
            ),
            Self::Glob(named) => format!(
                "takes in every name of `{named}` by a glob, its ways of saying an error whole \
                 among them, which the rule cannot tell then from the file's own: {AWARE}, and \
                 names what it takes of `{named}`"
            ),
        }
    }
}

/// What a finding is made of: the place, and how the call writes.
type Found = (flat::Span, By);

/// How a file is read: whether its crate links GLib, and the names its
/// `use`s give the ways of saying an error whole.
struct Reading {
    /// Whether the file's crate links GLib.
    glib: bool,
    /// The names its `use`s give.
    imported: Imported,
}

impl Reading {
    /// Every journal's writer called in `tokens`, at any depth, and what
    /// each call's arguments write.
    fn calls(&self, tokens: flat::Stream<'_>, found: &mut Vec<Found>) {
        let trees: Vec<flat::Token<'_>> = tokens.into_iter().collect();
        for (at, tree) in trees.iter().enumerate() {
            let flat::Token::Group(group) = tree else {
                continue;
            };
            let writer = (group.delimiter() == Delimiter::Parenthesis)
                .then(|| self.writer(&trees[..at]))
                .flatten();
            match writer {
                Some((writer, name)) => {
                    if self.glib
                        && let Some(way) = writer.whole()
                    {
                        found.push((name, By::JournalWhole(way)));
                    }
                    self.revealed(group.stream(), writer.catalogued(), found);
                    // A writer among the arguments, said whole or not.
                    self.calls(group.stream(), found);
                }
                None => self.calls(group.stream(), found),
            }
        }
    }

    /// Every person's content the arguments `tokens` write, at any depth: a
    /// [`REVEALING`] method called, a [`CAPTURED`] name in a format string,
    /// one handed to a format as an argument of its own; and in a crate
    /// that links GLib, a call of `atomos_error`'s [`WHOLE`].
    ///
    /// The argument at `catalogued`, the catalogue's message the writer
    /// takes, is no error's text: a `message()` there names the message.
    fn revealed(
        &self,
        tokens: flat::Stream<'_>,
        catalogued: Option<usize>,
        found: &mut Vec<Found>,
    ) {
        let trees: Vec<flat::Token<'_>> = tokens.into_iter().collect();
        let mut argument = 0;
        for (at, tree) in trees.iter().enumerate() {
            match tree {
                flat::Token::Group(group) => self.revealed(group.stream(), None, found),
                flat::Token::Ident(name) => {
                    let called = matches!(
                        trees.get(at + 1),
                        Some(flat::Token::Group(arguments))
                            if arguments.delimiter() == Delimiter::Parenthesis
                    );
                    let a_method = at > 0 && syntax::is_punct(trees.get(at - 1), '.');
                    if a_method {
                        if let Some((method, what)) =
                            REVEALING.iter().find(|(method, _)| *name == *method)
                            && called
                        {
                            found.push((name.span(), By::Method(method, what)));
                        } else if self.glib
                            && called
                            && *name == FOREIGN_TEXT
                            && catalogued != Some(argument)
                        {
                            found.push((name.span(), By::ForeignText));
                        }
                    } else if handed(&trees, at)
                        && let Some((captured, what)) =
                            CAPTURED.iter().find(|(known, _)| *name == *known)
                    {
                        found.push((name.span(), By::Argument(captured, what)));
                    } else if self.glib
                        && called
                        && let Some(way) = self.whole(name.as_str(), &trees[..=at])
                    {
                        found.push((name.span(), By::Whole(way)));
                    }
                }
                flat::Token::Literal(literal) => {
                    let text = syntax::string_value(tree).unwrap_or_default();
                    for (captured, what) in captures(&text) {
                        found.push((literal.span(), By::Capture(captured, what)));
                    }
                }
                flat::Token::Punct(punct) => {
                    if punct.as_char() == ',' {
                        argument += 1;
                    }
                }
            }
        }
    }

    /// Which of `atomos_error`'s [`WHOLE`] the call of `name`, the last of
    /// `before`, is: through `atomos_error` by its path -- the crate's name
    /// or one a `use` gave it --, or bare by a name a `use` gave it.
    fn whole(&self, name: &str, before: &[flat::Token<'_>]) -> Option<&'static str> {
        match through_module(before) {
            Some(module) if self.imported.crate_named(module) == Some("atomos_error") => {
                WHOLE.iter().find(|way| **way == name).copied()
            }
            Some(_) => None,
            None => self.imported.error.get(name).copied(),
        }
    }
}

/// A journal's writer a call names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Writer {
    /// A function or a method named `say`.
    Say,
    /// A method `record`, or `atomos_journal`'s own.
    Record,
    /// One of [`JOURNAL_WHOLE`] named through a module of a journal's,
    /// `atomos_journal::failure` or the kit's `journal::failed_if`, with
    /// whether the module is `atomos_journal`, by its name or one a `use`
    /// gave it.
    Journal {
        /// Which of [`JOURNAL_WHOLE`] it is.
        way: &'static str,
        /// Whether it is `atomos_journal`'s own.
        of_the_crate: bool,
    },
    /// A bare name: `failed_if`, as a `use` of the kit's or
    /// `atomos_journal`'s names it, or a name a `use` gave
    /// `atomos_journal`'s `failed_if` or `failure` -- which of them, where
    /// it is.
    Bare(Option<&'static str>),
}

impl Reading {
    /// The writer `before`, the tokens before a parenthesis, end in
    /// calling: a function or a method named `say` -- never its
    /// definition, `fn say` --; a `failed_if` or a `failure` through
    /// `atomos_journal` or a `journal` module; a bare `failed_if`, or a
    /// bare name a `use` gave `atomos_journal`'s `failed_if` or `failure`;
    /// a method `record`, or `atomos_journal`'s own, by its path or a name
    /// a `use` gave it.
    fn writer(&self, before: &[flat::Token<'_>]) -> Option<(Writer, flat::Span)> {
        let Some((flat::Token::Ident(name), rest)) = before.split_last() else {
            return None;
        };
        let defined = matches!(rest.last(), Some(flat::Token::Ident(word)) if *word == "fn");
        if defined {
            return None;
        }
        let a_method = syntax::is_punct(rest.last(), '.');
        let through = through_module(before);
        let of_the_crate = through
            .is_some_and(|module| self.imported.crate_named(module) == Some("atomos_journal"));
        let of_a_journal = of_the_crate || through == Some("journal");
        let way = JOURNAL_WHOLE.iter().find(|way| *name == **way).copied();
        let bare = through.is_none() && !a_method;
        let recorded = if bare {
            self.imported.records.contains(name.as_str())
        } else {
            *name == "record" && (a_method || of_the_crate)
        };
        let imported = self.imported.journal.get(name.as_str()).copied();
        let writer = if *name == "say" {
            Writer::Say
        } else if recorded {
            Writer::Record
        } else if let Some(way) = way
            && of_a_journal
        {
            Writer::Journal { way, of_the_crate }
        } else if bare && (*name == "failed_if" || imported.is_some()) {
            Writer::Bare(imported)
        } else {
            return None;
        };
        Some((writer, name.span()))
    }
}

impl Writer {
    /// Which of its arguments is the catalogue's message: the second of a
    /// `say` (`atomos_journal::say(priority, &MESSAGE, text)`), the third of
    /// a `failed_if` (`failed_if(outcome, priority, &MESSAGE, what)`);
    /// none of a `failure`, which takes none, or a `record`, which takes an
    /// entry.
    fn catalogued(self) -> Option<usize> {
        match self {
            Self::Say => Some(1),
            Self::Journal { way: "failure", .. } | Self::Record => None,
            Self::Journal { .. } | Self::Bare(_) => Some(2),
        }
    }

    /// Which of `atomos_journal`'s [`JOURNAL_WHOLE`] it is, where it is
    /// one: by its path through the crate, or by a name a `use` gave it.
    fn whole(self) -> Option<&'static str> {
        match self {
            Self::Journal {
                way,
                of_the_crate: true,
            }
            | Self::Bare(Some(way)) => Some(way),
            _ => None,
        }
    }
}

/// The module a call's name, the last of `before`, is named through:
/// `atomos_journal` of `atomos_journal::say`, `journal` of
/// `atomos_desktop_kit::journal::failed_if`; none for a name called bare or
/// as a method.
fn through_module<'t>(before: &[flat::Token<'t>]) -> Option<&'t str> {
    match before {
        [
            ..,
            flat::Token::Ident(module),
            first,
            second,
            flat::Token::Ident(_),
        ] if syntax::is_punct(Some(first), ':') && syntax::is_punct(Some(second), ':') => {
            Some(module.as_str())
        }
        _ => None,
    }
}

/// Whether the identifier at `at` of `trees` is an argument of its own --
/// after a comma, borrowed or not, and before a comma or the arguments'
/// end -- as a format takes the value it writes.
fn handed(trees: &[flat::Token<'_>], at: usize) -> bool {
    let mut before = at;
    if before > 0 && syntax::is_punct(trees.get(before - 1), '&') {
        before -= 1;
    }
    before > 0
        && syntax::is_punct(trees.get(before - 1), ',')
        && (at + 1 == trees.len() || syntax::is_punct(trees.get(at + 1), ','))
}

/// The [`CAPTURED`] names `text`, a format string, captures: `{name}` or
/// `{name:?}`, never an escaped `{{name}}`.
fn captures(text: &str) -> Vec<(&'static str, &'static str)> {
    let mut held = Vec::new();
    let mut rest = text;
    while let Some(open) = rest.find('{') {
        let after = &rest[open + 1..];
        if let Some(escaped) = after.strip_prefix('{') {
            rest = escaped;
            continue;
        }
        let Some(close) = after.find('}') else {
            break;
        };
        let inside = &after[..close];
        let named = inside.split(':').next().unwrap_or_default().trim();
        if let Some(known) = CAPTURED.iter().find(|(name, _)| *name == named) {
            held.push(*known);
        }
        rest = &after[close + 1..];
    }
    held
}

#[cfg(test)]
mod tests {
    use super::{RULE, WORKSPACE, captures};
    use crate::Tree;

    /// What the rule says of `tree`, each finding as its reader is told it.
    fn said(tree: &Tree) -> Vec<String> {
        (RULE.check)(tree).iter().map(ToString::to_string).collect()
    }

    /// The cases' workspace, `file` with `text` in it.
    fn workspace(file: &str, text: &str) -> Tree {
        let mut tree = Tree::new();
        for (path, manifest) in WORKSPACE {
            tree.insert(path, manifest);
        }
        tree.insert(file, text);
        tree
    }

    /// What the rule says of breaker `case`.
    fn said_of(case: usize) -> Vec<String> {
        said(&RULE.breakers.all()[case].tree())
    }

    /// Verifies: REQ-SEC-250. Technique: partition -- a path, a title as
    /// what the kit's `failed_if` says failed, an address in a macro's
    /// closure, a file's name of an app placed by its folder, a session
    /// service's captured name and address, a path handed to a journal's
    /// `say` and its `record`. Oracle: specification (§12d). Each is said
    /// where it is written, with what the call writes.
    #[test]
    fn a_person_s_content_in_a_session_s_entry_is_said_where_it_is_written() {
        assert_eq!(
            said_of(0),
            [
                "crates/atomos-viewer/src/window.rs:2:101: says a path in an entry of the \
                 journal by `display()`: no entry holds a person's content -- say what \
                 happened, by its kind or a count, never whose or which (C-JOURNAL-3)"
            ]
        );
        let title = said_of(1);
        assert_eq!(title.len(), 1, "{title:?}");
        assert!(
            title[0].contains(
                ":2:99: says a window's or a document's title in an entry of the journal by \
                 `title()`"
            ),
            "{title:?}"
        );
        let address = said_of(2);
        assert_eq!(address.len(), 1, "{address:?}");
        assert!(
            address[0]
                .contains(":3:88: says a file's address in an entry of the journal by `uri()`"),
            "{address:?}"
        );
        let named = said_of(3);
        assert_eq!(named.len(), 2, "{named:?}");
        let component = "crates/desktop/apps/viewer/atomos-shower/src/lib.rs";
        assert!(
            named[0].starts_with(&format!("{component}:3:14: says a file's name")),
            "{named:?}"
        );
        assert!(
            named[1].contains(":3:46: says a path's or a name's text"),
            "{named:?}"
        );
        let service = said_of(4);
        assert_eq!(service.len(), 2, "{service:?}");
        assert!(
            service[0].starts_with(
                "crates/atomos-trashd/src/service.rs:2:47: says a name in an entry of the \
                 journal by `{name}`"
            ),
            "{service:?}"
        );
        assert!(
            service[1].contains(
                ":3:68: says a file's address in an entry of the journal by \
                 `{uri}`"
            ),
            "{service:?}"
        );
        let handed = said_of(5);
        assert_eq!(handed.len(), 2, "{handed:?}");
        assert!(
            handed[0].contains(
                ":2:72: says a path in an entry of the journal by the argument \
                 `path`"
            ),
            "{handed:?}"
        );
        assert!(
            handed[1].contains(":3:87: says a path in an entry of the journal by the argument"),
            "{handed:?}"
        );
    }

    /// Verifies: REQ-SEC-250. Technique: partition -- each form that says
    /// an error whole on the kit: `atomos_error::said` by its path, `said`
    /// renamed and `said_by` by the names a `use` gave, `failed_if` by a
    /// `use` of `atomos_journal`'s, and `atomos_journal::failed_if` and
    /// `failure` by their path, `failure` by a `use`'s name among a say's
    /// arguments, a renamed `failed_if`, and GLib's `message()`. Oracle:
    /// specification (§12d: an error of
    /// GLib's is said by its code's name, through the kit's `said`).
    #[test]
    fn an_error_said_whole_on_the_kit_is_said_at_each_form() {
        let pathed = said_of(6);
        assert_eq!(
            pathed,
            [
                "crates/atomos-viewer/src/window.rs:2:125: says an error in an entry of the \
                 journal by `atomos_error::said`, which says an error of GLib's whole, the \
                 file it failed on with it: a crate that links GLib says an error by a \
                 GLib-aware form: `atomos_desktop_kit::journal::said` or `failed_if` on the \
                 desktop kit, else `atomos_gstreamer::said` or `atomos_journal::foreign::said` \
                 (C-JOURNAL-3)"
            ]
        );
        let used = said_of(7);
        assert_eq!(used.len(), 3, "{used:?}");
        assert!(
            used[0].starts_with(
                "crates/atomos-viewer/src/window.rs:5:62: says an error in an entry of the \
                 journal by `atomos_error::said`"
            ),
            "{used:?}"
        );
        assert!(
            used[1].contains(
                ":6:62: says an error in an entry of the journal by `atomos_error::said_by`"
            ),
            "{used:?}"
        );
        assert!(
            used[2].contains(
                ":7:5: says an error in an entry of the journal by `atomos_journal::failed_if`"
            ),
            "{used:?}"
        );
        let hidden = said_of(8);
        assert_eq!(hidden.len(), 3, "{hidden:?}");
        assert!(
            hidden[0].contains(
                ":4:62: says an error in an entry of the journal by `atomos_journal::failure`"
            ),
            "{hidden:?}"
        );
        assert!(
            hidden[1].contains(
                ":5:5: says an error in an entry of the journal by `atomos_journal::failed_if`"
            ),
            "{hidden:?}"
        );
        assert!(
            hidden[2].contains(
                ":6:68: says an error's own text in an entry of the journal by `message()`"
            ),
            "{hidden:?}"
        );
        let journal = said_of(9);
        assert_eq!(journal.len(), 2, "{journal:?}");
        assert!(
            journal[0].contains(
                ":2:21: says an error in an entry of the journal by `atomos_journal::failed_if`"
            ),
            "{journal:?}"
        );
        assert!(
            journal[1].contains(
                ":3:21: says an error in an entry of the journal by `atomos_journal::failure`"
            ),
            "{journal:?}"
        );
    }

    /// Verifies: REQ-SEC-250. Technique: partition -- the kit itself, a
    /// library on GStreamer off the kit and a session's service that links
    /// GLib through it alone, the two crates under the names a `use` gave
    /// them by a `use` and an `extern crate`, a glob of each, a way handed
    /// on to another module, one taken in a function's body, and
    /// `atomos_journal`'s own `record`. Oracle: specification (§12d: a crate that
    /// links GLib, whatever its place, says an error by a GLib-aware form).
    #[test]
    fn an_error_said_whole_in_a_crate_that_links_glib_is_said_however_it_is_named() {
        let whole = "says an error in an entry of the journal by `atomos_error::said`";
        let journal = |way: &str| {
            format!("says an error in an entry of the journal by `atomos_journal::{way}`")
        };
        let kit = said_of(10);
        assert_eq!(kit.len(), 1, "{kit:?}");
        assert!(
            kit[0].starts_with(&format!(
                "crates/atomos-desktop-kit/src/help.rs:2:74: {whole}"
            )),
            "{kit:?}"
        );
        let off_the_kit = said_of(11);
        assert_eq!(off_the_kit.len(), 2, "{off_the_kit:?}");
        assert!(
            off_the_kit[0].starts_with(&format!("crates/atomos-bells/src/lib.rs:2:72: {whole}")),
            "{off_the_kit:?}"
        );
        assert!(
            off_the_kit[1].starts_with(&format!(
                "crates/atomos-chimes/src/main.rs:2:21: {}",
                journal("failed_if")
            )),
            "{off_the_kit:?}"
        );
        let renamed = said_of(12);
        assert_eq!(renamed.len(), 3, "{renamed:?}");
        assert!(
            renamed[0].contains(&format!(":6:14: {}", journal("failed_if"))),
            "{renamed:?}"
        );
        assert!(
            renamed[1].contains(&format!(":7:70: {whole}")),
            "{renamed:?}"
        );
        assert!(
            renamed[2].contains(&format!(":8:71: {}", journal("failure"))),
            "{renamed:?}"
        );
        let globbed = said_of(13);
        assert_eq!(globbed.len(), 2, "{globbed:?}");
        assert!(
            globbed[0].contains(
                ":1:19: takes in every name of `atomos_error` by a glob, its ways of saying an \
                 error whole among them"
            ),
            "{globbed:?}"
        );
        assert!(
            globbed[1].contains(":2:21: takes in every name of `atomos_journal` by a glob"),
            "{globbed:?}"
        );
        let external = workspace(
            "crates/atomos-viewer/src/lib.rs",
            "extern crate alloc;\nextern crate atomos_error as faults;\n\nfn f(error: &Error) \
             {\n    atomos_journal::say(Priority::Info, &M, faults::said(error));\n}\n",
        );
        let renamed_externally = said(&external);
        assert_eq!(renamed_externally.len(), 1, "{renamed_externally:?}");
        assert!(
            renamed_externally[0].contains(&format!(":5:53: {whole}")),
            "{renamed_externally:?}"
        );
        let hidden = said_of(14);
        assert_eq!(hidden.len(), 3, "{hidden:?}");
        assert!(
            hidden[0].contains(&format!(":7:5: {}", journal("failed_if"))),
            "{hidden:?}"
        );
        assert!(
            hidden[1].contains(":8:90: says a path in an entry of the journal by `display()`"),
            "{hidden:?}"
        );
        assert!(
            hidden[2].contains(
                ":2:42: hands `atomos_error::said`, which says an error of GLib's whole, on by a \
                 `use` other modules reach"
            ),
            "{hidden:?}"
        );
    }

    /// Verifies: REQ-SEC-250. Technique: metamorphic. Oracle: invariant.
    /// The same call is a finding in a crate of the person's session and
    /// none once its crate is the machine's, or once the call moves into
    /// the file's tests; an error said whole is a finding in a crate that
    /// links GLib alone, a glob of `atomos_journal` there alone.
    #[test]
    fn the_same_call_is_judged_in_the_session_s_code_alone() {
        let call = "fn f(path: &Path) {\n    atomos_journal::say(Priority::Info, &M, \
                    format_args!(\"{}\", path.display()));\n}\n";
        let app = workspace("crates/atomos-viewer/src/lib.rs", call);
        assert_eq!(said(&app).len(), 1);
        let service = workspace("crates/atomos-trashd/src/lib.rs", call);
        assert_eq!(said(&service).len(), 1);
        let machine = workspace("crates/atomos-printd/src/lib.rs", call);
        assert_eq!(said(&machine), Vec::<String>::new());
        let tested = workspace(
            "crates/atomos-viewer/src/lib.rs",
            &format!("#[cfg(test)]\nmod tests {{\n{call}}}\n"),
        );
        assert_eq!(said(&tested), Vec::<String>::new());
        let mut unplaced = Tree::new();
        unplaced.insert("crates/atomos-viewer/src/lib.rs", call);
        assert_eq!(said(&unplaced), Vec::<String>::new());
        let whole = "fn f(error: &Error) {\n    atomos_journal::say(Priority::Info, &M, \
                     atomos_error::said(error));\n}\n";
        let on_the_kit = workspace("crates/atomos-viewer/src/lib.rs", whole);
        assert_eq!(said(&on_the_kit).len(), 1);
        let of_no_toolkit = workspace("crates/atomos-trashd/src/lib.rs", whole);
        assert_eq!(said(&of_no_toolkit), Vec::<String>::new());
        let globbed =
            "use atomos_journal::*;\n\nfn f() {\n    say(Priority::Info, &M, \"m\");\n}\n";
        assert_eq!(
            said(&workspace("crates/atomos-viewer/src/lib.rs", globbed)).len(),
            1
        );
        assert_eq!(
            said(&workspace("crates/atomos-trashd/src/lib.rs", globbed)),
            Vec::<String>::new()
        );
        let tested_glob = format!("#[cfg(test)]\nmod tests {{\n{globbed}}}\n");
        assert_eq!(
            said(&workspace("crates/atomos-viewer/src/lib.rs", &tested_glob)),
            Vec::<String>::new()
        );
    }

    /// Verifies: REQ-SEC-250. Technique: equivalence partitioning -- a
    /// capture plain and with a format spec, an escaped brace, a name the
    /// rule does not know, an unclosed brace. Oracle: the format string's
    /// grammar (`std::fmt`).
    #[test]
    fn a_format_string_captures_what_its_braces_name() {
        let names = |text| {
            captures(text)
                .into_iter()
                .map(|(name, _)| name)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            names("{path} and {uri:?} and {title:>8}"),
            ["path", "uri", "title"]
        );
        assert_eq!(names("{{name}} {peer} {} {0}"), Vec::<&str>::new());
        assert_eq!(names("{name:>8} {name"), ["name"]);
    }

    /// Verifies: REQ-SEC-250. Technique: error guessing -- a session's file
    /// the lexer refuses. Oracle: specification (a rule fails closed).
    #[test]
    fn a_session_s_file_it_cannot_read_is_a_finding() {
        let found = said(&workspace(
            "crates/atomos-viewer/src/lib.rs",
            "fn f() { atomos_journal::say(\"\n",
        ));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].starts_with("crates/atomos-viewer/src/lib.rs:0:0: is no Rust"),
            "{found:?}"
        );
    }
}
