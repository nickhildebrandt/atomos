// SPDX-License-Identifier: Apache-2.0

//! §7, every outermost reader is fuzzed raw (C-FUZZ-2): the first function
//! of atomos that the bytes of a socket, a file a person opens, a peer of
//! the bus or the compositor, or a device reach has a fuzz target that
//! hands it the fuzzer's bytes as they come, beside the structured targets
//! that write each request well framed (archreview-r92 R92-4: nine `drive_*`
//! targets ran 3.24 million executions past a bind of a null interface that
//! a target of raw bytes found in 15 seconds; a structured target finds
//! what its generator can write, a raw one what the outermost reader must
//! refuse). A dependency's parser is reached through atomos's own reader,
//! so that its panic is found as atomos's (archreview-r80 R80-2).
//!
//! The readers are the rows of `ci/outermost-readers.tsv`, a list of data:
//! the reader as a Rust path, `<crate>::...::<function>`; the raw target
//! that feeds it; the other targets that reach it beside the raw one --
//! structured ones, or a family's raw reading through the same reader --,
//! or `-`; and where its bytes come from. The list declares those four
//! columns in that order (`reader raw beside why`), which the rule reads
//! each row by. The rule holds each row to the tree:
//!
//! - the reader is a path of two names or more whose first begins
//!   `atomos_`, as a crate of atomos's does, named once in the list;
//! - its raw target is a `[[bin]]` of `fuzz/Cargo.toml` at a file the tree
//!   holds, whose code names the reader's crate and the name before the
//!   reader's last -- the type or module it is reached by, so that a target
//!   calling another `read` of the crate is no raw target of this one --
//!   and calls the reader by its last name -- by a path or as a method, in
//!   the code or in a macro's tokens, as C-CHECKSUMS-1 reads a call; a
//!   driver (`drive_*`) is one where what it hands its peer's reader is the
//!   fuzzer's bytes, as the bus broker's driver hands each connection's;
//! - a row without a raw target (`-`) is a debt, its last day and the
//!   roadmap row whose work ends it before its why (C-LISTS-1 holds both),
//!   and a debt whose raw target stands is paid and loses its columns;
//! - a row whose raw column says `inside` is a state machine only atomos's
//!   own parts speak to -- the desktop shell's model of what the compositor
//!   tells it, a simulation -- whose drivers stand alone, its why saying
//!   who speaks to it: it names a driver, and is no debt;
//! - each target it names beside the raw one is a `[[bin]]` of the
//!   manifest;
//!
//! and every driver the manifest builds stands in a row, as its reader's
//! raw target or beside it, so that no target that writes its requests well
//! framed is the only one at its boundary. That the raw target hands the
//! reader the fuzzer's bytes unchanged -- split into a socket's reads, or a
//! peer's chunks, at most -- and that the list names every reader of input
//! from outside the trust boundary are the review's: no reading of a target
//! can tell what its bytes mean, nor of a crate which of its functions a
//! socket reaches first (decision 0279's class T: a property of the
//! inventory of the tests).

use std::collections::{BTreeMap, BTreeSet};

use syn::visit::Visit;

use crate::checksums::Functions;
use crate::flat::{Stream, Token};
use crate::lists::{Listed, columns_declared, listed};
use crate::manifests::toml_of;
use crate::syntax;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-FUZZ-2";

/// The list of the outermost readers.
const LIST: &str = "ci/outermost-readers.tsv";

/// The fuzz targets' manifest, whose `[[bin]]` tables are the targets.
const MANIFEST: &str = "fuzz/Cargo.toml";

/// The beginning of a driver's name: a target that plays a peer of a
/// server that keeps state (§7, "A protocol a server keeps state for is
/// driven, not only read"), most of them writing each request well framed
/// from the input -- structured -- and each named in a row, as the raw
/// target of its reader or beside it.
const DRIVER: &str = "drive_";

/// The beginning of the name of a crate of atomos's, as Rust writes it.
const OURS: &str = "atomos_";

/// The columns the list declares, in the order the rule reads them.
const COLUMNS: [&str; 4] = ["reader", "raw", "beside", "why"];

/// What a column without a target holds.
const NONE: &str = "-";

/// What the raw column holds for a state machine only atomos's own parts
/// speak to: no peer from outside reaches it, so its drivers stand alone.
const INSIDE: &str = "inside";

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every outermost reader of ci/outermost-readers.tsv has a raw fuzz target that names \
            its crate and calls it, or stands as a debt, and every driver of fuzz/Cargo.toml \
            stands in a row",
    verifies: &["REQ-CI-6139"],
    // A property of the inventory of the tests (decision 0279's class T,
    // CONTRIBUTING §7): the list held to the targets the manifest builds
    // and to what each raw target calls.
    class: Class::TestRegistry,
    set: Set::Lint,
    reach: Reach::Tree,
    places: &[MANIFEST, "fuzz/targets/", LIST],
    reads: Reads::Rust,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a listed reader without a raw target, and no debt",
            files: &[
                MANIFEST_RAW,
                RAW,
                (
                    LIST,
                    "# kind: data\n# columns:\treader\traw\tbeside\twhy\n\
                     atomos_wire::read\t-\t-\ta peer's socket\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/outermost-readers.tsv",
                line: 3,
                says: "names no raw target of atomos_wire::read: write a target that hands the reader the fuzzer's bytes, or list the row as a debt, its last day and the row whose",
            }]),
        },
        Breaker {
            name: "a raw target that calls not the reader it is listed for",
            files: &[
                MANIFEST_RAW,
                (
                    "fuzz/targets/read_wire.rs",
                    "use atomos_wire::frame;\nfn main() { let _ = frame(&[]); }\n",
                ),
                LISTED,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/outermost-readers.tsv",
                line: 3,
                says: "names read_wire the raw target of atomos_wire::read, and fuzz/targets/read_wire.rs calls no read: hand the reader the fuzzer's bytes, or name the target that",
            }]),
        },
        Breaker {
            name: "a raw target that calls a read of another crate",
            files: &[
                MANIFEST_RAW,
                (
                    "fuzz/targets/read_wire.rs",
                    "fn main() { let _ = atomos_other::read(&[]); }\n",
                ),
                LISTED,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/outermost-readers.tsv",
                line: 3,
                says: "names read_wire the raw target of atomos_wire::read, and fuzz/targets/read_wire.rs names not its crate atomos_wire: hand the reader the fuzzer's bytes, or name",
            }]),
        },
        Breaker {
            name: "a raw target the manifest does not build",
            files: &[(MANIFEST, "[package]\nname = \"f\"\n"), RAW, LISTED],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/outermost-readers.tsv",
                line: 3,
                says: "names read_wire the raw target of atomos_wire::read, which fuzz/Cargo.toml builds not",
            }]),
        },
        Breaker {
            name: "a raw target the manifest builds from no file",
            files: &[MANIFEST_RAW, LISTED],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/outermost-readers.tsv",
                line: 3,
                says: "names read_wire the raw target of atomos_wire::read, whose file fuzz/targets/read_wire.rs the tree does not hold",
            }]),
        },
        Breaker {
            name: "a driver in no row",
            files: &[MANIFEST_BOTH, RAW, DRIVE, LISTED],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/outermost-readers.tsv",
                line: 0,
                says: "names not drive_wire, a driver fuzz/Cargo.toml builds: list it beside the outermost reader its peer's bytes reach first, with that reader's raw target, or as",
            }]),
        },
        Breaker {
            name: "a target named beside the raw one that the manifest does not build",
            files: &[
                MANIFEST_RAW,
                RAW,
                (
                    LIST,
                    "# kind: data\n# columns:\treader\traw\tbeside\twhy\n\
                     atomos_wire::read\tread_wire\tdrive_gone\ta peer's socket\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/outermost-readers.tsv",
                line: 3,
                says: "names drive_gone beside its raw target, a target fuzz/Cargo.toml builds not",
            }]),
        },
        Breaker {
            name: "a reader of no crate of atomos's",
            files: &[
                MANIFEST_RAW,
                RAW,
                (
                    LIST,
                    "# kind: data\n# columns:\treader\traw\tbeside\twhy\n\
                     wayland_backend::read\tread_wire\t-\ta peer's socket\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/outermost-readers.tsv",
                line: 3,
                says: "names wayland_backend::read, which is no path of a function of a crate of atomos's, `atomos_<crate>::...::<function>`: a dependency's parser is fuzzed through",
            }]),
        },
        Breaker {
            name: "a reader named twice",
            files: &[
                MANIFEST_RAW,
                RAW,
                (
                    LIST,
                    "# kind: data\n# columns:\treader\traw\tbeside\twhy\n\
                     atomos_wire::read\tread_wire\t-\ta peer's socket\n\
                     atomos_wire::read\tread_wire\t-\tagain\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/outermost-readers.tsv",
                line: 4,
                says: "names atomos_wire::read again: one row a reader",
            }]),
        },
        Breaker {
            name: "a debt whose raw target stands",
            files: &[
                MANIFEST_RAW,
                RAW,
                (
                    LIST,
                    "# kind: data\n# columns:\treader\traw\tbeside\twhy\n\
                     atomos_wire::read\tread_wire\t-\tuntil: 2027-01-31\trow: M0.8\ta socket\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/outermost-readers.tsv",
                line: 3,
                says: "names read_wire the raw target of atomos_wire::read, and is a debt: the debt is paid, take its last day and row off",
            }]),
        },
        Breaker {
            name: "a list declared without the columns of the raw target and those beside it",
            files: &[
                MANIFEST_RAW,
                RAW,
                (
                    LIST,
                    "# kind: data\n# columns:\treader\twhy\natomos_wire::read\ta peer's socket\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/outermost-readers.tsv",
                line: 0,
                says: "declares the columns reader why, not `reader raw beside why`: the rule reads each row's columns by their order",
            }]),
        },
        Breaker {
            name: "a list that declares the raw and the beside columns swapped",
            files: &[
                MANIFEST_BOTH,
                RAW,
                DRIVE,
                (
                    LIST,
                    "# kind: data\n# columns:\treader\tbeside\traw\twhy\n\
                     atomos_wire::read\tdrive_wire\tread_wire\ta peer's socket\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/outermost-readers.tsv",
                line: 0,
                says: "declares the columns reader beside raw why, not `reader raw beside why`: the rule reads each row's columns by their order",
            }]),
        },
        Breaker {
            name: "a raw target that calls a read of another module of the reader's crate",
            files: &[
                MANIFEST_RAW,
                (
                    "fuzz/targets/read_wire.rs",
                    "fn main() { let _ = atomos_wire::message::read(&[]); }\n",
                ),
                (
                    LIST,
                    "# kind: data\n# columns:\treader\traw\tbeside\twhy\n\
                     atomos_wire::frame::read\tread_wire\t-\ta peer's socket\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/outermost-readers.tsv",
                line: 3,
                says: "names read_wire the raw target of atomos_wire::frame::read, and fuzz/targets/read_wire.rs names not frame, which the reader is reached by: hand the reader the",
            }]),
        },
        Breaker {
            name: "a raw target that is no Rust",
            files: &[
                MANIFEST_RAW,
                ("fuzz/targets/read_wire.rs", "fn main( {"),
                LISTED,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/targets/read_wire.rs",
                line: 0,
                says: "is no Rust the rule can read (line 1, column 10: cannot parse string into token stream; the compiler refuses it too)",
            }]),
        },
        Breaker {
            name: "a state machine reached from inside that names no driver",
            files: &[
                MANIFEST_RAW,
                RAW,
                (
                    LIST,
                    "# kind: data\n# columns:\treader\traw\tbeside\twhy\n\
                     atomos_model::Model::apply\tinside\t-\tthe compositor alone tells it\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/outermost-readers.tsv",
                line: 3,
                says: "says atomos_model::Model::apply is reached from inside alone, and is a debt or names no driver: such a row stands for the drivers of a state machine no outside",
            }]),
        },
        Breaker {
            name: "a state machine reached from inside that is a debt",
            files: &[
                MANIFEST_BOTH,
                RAW,
                DRIVE,
                (
                    LIST,
                    "# kind: data\n# columns:\treader\traw\tbeside\twhy\n\
                     atomos_wire::read\tread_wire\t-\ta peer's socket\n\
                     atomos_model::Model::apply\tinside\tdrive_wire\tuntil: 2027-01-31\t\
                     row: M0.8\tthe compositor alone tells it\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/outermost-readers.tsv",
                line: 4,
                says: "says atomos_model::Model::apply is reached from inside alone, and is a debt or names no driver: such a row stands for the drivers of a state machine no outside",
            }]),
        },
        Breaker {
            name: "no list",
            files: &[MANIFEST_RAW, RAW],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/outermost-readers.tsv",
                line: 0,
                says: "is not there: it lists every outermost reader of input from outside the trust boundary with its raw fuzz target, a header alone where none is",
            }]),
        },
        Breaker {
            name: "no manifest of the fuzz targets",
            files: &[RAW, LISTED],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/Cargo.toml",
                line: 0,
                says: "fuzz/Cargo.toml is not there",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "a reader fed raw beside a structured target, one called as a method in the \
                   harness's macro, one fed by a driver, a state machine reached from inside, \
                   and a debt",
            files: &[
                (
                    MANIFEST,
                    "[package]\nname = \"f\"\n\n[[bin]]\nname = \"read_wire\"\n\
                     path = \"targets/read_wire.rs\"\n\n[[bin]]\nname = \"drive_wire\"\n\
                     path = \"targets/drive_wire.rs\"\n\n[[bin]]\nname = \"read_stream\"\n\
                     path = \"targets/read_stream.rs\"\n\n[[bin]]\nname = \"drive_display\"\n\
                     path = \"targets/drive_display.rs\"\n\n[[bin]]\nname = \"drive_broker\"\n\
                     path = \"targets/drive_broker.rs\"\n\n[[bin]]\nname = \"drive_model\"\n\
                     path = \"targets/drive_model.rs\"\n",
                ),
                RAW,
                DRIVE,
                (
                    "fuzz/targets/read_stream.rs",
                    "use atomos_bus::Connection;\nfn main() { afl::fuzz!(|data: &[u8]| { \
                     let mut connection = Connection::new(); connection.receive(data); }); }\n",
                ),
                (
                    "fuzz/targets/drive_display.rs",
                    "fn main() { let _ = atomos_display::Display::new(); }\n",
                ),
                ("fuzz/targets/drive_model.rs", "fn main() {}\n"),
                (
                    "fuzz/targets/drive_broker.rs",
                    "use atomos_broker::Broker;\nfn main() { Broker::new().readable(&[]); }\n",
                ),
                (
                    LIST,
                    "# kind: data\n# columns:\treader\traw\tbeside\twhy\n\
                     atomos_wire::message::Message::read\tread_wire\tdrive_wire\ta peer's socket\n\
                     atomos_bus::Connection::receive\tread_stream\t-\ta connection's bytes\n\
                     atomos_broker::Broker::readable\tdrive_broker\t-\tthe broker's peers\n\
                     atomos_model::Model::apply\tinside\tdrive_model\tthe compositor alone \
                     tells it\n\
                     atomos_display::Display::dispatch\t-\tdrive_display\tuntil: 2027-01-31\t\
                     row: M22.5\tthe display's own reader comes with its server\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a manifest of no driver and a list of no row",
            files: &[
                MANIFEST_RAW,
                RAW,
                (LIST, "# kind: data\n# columns:\treader\traw\tbeside\twhy\n"),
            ],
            links: &[],
        },
    ]),
};

/// A manifest of the raw target `read_wire`.
const MANIFEST_RAW: (&str, &str) = (
    MANIFEST,
    "[package]\nname = \"f\"\n\n[[bin]]\nname = \"read_wire\"\npath = \"targets/read_wire.rs\"\n",
);

/// A manifest of the raw target `read_wire` and the driver `drive_wire`.
const MANIFEST_BOTH: (&str, &str) = (
    MANIFEST,
    "[package]\nname = \"f\"\n\n[[bin]]\nname = \"read_wire\"\npath = \"targets/read_wire.rs\"\n\n\
     [[bin]]\nname = \"drive_wire\"\npath = \"targets/drive_wire.rs\"\n",
);

/// The raw target, which calls `atomos_wire`'s `read`.
const RAW: (&str, &str) = (
    "fuzz/targets/read_wire.rs",
    "use atomos_wire::message::Message;\nfn main() { let _ = Message::read(&[]); }\n",
);

/// The structured target, which writes its requests itself.
const DRIVE: (&str, &str) = (
    "fuzz/targets/drive_wire.rs",
    "fn main() { let _ = atomos_wire::message::Message::new(); }\n",
);

/// The list of one reader, fed raw by `read_wire`.
const LISTED: (&str, &str) = (
    LIST,
    "# kind: data\n# columns:\treader\traw\tbeside\twhy\n\
     atomos_wire::read\tread_wire\t-\ta peer's socket\n",
);

/// A row of the list, read.
#[derive(Debug)]
struct Reader<'a> {
    /// Its line.
    line: usize,
    /// The reader, as a Rust path.
    path: &'a str,
    /// Its raw target; none for `-` and for `inside`.
    raw: Option<&'a str>,
    /// Whether it is a state machine only atomos's own parts speak to.
    inside: bool,
    /// The other targets that reach it beside the raw one.
    beside: Vec<&'a str>,
    /// Whether it is a debt.
    debt: bool,
}

impl<'a> Reader<'a> {
    /// The row `row` read, of a list whose declaration [`check`] held to
    /// [`COLUMNS`]: each row [`listed`] hands on has every named column.
    fn of(row: &'a Listed) -> Self {
        let column = |at: usize| row.named.get(at).map_or("", String::as_str);
        let raw = column(1);
        Self {
            line: row.line,
            path: column(0),
            raw: (raw != NONE && raw != INSIDE).then_some(raw),
            inside: raw == INSIDE,
            beside: column(2)
                .split(',')
                .map(str::trim)
                .filter(|name| *name != NONE)
                .collect(),
            debt: row.debt,
        }
    }
}

/// Whether `path`'s first name begins `atomos_`, as a crate of atomos's
/// does, and it has a function's name after it: the crate, the name the
/// function is reached by -- its type or its module, the crate itself for
/// a function at the crate's root -- and the function.
fn crate_and_function(path: &str) -> Option<(&str, &str, &str)> {
    let names: Vec<&str> = path.split("::").collect();
    let [first, .., last] = names.as_slice() else {
        return None;
    };
    let by = names.iter().rev().nth(1).unwrap_or(first);
    (first.starts_with(OURS)
        && names
            .iter()
            .all(|name| syn::parse_str::<syn::Ident>(name).is_ok()))
    .then_some((first, by, last))
}

/// Every name `tokens`, a file's read flat, hold, at any depth: a path's,
/// a `use`'s and a macro's alike.
fn names_in(tokens: Stream<'_>, names: &mut BTreeSet<String>) {
    for token in tokens {
        match token {
            Token::Ident(name) => {
                names.insert(name.as_str().to_owned());
            }
            Token::Group(group) => names_in(group.stream(), names),
            Token::Punct(_) | Token::Literal(_) => {}
        }
    }
}

/// What the raw target at `path`, holding `bytes`, makes of `reader`: a
/// finding where it names not the reader's crate or calls not the reader.
fn feeds(reader: &Reader<'_>, path: &str, bytes: &[u8]) -> Option<Finding> {
    let (owner, by, function) = crate_and_function(reader.path)?;
    let file = match syntax::read(path, bytes, ID) {
        Ok(file) => file,
        Err(unread) => return Some(unread),
    };
    // A file that parses lexes: its tokens, read once in a run, are every
    // name it writes, a `use`'s and a macro's among them.
    let mut names = BTreeSet::new();
    if let Ok((_, tokens)) = syntax::lexed(path, bytes, ID) {
        names_in(tokens.stream(), &mut names);
    }
    let mut functions = Functions::default();
    functions.visit_file(&file);
    let raw = reader.raw.unwrap_or(NONE);
    if !names.contains(owner) {
        return Some(finding(
            LIST,
            reader.line,
            format!(
                "names {raw} the raw target of {}, and {path} names not its crate {owner}: hand \
                 the reader the fuzzer's bytes, or name the target that does",
                reader.path
            ),
        ));
    }
    if !names.contains(by) {
        return Some(finding(
            LIST,
            reader.line,
            format!(
                "names {raw} the raw target of {}, and {path} names not {by}, which the reader \
                 is reached by: hand the reader the fuzzer's bytes, or name the target that does",
                reader.path
            ),
        ));
    }
    if !functions.called.contains(function) {
        return Some(finding(
            LIST,
            reader.line,
            format!(
                "names {raw} the raw target of {}, and {path} calls no {function}: hand the \
                 reader the fuzzer's bytes, or name the target that does",
                reader.path
            ),
        ));
    }
    None
}

/// Every place in `tree` where an outermost reader is not fed raw, or the
/// list says it wrongly.
fn check(tree: &Tree) -> Vec<Finding> {
    let manifest = match toml_of(tree, MANIFEST, ID) {
        Ok(manifest) => manifest,
        Err(finding) => return vec![finding],
    };
    let targets: BTreeMap<&str, Option<&str>> = manifest
        .get("bin")
        .and_then(toml::Value::as_array)
        .map_or_default(Vec::as_slice)
        .iter()
        .filter_map(|bin| {
            let name = bin.get("name").and_then(toml::Value::as_str)?;
            Some((name, bin.get("path").and_then(toml::Value::as_str)))
        })
        .collect();
    let Some(text) = tree.file(LIST) else {
        return vec![finding(
            LIST,
            0,
            "is not there: it lists every outermost reader of input from outside the trust \
             boundary with its raw fuzz target, a header alone where none is"
                .to_owned(),
        )];
    };
    let text = String::from_utf8_lossy(text);
    match columns_declared(&text) {
        Some(declared) if declared == COLUMNS => {}
        declared => {
            return vec![finding(
                LIST,
                0,
                format!(
                    "declares the columns {}, not `{}`: the rule reads each row's columns by \
                     their order",
                    declared.map_or_else(|| "none that read".to_owned(), |said| said.join(" ")),
                    COLUMNS.join(" ")
                ),
            )];
        }
    }
    let rows = listed(&text);
    let mut findings = Vec::new();
    let mut readers: BTreeSet<&str> = BTreeSet::new();
    let mut named: BTreeSet<&str> = BTreeSet::new();
    for row in &rows {
        let reader = Reader::of(row);
        findings.extend(judged(tree, &targets, &reader, &mut readers));
        named.extend(reader.beside.iter().copied());
        named.extend(reader.raw);
    }
    for name in targets
        .keys()
        .filter(|name| name.starts_with(DRIVER) && !named.contains(*name))
    {
        findings.push(finding(
            LIST,
            0,
            format!(
                "names not {name}, a driver fuzz/Cargo.toml builds: list it beside the \
                 outermost reader its peer's bytes reach first, with that reader's raw target, \
                 or as that raw target where it hands the reader the fuzzer's bytes"
            ),
        ));
    }
    findings
}

/// The findings of one row, `reader`, of the list against `tree`'s
/// `targets`, and its reader counted in `readers`.
fn judged<'a>(
    tree: &Tree,
    targets: &BTreeMap<&str, Option<&str>>,
    reader: &Reader<'a>,
    readers: &mut BTreeSet<&'a str>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let at = |message: String| finding(LIST, reader.line, message);
    if crate_and_function(reader.path).is_none() {
        findings.push(at(format!(
            "names {}, which is no path of a function of a crate of atomos's, \
             `atomos_<crate>::...::<function>`: a dependency's parser is fuzzed through \
             atomos's own reader",
            reader.path
        )));
    }
    if !readers.insert(reader.path) {
        findings.push(at(format!("names {} again: one row a reader", reader.path)));
    }
    for name in &reader.beside {
        if !targets.contains_key(name) {
            findings.push(at(format!(
                "names {name} beside its raw target, a target fuzz/Cargo.toml builds not"
            )));
        }
    }
    if reader.inside {
        if reader.debt || reader.beside.is_empty() {
            findings.push(at(format!(
                "says {} is reached from inside alone, and is a debt or names no driver: such a \
                 row stands for the drivers of a state machine no outside peer reaches",
                reader.path
            )));
        }
        return findings;
    }
    let Some(raw) = reader.raw else {
        if !reader.debt {
            findings.push(at(format!(
                "names no raw target of {}: write a target that hands the reader the fuzzer's \
                 bytes, or list the row as a debt, its last day and the row whose work ends it",
                reader.path
            )));
        }
        return findings;
    };
    if reader.debt {
        findings.push(at(format!(
            "names {raw} the raw target of {}, and is a debt: the debt is paid, take its last \
             day and row off",
            reader.path
        )));
    }
    let Some(file) = targets.get(raw) else {
        findings.push(at(format!(
            "names {raw} the raw target of {}, which fuzz/Cargo.toml builds not",
            reader.path
        )));
        return findings;
    };
    let Some(file) = file else {
        findings.push(at(format!(
            "names {raw} the raw target of {}, which fuzz/Cargo.toml builds from no path",
            reader.path
        )));
        return findings;
    };
    let path = format!("fuzz/{file}");
    match tree.file(&path) {
        Some(bytes) => findings.extend(feeds(reader, &path, bytes)),
        None => findings.push(at(format!(
            "names {raw} the raw target of {}, whose file {path} the tree does not hold",
            reader.path
        ))),
    }
    findings
}

/// A finding of the rule at `line` of `path`.
fn finding(path: &str, line: usize, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    }
}

#[cfg(test)]
mod tests {
    use super::{RULE, crate_and_function};

    /// The findings of `files`: each path, line and the message's words up
    /// to the first colon.
    fn found(files: &[(&str, &str)]) -> Vec<(String, usize, String)> {
        let mut tree = crate::Tree::new();
        for (path, text) in files {
            tree.insert(*path, text.as_bytes());
        }
        let mut found: Vec<(String, usize, String)> = (RULE.check)(&tree)
            .into_iter()
            .map(|finding| {
                let head = finding.message.split(':').next().unwrap_or_default();
                (finding.path, finding.line, head.to_owned())
            })
            .collect();
        found.sort();
        found
    }

    /// Verifies: REQ-CI-6139. Technique: partition. Oracle: specification.
    /// A reader is a path of a crate of atomos's to a function: two names
    /// or more, the first `atomos_*`, each an identifier.
    #[test]
    fn a_reader_is_a_function_of_a_crate_of_atomos_s() {
        assert_eq!(
            crate_and_function("atomos_dbus::message::Message::read"),
            Some(("atomos_dbus", "Message", "read"))
        );
        assert_eq!(
            crate_and_function("atomos_bus::receive"),
            Some(("atomos_bus", "atomos_bus", "receive"))
        );
        for other in [
            "atomos_bus",
            "wayland_backend::read",
            "atomos_bus::",
            "atomos_bus::read(data)",
            "",
        ] {
            assert_eq!(crate_and_function(other), None, "{other}");
        }
    }

    /// Verifies: REQ-CI-6139. Technique: partition over the row's faults.
    /// Oracle: specification. Each finding at its row's line, every fault
    /// of one row said, and a driver in no row said at the list.
    #[test]
    fn each_finding_is_at_its_row() {
        let found = found(&[
            (
                "fuzz/Cargo.toml",
                "[package]\nname = \"f\"\n\n[[bin]]\nname = \"read_wire\"\n\
                 path = \"targets/read_wire.rs\"\n\n[[bin]]\nname = \"drive_alone\"\n\
                 path = \"targets/drive_alone.rs\"\n\n[[bin]]\nname = \"read_gone\"\n\
                 path = \"targets/read_gone.rs\"\n\n[[bin]]\nname = \"read_pathless\"\n",
            ),
            (
                "fuzz/targets/read_wire.rs",
                "fn main() { let _ = atomos_wire::read(&[]); }\n",
            ),
            ("fuzz/targets/drive_alone.rs", "fn main() {}\n"),
            (
                "ci/outermost-readers.tsv",
                "# kind: data\n# columns:\treader\traw\tbeside\twhy\n\
                 atomos_wire::read\tread_wire\t-\tfine\n\
                 other::read\tread_wire\tdrive_gone, -\ttwo faults\n\
                 atomos_wire::read\tread_gone\t-\tagain, from no file\n\
                 atomos_bare::read\tread_pathless\t-\ta target of no path\n\
                 atomos_wire::write\tread_wire\t-\tnot called\n\
                 atomos_wire::frame::Frame::read\tread_wire\t-\tnot reached by its type\n",
            ),
        ]);
        let list = "ci/outermost-readers.tsv".to_owned();
        assert_eq!(
            found,
            [
                (
                    list.clone(),
                    0,
                    "names not drive_alone, a driver fuzz/Cargo.toml builds".to_owned()
                ),
                (
                    list.clone(),
                    4,
                    "names drive_gone beside its raw target, a target fuzz/Cargo.toml builds not"
                        .to_owned()
                ),
                (list.clone(), 4, "names other".to_owned()),
                (list.clone(), 5, "names atomos_wire".to_owned()),
                (
                    list.clone(),
                    5,
                    "names read_gone the raw target of atomos_wire".to_owned()
                ),
                (
                    list.clone(),
                    6,
                    "names read_pathless the raw target of atomos_bare".to_owned()
                ),
                (
                    list.clone(),
                    7,
                    "names read_wire the raw target of atomos_wire".to_owned()
                ),
                (
                    list,
                    8,
                    "names read_wire the raw target of atomos_wire".to_owned()
                ),
            ]
        );
    }

    /// Verifies: REQ-CI-6139. Technique: partition over the declaration.
    /// Oracle: specification. A list whose columns are not the four in
    /// their order is one finding at its declaration, and no row is read.
    #[test]
    fn a_list_of_other_columns_is_read_by_none() {
        for declaration in [
            "# columns:\treader\tbeside\traw\twhy\n",
            "# columns:\treader\traw\twhy\n",
            "# columns:\treader\traw\tbeside\tnote\twhy\n",
        ] {
            let list = format!("# kind: data\n{declaration}atomos_wire::read\t-\t-\tx\n");
            let found = found(&[
                ("fuzz/Cargo.toml", "[package]\nname = \"f\"\n"),
                ("ci/outermost-readers.tsv", &list),
            ]);
            assert_eq!(found.len(), 1, "{declaration}: {found:?}");
            assert_eq!(found[0].1, 0, "{declaration}");
            assert!(found[0].2.starts_with("declares the columns"), "{found:?}");
        }
    }
}
