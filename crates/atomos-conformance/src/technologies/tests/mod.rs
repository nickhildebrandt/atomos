// SPDX-License-Identifier: Apache-2.0

//! The tests of the table of atomos's core technologies and its rules:
//! apart from them so that each file stays within CONTRIBUTING.md 5d
//! rule 10's 3,000 lines.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use proptest::prelude::*;

use super::{
    Access, DEPENDENTS, Depends, FUZZ, Kind, LOCK, OWNERSHIP, Owner, Primitive, TABLE, fuzzed,
    linked_beside, locked, named_back, owners, project, read, refusals, refusals_of, uses,
};
use crate::Tree;

/// The table's header, as the repository's writes it.
const HEAD: &str = "# kind: data\n# columns:\ttechnology\towner\taccess\tlibraries\tfuzz\t[kind:]\t[layer:]\t[replaced:]\t[foreign:]\t[users:]\t[tests:]\t[primitives:]\t[review:]\t[standard:]\t[versions:]\t[spellings:]\t[beside:]\t[through:]\t[unreached:]\twhy\n";

/// The debts' header, as the repository's writes it.
const DEBTS: &str = "# kind: exceptions\n# columns:\tpackage\tdependent\twhy\n";

/// Verifies: REQ-CI-625. Technique: partition (each of the three words
/// of the column, and one outside them). Oracle: specification (the
/// table's column offers three words). Each word reads as its access,
/// the owner reads exactly where the word says so, and a fourth word
/// reads as none.
#[test]
fn each_access_reads_from_its_word_and_says_whether_the_owner_reads() {
    for access in Access::ALL {
        assert_eq!(Access::read(access.word()), Some(access));
        assert_eq!(access.reads(), access.word().starts_with("reads"));
    }
    assert_eq!(Access::read("parses"), None);
}

/// Verifies: REQ-CI-625. Technique: partition, a row of each fault
/// beside a row in form. Oracle: specification (one library one
/// format's; each column of its kind). A library named by a second row,
/// an access none of the three and a fuzz target that is no identifier
/// are each found at their row, and the rows in form are read.
#[test]
fn a_library_twice_an_unknown_access_and_a_misnamed_target_are_found_at_their_rows() {
    let table = format!(
        "{HEAD}PNG\tatomos-alpha\treads\tpng\tdecode_png\tthe decision\n\
             APNG\tatomos-beta\treads\tpng\tdecode_apng\tanother\n\
             JPEG\tatomos-alpha\tparses\tzune-jpeg\tdecode_jpeg\tthe decision\n\
             WebP\tatomos-alpha\treads\timage-webp\tDecode-WebP\tthe decision\n"
    );
    let (formats, findings) = read(&table);
    assert_eq!(
        formats.iter().map(|format| format.line).collect::<Vec<_>>(),
        [3]
    );
    assert_eq!(
        findings
            .iter()
            .map(|finding| (finding.path.as_str(), finding.line, finding.rule))
            .collect::<Vec<_>>(),
        [
            (TABLE, 4, OWNERSHIP),
            (TABLE, 5, OWNERSHIP),
            (TABLE, 6, OWNERSHIP)
        ]
    );
    // The refusals are written by no caller while a row is out of form:
    // what the table could not read comes with them.
    assert_eq!(refusals(&table, DEBTS, None).1, findings);
}

/// Verifies: REQ-CI-625. Technique: decision table over two rows'
/// accesses to one library: reads beside writes, reads beside reads,
/// writes beside reads and writes. Oracle: specification (the
/// coordinator's decision of 2026-12-24: one row may read a library and
/// one write it, each with its owner, the wrappers both). The first
/// pair is one refusal whose wrappers are both owners and whose reason
/// says both rows; each other pair is found at its second row, saying
/// whether both read or both write.
#[test]
fn a_library_one_format_reads_and_another_writes_is_one_refusal_with_both_owners() {
    let table = format!(
        "{HEAD}PNG's pixels\tatomos-alpha\treads\tpng\tdecode_png\tforeign: apng\tthe helper\n\
             PNG written\tatomos-beta\twrites\tpng\t-\tthe one writer\n"
    );
    let (rows, findings) = refusals(&table, DEBTS, None);
    assert_eq!(findings, []);
    assert_eq!(
        rows.iter()
            .map(|row| (row.line, row.item.as_str(), row.owners.clone()))
            .collect::<Vec<_>>(),
        [(
            3,
            "png",
            vec![
                "atomos-alpha".to_owned(),
                "apng".to_owned(),
                "atomos-beta".to_owned()
            ]
        )]
    );
    assert_eq!(
        rows[0].reason,
        "PNG's pixels: read by its one owner, atomos-alpha (the helper); PNG written: \
             written by its one owner, atomos-beta (the one writer) (C-TECHNOLOGIES-1)"
    );
    let second = |first: &str, then: &str| -> Vec<(usize, String)> {
        read(&format!(
            "{HEAD}PNG\tatomos-alpha\t{first}\tpng\t-\tone\nAPNG\tatomos-beta\t{then}\tpng\t-\t\
                 two\n"
        ))
        .1
        .into_iter()
        .map(|finding| (finding.line, finding.message))
        .collect()
    };
    let both = |verb: &str| {
        vec![(
            4,
            format!(
                "names the library png, which line 3 names to {verb} too: a library is read \
                     through one technology's owner and written through one, each a row of its own"
            ),
        )]
    };
    assert_eq!(second("reads", "reads"), both("read"));
    assert_eq!(second("reads and writes", "reads"), both("read"));
    assert_eq!(second("writes", "reads and writes"), both("write"));
    assert_eq!(second("writes", "writes"), both("write"));
    assert_eq!(second("writes", "reads"), []);
}

/// Verifies: REQ-CI-625. Technique: boundary value: a debt of a crate
/// that is a wrapper already, beside a debt of one that is not. Oracle:
/// specification (cargo-deny's `wrappers`, each crate once). The crate
/// is written once, where it stands first, and the reason names both
/// debts.
#[test]
fn a_debt_of_a_crate_already_a_wrapper_writes_it_once() {
    let table = format!("{HEAD}PNG\tatomos-alpha\treads\tpng\tdecode_png\tthe helper\n");
    let debts = format!(
        "{DEBTS}png\tatomos-alpha\tuntil: 2027-01-31\trow: M0.317\tits own\n\
             png\tatomos-gamma\tuntil: 2027-01-31\trow: M0.317\tits pages\n"
    );
    let (rows, findings) = refusals(&table, &debts, None);
    assert_eq!(findings, []);
    assert_eq!(
        rows.iter()
            .map(|row| (row.owners.clone(), row.reason.as_str()))
            .collect::<Vec<_>>(),
        [(
            vec!["atomos-alpha".to_owned(), "atomos-gamma".to_owned()],
            "PNG: read by its one owner, atomos-alpha (the helper); owed by atomos-alpha, \
                 atomos-gamma until each debt is paid (ci/technology-dependents.tsv) (C-TECHNOLOGIES-1)"
        )]
    );
}

/// Verifies: REQ-CI-625. Technique: error guessing: an escape pasted
/// from a terminal into a row's reason. Oracle: specification (TOML's
/// basic string holds no control character but the tab; the owner
/// table's one guard). The line is found as the owner table finds one,
/// its row is read as none, and so no refusal is written from it.
#[test]
fn a_row_holding_a_control_character_is_refused_and_adds_no_refusal() {
    let table = format!("{HEAD}PNG\tatomos-alpha\treads\tpng\tdecode_png\tthe helper\x1b[0m\n");
    let (rows, findings) = refusals(&table, DEBTS, None);
    assert_eq!(rows, []);
    assert_eq!(
        findings
            .iter()
            .map(|finding| (
                finding.path.as_str(),
                finding.line,
                finding.rule,
                finding.message.as_str()
            ))
            .collect::<Vec<_>>(),
        [(TABLE, 3, OWNERSHIP, owners::CONTROL)]
    );
}

/// Verifies: REQ-CI-625. Technique: error guessing: a table whose
/// declaration names other columns. Oracle: specification (a column
/// read is the column declared). No row is read, one finding says the
/// declaration, and the refusals come with it and with no row of their
/// own, so the fix writes nothing.
#[test]
fn a_table_of_other_columns_is_read_as_no_row_and_one_finding() {
    let table = "# kind: data\n# columns:\tformat\towner\twhy\nPNG\tatomos-alpha\tthe decision\n";
    let (formats, findings) = read(table);
    assert_eq!(formats, []);
    assert_eq!(
        findings
            .iter()
            .map(|finding| (finding.path.as_str(), finding.line, finding.rule))
            .collect::<Vec<_>>(),
        [(TABLE, 0, OWNERSHIP)]
    );
    assert!(
        findings[0].message.contains("declare those columns"),
        "{}",
        findings[0].message
    );
    assert_eq!(refusals(table, DEBTS, None), (Vec::new(), findings));
}

/// Verifies: REQ-CI-625. Technique: equivalence partitioning of the
/// lock: not there, a package without its name, and one whose
/// dependency is written with its version beside one of two versions.
/// Oracle: specification (Cargo's lock format: a dependency is `name`,
/// `name version` or `name version (source)`; the workspace's one lock
/// reader resolves it). A lock not there and a package without its name
/// are findings of the lock; a dependency resolves to its package's
/// name.
#[test]
fn the_lock_is_read_by_the_one_reader_and_a_dependency_is_its_package_s_name() {
    let mut tree = Tree::new();
    let missing = locked(&tree).expect_err("no lock");
    assert_eq!(
        (missing.path.as_str(), missing.line),
        (LOCK, 0),
        "{missing:?}"
    );
    tree.insert(
        LOCK,
        "version = 4\n\n[[package]]\nversion = \"0.1.0\"\ndependencies = [\n \"png\",\n]\n",
    );
    let nameless = locked(&tree).expect_err("a nameless package");
    assert!(
        nameless.message.contains("is no lock Cargo writes"),
        "{nameless:?}"
    );
    tree.insert(
        LOCK,
        "version = 4\n\n[[package]]\nname = \"png\"\nversion = \"0.18.0\"\n\
             dependencies = [\n \"fdeflate 0.3.7\",\n]\n\n[[package]]\nname = \"fdeflate\"\n\
             version = \"0.3.7\"\n\n[[package]]\nname = \"fdeflate\"\nversion = \"0.2.0\"\n",
    );
    assert_eq!(
        locked(&tree),
        Ok([
            ("fdeflate".to_owned(), BTreeSet::new()),
            ("png".to_owned(), ["fdeflate".to_owned()].into()),
        ]
        .into_iter()
        .collect())
    );
}

/// Verifies: REQ-CI-625. Technique: fault injection -- a target the
/// fuzz project's manifest does not name, and one it names whose source
/// is not there, then the source written. Oracle: specification (the
/// fuzz project stands in `tests:` only where a target of the row uses
/// the library: its source names the library's crate). Neither target
/// uses the library until its source names it.
#[test]
fn a_fuzz_target_without_its_source_uses_no_library() {
    let mut tree = Tree::new();
    tree.insert(
        "fuzz/Cargo.toml",
        "[package]\nname = \"atomos-fuzz\"\n\n[dependencies]\npng = \"0.18.0\"\n\n[[bin]]\n\
             name = \"decode_png\"\npath = \"targets/decode_png.rs\"\n",
    );
    let fuzz = project(&tree).expect("the fuzz project reads");
    assert!(!uses(&tree, &fuzz, "read_png", "png"));
    assert!(!uses(&tree, &fuzz, "decode_png", "png"));
    tree.insert(
        "fuzz/targets/decode_png.rs",
        "fn main() {\n    let _ = png::Decoder::new(&[][..]);\n}\n",
    );
    assert!(uses(&tree, &fuzz, "decode_png", "png"));
}

/// Verifies: REQ-CI-626. Technique: partition, by fault injection: a
/// tree of a format read and its target, then the target taken out of
/// the manifest, made to read through another crate, and the format
/// left without a target. Oracle: specification (a format read is
/// fuzzed by a target of the fuzz project that names its owner's
/// crate). Each fault is said at the format's row with its cause, and
/// a format the owner only writes needs no target.
#[test]
fn a_format_read_is_held_to_targets_of_the_fuzz_project_that_name_its_owner() {
    let manifest = "[package]\nname = \"atomos-fuzz\"\n\n[[bin]]\nname = \"read_it\"\npath = \"targets/read_it.rs\"\n";
    let tree = |table: &str, manifest: &str, source: &str| {
        let mut tree = Tree::new();
        tree.insert(TABLE, format!("{HEAD}{table}"));
        tree.insert("fuzz/Cargo.toml", manifest);
        tree.insert("fuzz/targets/read_it.rs", source);
        tree
    };
    let said = |tree: &Tree| -> Vec<(usize, String)> {
        (FUZZ.check)(tree)
            .into_iter()
            .map(|finding| (finding.line, finding.message))
            .collect()
    };
    let row = "PNG\tatomos-png\treads\t-\tread_it\treview: a reader by hand\tthe decision\n";
    let through_owner = "fn main() {\n    let _ = atomos_png::read(&[]);\n}\n";
    assert_eq!(said(&tree(row, manifest, through_owner)), []);
    assert_eq!(
        said(&tree(
            row,
            "[package]\nname = \"atomos-fuzz\"\n",
            through_owner
        )),
        [(
            3,
            "names the fuzz target read_it, which fuzz/Cargo.toml has no [[bin]] of at \
                 targets/read_it.rs"
                .to_owned()
        )]
    );
    assert_eq!(
        said(&tree(
            row,
            manifest,
            "fn main() {\n    let _ = png::Decoder::new(&[][..]);\n}\n"
        )),
        [(
            3,
            "names the fuzz target read_it, whose source fuzz/targets/read_it.rs names no \
                 atomos_png: a format's target reads it through its owner"
                .to_owned()
        )]
    );
    assert_eq!(
        said(&tree(
            "PNG\tatomos-png\treads\t-\t-\treview: a reader by hand\tthe decision\n",
            manifest,
            through_owner
        )),
        [(
            3,
            "says atomos-png reads PNG, and names no fuzz target that reads it: every parser \
                 of input is fuzzed (\u{a7}7)"
                .to_owned()
        )]
    );
    assert_eq!(
        said(&tree(
            "WebP\tatomos-site\twrites\timage-webp\t-\tthe decision\n",
            manifest,
            through_owner
        )),
        []
    );
}

/// Verifies: REQ-CI-625. Technique: partition of the kind (none, each of
/// the three words, `format` written, a fifth word) against the access
/// and fuzz columns a kind has. Oracle: specification (§4: a format or
/// a protocol says its access and targets, an engine or a library `-`
/// in both). Each row in form reads as its kind, and each other is
/// found at its line with its cause.
#[test]
fn a_row_reads_as_its_kind_and_says_the_access_and_targets_its_kind_has() {
    let table = format!(
        "{HEAD}JSON\tatomos-json\treads and writes\t-\tread_json\treview: by hand\tone\n\
             D-Bus\tatomos-dbus\treads\t-\tread_dbus\tkind: protocol\treview: by hand\ttwo\n\
             loop\tatomos-loop\t-\t-\t-\tkind: engine\treplaced: mio\tthree\n\
             say\tatomos-journal\t-\t-\t-\tkind: library\treview: by hand\tfour\n\
             written\tatomos-json\treads\t-\tread_json\tkind: format\treview: by hand\tfive\n\
             signals\tatomos-loop\t-\t-\t-\tkind: daemon\treview: by hand\tsix\n\
             timers\tatomos-loop\treads\t-\t-\tkind: engine\treview: by hand\tseven\n\
             clocks\tatomos-loop\t-\t-\tread_clock\tkind: library\treview: by hand\teight\n\
             frames\tatomos-loop\tsees\t-\t-\tkind: protocol\treview: by hand\tnine\n\
             names\tatomos-loop\t-\t-\tRead-Names\tkind: library\treview: by hand\tten\n"
    );
    let (technologies, findings) = read(&table);
    assert_eq!(
        technologies
            .iter()
            .map(|technology| (technology.line, technology.kind, technology.access))
            .collect::<Vec<_>>(),
        [
            (3, Kind::Format, Some(Access::ReadsAndWrites)),
            (4, Kind::Protocol, Some(Access::Reads)),
            (5, Kind::Engine, None),
            (6, Kind::Library, None),
        ]
    );
    let said: Vec<(usize, &str)> = findings
        .iter()
        .map(|finding| (finding.line, finding.message.as_str()))
        .collect();
    assert_eq!(
        said,
        [
            (
                7,
                "says kind: format: a row is a format without `kind:`, else protocol, or \
                     engine, or library"
            ),
            (
                8,
                "says kind: daemon: a row is a format without `kind:`, else protocol, or \
                     engine, or library"
            ),
            (
                9,
                "says an access or fuzz targets, and is kind: engine: an engine or a library \
                     is no input read or output written, and says `-` in both"
            ),
            (
                10,
                "says an access or fuzz targets, and is kind: library: an engine or a \
                     library is no input read or output written, and says `-` in both"
            ),
            (
                11,
                "says the owner sees the protocol: it reads, or writes, or reads and writes"
            ),
            (
                12,
                "names \"Read-Names\" where a fuzz target's name stands: list the targets \
                     comma-separated, or `-` for none"
            ),
        ]
    );
}

/// Verifies: REQ-CI-625. Technique: partition of the owner's column and
/// of a primitive's: a crate, a crate's module, and the forms beside
/// them. Oracle: specification (an owner is `crate` or `crate::module`,
/// a primitive `<method, type or macro> <path>`, ci/owners.tsv's form).
/// Each form reads as what it names, written back as it was, and each
/// other reads as none.
#[test]
fn an_owner_is_a_crate_or_its_module_and_a_primitive_a_clippy_row_s_kind_and_path() {
    let module = Owner::read("atomos-cryptography::base64").expect("a module");
    assert_eq!(
        (module.package.as_str(), module.module.clone()),
        ("atomos-cryptography", vec!["base64".to_owned()])
    );
    assert_eq!(module.written(), "atomos-cryptography::base64");
    assert_eq!(
        Owner::read("atomos-journal").map(|owner| owner.module),
        Some(Vec::new())
    );
    for refused in [
        "Atomos",
        "atomos-journal::",
        "atomos-journal::Notify",
        "::notify",
    ] {
        assert_eq!(Owner::read(refused), None, "{refused}");
    }
    let primitive = Primitive::read("macro std::eprintln").expect("a primitive");
    assert_eq!(
        (primitive.kind, primitive.item.as_str()),
        (owners::Kind::Macro, "std::eprintln")
    );
    assert_eq!(primitive.written(), "macro std::eprintln");
    for refused in [
        "crate tokio",
        "method eprintln",
        "std::eprintln",
        "function a::b",
    ] {
        assert_eq!(Primitive::read(refused), None, "{refused}");
    }
    let table = format!(
        "{HEAD}say\tatomos-journal\t-\t-\t-\tkind: library\tprimitives: macro std::eprintln,\
             crate tokio\tone\n\
             spoken\tAtomos\t-\t-\t-\tkind: library\treview: by hand\ttwo\n"
    );
    assert_eq!(
        read(&table)
            .1
            .into_iter()
            .map(|finding| (finding.line, finding.message))
            .collect::<Vec<_>>(),
        [
            (
                3,
                "names the primitive \"crate tokio\", which is no row of ci/owners.tsv's \
                     form: `<method, type or macro> <path>`"
                    .to_owned()
            ),
            (
                4,
                "names the owner \"Atomos\", which is no crate's name nor a module of one, \
                     `crate::module`, nor `-`"
                    .to_owned()
            ),
        ]
    );
}

/// Verifies: REQ-CI-625. Technique: partition of the ways a row says a
/// second implementation is caught: none, a library, a replaced
/// package, a primitive, the fence its reason cites, review; and the
/// fence's name inside another word. Oracle: specification (§4: every
/// row says how). Each way reads, and the row that says none, or cites
/// the fence only inside another word, is found.
#[test]
fn a_row_says_how_a_second_implementation_is_caught() {
    let table = format!(
        "{HEAD}one\tatomos-a\t-\t-\t-\tkind: library\tnothing\n\
             two\tatomos-a\t-\tmio\t-\tkind: library\tits library\n\
             three\tatomos-a\t-\t-\t-\tkind: library\treplaced: polling\tits graph\n\
             four\tatomos-a\t-\t-\t-\tkind: library\tprimitives: method a::b\tits calls\n\
             five\tatomos-a\t-\t-\t-\tkind: library\tdecision 0074, C-CRYPTO-1's fence\n\
             six\tatomos-a\t-\t-\t-\tkind: library\treview: by hand, 05-carrier\thand\n\
             seven\tatomos-a\t-\t-\t-\tkind: library\tnot XC-CRYPTO-1 nor C-CRYPTO-10\n"
    );
    let (technologies, findings) = read(&table);
    assert_eq!(
        technologies
            .iter()
            .map(|technology| technology.line)
            .collect::<Vec<_>>(),
        [4, 5, 6, 7, 8]
    );
    let message = "says no way a second library is caught: name its libraries, its replaced \
                       packages or its primitives, cite its fence (C-CRYPTO-1) in its reason, \
                       or say `review:` and who carries it";
    assert_eq!(
        findings
            .iter()
            .map(|finding| (finding.line, finding.message.as_str()))
            .collect::<Vec<_>>(),
        [(3, message), (9, message)]
    );
}

/// Verifies: REQ-CI-625. Technique: decision table over a package named
/// as a replaced package and as a library by two rows, in either order,
/// and twice as replaced. Oracle: specification (one ban a package: a
/// technology's library or replaced by its owner, never both). Each
/// second naming is found at its row.
#[test]
fn a_replaced_package_is_named_by_one_row_and_never_a_library_too() {
    let said = |rows: &str| -> Vec<(usize, String)> {
        read(&format!("{HEAD}{rows}"))
            .1
            .into_iter()
            .map(|finding| (finding.line, finding.message))
            .collect()
    };
    assert_eq!(
        said(
            "a\tatomos-a\t-\t-\t-\tkind: engine\treplaced: mio\tone\n\
                 b\tatomos-b\t-\t-\t-\tkind: engine\treplaced: mio\ttwo\n"
        ),
        [(
            4,
            "names the replaced package mio, which line 3 names too: a package is refused by \
                 one row"
                .to_owned()
        )]
    );
    let both = |library_line: usize, line: usize, first: &str| {
        vec![(
            line,
            format!(
                "names the {first}, which line {library_line} names a {}: a package is a \
                     technology's library or replaced by its owner, never both",
                if first.starts_with("library") {
                    "replaced package"
                } else {
                    "library"
                }
            ),
        )]
    };
    assert_eq!(
        said(
            "a\tatomos-a\t-\tmio\t-\tkind: engine\tone\n\
                 b\tatomos-b\t-\t-\t-\tkind: engine\treplaced: mio\ttwo\n"
        ),
        both(3, 4, "replaced package mio")
    );
    assert_eq!(
        said(
            "b\tatomos-b\t-\t-\t-\tkind: engine\treplaced: mio\ttwo\n\
                 a\tatomos-a\t-\tmio\t-\tkind: engine\tone\n"
        ),
        both(3, 4, "library mio")
    );
    assert_eq!(
        said(
            "a\tatomos-a\t-\tmio\t-\tkind: engine\tone\n\
                 b\tatomos-b\treads\tmio\tread_it\tkind: protocol\ttwo\n"
        ),
        [(
            4,
            "names the library mio, which line 3 names to take too: a library is read \
                 through one technology's owner and written through one, each a row of its own"
                .to_owned()
        )]
    );
}

/// Verifies: REQ-CI-625. Technique: example of a crate linking a
/// package of a technology whose one crate is being built (owner `-`).
/// Oracle: specification (§4: a crate that links a replaced package
/// owes it). The finding names the technology as atomos's own, being
/// built, and the debt the crate owes.
#[test]
fn a_crate_linking_a_package_of_a_technology_being_built_owes_it() {
    let (technologies, findings) = read(&format!(
        "{HEAD}the toolkit\t-\t-\t-\t-\tkind: library\treplaced: gtk4\tthe plan\n"
    ));
    assert_eq!(findings, []);
    let members = BTreeMap::from([(
        "atomos-files".to_owned(),
        Depends {
            directory: "crates/atomos-files".to_owned(),
            built: BTreeSet::from(["gtk4".to_owned()]),
            tested: BTreeSet::new(),
        },
    )]);
    let said: Vec<String> = linked_beside(&technologies, &[], &members)
        .into_iter()
        .map(|finding| finding.message)
        .collect();
    assert_eq!(
        said,
        [format!(
            "names gtk4, on which atomos-files depends: the toolkit is atomos's own, being \
                 built, so atomos-files owes it, a row of {DEPENDENTS}"
        )]
    );
}

/// Verifies: REQ-CI-626. Technique: boundary -- a table of no rows.
/// Oracle: specification (C-FORMATS-2 holds the formats a table names:
/// none names none).
#[test]
fn a_table_of_no_rows_asks_no_fuzz_target() {
    let mut tree = Tree::new();
    tree.insert(TABLE, HEAD.as_bytes());
    assert_eq!(fuzzed(&tree), []);
}

/// Verifies: REQ-CI-625. Technique: partition over the columns that
/// name crates. Oracle: specification (each names crates as Cargo
/// writes them). A name that is none, in any of them, refuses the row.
#[test]
fn a_column_of_crates_naming_no_crate_refuses_the_row() {
    for column in ["replaced: Mio", "foreign: a b", "users: x.y", "tests: X"] {
        let (rows, findings) = read(&format!(
            "{HEAD}the loop\tatomos-loop\t-\tmio\t-\tkind: engine\t{column}\tone loop\n"
        ));
        assert_eq!(rows, [], "{column}");
        assert_eq!(findings.len(), 1, "{column}");
        assert!(
            findings[0].message.contains("where a crate's name stands"),
            "{column}: {findings:?}"
        );
    }
}

/// Verifies: REQ-CI-625. Technique: decision table over a foreign
/// crate and the lock -- it depends on the package directly, on another
/// package of its row alone, the lock is not there, or it does not read.
/// Oracle: specification (§4: cargo-deny's wrappers are a package's
/// direct dependents, so a foreign crate wraps only the packages of its
/// row it builds on, as the lock says; a lock that does not read is a
/// finding, never a wider refusal).
#[test]
fn a_foreign_crate_wraps_only_the_packages_of_its_row_it_builds_on() {
    let table = format!(
        "{HEAD}the event loop\tatomos-loop\t-\t-\t-\tkind: engine\t\
             replaced: mio,tokio\tforeign: calloop\tone loop\n"
    );
    let lock = "version = 4\n\n[[package]]\nname = \"calloop\"\nversion = \"0.14.0\"\n\
                    dependencies = [\n \"mio 1.0.0\",\n]\n\n[[package]]\nname = \"mio\"\n\
                    version = \"1.0.0\"\n";
    let wrapped = |lock: Option<&str>| {
        let (rows, findings) = refusals(&table, DEBTS, lock);
        assert_eq!(findings, [], "{lock:?}");
        rows.into_iter()
            .map(|row| (row.item, row.owners))
            .collect::<Vec<_>>()
    };
    let calloop = vec!["calloop".to_owned()];
    assert_eq!(
        wrapped(Some(lock)),
        [
            ("mio".to_owned(), calloop.clone()),
            ("tokio".to_owned(), Vec::new())
        ]
    );
    assert_eq!(
        wrapped(None),
        [
            ("mio".to_owned(), calloop.clone()),
            ("tokio".to_owned(), calloop.clone())
        ]
    );
    let (_, findings) = refusals(&table, DEBTS, Some("[[package]\n"));
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].path, LOCK);
    assert!(
        findings[0]
            .message
            .starts_with("Cargo.lock is no lock Cargo writes: "),
        "{findings:?}"
    );
    // A crate both a foreign crate and a crate of `tests:` is let in
    // once.
    let twice = table.replace("\tone loop", "\ttests: calloop\tone loop");
    assert_eq!(refusals(&twice, DEBTS, Some(lock)).0[0].owners, calloop);
}

/// Verifies: REQ-CI-625. Technique: example of a tree that holds its
/// table and its lock. Oracle: specification (the refusals generated
/// for a tree are its table's, each foreign crate let in as the tree's
/// own lock says it builds on a package). The foreign crate wraps the
/// one package of its row its lock entry depends on.
#[test]
fn a_tree_s_refusals_follow_the_tree_s_own_lock() {
    let mut tree = Tree::new();
    tree.insert(
        TABLE,
        format!(
            "{HEAD}the event loop\tatomos-loop\t-\t-\t-\tkind: engine\t\
                 replaced: mio,tokio\tforeign: calloop\tone loop\n"
        ),
    );
    tree.insert(
        LOCK,
        "version = 4\n\n[[package]]\nname = \"calloop\"\nversion = \"0.14.0\"\n\
             dependencies = [\n \"mio 1.0.0\",\n]\n\n[[package]]\nname = \"mio\"\n\
             version = \"1.0.0\"\n",
    );
    let wrapped: Vec<(String, Vec<String>)> = refusals_of(&tree)
        .into_iter()
        .map(|row| (row.item, row.owners))
        .collect();
    assert_eq!(
        wrapped,
        [
            ("mio".to_owned(), vec!["calloop".to_owned()]),
            ("tokio".to_owned(), Vec::new()),
        ]
    );
}

/// Verifies: REQ-CI-625. Technique: example of a replaced package beside
/// a library of one row, each let in to a foreign crate, the tests'
/// crate and a debt. Oracle: specification (§4: a replaced package is
/// refused to every crate of the workspace, its owner among them; the
/// reason names the technology and its one crate). The library's
/// wrappers begin with the owner, the replaced package's do not name
/// it, and each reason says the technology's one owner.
#[test]
fn a_replaced_package_is_refused_to_its_owner_too_and_names_the_one_crate() {
    let table = format!(
        "{HEAD}CBOR\tatomos-cbor\treads and writes\tminicbor-io\tread_cbor\t\
             replaced: ciborium\tforeign: picky\ttests: atomos-cbor\tdecision 0322\n"
    );
    let debts =
        format!("{DEBTS}ciborium\tatomos-files\tuntil: 2027-01-31\trow: M0.317\tits own reader\n");
    let (rows, findings) = refusals(&table, &debts, None);
    assert_eq!(findings, []);
    assert_eq!(
        rows.iter()
            .map(|row| (row.item.as_str(), row.owners.clone(), row.reason.as_str()))
            .collect::<Vec<_>>(),
        [
            (
                "minicbor-io",
                vec!["atomos-cbor".to_owned(), "picky".to_owned()],
                "CBOR: read and written by its one owner, atomos-cbor (decision 0322); the \
                     reference the tests of atomos-cbor write or judge their inputs by \
                     (C-TECHNOLOGIES-1)"
            ),
            (
                "ciborium",
                vec![
                    "picky".to_owned(),
                    "atomos-cbor".to_owned(),
                    "atomos-files".to_owned()
                ],
                "CBOR: replaced by its one owner, atomos-cbor (decision 0322); the reference \
                     the tests of atomos-cbor write or judge their inputs by; owed by \
                     atomos-files until each debt is paid (ci/technology-dependents.tsv) \
                     (C-TECHNOLOGIES-1)"
            ),
        ]
    );
    let engine = format!(
        "{HEAD}event loop\tatomos-event-loop::signals\t-\tlibc\t-\tkind: engine\tdecision 0149\n"
    );
    assert_eq!(
        refusals(&engine, DEBTS, None).0[0].reason,
        "event loop: linked by its one owner, atomos-event-loop::signals (decision 0149) \
             (C-TECHNOLOGIES-1)"
    );
}

/// Verifies: REQ-CI-625. Technique: partition of a row whose one crate
/// is being built (owner `-`): with replaced packages alone, and with a
/// library or an access beside them. Oracle: specification (§4: until
/// its crate is on the base the row names the plan, and every crate that
/// links a package it replaces owes it). The first is refused with
/// atomos's own named as being built; the others are found.
#[test]
fn a_technology_whose_crate_is_being_built_replaces_packages_alone() {
    let table = format!(
        "{HEAD}the toolkit\t-\t-\t-\t-\tkind: library\treplaced: glib\tthe plan\n\
             the media\t-\t-\tgstreamer\t-\tkind: library\tthe plan\n\
             the pictures\t-\treads\t-\t-\treplaced: gdk-pixbuf\tthe plan\n"
    );
    let (rows, findings) = refusals(&table, DEBTS, None);
    assert_eq!(
        rows.iter()
            .map(|row| (row.item.as_str(), row.owners.len(), row.reason.as_str()))
            .collect::<Vec<_>>(),
        [(
            "glib",
            0,
            "the toolkit: replaced by atomos's own, being built (the plan) (C-TECHNOLOGIES-1)"
        )]
    );
    let message = "names no owner, `-`, and an access, a library, users or primitives: a \
                       technology whose one crate is being built is an engine or a library with \
                       replaced packages alone";
    assert_eq!(
        findings
            .iter()
            .map(|finding| (finding.line, finding.message.as_str()))
            .collect::<Vec<_>>(),
        [(4, message), (5, message)]
    );
}

/// Verifies: REQ-CI-625. Technique: example of a library its owner
/// implements and other crates take as its interface, beside a row
/// that names users and no library and an engine's row that names
/// users. Oracle: specification (§4: a library is refused to every
/// crate but its owner and the crates the row lets in -- its users
/// among them --, and a library's row alone names users). The library's
/// wrappers are its owner, then its users, then its foreign crates; the
/// row without a library and the engine's row are found.
#[test]
fn a_library_s_users_are_let_in_beside_its_owner() {
    let table = format!(
        "{HEAD}the build side's events\tatomos-output\t-\ttracing\t-\tkind: library\t\
             foreign: mdbook-core\tusers: atomos-engine,atomos-oci\tdecision 0256\n\
             findings\tatomos-output\t-\t-\t-\tkind: library\tusers: atomos-engine\t\
             review: by hand\tdecision 0042\n\
             the event loop\tatomos-loop\t-\tcalloop\t-\tkind: engine\t\
             users: atomos-engine\tdecision 0149\n"
    );
    let (rows, findings) = refusals(&table, DEBTS, None);
    assert_eq!(
        rows.iter()
            .map(|row| (row.item.as_str(), row.owners.clone()))
            .collect::<Vec<_>>(),
        [(
            "tracing",
            [
                "atomos-output",
                "atomos-engine",
                "atomos-oci",
                "mdbook-core"
            ]
            .map(str::to_owned)
            .to_vec()
        )]
    );
    assert_eq!(
        findings
            .into_iter()
            .map(|finding| (finding.line, finding.message))
            .collect::<Vec<_>>(),
        [
            (
                4,
                "names users and no library: a crate of `users:` takes a library of the row \
                     as its interface"
                    .to_owned()
            ),
            (
                5,
                "names users and is kind: engine: a library's row alone names users, each a \
                     crate the coordinator let take the library as its interface"
                    .to_owned()
            )
        ]
    );
}

/// Verifies: REQ-CI-625. Technique: decision table over the owner
/// table's rows naming a technology back -- of no row, of a row that
/// names it among its primitives, of a row that does not, two named by
/// one row, each held -- and rows naming none. Oracle: specification
/// (the two tables name each other).
/// A row naming back no technology, or one that does not name it, is
/// found at the owner table's line; the agreeing row and the rows that
/// name none are not.
#[test]
fn a_row_of_the_owner_table_names_back_a_technology_that_names_it() {
    let (technologies, findings) = read(&format!(
        "{HEAD}journal logging\tatomos-journal\t-\t-\t-\tkind: library\t\
             primitives: method std::io::stderr\tdecision 0256\n"
    ));
    assert_eq!(findings, []);
    let (owner_table, unread) = owners::read(
        "# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\n\
             method\tstd::io::stderr\tcrates/atomos-journal/src/system.rs\teverywhere\tone say \
             (ci/technologies.tsv: journal logging) (ci/technologies.tsv: the say)\n\
             method\tstd::io::stdout\t-\teverywhere\tone say (ci/technologies.tsv: journal \
             logging)\n\
             macro\tlog::warn\t-\twhere-depended\tthe catalogue (ci/technologies.tsv: findings)\n\
             macro\ttracing::warn\t-\teverywhere\tthe catalogue\n",
    );
    assert_eq!(unread, []);
    assert_eq!(
        named_back(&technologies, &owner_table)
            .into_iter()
            .map(|finding| (finding.path, finding.line, finding.message))
            .collect::<Vec<_>>(),
        [
            (
                owners::TABLE.to_owned(),
                3,
                "names the technology \"the say\" back, which is no row of \
                     ci/technologies.tsv: name the technology as its row does"
                    .to_owned()
            ),
            (
                owners::TABLE.to_owned(),
                4,
                "names the technology \"journal logging\" back, whose row of \
                     ci/technologies.tsv does not name method std::io::stdout among its \
                     primitives: add it there"
                    .to_owned()
            ),
            (
                owners::TABLE.to_owned(),
                5,
                "names the technology \"findings\" back, which is no row of \
                     ci/technologies.tsv: name the technology as its row does"
                    .to_owned()
            ),
        ]
    );
}

/// A crate's name for the properties: one to eight letters after a
/// prefix, so that names drawn apart are told apart.
fn crate_name(prefix: &'static str) -> impl Strategy<Value = String> {
    "[a-z]{1,8}".prop_map(move |tail| format!("{prefix}-{tail}"))
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-CI-625. Technique: property, over generated tables
    /// and debts. Oracle: specification (§4: a library is refused to
    /// every crate but its owner, the foreign crates that build on it,
    /// the crates whose tests take it as a reference and its debts'
    /// crates). Every library of every row is one refusal of a crate,
    /// in the table's order, whose wrappers are exactly its owner, then
    /// its foreign crates, its tests' crates and the crates the debts
    /// name for it, each once; a debt of a library the table does not
    /// name adds nothing.
    #[test]
    fn each_library_is_refused_to_all_but_its_owner_and_the_crates_its_row_and_debts_name(
        rows in prop::collection::btree_map(
            crate_name("lib"),
            (
                crate_name("atomos"),
                prop::collection::btree_set(crate_name("foreign"), 0..3),
                prop::collection::btree_set(crate_name("tested"), 0..3),
                prop::collection::btree_set(crate_name("owing"), 0..3),
            ),
            1..6,
        ),
        stray in crate_name("stray"),
    ) {
        let mut table = HEAD.to_owned();
        let mut debts = DEBTS.to_owned();
        let listed = |key: &str, names: &std::collections::BTreeSet<String>| {
            if names.is_empty() {
                String::new()
            } else {
                format!(
                    "\t{key}: {}",
                    names.iter().cloned().collect::<Vec<_>>().join(",")
                )
            }
        };
        for (library, (owner, foreign, tested, owing)) in &rows {
            let _ = writeln!(
                table,
                "a format\t{owner}\treads\t{library}\tread_it{}{}\tthe decision",
                listed("foreign", foreign),
                listed("tests", tested)
            );
            for dependent in owing {
                let _ = writeln!(
                    debts,
                    "{library}\t{dependent}\tuntil: 2027-01-31\trow: M0.317\tmoved later"
                );
            }
        }
        let _ = writeln!(
            debts,
            "{stray}\tatomos-stray\tuntil: 2027-01-31\trow: M0.317\tnothing it refuses"
        );
        let (refused, findings) = refusals(&table, &debts, None);
        prop_assert_eq!(findings, []);
        prop_assert_eq!(refused.len(), rows.len());
        for (row, (library, (owner, foreign, tested, owing))) in refused.iter().zip(&rows) {
            prop_assert_eq!(row.kind, owners::Kind::Crate);
            prop_assert_eq!(&row.item, library);
            let wanted: Vec<String> = std::iter::once(owner.clone())
                .chain(foreign.iter().cloned())
                .chain(tested.iter().cloned())
                .chain(owing.iter().cloned())
                .collect();
            prop_assert_eq!(&row.owners, &wanted);
            prop_assert!(row.reason.ends_with("(C-TECHNOLOGIES-1)"), "{}", row.reason);
            prop_assert_eq!(row.reason.contains(DEPENDENTS), !owing.is_empty());
        }
    }

    /// Verifies: REQ-CI-625. Technique: property, over generated tables
    /// of engines and debts. Oracle: specification (§4: a package a
    /// technology's owner replaces is refused to every crate of the
    /// workspace, its owner among them, but the foreign crates that
    /// build on it, the crates whose tests take it as a reference and
    /// its debts' crates). Every replaced package of every row is one
    /// refusal, in the table's order, whose wrappers are exactly its
    /// foreign crates, its tests' crates and its debts' crates, each
    /// once and never its owner, and whose reason names the owner.
    #[test]
    fn each_replaced_package_is_refused_to_all_but_the_crates_its_row_and_debts_name(
        rows in prop::collection::btree_map(
            crate_name("replaced"),
            (
                crate_name("atomos"),
                prop::collection::btree_set(crate_name("foreign"), 0..3),
                prop::collection::btree_set(crate_name("tested"), 0..3),
                prop::collection::btree_set(crate_name("owing"), 0..3),
            ),
            1..6,
        ),
    ) {
        let mut table = HEAD.to_owned();
        let mut debts = DEBTS.to_owned();
        let listed = |key: &str, names: &std::collections::BTreeSet<String>| {
            if names.is_empty() {
                String::new()
            } else {
                format!(
                    "\t{key}: {}",
                    names.iter().cloned().collect::<Vec<_>>().join(",")
                )
            }
        };
        for (package, (owner, foreign, tested, owing)) in &rows {
            let _ = writeln!(
                table,
                "an engine\t{owner}\t-\t-\t-\tkind: engine\treplaced: {package}{}{}\tours",
                listed("foreign", foreign),
                listed("tests", tested)
            );
            for dependent in owing {
                let _ = writeln!(
                    debts,
                    "{package}\t{dependent}\tuntil: 2027-01-31\trow: M0.317\tmoved later"
                );
            }
        }
        let (refused, findings) = refusals(&table, &debts, None);
        prop_assert_eq!(findings, []);
        prop_assert_eq!(refused.len(), rows.len());
        for (row, (package, (owner, foreign, tested, owing))) in refused.iter().zip(&rows) {
            prop_assert_eq!(&row.item, package);
            let wanted: Vec<String> = foreign
                .iter()
                .chain(tested)
                .chain(owing)
                .cloned()
                .collect();
            prop_assert_eq!(&row.owners, &wanted);
            prop_assert!(!row.owners.contains(owner));
            let named = format!("replaced by its one owner, {owner} (ours)");
            prop_assert!(row.reason.contains(&named), "{}", row.reason);
        }
    }

    /// Verifies: REQ-CI-625. Technique: property. Oracle: invariant (a
    /// format the owner reads or writes with no foreign library is
    /// refused nowhere). Rows that name no library add no refusal,
    /// whatever else the table holds.
    #[test]
    fn a_format_of_atomos_s_own_code_adds_no_refusal(
        owners in prop::collection::vec(crate_name("atomos"), 1..6),
    ) {
        let mut table = HEAD.to_owned();
        for owner in &owners {
            let _ = writeln!(
                table,
                "its own\t{owner}\treads and writes\t-\tread_it\treview: by hand\tours"
            );
        }
        prop_assert_eq!(refusals(&table, DEBTS, None).0, []);
    }
}
