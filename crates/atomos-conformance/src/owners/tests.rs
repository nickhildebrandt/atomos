// SPDX-License-Identifier: Apache-2.0

//! The tests of the owner table's rule: the table read and written, the
//! refusals it generates, the lifts it grants, and the constructions of the
//! test kit its rows stand for. Apart from the rule so that each file stays
//! within CONTRIBUTING.md 5d rule 10's 3,000 lines.

#![cfg(test)]

use std::collections::BTreeMap;

use proc_macro2::TokenStream;

use super::dependencies::ROOT;
use super::{
    ALPHA_MANIFEST, BEGIN, CLIPPY, DENY, END, EVASIONS, FUZZ_MANIFEST, Fixed, GRANTED, GROUP_LIFTS,
    HARNESSED, Kind, LAUNCHER, LAUNCHER_SHELL, LAUNCHER_STARTS, LEDGER, LEDGER_CLIPPY,
    LEDGER_TABLE, MACHINE, MACHINE_SHELL, MACHINE_SPAWNED, MACHINE_STARTS, OTHER_COLUMNS,
    PASSING_CLIPPY, PASSING_DENY, PASSING_TABLE, PAUSES, REDIRECTING_BUILD, ROOT_MANIFEST, RULE,
    STARTING_CLIPPY, STARTING_TABLE, SUPERVISOR, SUPERVISOR_SHELL, SUPERVISOR_STARTS, TABLE,
    TEST_CODE, TYPES_ALPHA, TYPES_ALPHA_FILE, TYPES_BETA, TYPES_BETA_FILE, TYPES_CLIPPY,
    TYPES_DENY, TYPES_ROOT, TYPES_TABLE, TYPES_WORKER, TYPES_WORKER_FILE, UNHARNESSED, WAITED,
    WAITING, beyond_place, clippy_entries, deny_entries, expanded, fixed, products, read, written,
};
use crate::Tree;

/// The messages the rule says of `files`, each `path:line: message`.
fn said(files: &[(&str, &str)]) -> Vec<String> {
    let mut tree = Tree::new();
    for (path, text) in files {
        tree.insert(*path, text.as_bytes());
    }
    (RULE.check)(&tree)
        .into_iter()
        .map(|finding| format!("{}:{}: {}", finding.path, finding.line, finding.message))
        .collect()
}

/// Verifies: REQ-CI-57. Technique: exhaustive. Oracle: specification.
/// Each row is generated into its file as the table's form says: a path
/// with its reason, `allow-invalid` where it resolves only where
/// depended, a crate with its wrappers, the lines of comment above it
/// carried, a kind without rows an empty list.
#[test]
fn each_row_is_written_into_its_file_as_the_form_says() {
    let (table, unread) = read(PASSING_TABLE);
    assert_eq!(unread, []);
    assert_eq!(
        table.rows.iter().map(|row| row.line).collect::<Vec<_>>(),
        [6, 7, 8, 9]
    );
    assert_eq!(table.rows[0].comments, ["# The one way."]);
    assert_eq!(table.rows[1].comments, Vec::<String>::new());
    assert_eq!(
        written(PASSING_CLIPPY, &clippy_entries(&table)).as_deref(),
        Some(PASSING_CLIPPY)
    );
    assert_eq!(
        written(PASSING_DENY, &deny_entries(&table)).as_deref(),
        Some(PASSING_DENY)
    );
    assert!(clippy_entries(&table).starts_with(BEGIN));
    assert!(deny_entries(&table).ends_with(&format!("{END}\n")));
    // A reason's quotation marks and backslashes are escaped as TOML's.
    let (quoting, _) = read("crate\tx\t-\t-\ta \"b\" \\ c\n");
    assert!(deny_entries(&quoting).contains(r#"reason = "a \"b\" \\ c""#));
}

/// Verifies: REQ-CI-57. Technique: partition. Oracle: specification.
/// A row of a product's code alone is no entry of `clippy.toml`, and is
/// one of the configuration generated for each crate it names: crates
/// refused the same paths share one, a crate refused more has its own,
/// and each holds the workspace's refusals as well. A crate's name that
/// is none, and a crate that is not the workspace's, are said at the row.
#[test]
fn a_refusal_of_a_product_s_code_is_written_into_its_crates_configuration_alone() {
    let table_text = format!(
        "{PASSING_TABLE}method\tstd::fs::read\t-\tproduct of atomos-beta,atomos-alpha\tresolved once\n\
         type\tstd::fs::File\tcrates/atomos-alpha/src/fixture.rs\tproduct of atomos-alpha\tresolved once\n"
    );
    let (table, unread) = read(&table_text);
    assert_eq!(unread, []);
    assert_eq!(table.rows[4].product, ["atomos-beta", "atomos-alpha"]);
    assert!(table.rows[4].everywhere, "it resolves where it is refused");
    assert_eq!(
        written(PASSING_CLIPPY, &clippy_entries(&table)).as_deref(),
        Some(PASSING_CLIPPY),
        "no entry of the workspace's"
    );
    let made = products(&table, PASSING_CLIPPY).expect("its one region");
    assert_eq!(
        made.iter()
            .map(|made| made.crates.clone())
            .collect::<Vec<_>>(),
        [
            vec!["atomos-alpha".to_owned()],
            vec!["atomos-beta".to_owned()]
        ]
    );
    let read_entry = "    { path = \"std::fs::read\", reason = \"resolved once\" },\n";
    let file_entry =
        "disallowed-types = [\n    { path = \"std::fs::File\", reason = \"resolved once\" },\n]\n";
    let workspace_entry =
        "    { path = \"std::process::Command::new\", reason = \"one way to start a program\" },\n";
    for made in &made {
        assert!(
            made.configuration
                .starts_with("doc-valid-idents = [\"OpenPGP\"]\n")
        );
        assert!(
            made.configuration.contains(workspace_entry),
            "{}",
            made.configuration
        );
        assert!(
            made.configuration.contains(read_entry),
            "{}",
            made.configuration
        );
    }
    assert!(made[0].configuration.contains(file_entry));
    assert!(made[1].configuration.contains("disallowed-types = []\n"));
    assert_eq!(products(&table, "doc-valid-idents = []\n"), None);

    // Said at its row: no crate's name, and no crate of the workspace.
    let (_, unread) = read("method\ta::b\t-\tproduct of Atomos\twhy\n");
    assert_eq!(
        unread
            .iter()
            .map(|finding| (finding.line, finding.message.as_str()))
            .collect::<Vec<_>>(),
        [(
            1,
            "refuses its path in the product of \"Atomos\", which is no crate's name: list \
             them comma-separated after `product of `"
        )]
    );
    let entries = clippy_entries(&table);
    let clippy = written(PASSING_CLIPPY, &entries).expect("its region");
    let found = said(&[
        (TABLE, &table_text),
        (CLIPPY, &clippy),
        (DENY, PASSING_DENY),
        (ROOT, ROOT_MANIFEST),
        ("crates/atomos-alpha/Cargo.toml", ALPHA_MANIFEST),
    ]);
    assert!(
        found.contains(
            &"ci/owners.tsv:10: refuses its path in the product of atomos-beta, which is no \
              crate of the workspace's: name the crate whose product's code it is"
                .to_owned()
        ),
        "{found:#?}"
    );
    assert!(
        !found
            .iter()
            .any(|said| said.contains("product of atomos-alpha")),
        "{found:#?}"
    );
    lifts_are_held_to_the_product_s_row(&table);
}

/// A lift is held to a row of `table` that refuses `std::fs::read` in
/// atomos-alpha's product alone where the row refuses its path: the
/// crate's library, programs and build script, and not its tests nor
/// another crate.
fn lifts_are_held_to_the_product_s_row(table: &super::Table) {
    let lifting = "#[expect(clippy::disallowed_methods, reason = \"x\")]\nfn f() {\n    let _ = std::fs::read(\"a\");\n}\n";
    let held = |path: &str| {
        super::lifted::covered(
            path,
            lifting.as_bytes(),
            table,
            super::Kind::Method,
            &super::lifted::Renames::new(),
        )
        .findings
        .iter()
        .map(|finding| (finding.line, finding.column))
        .collect::<Vec<_>>()
    };
    assert_eq!(held("crates/atomos-alpha/src/lib.rs"), [(3, 13)]);
    assert_eq!(held("crates/atomos-alpha/build.rs"), [(3, 13)]);
    assert_eq!(held("crates/atomos-alpha/tests/a.rs"), []);
    assert_eq!(held("crates/atomos-alphabet/src/lib.rs"), []);
    assert_eq!(held("crates/atomos-gamma/src/lib.rs"), []);
}

/// Verifies: REQ-CI-57. Technique: partition. Oracle: specification.
/// Each way a line is no row is said at its line, and nothing is
/// generated from a table with one.
#[test]
fn each_line_that_is_no_row_is_said_at_its_line() {
    let (table, unread) = read(
        "a\tb\n\
         function\ta::b\t-\teverywhere\twhy\n\
         method\tnot a path\t-\teverywhere\twhy\n\
         method\ta::\t-\teverywhere\twhy\n\
         crate\tTokio\t-\t-\twhy\n\
         method\ta::b\tsrc/lib.txt\teverywhere\twhy\n\
         method\ta::b\tsrc/a b.rs\teverywhere\twhy\n\
         crate\ttokio\tSome One\t-\twhy\n\
         method\ta::b\t-\tsometimes\twhy\n\
         crate\ttokio\t-\teverywhere\twhy\n\
         method\ta::b\t-\teverywhere\t \n\
         crate\ttokio\t-\t-\twhy\n\
         crate\ttokio\t-\t-\tagain\n",
    );
    let lines: Vec<(usize, &str)> = unread
        .iter()
        .map(|finding| {
            assert_eq!((finding.path.as_str(), finding.rule), (TABLE, RULE.id));
            (
                finding.line,
                finding.message.split(',').next().unwrap_or(""),
            )
        })
        .collect();
    assert_eq!(
        lines,
        [
            (1, "has no column `owners`: write it"),
            (
                2,
                "names the kind \"function\"" // which is none of the four
            ),
            (3, "names \"not a path\""),
            (4, "names \"a::\""),
            (5, "names \"Tokio\""),
            (6, "grants \"src/lib.txt\""),
            (7, "grants \"src/a b.rs\""),
            (8, "grants \"Some One\""),
            (
                9,
                "says it resolves \"sometimes\": a path resolves `everywhere` or `where-depended`"
            ),
            (
                10,
                "says it resolves \"everywhere\": a path resolves `everywhere` or `where-depended`"
            ),
            (
                11,
                "has the column `why` empty: every row writes every column; a row is five \
                 columns"
            ),
            (13, "is a second row of the crate tokio: one row a thing"),
        ]
    );
    assert_eq!(table.rows.len(), 1);
    let unfixed = fixed("a\tb\n", &[], &[(CLIPPY, PASSING_CLIPPY)]);
    assert_eq!(unfixed.written, Vec::<(&str, String)>::new());
    assert_eq!(unfixed.unmended.len(), 1);
}

/// Verifies: REQ-CI-6087. Technique: partition (the header the reader
/// reads, one that declares other columns, none). Oracle:
/// specification -- the table declares in its header the columns its
/// reader reads (CONTRIBUTING §10), and a table it does not is said at
/// the table, nothing compared against its entries.
#[test]
fn the_table_declares_the_columns_its_reader_reads() {
    let tree = |table: &'static str| {
        [
            (TABLE, table),
            (CLIPPY, PASSING_CLIPPY),
            (DENY, PASSING_DENY),
            ("crates/atomos-alpha/src/run.rs", GRANTED),
        ]
    };
    assert_eq!(said(&tree(PASSING_TABLE)), Vec::<String>::new());
    assert_eq!(
        said(&tree(OTHER_COLUMNS)),
        [
            "ci/owners.tsv:0: declares the columns `kind item owners why`, where its reader \
             reads `kind item owners resolves why`"
        ]
    );
    let headless = PASSING_TABLE.replace(HEADER, "");
    let said_headless = said(&[
        (TABLE, headless.as_str()),
        (CLIPPY, PASSING_CLIPPY),
        (DENY, PASSING_DENY),
        ("crates/atomos-alpha/src/run.rs", GRANTED),
    ]);
    assert_eq!(said_headless.len(), 1, "{said_headless:?}");
    assert!(
        said_headless[0].starts_with("ci/owners.tsv:0: line 0 declares no kind"),
        "{said_headless:?}"
    );
}

/// Verifies: REQ-CI-57. Technique: state transition. Oracle:
/// specification. The fix writes each file whose entries are not the
/// table's, the rest of it as it was, writes nothing of a file already
/// the table's, and says a file without its one region; once fixed, the
/// rule finds nothing.
#[test]
fn the_fix_writes_the_table_s_entries_and_nothing_else() {
    let stale_clippy = PASSING_CLIPPY.replace("one way to start a program", "an old reason");
    let mended = fixed(
        PASSING_TABLE,
        &[],
        &[(CLIPPY, &stale_clippy), (DENY, PASSING_DENY)],
    );
    assert_eq!(
        mended,
        Fixed {
            written: vec![(CLIPPY, PASSING_CLIPPY.to_owned())],
            unmended: Vec::new(),
        }
    );
    let regionless = fixed(PASSING_TABLE, &[], &[(DENY, "[bans]\n")]);
    assert_eq!(regionless.written, Vec::<(&str, String)>::new());
    assert_eq!(regionless.unmended[0].path, DENY);
    // Two regions, an end before its beginning: no one region.
    let twice = format!("{BEGIN}\n{END}\n{BEGIN}\n{END}\n");
    assert_eq!(written(&twice, "x\n"), None);
    assert_eq!(written(&format!("{END}\n{BEGIN}\n"), "x\n"), None);
    assert_eq!(
        written(&format!("a\n{BEGIN}\nold\n{END}\nb\n"), "new\n").as_deref(),
        Some("a\nnew\nb\n")
    );
    assert_eq!(
        said(&[
            (TABLE, PASSING_TABLE),
            (CLIPPY, &mended.written[0].1),
            (DENY, PASSING_DENY),
            ("crates/atomos-alpha/src/run.rs", GRANTED),
        ]),
        Vec::<String>::new()
    );
}

/// Verifies: REQ-CI-625. Technique: state transition: a technology
/// table put beside the owner table, the fix run, then an entry changed
/// by hand. Oracle: specification (deny.toml's entries are what the two
/// tables generate, the technology table's after the owner table's).
/// Beside a format whose library is `png`, deny.toml as the owner table
/// alone writes it is found where the format's entry belongs; the fix
/// writes that entry, its wrappers the format's owner and its debt's
/// crate; once fixed the rule finds nothing; and the entry with a
/// wrapper taken out by hand is found at its line.
#[test]
fn deny_toml_holds_the_technology_table_s_packages_beside_the_owner_table_s_crates() {
    let technologies = "# kind: data\n# columns:\ttechnology\towner\taccess\tlibraries\tfuzz\t[kind:]\t[layer:]\t[replaced:]\t[foreign:]\t[users:]\t[tests:]\t[primitives:]\t[review:]\t[standard:]\t[versions:]\twhy\nPNG's pixels\tatomos-alpha\treads\tpng\tdecode_png\tthe decode helper\n";
    let debts = "# kind: exceptions\n# columns:\tpackage\tdependent\twhy\npng\tatomos-beta\tuntil: 2027-01-31\trow: M0.317\tits pages\n";
    let said_with = |deny: &str| {
        said(&[
            (TABLE, PASSING_TABLE),
            (CLIPPY, PASSING_CLIPPY),
            (DENY, deny),
            ("crates/atomos-alpha/src/run.rs", GRANTED),
            (crate::technologies::TABLE, technologies),
            (crate::technologies::DEPENDENTS, debts),
        ])
    };
    let departed = |line: usize| {
        vec![format!(
            "deny.toml:{line}: is not what ci/owners.tsv and ci/technologies.tsv generate: \
             change the tables, never the entries, and run cargo xtask ci --fix"
        )]
    };
    assert_eq!(said_with(PASSING_DENY), departed(7));
    let (refused, unread) = crate::technologies::refusals(technologies, debts, None);
    assert_eq!(unread, []);
    let mended = fixed(PASSING_TABLE, &refused, &[(DENY, PASSING_DENY)]);
    let entry = "    # One owner per core technology (CONTRIBUTING.md \u{a7}4, C-TECHNOLOGIES-1):\n    \
                 # each library and each replaced package of ci/technologies.tsv is\n    # \
                 refused to every crate but its technology's owner, the crates the\n    # \
                 row names and the debts of ci/technology-dependents.tsv.\n    { crate = \
                 \"png\", wrappers = [\"atomos-alpha\", \"atomos-beta\"], reason = \"PNG's \
                 pixels: read by its one owner, atomos-alpha (the decode helper); owed by \
                 atomos-beta until each debt is paid (ci/technology-dependents.tsv) \
                 (C-TECHNOLOGIES-1)\" },\n";
    assert_eq!(
        mended,
        Fixed {
            written: vec![(
                DENY,
                PASSING_DENY.replace("]\n# END", &format!("{entry}]\n# END"))
            )],
            unmended: Vec::new(),
        }
    );
    assert_eq!(said_with(&mended.written[0].1), Vec::<String>::new());
    let by_hand = mended.written[0]
        .1
        .replace("\"atomos-alpha\", \"atomos-beta\"", "\"atomos-alpha\"");
    assert_eq!(said_with(&by_hand), departed(11));
}

/// Verifies: REQ-CI-57. Technique: partition. Oracle: specification.
/// A generated file that is not the table's is found at its first
/// differing line, a missing file and a missing region at the file.
#[test]
fn a_file_that_is_not_the_table_s_is_found_where_it_departs() {
    let stale = PASSING_DENY.replace("the own client", "an old reason");
    assert_eq!(
        said(&[
            (TABLE, PASSING_TABLE),
            (CLIPPY, PASSING_CLIPPY),
            (DENY, &stale),
            ("crates/atomos-alpha/src/run.rs", GRANTED),
        ]),
        [format!(
            "deny.toml:5: is not what {TABLE} and ci/technologies.tsv generate: change the \
             tables, never the entries, and run cargo xtask ci --fix"
        )]
    );
    // An entry cut short at the end: the first line one lacks.
    let short = PASSING_DENY.replace(&format!("{END}\n"), "");
    let found = said(&[
        (TABLE, PASSING_TABLE),
        (CLIPPY, PASSING_CLIPPY),
        (DENY, &short),
        ("crates/atomos-alpha/src/run.rs", GRANTED),
    ]);
    assert_eq!(found.len(), 1);
    assert!(
        found[0].starts_with("deny.toml:0: holds no one region"),
        "{found:?}"
    );
    let missing = said(&[
        (TABLE, PASSING_TABLE),
        (DENY, PASSING_DENY),
        ("crates/atomos-alpha/src/run.rs", GRANTED),
    ]);
    assert_eq!(
        missing,
        ["clippy.toml:0: is not there, and the owner table's refusals are read from it"]
    );
    assert_eq!(
        said(&[(CLIPPY, PASSING_CLIPPY)]),
        ["ci/owners.tsv:0: is not there, and the owner table's refusals are read from it"]
    );
    assert_eq!(
        super::first_difference("a\nb\n", "a\nb\nc\n"),
        3,
        "past the shorter, the line after its last"
    );
}

/// Verifies: REQ-CI-59. Technique: partition. Oracle: specification.
/// A lift of each of the three lints stands where its kind grants it,
/// wherever it is written -- an attribute, an inner one, a `cfg_attr`, a
/// macro's tokens -- and is found where no row of its kind grants it,
/// at its own line and column; a comment and a string lift nothing.
#[test]
fn a_lift_stands_where_its_kind_grants_it_and_is_found_elsewhere() {
    let base = [
        (TABLE, PASSING_TABLE),
        (CLIPPY, PASSING_CLIPPY),
        (DENY, PASSING_DENY),
        ("crates/atomos-alpha/src/run.rs", GRANTED),
    ];
    let with = |path: &'static str, text: &'static str| {
        let mut files = base.to_vec();
        files.push((path, text));
        said(&files)
    };
    assert_eq!(
        with(
            "crates/atomos-beta/src/lib.rs",
            "fn f() {\n    let _ = 1; #[cfg_attr(test, expect(clippy::disallowed_types, reason = \"x\"))]\n    let _ = 2;\n}\n"
        ),
        [
            "crates/atomos-beta/src/lib.rs:2: lifts clippy::disallowed_types, which no row of \
          ci/owners.tsv grants this file: call the owner the row names, or add the file to \
          the row's owners with the reason -- `crates/atomos-beta/src/lib.rs#f` where the row \
          grants items"
        ]
    );
    let found = with(
        "crates/atomos-beta/tests/a.rs",
        "#![expect(clippy::disallowed_macros, reason = \"x\")]\nmacro_rules! m {\n    () => { #[expect(clippy::disallowed_methods, reason = \"y\")] fn g() {} };\n}\n",
    );
    let places: Vec<&str> = found
        .iter()
        .map(|said| said.split(": lifts").next().unwrap_or(""))
        .collect();
    assert_eq!(
        places,
        [
            "crates/atomos-beta/tests/a.rs:1",
            "crates/atomos-beta/tests/a.rs:3"
        ]
    );
    assert!(found[0].contains("clippy::disallowed_macros"));
    assert!(found[1].contains("clippy::disallowed_methods"));
    // The granted file's own lift of another kind is not granted by the
    // method row.
    let mut other = base.to_vec();
    other[3] = (
        "crates/atomos-alpha/src/run.rs",
        "#[expect(clippy::disallowed_methods, reason = \"a\")]\nfn run() {}\n#[expect(clippy::disallowed_types, reason = \"b\")]\nfn t() {}\n",
    );
    let found = said(&other);
    assert_eq!(found.len(), 1);
    assert!(
        found[0].starts_with("crates/atomos-alpha/src/run.rs:3: lifts clippy::disallowed_types")
    );
    // Comments, strings, other lints and other files lift nothing.
    assert_eq!(
        with(
            "crates/atomos-beta/src/lib.rs",
            "// clippy::disallowed_methods\nconst S: &str = \"clippy::disallowed_types\";\n#[expect(clippy::unwrap_used, reason = \"r\")]\nfn f() { clippy::disallowed; }\n"
        ),
        Vec::<String>::new()
    );
    // A file no Rust can be read from is said, and read no further.
    let unread = with("crates/atomos-beta/src/lib.rs", "fn f() { \"unclosed }\n");
    assert_eq!(unread.len(), 1);
    assert!(unread[0].starts_with("crates/atomos-beta/src/lib.rs:0: is no Rust"));
}

/// Verifies: REQ-CI-59. Technique: partition. Oracle: specification.
/// A row that grants test code by place lets a lift stand in a test's
/// file -- a crate's tests/, the fuzz project -- and in an item a test's
/// attribute makes a test's, below that attribute; one in a crate's
/// code outside its tests is found, and a place is held to no lift.
#[test]
fn a_lift_in_test_code_stands_by_place_and_the_product_s_is_found() {
    let by_place = PASSING_TABLE.replace("macro\tlog::warn\t-\t", "macro\tlog::warn\ttest-code\t");
    let with = |table: &str, path: &str, text: &str| {
        said(&[
            (TABLE, table),
            (CLIPPY, PASSING_CLIPPY),
            (DENY, PASSING_DENY),
            ("crates/atomos-alpha/src/run.rs", GRANTED),
            (path, text),
        ])
    };
    let lift = "#[expect(clippy::disallowed_macros, reason = \"a test says what it saw\")]";
    let in_tests = format!("{lift}\nfn helper() {{}}\n");
    let in_module = format!(
        "pub fn product() {{}}\n\n#[cfg(test)]\nmod tests {{\n    {lift}\n    fn helper() {{}}\n}}\n"
    );
    let in_test = format!("#[test]\n{lift}\nfn checks() {{}}\n");
    let whole = format!("#![cfg(test)]\n\n{lift}\nfn helper() {{}}\n");
    for (path, text) in [
        ("crates/atomos-beta/tests/a.rs", in_tests.as_str()),
        ("fuzz/src/lib.rs", in_tests.as_str()),
        ("crates/atomos-beta/src/lib.rs", in_module.as_str()),
        ("crates/atomos-beta/src/lib.rs", in_test.as_str()),
        ("crates/atomos-beta/src/tests.rs", whole.as_str()),
    ] {
        assert_eq!(
            with(&by_place, path, text),
            Vec::<String>::new(),
            "{path}: {text}"
        );
        assert_eq!(with(PASSING_TABLE, path, text).len(), 1, "{path}: {text}");
    }
    // The product's code, and a lift above the test's attribute, which
    // stands on the item before the attribute makes it a test's.
    for text in [
        in_tests.clone(),
        format!("{lift}\n#[test]\nfn checks() {{}}\n"),
    ] {
        assert_eq!(
            with(&by_place, "crates/atomos-beta/src/lib.rs", &text),
            [
                "crates/atomos-beta/src/lib.rs:1: lifts clippy::disallowed_macros, which no row \
                 of ci/owners.tsv grants this file: call the owner the row names, or add the \
                 file to the row's owners with the reason"
            ]
        );
    }
    // A lift the place grants covers what its item invokes, so the file
    // invokes no macro of a row that grants no test code: found where
    // it is invoked, whatever path names it; the place's own rows'
    // macros, and a `!=`, are no such invocation.
    let (placed, unread) = read(&format!(
        "{PASSING_TABLE}macro\tstd::eprintln\ttest-code\teverywhere\tthe one say\n"
    ));
    assert_eq!(unread, []);
    let tokens: TokenStream =
        "fn helper() {\n    eprintln!(\"seen\");\n    tracing::warn!(\"x\");\n    let _ = 1 != 2;\n}\n"
            .parse()
            .expect("Rust");
    let found = beyond_place("crates/atomos-beta/tests/a.rs", tokens, &placed);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!((found[0].line, found[0].column), (3, 14));
    assert!(
        found[0]
            .message
            .starts_with("invokes warn!, which ci/owners.tsv's row 7 refuses"),
        "{found:?}"
    );
    // Only a macro's row grants the place.
    let (_, unread) = read(&PASSING_TABLE.replace(
        "\tcrates/atomos-alpha/src/run.rs\teverywhere",
        "\ttest-code\teverywhere",
    ));
    assert_eq!(unread.len(), 1);
    assert!(
        unread[0].message.contains("a macro's row alone may"),
        "{unread:?}"
    );
    // A place of another lint grants nothing of this one's.
    let types = "#[expect(clippy::disallowed_types, reason = \"x\")]\nfn helper() {}\n";
    assert_eq!(
        with(&by_place, "crates/atomos-beta/tests/a.rs", types).len(),
        1
    );
    // A crate's code no rule can read, nested past the bound, is the
    // product's whole.
    let deep = format!(
        "fn product() {{ {}{} }}\n\n#[cfg(test)]\nmod tests {{\n    {lift}\n    fn helper() {{}}\n}}\n",
        "(".repeat(crate::syntax::DEEPEST),
        ")".repeat(crate::syntax::DEEPEST)
    );
    assert!(
        with(&by_place, "crates/atomos-beta/src/lib.rs", &deep)
            .iter()
            .any(|said| said.contains("lifts clippy::disallowed_macros"))
    );
    // The place is read as an owner of Clippy's kinds, never as a file.
    let (table, unread) = read(&by_place);
    assert_eq!(unread, []);
    assert!(table.rows.iter().any(|row| row.owners == [TEST_CODE]));
}

/// Verifies: REQ-CI-59. Technique: partition. Oracle: specification.
/// A grant is held to the code: one whose file lifts nothing of its
/// lint, and one whose file is not there, are each said at the row that
/// grants it.
#[test]
fn a_grant_the_code_does_not_use_is_said_at_its_row() {
    assert_eq!(
        said(&[
            (TABLE, PASSING_TABLE),
            (CLIPPY, PASSING_CLIPPY),
            (DENY, PASSING_DENY),
            ("crates/atomos-alpha/src/run.rs", "fn run() {}\n"),
        ]),
        [
            "ci/owners.tsv:6: grants crates/atomos-alpha/src/run.rs clippy::disallowed_methods, \
          and the file lifts it nowhere: take it off the row"
        ]
    );
    assert_eq!(
        said(&[
            (TABLE, PASSING_TABLE),
            (CLIPPY, PASSING_CLIPPY),
            (DENY, PASSING_DENY)
        ]),
        [
            "ci/owners.tsv:6: grants crates/atomos-alpha/src/run.rs, which is not there: take \
          it off the row"
        ]
    );
    // A free function a ledger's row grants, its file lifting the lint
    // but naming it nowhere: said at the ledger's row that grants it.
    assert_eq!(
        said(&[
            (TABLE, LEDGER_TABLE),
            (CLIPPY, LEDGER_CLIPPY),
            (DENY, PASSING_DENY),
            ("crates/atomos-alpha/src/run.rs", GRANTED),
            (LEDGER, PAUSES),
            (
                WAITING,
                "fn settled() {\n    #[expect(clippy::disallowed_methods, reason = \"debt (ci/pauses.tsv): the kernel says nothing\")]\n    drop(1);\n}\n",
            ),
        ]),
        [
            "ci/pauses.tsv:3: grants crates/atomos-alpha/src/wait.rs std::thread::sleep, and its \
          lifts of clippy::disallowed_methods name it nowhere: take the grant off"
        ]
    );
}

/// Verifies: REQ-CI-57. Technique: example of a file a row names twice,
/// by its path and through its ledger's column. Oracle: specification
/// (§7a rule 17: a ledger's column stands for the files its rows name).
/// The file is one owner of the row, and its grant is the ledger's row.
#[test]
fn a_file_a_row_names_and_its_ledger_names_is_one_owner() {
    let twice = LEDGER_TABLE.replace(
        "\tci/pauses.tsv:path\t",
        &format!("\t{WAITING},ci/pauses.tsv:path\t"),
    );
    let (table, unread) = read(&twice);
    assert_eq!(unread, []);
    let mut tree = Tree::new();
    tree.insert(LEDGER, PAUSES.as_bytes());
    let (rows, origins, findings) = expanded(&tree, &table);
    assert_eq!(findings, []);
    let sleep = rows
        .rows
        .iter()
        .find(|row| row.item == "std::thread::sleep")
        .expect("the pause's row");
    assert_eq!(sleep.owners, [WAITING]);
    assert_eq!(
        origins.into_iter().collect::<Vec<_>>(),
        [((sleep.line, WAITING.to_owned()), (LEDGER, 3))]
    );
}

/// Verifies: REQ-CI-57. Technique: exhaustive. Oracle: specification.
/// Each kind is named by its own word and lifted by its own lint, and
/// cargo-deny's by none.
#[test]
fn each_kind_has_its_word_and_its_lint() {
    let kinds = Kind::ALL.map(|kind| (kind.word(), kind.lint()));
    assert_eq!(
        kinds,
        [
            ("method", Some("disallowed_methods")),
            ("type", Some("disallowed_types")),
            ("macro", Some("disallowed_macros")),
            ("crate", None),
        ]
    );
}

/// Verifies: REQ-CI-59. Technique: partition. Oracle: specification.
/// Each way around the refusals is found where it is written: a lift of
/// the group that holds them, Clippy's or rustc's, in an attribute or a
/// `cfg_attr`, by `allow`, `expect` or `warn`, a raw identifier among
/// them; a lint named by a macro's variable; and Clippy's configuration
/// set by a build script.
#[test]
fn each_way_around_the_refusals_is_found_where_it_is_written() {
    let around = |path: &str, text: &str| {
        let mut found = said(&[
            (TABLE, PASSING_TABLE),
            (CLIPPY, PASSING_CLIPPY),
            (DENY, PASSING_DENY),
            ("crates/atomos-alpha/src/run.rs", GRANTED),
            (path, text),
        ]);
        found.retain(|said| said.starts_with(path));
        found
            .into_iter()
            .map(|said| said.split(": ").next().unwrap_or_default().to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        around("crates/atomos-beta/src/lib.rs", GROUP_LIFTS),
        [
            "crates/atomos-beta/src/lib.rs:1",
            "crates/atomos-beta/src/lib.rs:2",
            "crates/atomos-beta/src/lib.rs:4",
        ]
    );
    assert_eq!(
        around("crates/atomos-beta/src/lib.rs", EVASIONS),
        [
            "crates/atomos-beta/src/lib.rs:1",
            "crates/atomos-beta/src/lib.rs:2",
            "crates/atomos-beta/src/lib.rs:3",
            "crates/atomos-beta/src/lib.rs:6",
            "crates/atomos-beta/src/lib.rs:6",
            "crates/atomos-beta/src/lib.rs:4",
        ]
    );
    assert_eq!(
        around("crates/atomos-beta/build.rs", REDIRECTING_BUILD),
        ["crates/atomos-beta/build.rs:2"]
    );
    let lifted = said(&[
        (TABLE, PASSING_TABLE),
        (CLIPPY, PASSING_CLIPPY),
        (DENY, PASSING_DENY),
        ("crates/atomos-alpha/src/run.rs", GRANTED),
        ("crates/atomos-beta/src/lib.rs", GROUP_LIFTS),
    ]);
    assert!(
        lifted
            .iter()
            .any(|said| said.contains("lifts clippy::style, the group")),
        "{lifted:?}"
    );
    assert!(
        lifted
            .iter()
            .any(|said| said.contains("lifts warnings, the group")),
        "{lifted:?}"
    );
}

/// Verifies: REQ-CI-57. Technique: boundary. Oracle: specification.
/// A reason is written as a TOML string: a quote and a backslash each
/// escaped; and a line that holds a control character -- an escape a
/// line pasted from a terminal keeps -- is no row, nor a comment, the
/// files written from the table could hold.
#[test]
fn a_reason_is_written_as_a_toml_string_and_a_control_character_refused() {
    let (table, unread) = read("method\ta::b\t-\teverywhere\ta \"quoted\" \\ reason\n");
    assert_eq!(unread, []);
    assert!(
        clippy_entries(&table)
            .contains("{ path = \"a::b\", reason = \"a \\\"quoted\\\" \\\\ reason\" }"),
        "{}",
        clippy_entries(&table)
    );
    let (table, unread) = read("# a \u{1b}[1mcomment\nmethod\ta::b\t-\teverywhere\twhy\u{7}\n");
    assert_eq!(table.rows.len(), 0);
    let lines: Vec<usize> = unread.iter().map(|finding| finding.line).collect();
    assert_eq!(lines, [1, 2]);
    assert!(unread[0].message.starts_with("holds a control character"));
}

/// The places, `path:line:column`, of what the rule says whose message
/// begins with `start`, of the starting table's files with `files` in
/// place of theirs or beside them.
fn starting(files: &[(&'static str, &'static str)], start: &str) -> Vec<String> {
    let mut all = vec![
        (TABLE, STARTING_TABLE),
        (CLIPPY, STARTING_CLIPPY),
        (DENY, PASSING_DENY),
        (MACHINE, MACHINE_STARTS),
        (LAUNCHER, LAUNCHER_STARTS),
        (SUPERVISOR, SUPERVISOR_STARTS),
    ];
    for (path, text) in files {
        match all.iter_mut().find(|(held, _)| held == path) {
            Some(slot) => slot.1 = text,
            None => all.push((path, text)),
        }
    }
    let mut tree = Tree::new();
    for (path, text) in &all {
        tree.insert(*path, text.as_bytes());
    }
    (RULE.check)(&tree)
        .into_iter()
        .filter(|finding| finding.message.starts_with(start))
        .map(|finding| format!("{}:{}:{}", finding.path, finding.line, finding.column))
        .collect()
}

/// Verifies: REQ-CI-59. Technique: partition. Oracle: specification.
/// A lift of `clippy::disallowed_methods` covers the functions the table
/// grants its file and no other, in the whole item it stands in: each
/// other function a path inside names is found where it is named,
/// however the lift is written -- on the file, the item, a statement or
/// an arm, under `cfg_attr` -- and an item that lifts nothing is
/// Clippy's; a file no syntax tree can be read from is said.
#[test]
fn a_lift_covers_the_functions_its_file_is_granted_and_no_other() {
    let (table, unread) = read(STARTING_TABLE);
    assert_eq!(unread, []);
    assert_eq!(
        written(STARTING_CLIPPY, &clippy_entries(&table)).as_deref(),
        Some(STARTING_CLIPPY)
    );
    assert_eq!(starting(&[], ""), Vec::<String>::new());
    // The launcher's and the supervisor's shells, and the machine's.
    assert_eq!(
        starting(&[(LAUNCHER, LAUNCHER_SHELL)], "names"),
        [format!("{LAUNCHER}:6:13"), format!("{LAUNCHER}:7:22")]
    );
    assert_eq!(
        starting(&[(SUPERVISOR, SUPERVISOR_SHELL)], "names"),
        [format!("{SUPERVISOR}:9:17"), format!("{SUPERVISOR}:10:33")]
    );
    assert_eq!(
        starting(&[(MACHINE, MACHINE_SHELL)], "starts"),
        [format!("{MACHINE}:7:13")]
    );
    // pidfd_spawn named at all: handed to QEMU's start, or called.
    assert_eq!(
        starting(&[(MACHINE, MACHINE_SPAWNED)], "names"),
        [format!("{MACHINE}:12:29"), format!("{MACHINE}:17:13")]
    );
    // A file's own lift and a crate renamed.
    assert_eq!(
        starting(
            &[(
                LAUNCHER,
                "#![expect(clippy::disallowed_methods, reason = \"x\")]\nextern crate alloc;\nextern crate libc as c;\nfn f() {\n    let _ = c::system;\n    let _ = atomos_syscall::spawn::pidfd_spawn;\n}\n"
            )],
            "names"
        ),
        [format!("{LAUNCHER}:5:13")]
    );
    // A statement's lift under cfg_attr lifts its function, an arm's
    // its function; a function that lifts nothing is Clippy's, and so is
    // a trait's default method beside one that lifts.
    assert_eq!(
        starting(
            &[(
                LAUNCHER,
                "/// Starts.\nfn f() {\n    #[cfg_attr(test, allow(clippy::disallowed_methods))]\n    let _ = atomos_syscall::spawn::pidfd_spawn;\n    let _ = libc::system;\n}\nfn g() {\n    let _ = libc::system;\n    match 1 {\n        #[expect(clippy::disallowed_methods, reason = \"y\")]\n        _ => std::process::Command::new(\"z\"),\n    };\n}\nfn h() {\n    let _ = std::process::Command::new(\"Clippy's\");\n}\ntrait T {\n    #[expect(clippy::disallowed_methods, reason = \"t\")]\n    fn t() {\n        let _ = libc::system;\n    }\n    fn u() {\n        let _ = libc::system;\n    }\n}\n"
            )],
            "names"
        ),
        [
            format!("{LAUNCHER}:5:13"),
            format!("{LAUNCHER}:8:13"),
            format!("{LAUNCHER}:11:14"),
            format!("{LAUNCHER}:20:17")
        ]
    );
    // A module named by `self` in a group; a file that lexes and is no
    // Rust a syntax tree can be read from.
    assert_eq!(
        starting(
            &[(
                LAUNCHER,
                "use std::process::{self};\n#[expect(clippy::disallowed_methods, reason = \"x\")]\nfn f() {\n    let _ = atomos_syscall::spawn::pidfd_spawn;\n    let _ = process::Command::new(\"a\");\n}\n"
            )],
            "names"
        ),
        [format!("{LAUNCHER}:5:13")]
    );
    assert_eq!(
        starting(
            &[(
                LAUNCHER,
                "#[expect(clippy::disallowed_methods, reason = \"x\")]\nfn ;\n"
            )],
            "is no Rust"
        ),
        [format!("{LAUNCHER}:0:0")]
    );
}

/// Verifies: REQ-CI-59. Technique: partition. Oracle: specification.
/// A path inside a lift is read as the file's imports read it -- a
/// rename, a group, a module's own words, a glob -- and in a macro's
/// tokens; the machine's start taken as a pointer or of a fourth
/// program is found.
#[test]
fn a_lift_s_paths_are_read_as_the_file_s_imports_read_them() {
    // An import of an import, a glob of the parent, a type alias, a
    // module's re-export, `<T>::`, `Self` in an impl, a macro of the
    // file's own defined outside the lift; a module of another file.
    let file = "use libc as l;\nuse l::system as run;\nuse super::*;\ntype Shell = std::process::Command;\ntype Pair = (u8, u8);\nmod m {\n    pub use std::process::Command;\n}\nmacro_rules! sh {\n    () => {\n        std::process::Command::new(\"sh\")\n    };\n}\nimpl Make for std::process::Command {\n    #[expect(clippy::disallowed_methods, reason = \"x\")]\n    fn make() -> Self {\n        Self::new(\"sh\")\n    }\n}\n#[expect(clippy::disallowed_methods, reason = \"x\")]\nfn f() {\n    let _ = atomos_syscall::spawn::pidfd_spawn;\n    let _ = run;\n    let _ = <std::process::Command>::new(\"sh\");\n    let _ = Shell::new(\"sh\");\n    let _ = m::Command::new(\"sh\");\n    let _ = system;\n    let _: Pair = (1, 2);\n    let _ = sh!();\n}\n#[expect(clippy::disallowed_methods, reason = \"x\")]\nmod shell;\n";
    assert_eq!(
        starting(&[(LAUNCHER, file)], "names"),
        [
            format!("{LAUNCHER}:11:9"),
            format!("{LAUNCHER}:17:9"),
            format!("{LAUNCHER}:23:13"),
            format!("{LAUNCHER}:24:13"),
            format!("{LAUNCHER}:25:13"),
            format!("{LAUNCHER}:26:13"),
            format!("{LAUNCHER}:27:13")
        ]
    );
    assert_eq!(
        starting(&[(LAUNCHER, file)], "lifts clippy::disallowed_methods over"),
        [format!("{LAUNCHER}:32:5")]
    );
    // A word an import brings in is that import alone.
    assert_eq!(
        starting(
            &[(
                LAUNCHER,
                "use clap::Command;\n#[expect(clippy::disallowed_methods, reason = \"x\")]\nfn f() {\n    let _ = atomos_syscall::spawn::pidfd_spawn;\n    let _ = Command::new(\"clap's\");\n}\n"
            )],
            "names"
        ),
        Vec::<String>::new()
    );
    // The machine's program is a constant of atomos-qemu's, not one of
    // the file's own by the same name.
    assert_eq!(
        starting(
            &[(
                MACHINE,
                "use std::process::Command;\nconst QEMU: &str = \"/bin/sh\";\n#[expect(clippy::disallowed_methods, reason = \"x\")]\nfn f() {\n    let _ = Command::new(QEMU);\n}\n"
            )],
            "starts"
        ),
        [format!("{MACHINE}:5:13")]
    );
    // A lift a macro's tokens write, read whole.
    assert_eq!(
        starting(
            &[(
                LAUNCHER,
                "macro_rules! m {\n    () => {\n        #[expect(clippy::disallowed_methods, reason = \"y\")]\n        fn g() { let _ = libc::system; }\n    };\n}\n"
            )],
            "names"
        ),
        [format!("{LAUNCHER}:4:26")]
    );
    // A module's own word names its own crate's row, and no other
    // crate's.
    assert_eq!(
        starting(
            &[(
                "crates/atomos-syscall/src/other.rs",
                "#[expect(clippy::disallowed_methods, reason = \"x\")]\nfn f() {\n    let _ = crate::spawn::pidfd_spawn;\n    let _ = super::system;\n}\n"
            )],
            "names"
        ),
        ["crates/atomos-syscall/src/other.rs:3:13"]
    );
    // A module renamed in a group; a glob of the parent module, whose
    // names may be another file's imports, so that a word alone that is
    // a row's function is read as it; another word of the group.
    assert_eq!(
        starting(
            &[(
                LAUNCHER,
                "use std::process::{self as spawned, Stdio};\nuse super::*;\nfn g() {\n    let _ = atomos_syscall::spawn::pidfd_spawn;\n}\n#[expect(clippy::disallowed_methods, reason = \"x\")]\nfn f() {\n    let _ = spawned::Command::new(\"a\");\n    let _ = system;\n    let _ = Stdio::null();\n}\n"
            )],
            "names"
        ),
        [format!("{LAUNCHER}:8:13"), format!("{LAUNCHER}:9:13")]
    );
    // The machine's start taken as a pointer, one of a constant that is
    // neither of the two, and QEMU, which atomos-qemu's machine starts.
    assert_eq!(
        starting(
            &[(
                MACHINE,
                "use std::process::Command;\n#[expect(clippy::disallowed_methods, reason = \"x\")]\nfn f() {\n    let start = Command::new;\n    let _ = Command::new(atomos_qemu::OVMF);\n    let _ = Command::new(atomos_qemu::QEMU);\n}\n"
            )],
            "starts"
        ),
        [
            format!("{MACHINE}:4:17"),
            format!("{MACHINE}:5:13"),
            format!("{MACHINE}:6:13")
        ]
    );
}

/// Verifies: REQ-CI-59. Technique: partition. Oracle: specification.
/// A lift of `clippy::disallowed_types` covers the types the table
/// grants its file and no other: in a module lifted whole for the
/// stack it is granted, another type of a row -- imported, at its
/// crate's root or by its own path, written under the name the
/// workspace gives its crate (`adw` for `libadwaita`), or by a path
/// that goes on to its constructor -- is found where it is named, once
/// for a qualified path that names it twice, and the granted type,
/// written under its crate's workspace name (`gtk` for `gtk4`), is not;
/// a file granted the other stack names it freely, and the rule says
/// nothing else of the tree.
#[test]
fn a_lift_of_types_covers_the_types_its_file_is_granted_and_no_other() {
    let (table, unread) = read(TYPES_TABLE);
    assert_eq!(unread, []);
    assert_eq!(
        written(TYPES_CLIPPY, &clippy_entries(&table)).as_deref(),
        Some(TYPES_CLIPPY)
    );
    assert_eq!(
        written(TYPES_DENY, &deny_entries(&table)).as_deref(),
        Some(TYPES_DENY)
    );
    let mut tree = Tree::new();
    for (path, text) in [
        (TABLE, TYPES_TABLE),
        (CLIPPY, TYPES_CLIPPY),
        (DENY, TYPES_DENY),
        (ROOT, TYPES_ROOT),
        (TYPES_ALPHA, TYPES_ALPHA_FILE),
        (TYPES_BETA, TYPES_BETA_FILE),
        (TYPES_WORKER, TYPES_WORKER_FILE),
    ] {
        tree.insert(path, text.as_bytes());
    }
    let said: Vec<String> = (RULE.check)(&tree)
        .into_iter()
        .map(|finding| {
            format!(
                "{}:{}:{}: {}",
                finding.path, finding.line, finding.column, finding.message
            )
        })
        .collect();
    let refused = |line: usize, column: usize, item: &str| {
        format!(
            "{TYPES_ALPHA}:{line}:{column}: names {item} where it lifts \
             clippy::disallowed_types, and {TABLE}'s row of it does not grant this file: a \
             lift covers the types its file is granted, and no other"
        )
    };
    assert_eq!(
        said,
        [
            refused(5, 5, "glib::object::SendWeakRef"),
            refused(9, 37, "libadwaita::ViewStack"),
            refused(10, 29, "glib::object::SendWeakRef"),
            refused(11, 29, "glib::object::SendWeakRef"),
            refused(15, 16, "libadwaita::ViewStack"),
            refused(16, 31, "libadwaita::ViewStack"),
        ]
    );
}

/// Verifies: REQ-CI-57. Technique: partition. Oracle: specification.
/// A path dependency of any manifest -- the root's, a crate's, the fuzz
/// targets' -- that names no crate of the workspace is found at its
/// line, in each table of dependencies and of patches, and a path that
/// is no dependency's is passed.
#[test]
fn a_path_dependency_on_no_crate_of_the_workspace_is_found_at_its_line() {
    let base = [
        (TABLE, PASSING_TABLE),
        (CLIPPY, PASSING_CLIPPY),
        (DENY, PASSING_DENY),
        ("crates/atomos-alpha/src/run.rs", GRANTED),
        ("crates/atomos-alpha/Cargo.toml", ALPHA_MANIFEST),
    ];
    let with = |path: &'static str, text: &'static str| {
        let mut files = base.to_vec();
        files.push((path, text));
        said(&files)
    };
    assert_eq!(with(ROOT, ROOT_MANIFEST), Vec::<String>::new());
    assert_eq!(with("fuzz/Cargo.toml", FUZZ_MANIFEST), Vec::<String>::new());
    let found = with(
        ROOT,
        "[workspace.dependencies]\na = { path = \"./crates/atomos-alpha\", version = \"0.1.0\" }\nb = { version = \"1\", path = \"crates/atomos-missing\" }\nc = { path = \"crates/atomos-alpha/sub\" }\nd = { path = \"../outside\" }\n\n[target.'cfg(unix)'.dependencies]\ne.path = \"/abs\"\n\n[patch.mirror]\nf = { path = \"beside/f\" }\n\n[[bin]]\npath = \"src/x.rs\"\n\n[dev-dependencies]\ng = { subpath = \"x\" }\npathless = { version = \"1\" }\nh = { path = '../single' }\n\n[replace]\n\"i:1.0.0\" = { path = \"../replaced\" }\n",
    );
    let places: Vec<&str> = found
        .iter()
        .map(|said| said.split(": depends on").next().unwrap_or(""))
        .collect();
    assert_eq!(
        places,
        [
            "Cargo.toml:3",
            "Cargo.toml:4",
            "Cargo.toml:5",
            "Cargo.toml:8",
            "Cargo.toml:11",
            "Cargo.toml:19",
            "Cargo.toml:22"
        ]
    );
    assert!(found[3].contains("the path /abs, which is no crate of the workspace"));
    // Every spelling of a dependency's path -- a header with a comment,
    // spaced or quoted, a dotted key before any header, a quoted key, a
    // string in three quotes or with an escape -- and what is none: a
    // comment, a crate named `path`, a target's file.
    let found = with(
        "crates/atomos-beta/Cargo.toml",
        "bin = [{ name = \"x\", path = \"src/x.rs\" }]\nlib.path = \"src/lib.rs\"\nbuild-dependencies.evil.path = \"/opt/evil\"\n\n[dependencies] # the crate's\n# old = { path = \"../x\" }\npath = \"1.0\"\na = { \"path\" = \"../../a\" }\nb = { path = \"\"\"../../../b\"\"\" }\nc = { path = \"../atomos-alpha\" } # \"quoted\" # twice\nd = { path = \"../../d\\\"#\" }\n\n[ \"dev-dependencies\" ]\ne = { path = \"../../e\" }\n",
    );
    let places: Vec<&str> = found
        .iter()
        .map(|said| said.split(": depends on").next().unwrap_or(""))
        .collect();
    assert_eq!(
        places,
        [
            "crates/atomos-beta/Cargo.toml:3",
            "crates/atomos-beta/Cargo.toml:8",
            "crates/atomos-beta/Cargo.toml:9",
            "crates/atomos-beta/Cargo.toml:11",
            "crates/atomos-beta/Cargo.toml:14"
        ]
    );
    // A manifest that is no TOML: one finding, where its reading
    // stopped.
    let found = with(
        "crates/atomos-beta/Cargo.toml",
        "[dependencies]\na = { path = \"unterminated }\n",
    );
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].starts_with(
            "crates/atomos-beta/Cargo.toml:2: crates/atomos-beta/Cargo.toml is no TOML"
        ),
        "{found:?}"
    );
    // A crate's own manifest, relative to its directory.
    assert_eq!(
        with(
            "crates/atomos-beta/Cargo.toml",
            "[dependencies]\natomos-alpha = { path = \"../atomos-alpha\" }\nbeyond = { path = \"../../..\" }\n"
        )
        .len(),
        1
    );
}

/// Verifies: the image's cache builders run in the build sandbox from
/// the engine's stage that makes the image's caches alone: the one way
/// through their door, `Cache::made`, is a row of the repository's
/// table, refused by Clippy in every file but that stage's and the two
/// tests that go through it, so a module's step that calls it fails the
/// `clippy` stage, as a call of the dpkg step or of a recipe outside its
/// module does. Technique: specification-based. Oracle: specification
/// (CONTRIBUTING §3, §15.18; roadmap M15.127).
#[test]
fn the_cache_builders_step_is_held_to_the_engine_s_stage() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/owners.tsv"))
        .expect("the table read");
    let (table, unread) = read(&text);
    assert_eq!(unread, []);
    let step = "atomos_modulekit::sandbox::Cache::made";
    let rows: Vec<_> = table.rows.iter().filter(|row| row.item == step).collect();
    assert_eq!(rows.len(), 1, "one row holds {step}");
    assert_eq!(rows[0].kind, Kind::Method);
    assert_eq!(
        rows[0].owners,
        [
            "crates/atomos-engine/src/image_caches/mod.rs",
            "crates/atomos-engine/tests/sandbox.rs",
            "crates/atomos-modulekit/src/sandbox.rs",
        ]
    );
    assert!(
        clippy_entries(&table).contains(&format!(
            "{{ path = \"{step}\", reason = \"{}\", allow-invalid = true }}",
            rows[0].reason
        )),
        "Clippy refuses {step} wherever no lift stands"
    );
}

/// Verifies: REQ-CI-57, REQ-CI-625. Technique: specification-based.
/// Oracle: specification (CONTRIBUTING §4 and §14, decision 0393). GLib
/// and each binding built on it, every one of which gives its
/// dependents GLib's main context, are packages the repository's
/// technology table refuses -- replaced by atomos's own user-interface
/// library --, and no refusal lets a crate outside the desktop depend on
/// one, even with every foreign crate of the row let in to each of its
/// packages, as where the lock is not read.
#[test]
fn glib_and_its_bindings_are_refused_outside_the_desktop() {
    let table = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../ci/technologies.tsv"
    ))
    .expect("the table read");
    let debts = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../ci/technology-dependents.tsv"
    ))
    .expect("the debts read");
    let (refusals, unread) = crate::technologies::refusals(&table, &debts, None);
    assert_eq!(unread, []);
    let refused: BTreeMap<&str, &Vec<String>> = refusals
        .iter()
        .map(|row| (row.item.as_str(), &row.owners))
        .collect();
    for binding in [
        "glib",
        "gio",
        "gio-unix",
        "glib-unix",
        "gtk4",
        "gdk4",
        "libadwaita",
        "pango",
        "cairo-rs",
        "gstreamer",
    ] {
        let wrappers = refused.get(binding).copied();
        assert!(wrappers.is_some(), "no row refuses {binding}");
        for outside in [
            "atomos-cli",
            "atomos-config",
            "atomos-dbus",
            "atomos-engine",
            "atomos-init",
            "atomos-modules",
            "atomos-oci",
            "atomos-syscall",
            "atomos-testkit",
        ] {
            assert!(
                !wrappers
                    .into_iter()
                    .flatten()
                    .any(|wrapper| wrapper == outside),
                "{outside} may depend on {binding}"
            );
        }
    }
}

/// Verifies: REQ-CI-609, C-FUZZ-1. Technique: equivalence classes of a
/// target's `main`. Oracle: the rule -- a main that is one call of
/// `atomos_fuzz::run`, `run_with` or `run_on` passes; one that reads its
/// input itself, does more, names the harness by an import or is not
/// there is found at its line, and a file below a target's directory
/// is no target.
#[test]
fn a_fuzz_target_whose_main_is_not_one_call_of_the_harness_is_found() {
    let base = [
        (TABLE, PASSING_TABLE),
        (CLIPPY, PASSING_CLIPPY),
        (DENY, PASSING_DENY),
        ("crates/atomos-alpha/src/run.rs", GRANTED),
    ];
    let with = |path: &'static str, text: &'static str| {
        let mut files = base.to_vec();
        files.push((path, text));
        said(&files)
    };
    assert_eq!(
        with("fuzz/targets/read.rs", HARNESSED),
        Vec::<String>::new()
    );
    assert_eq!(
        with(
            "fuzz/targets/read.rs",
            "fn exercise(_: &[u8]) {}\nfn main() {\n    atomos_fuzz::run_on(1 << 24, exercise)\n}\n",
        ),
        Vec::<String>::new()
    );
    assert_eq!(
        with("fuzz/targets/common/shared.rs", "pub fn shared() {}\n"),
        Vec::<String>::new()
    );
    assert_eq!(
        with("fuzz/targets/seeds.txt", "fn main() {}\n"),
        Vec::<String>::new()
    );
    // Found once: a target that does not parse, and one that does not
    // even lex, which the reading of every file's lifts finds.
    for text in ["fn main() { let }\n", "fn main( {\n"] {
        let unread = with("fuzz/targets/read.rs", text);
        assert_eq!(unread.len(), 1, "{unread:?}");
        assert!(
            unread[0].starts_with("fuzz/targets/read.rs:0: is no Rust the rule can read"),
            "{unread:?}"
        );
    }
    let message = "is a fuzz target whose main is not one call of the harness: \
                   atomos_fuzz::run(exercise), run_with or run_on, so that its input runs \
                   on the one fixed stack whoever runs it (CONTRIBUTING.md \u{a7}7, C-FUZZ-1)";
    for (text, line) in [
        (UNHARNESSED, 2),
        (
            "fn exercise(_: &[u8]) {}\nfn main() {\n    let _ = 1;\n    atomos_fuzz::run(exercise);\n}\n",
            2,
        ),
        (
            "use atomos_fuzz::run;\nfn exercise(_: &[u8]) {}\nfn main() {\n    run(exercise);\n}\n",
            3,
        ),
        (
            "fn exercise(_: &[u8]) {}\nfn main() {\n    other::run(exercise);\n}\n",
            2,
        ),
        (
            "fn exercise(_: &[u8]) {}\nfn main() {\n    ::atomos_fuzz::run(exercise);\n}\n",
            2,
        ),
        ("fn exercise(_: &[u8]) {}\n", 1),
        ("fn main() {}\n", 1),
        ("fn main() {\n    let _ = 1;\n}\n", 1),
        (
            "fn exercise(_: &[u8]) {}\nfn main() {\n    (atomos_fuzz::run)(exercise);\n}\n",
            2,
        ),
    ] {
        assert_eq!(
            with("fuzz/targets/read.rs", text),
            [format!("fuzz/targets/read.rs:{line}: {message}")],
            "{text}"
        );
    }
}

/// Verifies: REQ-CI-643, REQ-CI-644, REQ-CI-645, REQ-CI-646, REQ-CI-647. Technique: exhaustive. Oracle: specification.
///
/// Each function a construction of the test kit stands in place of is a
/// row of the repository's table, by the path Clippy resolves: a
/// property test's own case count (`properties::with_cases`, §5d rule 34), a
/// program run to its end, or waited for, without an end of its own
/// (`run::Command`, `run::finished`, `run::reaped`, `run::stopped`, rule
/// 35), a timed wait (`waited`, rule 35), a mode
/// or a copy (`mode`, `executable`, rule 36), a port read from a socket
/// (`port::Port`, rule 37). And no owner of the first four's rows is a
/// test of a crate's `tests/`, so that a test that calls one lifts the
/// lint in a file no row grants, which the rule finds, and Clippy
/// refuses the call: their owners are the constructions' own files and
/// the products' one ways. A timed wait's row may grant a test by name,
/// a window that is the case's own subject (§5d rule 44); a test it does
/// not name is found, which the planted case of the timed waits shows.
#[test]
fn each_function_a_construction_stands_for_is_a_row_no_test_is_granted() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/owners.tsv"))
        .expect("the table read");
    let (table, unread) = read(&text);
    assert_eq!(unread, []);
    let refused: BTreeMap<&str, &Vec<String>> = table
        .rows
        .iter()
        .filter(|row| row.kind == Kind::Method)
        .map(|row| (row.item.as_str(), &row.owners))
        .collect();
    // Each construction, whether its rows hold every test out, and the
    // functions it stands in place of.
    let constructions: [(&str, bool, &[&str]); 5] = [
        (
            "properties::with_cases",
            true,
            &["proptest::test_runner::Config::with_cases"],
        ),
        (
            "port::Port",
            true,
            &[
                "std::net::TcpListener::local_addr",
                "std::net::UdpSocket::local_addr",
            ],
        ),
        (
            "run::Command, run::finished, run::reaped and run::stopped",
            true,
            &[
                "std::process::Command::output",
                "std::process::Command::status",
                "std::process::Child::wait_with_output",
                "std::process::Child::wait",
                "std::process::Child::try_wait",
            ],
        ),
        (
            "mode and executable",
            true,
            &[
                "std::os::unix::fs::PermissionsExt::from_mode",
                "std::os::unix::fs::PermissionsExt::set_mode",
                "std::os::unix::fs::OpenOptionsExt::mode",
                "std::fs::copy",
            ],
        ),
        (
            "waited",
            false,
            &[
                "std::sync::mpsc::Receiver::recv_timeout",
                "std::sync::Condvar::wait_timeout",
                "std::sync::Condvar::wait_timeout_while",
                "std::sync::Condvar::wait_timeout_ms",
                "std::net::TcpStream::connect_timeout",
            ],
        ),
    ];
    let mut held = 0;
    for (construction, no_test, items) in constructions {
        for item in items {
            let owners = refused.get(item).copied();
            assert!(
                owners.is_some(),
                "no row refuses {item}, which {construction} stands in place of"
            );
            held += 1;
            if !no_test {
                continue;
            }
            let tests: Vec<&String> = owners
                .into_iter()
                .flatten()
                .filter(|owner| owner.starts_with("tests/") || owner.contains("/tests/"))
                .collect();
            assert_eq!(
                tests,
                Vec::<&String>::new(),
                "the row of {item} grants a test what {construction} stands in place of"
            );
        }
    }
    assert_eq!(held, 17, "every function of the five constructions read");
}

/// The header of the owner table: its kind and the columns its reader
/// reads, as every table planted here begins.
const HEADER: &str = "# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\n";

/// A planted test of a crate's own, which no row grants.
const BREACH: &str = "crates/atomos-beta/tests/refused.rs";

/// What the rule says, each `path:line: message`, of a planted owner
/// table `rows` under its [`HEADER`], the `clippy.toml` and `deny.toml` it
/// generates, and `files` beside them.
fn planted(rows: &str, files: &[(&str, &str)]) -> Vec<String> {
    let table_text = format!("{HEADER}{rows}");
    let (table, unread) = read(&table_text);
    assert_eq!(unread, []);
    let (clippy, deny) = (clippy_entries(&table), deny_entries(&table));
    let mut all = vec![
        (TABLE, table_text.as_str()),
        (CLIPPY, clippy.as_str()),
        (DENY, deny.as_str()),
    ];
    all.extend_from_slice(files);
    said(&all)
}

/// A construction's refusals planted: `rows` refuse the functions it
/// stands in place of, by their real paths, and grant them the files
/// `granted`, each calling what it is granted under its lift. Those
/// alone pass. Beside them a test of a crate's `tests/`, `breach`, that
/// calls the same under a lift of its own at its line `at` is found
/// there, and nothing but the test is found.
fn refused_in_a_test(rows: &str, granted: &[(&str, &str)], breach: &str, at: usize) {
    assert_eq!(
        planted(rows, granted),
        Vec::<String>::new(),
        "the construction lifts what it is granted"
    );
    let mut files = granted.to_vec();
    files.push((BREACH, breach));
    let found = planted(rows, &files);
    let lift = format!(
        "{BREACH}:{at}: lifts clippy::disallowed_methods, which no row of {TABLE} grants this \
         file: call the owner the row names, or add the file to the row's owners with the \
         reason"
    );
    assert!(
        found.iter().any(|said| said.starts_with(&lift)),
        "{found:?}"
    );
    assert!(
        found
            .iter()
            .all(|said| said.starts_with(&format!("{BREACH}:"))),
        "{found:?}"
    );
}

/// Verifies: REQ-CI-643. Technique: fault-injection. Oracle: specification.
///
/// A case count of a property test's own: the row of
/// `proptest::test_runner::Config::with_cases` grants the construction,
/// `atomos_testkit::properties::with_cases`, which passes where it lifts the
/// lint; a test that calls `Config::with_cases` under a lift of its own
/// is found at the lift's line.
#[test]
fn a_test_s_own_case_count_is_refused_and_the_construction_passes() {
    refused_in_a_test(
        "method\tproptest::test_runner::Config::with_cases\tcrates/atomos-testkit/src/properties.rs\twhere-depended\ta property test runs its tier's case count (\u{a7}5d rule 34)\n",
        &[(
            "crates/atomos-testkit/src/properties.rs",
            "use proptest::test_runner::Config;\n\n#[expect(clippy::disallowed_methods, reason = \"the one way a test sets its own case count\")]\npub fn with_cases(count: u32, why: &'static str) -> Config {\n    Config::with_cases(count)\n}\n",
        )],
        "use proptest::test_runner::Config;\n\n#[expect(clippy::disallowed_methods, reason = \"a count of its own\")]\nfn config() -> Config {\n    Config::with_cases(4)\n}\n",
        3,
    );
}

/// Verifies: REQ-CI-644. Technique: fault-injection. Oracle: specification.
///
/// A port read from a socket: the rows of
/// `std::net::TcpListener::local_addr` and `std::net::UdpSocket::local_addr`
/// grant the construction, `atomos_testkit::port::Port`, which passes
/// where it lifts the lint; a test that reads either socket's port under
/// a lift of its own is found at the lift's line.
#[test]
fn a_port_a_test_reads_from_a_socket_is_refused_and_the_construction_passes() {
    refused_in_a_test(
        "method\tstd::net::TcpListener::local_addr\tcrates/atomos-testkit/src/port.rs\teverywhere\ta port is read through Port (\u{a7}5d rule 37)\nmethod\tstd::net::UdpSocket::local_addr\tcrates/atomos-testkit/src/port.rs\teverywhere\ta port is read through Port (\u{a7}5d rule 37)\n",
        &[(
            "crates/atomos-testkit/src/port.rs",
            "use std::net::{TcpListener, UdpSocket};\n\n#[expect(clippy::disallowed_methods, reason = \"the one read of a test's socket's port\")]\nfn ports(listener: &TcpListener, socket: &UdpSocket) {\n    let _ = listener.local_addr();\n    let _ = socket.local_addr();\n}\n",
        )],
        "use std::net::{TcpListener, UdpSocket};\n\n#[expect(clippy::disallowed_methods, reason = \"the port read from the socket\")]\nfn ports(listener: &TcpListener, socket: &UdpSocket) {\n    let _ = listener.local_addr();\n    let _ = socket.local_addr();\n}\n",
        3,
    );
}

/// Verifies: REQ-CI-645. Technique: fault-injection. Oracle: specification.
///
/// A program run to its end without an end of its own: the rows of
/// `std::process::Command::output`, `std::process::Command::status` and
/// `std::process::Child::wait_with_output` grant a test nothing -- its
/// way is `atomos_testkit::run::Command` or `run::finished`, whose waits
/// end within a Timeout category and call none of the three -- and grant
/// the products' one ways: the in-image daemon `output`, the engine's
/// sandbox `wait_with_output`, which pass where they lift the lint, and
/// `status` no file. A test that calls all three under a lift of its own
/// is found at the lift's line.
#[test]
fn a_program_a_test_waits_for_without_an_end_is_refused_and_the_one_ways_pass() {
    refused_in_a_test(
        "method\tstd::process::Command::output\tcrates/atomos-testd/src/answer/running.rs\teverywhere\ta program run to its end is waited for within a bound (\u{a7}5d rule 35)\nmethod\tstd::process::Command::status\t-\teverywhere\ta program run to its end is waited for within a bound (\u{a7}5d rule 35)\nmethod\tstd::process::Child::wait_with_output\tcrates/atomos-engine/src/sandbox/mod.rs\teverywhere\ta program run to its end is waited for within a bound (\u{a7}5d rule 35)\n",
        &[
            (
                "crates/atomos-testd/src/answer/running.rs",
                "#[expect(clippy::disallowed_methods, reason = \"the daemon's answer, a product's program and no test's\")]\npub(super) fn date_of(zone: Option<&str>) -> Result<std::process::Output, std::io::Error> {\n    dated(zone).output()\n}\n",
            ),
            (
                "crates/atomos-engine/src/sandbox/mod.rs",
                "#[expect(clippy::disallowed_methods, reason = \"the sandbox's one start of a program; no test's\")]\nfn ended(child: std::process::Child) -> Result<std::process::Output, std::io::Error> {\n    child.wait_with_output()\n}\n",
            ),
        ],
        "use std::process::Command;\n\n#[expect(clippy::disallowed_methods, reason = \"waited for to its end\")]\nfn ran(mut command: Command) {\n    let _ = command.output();\n    let _ = command.status();\n    let _ = command.spawn().map(std::process::Child::wait_with_output);\n}\n",
        3,
    );
}

/// Verifies: REQ-CI-645. Technique: fault-injection. Oracle: specification.
///
/// A program a test started, waited for without an end of its own: the
/// rows of `std::process::Child::wait` and `std::process::Child::try_wait`
/// grant a test nothing -- its ways are `atomos_testkit::run::reaped`,
/// `finished` and `stopped`, which end their wait within a Timeout
/// category or kill first -- and grant the kit's own reaping and the
/// QEMU machine's look at its end, which pass where they lift the lint.
/// A test that waits and looks under a lift of its own is found at the
/// lift's line.
#[test]
fn a_wait_of_a_test_s_own_for_its_program_is_refused_and_the_kit_s_ways_pass() {
    refused_in_a_test(
        "method\tstd::process::Child::wait\tcrates/atomos-testkit/src/run.rs\teverywhere\ta program a test started is reaped through run (\u{a7}5d rule 35)\nmethod\tstd::process::Child::try_wait\tcrates/atomos-testkit/src/qemu/mod.rs\teverywhere\ta program a test started is reaped through run (\u{a7}5d rule 35)\n",
        &[
            (
                "crates/atomos-testkit/src/run.rs",
                "#[expect(clippy::disallowed_methods, reason = \"the kit's one reaping, once the program ended or was killed\")]\npub fn stopped(child: &mut std::process::Child) {\n    let _ = child.kill();\n    let _ = child.wait();\n}\n",
            ),
            (
                "crates/atomos-testkit/src/qemu/mod.rs",
                "#[expect(clippy::disallowed_methods, reason = \"QEMU's end, waited for on its pidfd, asked without a wait\")]\nfn gone(guest: &mut std::process::Child) -> bool {\n    matches!(guest.try_wait(), Ok(Some(_)))\n}\n",
            ),
        ],
        "#[expect(clippy::disallowed_methods, reason = \"its end, however long\")]\nfn waited(mut child: std::process::Child) {\n    while child.try_wait().is_ok_and(|ended| ended.is_none()) {}\n    let _ = child.wait();\n}\n",
        1,
    );
}

/// Verifies: REQ-CI-646. Technique: fault-injection. Oracle: specification.
///
/// A mode or a copy a test makes itself: the rows of
/// `std::os::unix::fs::PermissionsExt::from_mode`,
/// `std::os::unix::fs::OpenOptionsExt::mode` and `std::fs::copy` grant
/// the construction, `atomos_testkit::mode`, which passes where it lifts
/// the lint and names `copy`, and the row of
/// `std::os::unix::fs::PermissionsExt::set_mode` no file. A test that
/// calls all four under a lift of its own is found at the lift's line,
/// and its `std::fs::copy` where the lift names it.
#[test]
fn a_mode_or_a_copy_a_test_makes_itself_is_refused_and_the_construction_passes() {
    refused_in_a_test(
        "method\tstd::os::unix::fs::PermissionsExt::from_mode\tcrates/atomos-testkit/src/mode.rs\teverywhere\ta test gives a file its mode through mode (\u{a7}5d rule 36)\nmethod\tstd::os::unix::fs::PermissionsExt::set_mode\t-\teverywhere\ta test gives a file its mode through mode (\u{a7}5d rule 36)\nmethod\tstd::os::unix::fs::OpenOptionsExt::mode\tcrates/atomos-testkit/src/mode.rs\teverywhere\ta test gives a file its mode through mode (\u{a7}5d rule 36)\nmethod\tstd::fs::copy\tcrates/atomos-testkit/src/mode.rs\teverywhere\ta test copies a file through mode::copied (\u{a7}5d rule 36)\n",
        &[(
            "crates/atomos-testkit/src/mode.rs",
            "use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};\n\n#[expect(clippy::disallowed_methods, reason = \"the one way a test gives a path its mode or copies a file\")]\nfn made(from: &std::path::Path, to: &std::path::Path) {\n    let _ = std::fs::Permissions::from_mode(0o644);\n    let _ = std::fs::OpenOptions::new().mode(0o600);\n    let _ = std::fs::copy(from, to);\n}\n",
        )],
        "use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};\n\n#[expect(clippy::disallowed_methods, reason = \"a mode of its own\")]\nfn made(from: &std::path::Path, to: &std::path::Path, mut permissions: std::fs::Permissions) {\n    permissions.set_mode(0o755);\n    let _ = std::fs::Permissions::from_mode(0o755);\n    let _ = std::fs::OpenOptions::new().mode(0o755);\n    let _ = std::fs::copy(from, to);\n}\n",
        3,
    );
}

/// Verifies: REQ-CI-647. Technique: fault-injection. Oracle: specification.
///
/// A timed wait of a test's own: the rows of
/// `std::sync::mpsc::Receiver::recv_timeout`,
/// `std::sync::Condvar::wait_timeout_while` and
/// `std::net::TcpStream::connect_timeout` grant the construction,
/// `atomos_testkit::waited`, which passes where it lifts the lint, and
/// the rows of `std::sync::Condvar::wait_timeout` and
/// `std::sync::Condvar::wait_timeout_ms` no file. A test the rows do not
/// name, which calls all five under a lift of its own, is found at the
/// lift's line.
#[test]
fn a_timed_wait_of_a_test_s_own_is_refused_and_the_construction_passes() {
    let reason = "a wait with a bound takes a Timeout category (\u{a7}5d rule 35)";
    let rows = [
        (
            "std::sync::mpsc::Receiver::recv_timeout",
            "crates/atomos-testkit/src/waited.rs",
        ),
        ("std::sync::Condvar::wait_timeout", "-"),
        (
            "std::sync::Condvar::wait_timeout_while",
            "crates/atomos-testkit/src/waited.rs",
        ),
        ("std::sync::Condvar::wait_timeout_ms", "-"),
        (
            "std::net::TcpStream::connect_timeout",
            "crates/atomos-testkit/src/waited.rs",
        ),
    ]
    .map(|(item, owners)| format!("method\t{item}\t{owners}\teverywhere\t{reason}\n"))
    .concat();
    refused_in_a_test(
        &rows,
        &[(
            "crates/atomos-testkit/src/waited.rs",
            "use std::net::{SocketAddr, TcpStream};\nuse std::sync::mpsc::Receiver;\nuse std::sync::{Condvar, Mutex};\nuse std::time::Duration;\n\n#[expect(clippy::disallowed_methods, reason = \"the test kit's timed waits, each bound a Timeout category's\")]\nfn waits(receiver: &Receiver<()>, condvar: &Condvar, lock: &Mutex<bool>, address: &SocketAddr, bound: Duration) {\n    let _ = receiver.recv_timeout(bound);\n    let _ = lock.lock().map(|guard| condvar.wait_timeout_while(guard, bound, |held| !*held));\n    let _ = TcpStream::connect_timeout(address, bound);\n}\n",
        )],
        "use std::net::{SocketAddr, TcpStream};\nuse std::sync::mpsc::Receiver;\nuse std::sync::{Condvar, Mutex};\nuse std::time::Duration;\n\n#[expect(clippy::disallowed_methods, reason = \"a bound of its own\")]\nfn waits(receiver: &Receiver<()>, condvar: &Condvar, lock: &Mutex<bool>, address: &SocketAddr) {\n    let bound = Duration::from_secs(1);\n    let _ = receiver.recv_timeout(bound);\n    let _ = lock.lock().map(|guard| condvar.wait_timeout(guard, bound));\n    let _ = lock.lock().map(|guard| condvar.wait_timeout_while(guard, bound, |held| !*held));\n    let _ = lock.lock().map(|guard| condvar.wait_timeout_ms(guard, 1000));\n    let _ = TcpStream::connect_timeout(address, bound);\n}\n",
        6,
    );
}

/// The file whose timed waits [`item_rows`] grant by item.
const TIMED: &str = "crates/atomos-alpha/src/wait.rs";

/// The rows of a pause granted to [`TIMED`]'s `settled` alone, a timed
/// receive to its test `tests::bounded` alone, and the start of a program
/// to `start`: the file whole, or an item.
fn item_rows(start: &str) -> String {
    format!(
        "method\tstd::process::Command::new\t{start}\teverywhere\tone way to start a program\n\
         method\tstd::thread::sleep\t{TIMED}#settled\teverywhere\ta pause waits for an event\n\
         method\tstd::sync::mpsc::Receiver::recv_timeout\t{TIMED}#tests::bounded\teverywhere\ta \
         wait takes a Timeout category\n"
    )
}

/// [`TIMED`] lifting each grant in its item: the pause in `settled`, the
/// start in `started`, the timed receive in its test.
const TIMED_FILE: &str = "use std::sync::mpsc::Receiver;\nuse std::time::Duration;\n\nfn settled() {\n    #[expect(clippy::disallowed_methods, reason = \"the case's subject\")]\n    std::thread::sleep(Duration::from_millis(1));\n}\n\n#[expect(clippy::disallowed_methods, reason = \"the one start\")]\nfn started(receiver: &Receiver<()>) {\n    let _ = std::process::Command::new(\"true\");\n}\n\n#[cfg(test)]\nmod tests {\n    #[expect(clippy::disallowed_methods, reason = \"a bound of the product's\")]\n    fn bounded(receiver: &super::Receiver<()>) {\n        let _ = receiver.recv_timeout(super::Duration::from_secs(1));\n    }\n}\n";

/// What the rule says of [`TIMED`] holding `text` under [`item_rows`] of
/// `start`, sorted.
fn timed(start: &str, text: &str) -> Vec<String> {
    let mut found = planted(&item_rows(start), &[(TIMED, text)]);
    found.sort();
    found
}

/// Verifies: REQ-CI-59. Technique: fault-injection (a second timed wait
/// planted in a granted file: its own lift in another function, a pause
/// and a timed receive inside the lift of a function granted another
/// row, by a path, by a method's name and in a macro's tokens, and a lift
/// of the whole file). Oracle: specification (§7a rule 17: a grant of an
/// item covers the lifts inside that item and no other).
///
/// A row that grants an item grants it alone: each timed wait granted
/// where it stands passes, and a second one in the same file is found --
/// where no row grants the file whole, at its lift; where another row does,
/// at the pause it names and at the receive it calls -- each finding
/// giving the grant that would admit it.
#[test]
fn a_second_timed_wait_in_a_granted_file_is_found_outside_its_item() {
    let started_alone = format!("{TIMED}#started");
    assert_eq!(timed(&started_alone, TIMED_FILE), Vec::<String>::new());
    assert_eq!(timed(TIMED, TIMED_FILE), Vec::<String>::new());
    let again = format!(
        "{TIMED_FILE}fn again() {{\n    #[expect(clippy::disallowed_methods, reason = \"a second pause\")]\n    std::thread::sleep(Duration::from_millis(1));\n}}\n"
    );
    let grant = |item: &str| {
        format!("call it where it is granted, or grant `{TIMED}#{item}` on its row with the reason")
    };
    assert_eq!(
        timed(&started_alone, &again),
        [
            format!(
                "{TIMED}:22: lifts clippy::disallowed_methods in again, which no row of {TABLE} \
                 grants: its rows grant this file settled, started, tests::bounded alone -- {}",
                grant("again")
            ),
            format!(
                "{TIMED}:23: names std::thread::sleep where it lifts clippy::disallowed_methods \
                 in again, and {TABLE}'s row of it grants this file settled alone: a lift covers \
                 the functions its item is granted, and no other -- {}",
                grant("again")
            ),
        ]
    );
    // Inside the lift of the start, which another row grants the file
    // whole: a pause by its path, a timed receive by its method's name,
    // and one inside a macro's tokens.
    let inside = TIMED_FILE.replace(
        "    let _ = std::process::Command::new(\"true\");\n",
        "    let _ = std::process::Command::new(\"true\");\n    std::thread::sleep(Duration::from_millis(1));\n    let _ = receiver.recv_timeout(Duration::from_secs(1));\n    assert!(receiver.recv_timeout(Duration::from_secs(1)).is_ok());\n",
    );
    let called = |line: usize| {
        format!(
            "{TIMED}:{line}: calls recv_timeout, the name of \
             std::sync::mpsc::Receiver::recv_timeout, where it lifts \
             clippy::disallowed_methods in started, and {TABLE} does not grant it there: a row \
             that grants items, or a timed wait's, holds a method called on a value to them by \
             its name -- {}",
            grant("started")
        )
    };
    assert_eq!(
        timed(TIMED, &inside),
        [
            format!(
                "{TIMED}:12: names std::thread::sleep where it lifts clippy::disallowed_methods \
                 in started, and {TABLE}'s row of it grants this file settled alone: a lift \
                 covers the functions its item is granted, and no other -- {}",
                grant("started")
            ),
            called(13),
            called(14),
        ]
    );
    // A lift of the whole file, which no item's grant reaches.
    let whole = format!(
        "#![expect(clippy::disallowed_methods, reason = \"all of it\")]\n{}",
        TIMED_FILE.replace(
            "    #[expect(clippy::disallowed_methods, reason = \"the case's subject\")]\n",
            ""
        )
    );
    let found = timed(&started_alone, &whole);
    assert!(
        found.contains(&format!(
            "{TIMED}:1: lifts clippy::disallowed_methods at the file's top, which no row of \
             {TABLE} grants: its rows grant this file settled, started, tests::bounded alone -- \
             the file's top is no item a row can grant: lift it on the item that calls it"
        )),
        "{found:?}"
    );
}

/// Verifies: REQ-CI-59. Technique: partition (an item that lifts
/// nothing, an item whose lifts name none of what its row grants, a
/// ledger's row of an item whose lifts name nothing it grants). Oracle:
/// specification.
///
/// A grant of an item is held to the code as a file's is: one whose item
/// lifts nothing is said at the row, and one of a function its item's
/// lifts name nowhere too, at the row or at the ledger's row that made
/// it.
#[test]
fn a_grant_of_an_item_its_code_does_not_use_is_said_at_its_row() {
    let rows = item_rows(TIMED)
        .replace(
            &format!("{TIMED}#settled"),
            &format!("{TIMED}#settled,{TIMED}#gone"),
        )
        .replace(
            &format!("{TIMED}#tests::bounded"),
            &format!("{TIMED}#tests::bounded,{TIMED}#settled"),
        );
    let mut found = planted(&rows, &[(TIMED, TIMED_FILE)]);
    found.sort();
    assert_eq!(
        found,
        [
            format!(
                "{TABLE}:4: grants {TIMED}#gone clippy::disallowed_methods, and the item lifts it \
                 nowhere: take it off the row"
            ),
            format!(
                "{TABLE}:4: grants {TIMED}#gone std::thread::sleep, and its lifts of \
                 clippy::disallowed_methods name it nowhere: take the grant off"
            ),
            format!(
                "{TABLE}:5: grants {TIMED}#settled std::sync::mpsc::Receiver::recv_timeout, and \
                 its lifts of clippy::disallowed_methods name it nowhere: take the grant off"
            ),
        ]
    );
    let ledgered = "method\tstd::thread::sleep\tci/pauses.tsv:path#function\teverywhere\ta pause waits for an event\nmethod\tstd::sync::mpsc::Receiver::recv_timeout\tci/pauses.tsv:path#function\teverywhere\ta wait takes a Timeout category\n";
    assert_eq!(
        planted(
            ledgered,
            &[
                (LEDGER, PAUSES),
                (
                    WAITING,
                    "fn settled() {\n    #[expect(clippy::disallowed_methods, reason = \"debt (ci/pauses.tsv): the kernel says nothing\")]\n    drop(1);\n}\n",
                ),
            ]
        ),
        [format!(
            "{LEDGER}:3: grants {WAITING}#settled std::thread::sleep or \
             std::sync::mpsc::Receiver::recv_timeout, and its lifts of \
             clippy::disallowed_methods name each nowhere: take the grant off"
        )]
    );
}

/// Verifies: REQ-CI-59. Technique: fault-injection (a second pause, its
/// own lift in another function of a file a ledger's row grants). Oracle:
/// specification (§7a rule 17: a ledger's `<column>#<column>` grants each
/// row's file in the item its row names).
///
/// A ledger grants by item where the owner names its column of functions
/// too: the pause its row lists passes, a second pause of the same file in
/// another function is found, and a column the list does not declare is
/// said at the row.
#[test]
fn a_ledger_grants_the_function_its_row_names_and_no_other() {
    let ledgered = "method\tstd::thread::sleep\tci/pauses.tsv:path#function\teverywhere\ta pause waits for an event\n";
    assert_eq!(
        planted(ledgered, &[(LEDGER, PAUSES), (WAITING, WAITED)]),
        Vec::<String>::new()
    );
    let second = format!("{WAITED}{}", WAITED.replace("settled", "again"));
    let mut found = planted(ledgered, &[(LEDGER, PAUSES), (WAITING, &second)]);
    found.sort();
    assert_eq!(
        found,
        [
            format!(
                "{WAITING}:6: lifts clippy::disallowed_methods in again, which no row of {TABLE} \
                 grants: its rows grant this file settled alone -- call it where it is granted, \
                 or grant `{WAITING}#again` on its row with the reason"
            ),
            format!(
                "{WAITING}:7: names std::thread::sleep where it lifts clippy::disallowed_methods \
                 in again, and {TABLE}'s row of it grants this file settled alone: a lift covers \
                 the functions its item is granted, and no other -- call it where it is granted, \
                 or grant `{WAITING}#again` on its row with the reason"
            ),
        ]
    );
    assert_eq!(
        planted(
            &ledgered.replace("path#function", "path#fn"),
            &[(LEDGER, PAUSES), (WAITING, WAITED)]
        )
        .first()
        .map(String::as_str),
        Some(
            "ci/owners.tsv:3: grants by ci/pauses.tsv's column fn, which the list does not \
             declare: name one of the columns its head declares"
        )
    );
}

/// Verifies: REQ-CI-57. Technique: partition (an item of a file, a
/// trait's implementation's, a ledger's two columns; an empty item, one
/// with a space, a macro's row granting an item, a file granted whole and
/// by an item, a timed wait's row granting an item beside a file or a
/// ledger's files whole, another row granting one file whole and an item
/// of another).
/// Oracle: specification (§7a rule 17).
///
/// A row grants an item of a file as `<path>#<item>`, its name as the
/// lists of debts name a function, and a ledger's items as
/// `ci/<list>.tsv:<column>#<column>`; a grant that is none of these, an
/// item a macro's row grants, a file granted both whole and by an item and
/// a timed wait's row granting items beside a file whole are each said at
/// their line. Any other row may grant files whole beside items of other
/// files.
#[test]
fn an_item_is_granted_by_its_name_and_a_wrong_grant_is_said() {
    let (table, unread) = read(
        "method\ta::b\tcrates/a/src/l.rs#tests::S::f,crates/a/src/l.rs#<&S as Read>::read,ci/pauses.tsv:path#function\teverywhere\twhy\n\
         method\ta::c\tcrates/a/src/l.rs#\teverywhere\twhy\n\
         method\ta::d\tcrates/a/src/l.rs#a b\teverywhere\twhy\n\
         macro\ta::e\tcrates/a/src/l.rs#f\teverywhere\twhy\n\
         method\ta::f\tcrates/a/src/l.rs,crates/a/src/l.rs#f\teverywhere\twhy\n\
         method\ta::g\tci/pauses.tsv:path#Function\teverywhere\twhy\n\
         method\tstd::thread::sleep\tcrates/a/src/m.rs,crates/a/src/l.rs#f\teverywhere\twhy\n\
         method\tparking_lot::Condvar::wait_for\tci/pauses.tsv:path,crates/a/src/l.rs#f\teverywhere\twhy\n\
         method\ta::h\tcrates/a/src/m.rs,crates/a/src/l.rs#f\teverywhere\twhy\n",
    );
    assert_eq!(table.rows.len(), 2);
    assert_eq!(
        unread
            .iter()
            .map(|finding| (
                finding.line,
                finding.message.split(':').next().unwrap_or("")
            ))
            .collect::<Vec<_>>(),
        [
            (
                2,
                "grants \"crates/a/src/l.rs#\", which is no Rust file's path, nor an item of one, `<path>#<item>`, nor a ledger's column, `ci/<list>.tsv"
            ),
            (
                3,
                "grants \"crates/a/src/l.rs#a b\", which is no Rust file's path, nor an item of one, `<path>#<item>`, nor a ledger's column, `ci/<list>.tsv"
            ),
            (
                4,
                "grants the item crates/a/src/l.rs#f, which a macro's row may not"
            ),
            (
                5,
                "grants the item crates/a/src/l.rs#f and the whole of crates/a/src/l.rs"
            ),
            (6, "grants \"ci/pauses.tsv"),
            (
                7,
                "grants the item crates/a/src/l.rs#f and the whole of crates/a/src/m.rs, and std"
            ),
            (
                8,
                "grants the item crates/a/src/l.rs#f and the whole of ci/pauses.tsv"
            ),
        ]
    );
}

/// Verifies: REQ-CI-647. Technique: exhaustive (every timed wait of the
/// standard library's and of `parking_lot`'s the table refuses). Oracle:
/// specification (§7a rule 17: a timed wait is granted by the item that
/// keeps it, never by its file).
///
/// Each row of a timed wait grants items alone -- an item of a file, or a
/// ledger's row's function -- or nothing, so that a second timed wait in
/// a file one is granted in is found where it stands.
#[test]
fn each_timed_wait_s_row_grants_items_alone() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/owners.tsv"))
        .expect("the table read");
    let (table, unread) = read(&text);
    assert_eq!(unread, []);
    for wait in super::TIMED_WAITS {
        let row = table
            .rows
            .iter()
            .find(|row| row.kind == Kind::Method && row.item == wait);
        let files: Vec<&String> = row
            .map(|row| &row.owners)
            .into_iter()
            .flatten()
            .filter(|owner| super::granted_item(owner).1.is_none())
            .collect();
        assert!(row.is_some(), "no row refuses {wait}");
        assert_eq!(
            files,
            Vec::<&String>::new(),
            "{wait} is granted whole files"
        );
    }
}

/// Verifies: REQ-CI-647. Technique: fault-injection (`parking_lot`'s timed
/// wait inside the lift of a pause granted by its item: by its path and
/// called on a value; a method of a row that grants nothing and is no
/// timed wait, by its name). Oracle: specification (§7a rule 17).
///
/// A timed wait whose row grants nothing is found under the lift of
/// another row's grant both where its path names it and where it is
/// called on a value by its method's name alone, which no syntax tree
/// follows to its type; another row that grants nothing is not read by a
/// name other types' methods share (`status`).
#[test]
fn a_timed_wait_granted_nowhere_is_found_by_its_path_and_its_name() {
    let rows = format!(
        "method\tstd::thread::sleep\t{TIMED}#settled\teverywhere\ta pause waits for an event\n\
         method\tparking_lot::Condvar::wait_for\t-\teverywhere\ta wait takes a Timeout category\n\
         method\tstd::process::Command::status\t-\teverywhere\tone way to start a program\n"
    );
    let file = "use std::time::Duration;\n\n#[expect(clippy::disallowed_methods, reason = \"the case's subject\")]\nfn settled(condvar: &parking_lot::Condvar, lock: &parking_lot::Mutex<()>) {\n    std::thread::sleep(Duration::from_millis(1));\n    let mut held = lock.lock();\n    let _ = condvar.wait_for(&mut held, Duration::from_millis(5));\n    let _ = parking_lot::Condvar::wait_for(condvar, &mut held, Duration::from_millis(5));\n    let _ = held.status();\n}\n";
    let mut found = planted(&rows, &[(TIMED, file)]);
    found.sort();
    assert_eq!(
        found,
        [
            format!(
                "{TIMED}:7: calls wait_for, the name of parking_lot::Condvar::wait_for, where it \
                 lifts clippy::disallowed_methods in settled, and {TABLE} does not grant it \
                 there: a row that grants items, or a timed wait's, holds a method called on a \
                 value to them by its name -- call it where it is granted, or grant \
                 `{TIMED}#settled` on its row with the reason"
            ),
            format!(
                "{TIMED}:8: names parking_lot::Condvar::wait_for where it lifts \
                 clippy::disallowed_methods, and {TABLE}'s row of it does not grant this file: a \
                 lift covers the functions its file is granted, and no other"
            ),
        ]
    );
}

/// Verifies: REQ-CI-59. Technique: partition (a method of a row that
/// grants an item and another file whole and is no timed wait, called by
/// its name in another lift of the file it grants the item in, and in the
/// file it grants whole). Oracle: specification (§7a rule 17).
///
/// A row that is no timed wait's and grants an item is read by its
/// method's name in the file it grants the item in, where a second call
/// would stand under another row's lift, and in no other file, where the
/// name is another type's as often as not (`Grant::within`); the file it
/// grants whole is held to its grant by the lint alone, never said unused
/// for want of a call read by name.
#[test]
fn another_row_s_method_is_read_by_its_name_where_it_grants_an_item() {
    let other = "crates/atomos-beta/src/other.rs";
    let rows = format!(
        "method\tstd::process::Command::new\t{other},{TIMED}\teverywhere\tone way to start a program\n\
         method\tatomos_http_agent::policy::Policy::within\t{other},{TIMED}#settled\teverywhere\ta request's bound\n"
    );
    let started = "#[expect(clippy::disallowed_methods, reason = \"the one start\")]\nfn started(request: Request) {\n    let _ = std::process::Command::new(\"true\");\n    let _ = request.within(1);\n}\n";
    let granted = format!(
        "#[expect(clippy::disallowed_methods, reason = \"a policy\")]\nfn settled(policy: Policy) {{\n    let _ = policy.within(1);\n}}\n\n{started}"
    );
    assert_eq!(
        planted(&rows, &[(TIMED, &granted), (other, started)]),
        [format!(
            "{TIMED}:9: calls within, the name of atomos_http_agent::policy::Policy::within, \
             where it lifts clippy::disallowed_methods in started, and {TABLE} does not grant it \
             there: a row that grants items, or a timed wait's, holds a method called on a value \
             to them by its name -- call it where it is granted, or grant `{TIMED}#started` on \
             its row with the reason"
        )]
    );
}

/// A file whose one pause stands in the test `tests::first`.
const IN_TESTS: &str = "#[cfg(test)]\nmod tests {\n    #[expect(clippy::disallowed_methods, reason = \"a pause\")]\n    fn first() {\n        std::thread::sleep(std::time::Duration::from_millis(1));\n    }\n}\n";

/// Verifies: REQ-CI-59. Technique: fault-injection (a grant of a module
/// by the table and by a ledger, a grant of a trait's implementation, a
/// lift in a module no row may grant). Oracle: specification (§7a rule
/// 17: a grant names a function, a constant or a static).
///
/// A grant of a module, a type or an implementation, which would admit
/// every function in it, is said at the row that made it, and a lift that
/// stands in one is told to stand on its function instead.
#[test]
fn a_grant_names_a_function_and_never_what_holds_functions() {
    let found = planted(
        &format!(
            "method\tstd::thread::sleep\t{TIMED}#tests\teverywhere\ta pause waits for an event\n"
        ),
        &[(TIMED, IN_TESTS)],
    );
    let said = |owner: &str| {
        format!(
            "grants {owner}, which names no function, constant or static of the file: a grant \
             of a module, a type or an implementation would admit every function in it -- grant \
             the functions that lift the lint"
        )
    };
    assert_eq!(
        found,
        [format!("{TABLE}:3: {}", said(&format!("{TIMED}#tests")))]
    );
    assert_eq!(
        planted(
            &format!(
                "method\tstd::thread::sleep\t{TIMED}#tests::first\teverywhere\ta pause waits for an event\n"
            ),
            &[(TIMED, IN_TESTS)],
        ),
        Vec::<String>::new()
    );
    let ledgered = "method\tstd::thread::sleep\tci/pauses.tsv:path#function\teverywhere\ta pause waits for an event\n";
    assert_eq!(
        planted(
            ledgered,
            &[
                (LEDGER, &PAUSES.replace("settled", "tests")),
                (WAITING, IN_TESTS)
            ]
        ),
        [format!("{LEDGER}:3: {}", said(&format!("{WAITING}#tests")))]
    );
    let implemented = "struct S;\n\nimpl std::io::Read for [S] {\n    #[expect(clippy::disallowed_methods, reason = \"a pause\")]\n    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {\n        std::thread::sleep(std::time::Duration::from_millis(1));\n        Ok(0)\n    }\n}\n";
    assert_eq!(
        planted(
            &format!(
                "method\tstd::thread::sleep\t{TIMED}#<[S] as Read>\teverywhere\ta pause waits for an event\n"
            ),
            &[(TIMED, implemented)],
        ),
        [format!(
            "{TABLE}:3: {}",
            said(&format!("{TIMED}#<[S] as Read>"))
        )]
    );
    assert_eq!(
        planted(
            &format!(
                "method\tstd::thread::sleep\t{TIMED}#<[S] as Read>::read\teverywhere\ta pause waits for an event\n"
            ),
            &[(TIMED, implemented)],
        ),
        Vec::<String>::new()
    );
    let in_module = "#[cfg(test)]\n#[expect(clippy::disallowed_methods, reason = \"a pause\")]\nmod tests {\n    fn first() {\n        std::thread::sleep(std::time::Duration::from_millis(1));\n    }\n}\n";
    let found = planted(
        "method\tstd::thread::sleep\t-\teverywhere\ta pause waits for an event\n",
        &[(TIMED, in_module)],
    );
    assert!(
        found.contains(&format!(
            "{TIMED}:2: lifts clippy::disallowed_methods, which no row of {TABLE} grants this \
             file: call the owner the row names, or add the file to the row's owners with the \
             reason"
        )),
        "{found:?}"
    );
}

/// Verifies: REQ-CI-59. Technique: partition (a constant and a static
/// that keep a pause's pointer, one granted by its name and one not).
/// Oracle: specification.
///
/// A constant or a static that lifts the lint is an item a row grants by
/// its name, as a function is: the one granted passes, the other is found
/// at its lift and at the pause it names.
#[test]
fn a_constant_or_a_static_is_granted_by_its_name() {
    let rows = format!(
        "method\tstd::thread::sleep\t{TIMED}#SYSTEM\teverywhere\ta pause waits for an event\n"
    );
    let kept = "use std::time::Duration;\n\n#[expect(clippy::disallowed_methods, reason = \"the system's pause\")]\nconst SYSTEM: fn(Duration) = std::thread::sleep;\n";
    assert_eq!(planted(&rows, &[(TIMED, kept)]), Vec::<String>::new());
    let beside = format!(
        "{kept}\n#[expect(clippy::disallowed_methods, reason = \"another\")]\nstatic OTHER: fn(Duration) = std::thread::sleep;\n"
    );
    let mut found = planted(&rows, &[(TIMED, &beside)]);
    found.sort();
    assert_eq!(
        found,
        [
            format!(
                "{TIMED}:6: lifts clippy::disallowed_methods in OTHER, which no row of {TABLE} \
                 grants: its rows grant this file SYSTEM alone -- call it where it is granted, \
                 or grant `{TIMED}#OTHER` on its row with the reason"
            ),
            format!(
                "{TIMED}:7: names std::thread::sleep where it lifts clippy::disallowed_methods \
                 in OTHER, and {TABLE}'s row of it grants this file SYSTEM alone: a lift covers \
                 the functions its item is granted, and no other -- call it where it is granted, \
                 or grant `{TIMED}#OTHER` on its row with the reason"
            ),
        ]
    );
}

/// A file whose pauses stand in a method, a trait's implementation's
/// method beside a `warn` of the lint, and a function inside a trait's
/// default method.
const METHODS: &str = "use std::io::Read;\nuse std::time::Duration;\n\nstruct S;\n\nimpl S {\n    fn m(&self) {\n        #[expect(clippy::disallowed_methods, reason = \"granted\")]\n        std::thread::sleep(Duration::from_millis(1));\n    }\n}\n\nimpl Read for &S {\n    #[expect(clippy::disallowed_methods, reason = \"granted\")]\n    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {\n        #[warn(clippy::disallowed_methods)]\n        std::thread::sleep(Duration::from_millis(1));\n        Ok(0)\n    }\n}\n\ntrait Waits {\n    fn waits(&self) {\n        fn inner() {\n            #[expect(clippy::disallowed_methods, reason = \"granted\")]\n            std::thread::sleep(Duration::from_millis(1));\n        }\n    }\n}\n";

/// Verifies: REQ-CI-59. Technique: partition (a method, a trait's
/// implementation's method, a function inside a trait's default method, a
/// lift over a whole implementation, two implementations of one trait
/// whose functions share a name). Oracle: specification (the names the
/// lists of debts write, `crate::items`).
///
/// An item is granted by the name the lists of debts give it, through the
/// rule's own reading of the file: each granted method passes, a `warn` of
/// the lint standing where it is written; a lift over a whole
/// implementation the grant of one method does not reach is found, and a
/// function whose name another of the file shares is found where a grant
/// of the name would admit both.
#[test]
fn a_method_is_granted_by_its_type_s_name_and_no_other_method() {
    let rows = format!(
        "method\tstd::thread::sleep\t{TIMED}#S::m,{TIMED}#<&S as Read>::read,{TIMED}#Waits::waits::inner\teverywhere\ta pause waits for an event\n"
    );
    assert_eq!(planted(&rows, &[(TIMED, METHODS)]), Vec::<String>::new());
    let whole = format!(
        "{METHODS}\n#[expect(clippy::disallowed_methods, reason = \"the whole type\")]\nimpl S {{\n    fn other(&self) {{\n        std::thread::sleep(Duration::from_millis(1));\n    }}\n}}\n"
    );
    let mut found = planted(&rows, &[(TIMED, &whole)]);
    found.sort();
    let grant = |item: &str| {
        format!("call it where it is granted, or grant `{TIMED}#{item}` on its row with the reason")
    };
    assert_eq!(
        found,
        [
            format!(
                "{TIMED}:31: lifts clippy::disallowed_methods in S, which no row of {TABLE} \
                 grants: its rows grant this file <&S as Read>::read, S::m, Waits::waits::inner \
                 alone -- S is no function, constant or static, which alone a row can grant: \
                 lift it on the function that calls it"
            ),
            format!(
                "{TIMED}:34: names std::thread::sleep where it lifts clippy::disallowed_methods \
                 in S::other, and {TABLE}'s row of it grants this file S::m, <&S as Read>::read, \
                 Waits::waits::inner alone: a lift covers the functions its item is granted, and \
                 no other -- {}",
                grant("S::other")
            ),
        ]
    );
    let twice = "use std::time::Duration;\n\nstruct S;\n\nimpl From<u8> for S {\n    #[expect(clippy::disallowed_methods, reason = \"one\")]\n    fn from(_: u8) -> Self {\n        std::thread::sleep(Duration::from_millis(1));\n        Self\n    }\n}\n\nimpl From<u16> for S {\n    #[expect(clippy::disallowed_methods, reason = \"two\")]\n    fn from(_: u16) -> Self {\n        std::thread::sleep(Duration::from_millis(1));\n        Self\n    }\n}\n";
    let shared = |line: usize| {
        format!(
            "{TIMED}:{line}: lifts clippy::disallowed_methods in <S as From>::from, and <S as \
             From>::from names two functions of this file: a grant of the name would admit both \
             -- name them apart"
        )
    };
    assert_eq!(
        planted(
            &format!(
                "method\tstd::thread::sleep\t{TIMED}#<S as From>::from\teverywhere\ta pause waits for an event\n"
            ),
            &[(TIMED, twice)]
        ),
        [shared(6), shared(14)]
    );
}
