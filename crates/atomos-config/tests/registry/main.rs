// SPDX-License-Identifier: Apache-2.0

//! The schema registry (decision 0320, roadmap M3.59 and M3.56): what is
//! generated from the descriptions beside the reader's types -- the field
//! table of `docs/schema/fields.md` and each file's JSON Schema -- held
//! byte for byte, each written again with `ATOMOS_BLESS=1`; the rulebook's
//! kinds held over every path (docs/schema/rules.md, "Defaults and
//! absence"), each field's absence explained by its kind; the JSON Schema
//! held to the reader, on documents generated from it and on the ones
//! people write; and the language's checks the registry's paths serve.

mod checks;
mod oracle;
mod written;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atomos_config::project::{MachineFile, Project};
use atomos_config::schema::registry::{Absence, Block, Field, File, Kind, Shape, registry};

/// The crate's directory.
fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Whether this run writes the generated files rather than compares them.
fn blessing() -> bool {
    std::env::var_os("ATOMOS_BLESS").is_some_and(|value| value == "1")
}

/// `written` held to the file at `path`, or written there with
/// `ATOMOS_BLESS=1`.
fn golden(path: &Path, written: &str) {
    if blessing() {
        std::fs::write(path, written).expect("the generated file written");
        return;
    }
    let kept = std::fs::read_to_string(path).unwrap_or_default();
    assert!(
        kept == written,
        "{} is not what the registry generates: ATOMOS_BLESS=1 writes it again, for its diff \
         to be read",
        path.display()
    );
}

/// The generated part of a page: what stands between its two marks.
const BEGIN: &str = "<!-- Generated from the schema registry (decision 0320): ATOMOS_BLESS=1 \
                     writes it again, never by hand. -->\n";
const END: &str = "<!-- End of the generated part. -->\n";

/// `generated` held to the part of the page at `path` between its marks,
/// or written there with `ATOMOS_BLESS=1`.
fn golden_part(path: &Path, generated: &str) {
    let page = std::fs::read_to_string(path).expect("the page");
    let Some((before, rest)) = page.split_once(BEGIN) else {
        panic!(
            "{} has no mark where its generated part begins",
            path.display()
        );
    };
    let Some((_, after)) = rest.split_once(END) else {
        panic!(
            "{} has no mark where its generated part ends",
            path.display()
        );
    };
    golden(path, &format!("{before}{BEGIN}\n{generated}\n{END}{after}"));
}

#[test]
fn the_field_table_of_the_documentation_is_the_registry_s() {
    // Requirement: decision 0282 D9 and M3.59 -- docs/schema/fields.md
    // generated from the registry. Technique: golden comparison.
    golden_part(
        &crate_dir().join("../../docs/schema/fields.md"),
        &registry().field_table(),
    );
}

#[test]
fn each_file_s_json_schema_is_the_registry_s() {
    // Requirement: Q-270 and M3.2 -- a JSON Schema for editors, generated
    // from the registry. Technique: golden comparison.
    for file in File::ALL {
        golden(
            &crate_dir().join(format!("../../docs/schema/{}.schema.json", file.word())),
            &registry().json_schema(file),
        );
    }
}

#[test]
fn a_field_s_kind_fits_what_it_holds_and_only_what_cannot_be_guessed_is_required() {
    // Requirement: rules.md "The kinds" (D1, D4): a field that holds others
    // is a list, a feature or a part, and a value is of a value's kind; a
    // removed key holds nothing and is never required; an identity always
    // is; a choice, standard, consequence, opening, narrowing and the
    // tool's own are, as the one field of their block alone, which a block
    // written says. Technique: invariant over every block's fields.
    for block in registry().blocks() {
        let own: Vec<_> = block
            .fields
            .iter()
            .filter(|field| field.kind != Kind::Removed)
            .collect();
        for field in block.fields {
            let at = format!("{}.{}", block.name, field.key);
            let holds_others = match field.shape {
                Shape::Block(_) => true,
                Shape::List(inner) | Shape::Map(inner) => !matches!(*inner, Shape::Value(_)),
                Shape::Value(_) | Shape::Refused => false,
            };
            match field.kind {
                Kind::Removed => {
                    assert!(
                        matches!(field.shape, Shape::Refused),
                        "{at}: removed, and read"
                    );
                    assert!(!field.required(), "{at}: removed, and required");
                }
                Kind::Identity => assert!(field.required(), "{at}: an identity not required"),
                Kind::Choice
                | Kind::Standard
                | Kind::Consequence
                | Kind::Opening
                | Kind::Narrowing
                | Kind::Tool => assert!(
                    !field.required() || own.len() == 1,
                    "{at}: a {} required beside other fields",
                    field.kind.word()
                ),
                _ => {}
            }
            if field.kind.holds_others() {
                assert!(
                    holds_others,
                    "{at}: a {} that holds a value",
                    field.kind.word()
                );
            } else if !matches!(field.kind, Kind::Record | Kind::Removed) {
                assert!(
                    !holds_others,
                    "{at}: a {} that holds others",
                    field.kind.word()
                );
            }
        }
    }
}

#[test]
fn every_field_says_what_it_is_and_what_its_absence_means() {
    // Requirement: §8 (a field nobody wrote about is a field nobody can
    // use), rules.md "Defaults and absence" (a required field says why).
    // Technique: invariant over every path.
    for file in File::ALL {
        for path in registry().paths(file) {
            assert!(!path.field.help.is_empty(), "{}: no help", path.path);
            assert!(
                path.field.absence.to_string().split_whitespace().count() > 0,
                "{}: no absence",
                path.path
            );
        }
    }
}

#[test]
fn every_absence_says_what_its_kind_means() {
    // Requirement: rules.md "Defaults and absence" (D4, D6, D7) and Q-331,
    // as the field table's contract held them before it was generated: a
    // choice is refused as `choice-not-written` where it applies, and only
    // a choice, an opening and a block are refused so; a removed key is
    // refused wherever it is written; a refusal says why; a standard, a
    // consequence, a narrowing and the tool's own are an answer atomos
    // gives, never refused. Technique: invariant over every path of both
    // files.
    for file in File::ALL {
        for path in registry().paths(file) {
            let field = path.field;
            let at = format!("{}: {}", file.word(), path.path);
            let absent = field.absence.to_string();
            let absent = absent.trim_start_matches("Refused: ");
            let not_written = absent.starts_with("choice-not-written");
            if field.kind == Kind::Choice {
                assert!(
                    not_written,
                    "{at}: a choice whose absence is no `choice-not-written`"
                );
            } else if not_written {
                assert!(
                    matches!(field.kind, Kind::Opening) || field.kind.holds_others(),
                    "{at}: `choice-not-written` on a {}",
                    field.kind.word()
                );
            }
            if field.kind == Kind::Removed {
                assert!(
                    absent.starts_with("none: refused wherever it is written"),
                    "{at}: a removed key that does not say it is refused wherever it is written"
                );
            }
            if field.required() {
                assert!(
                    absent.split_whitespace().count() >= 3,
                    "{at}: a refusal that does not say why: {absent}"
                );
            }
            if matches!(
                field.kind,
                Kind::Standard | Kind::Consequence | Kind::Narrowing | Kind::Tool
            ) && !field.required()
            {
                assert!(
                    !absent.to_lowercase().contains("refused"),
                    "{at}: a {} whose absence is refused",
                    field.kind.word()
                );
            }
        }
    }
}

#[test]
fn one_leaf_word_is_one_kind_across_both_files() {
    // Requirement: rules.md N1 -- one word, one kind; an opening and its
    // narrowing one, the two sides of who reaches what. Apart are a record,
    // a removed key, a test's kind key and a reference named for the list
    // it refers to (P3), as the rulebook names them. Technique: invariant
    // over the leaves of every value path.
    let mut kinds: BTreeMap<&str, (Kind, String)> = BTreeMap::new();
    for file in File::ALL {
        let paths = registry().paths(file);
        let blocks: Vec<&str> = paths
            .iter()
            .filter(|path| path.field.kind.holds_others())
            .map(|path| path.path.as_str())
            .collect();
        for path in &paths {
            let field = path.field;
            // A test's kind key names the property the test asks of; a
            // value named, by P3, for the list it refers to -- a list of
            // its leaf's name declared in a block that encloses it, or at
            // the file's top -- names that list.
            let kind_key = path.path.starts_with("tests.")
                && field
                    .absence
                    .to_string()
                    .starts_with("none: a kind of test");
            let mut scopes = Vec::new();
            let mut above = path.path.rsplit_once('.').map_or("", |(parent, _)| parent);
            while !above.is_empty() {
                above = above.rsplit_once('.').map_or("", |(parent, _)| parent);
                scopes.push(above);
            }
            let reference = !field.kind.holds_others()
                && scopes.iter().any(|scope| {
                    let named = if scope.is_empty() {
                        field.key.to_owned()
                    } else {
                        format!("{scope}.{}", field.key)
                    };
                    blocks.contains(&named.as_str())
                });
            if matches!(field.kind, Kind::Record | Kind::Removed) || kind_key || reference {
                continue;
            }
            // An opening and its narrowing are one, the two sides of who
            // reaches what; the kinds of block may differ, a block's kind
            // being what its absence means as a block, but a block is a
            // block wherever its word is written.
            let side = match field.kind {
                Kind::Narrowing => Kind::Opening,
                Kind::List | Kind::Feature | Kind::Part => Kind::List,
                other => other,
            };
            if let Some((seen, at)) = kinds.get(field.key) {
                assert_eq!(
                    *seen,
                    side,
                    "`{}` is {} at {at} and {} at {}",
                    field.key,
                    seen.word(),
                    side.word(),
                    path.path
                );
            } else {
                kinds.insert(field.key, (side, path.path.clone()));
            }
        }
    }
}

#[test]
fn the_settable_paths_are_the_values_a_file_writes_once() {
    // Requirement: M3.59 -- the paths `--set` will complete (M3.61): a
    // value the file writes once, outside every list's or map's entries,
    // and none a person never writes. Technique: partition, by cases
    // chosen from the field table, each path of its class -- a choice and
    // a value of a part settable; an entry's identity and fact, a block, a
    // consequence, a record and a removed key not. Oracle: the field
    // table's rows, read by eye.
    let cases = [
        (File::Machine, "keyboard", true),
        (File::Machine, "locale", true),
        (File::Machine, "journal.keep", true),
        (File::Machine, "target", true),
        (File::Project, "proprietary", true),
        (File::Project, "backup.every", true),
        (File::Machine, "pools.name", false),
        (File::Machine, "networks.socket", false),
        (File::Machine, "journal", false),
        (File::Project, "brake", false),
        (File::Project, "time.servers", false),
        (File::Project, "networks.subdomain", false),
        (File::Project, "administrators", false),
        (File::Project, "use", false),
    ];
    for (file, path, expected) in cases {
        assert!(
            registry()
                .paths(file)
                .iter()
                .any(|walked| walked.path == path),
            "{}: {path} is no path of the file",
            file.word()
        );
        assert_eq!(
            registry()
                .settable(file)
                .iter()
                .any(|settable| settable == path),
            expected,
            "{}: {path}",
            file.word()
        );
    }
}

#[test]
fn a_block_is_found_by_its_type_s_name_and_no_other() {
    // Requirement: decision 0320 -- `module show` and the language's checks
    // find a block by its type. Technique: partition -- each block found
    // by its own name, a name of no block found nowhere. Oracle: the
    // registry's own list.
    for block in registry().blocks() {
        let found = registry().block(block.name).expect("found by its name");
        assert_eq!(found.name, block.name);
    }
    assert!(registry().block("NoBlockIsCalledThis").is_none());
    assert_eq!(File::Machine.root().name, "MachineFile");
    assert_eq!(File::Project.root().name, "Project");
}

/// The document the oracle's generator writes from `file`'s JSON Schema:
/// every property it reads, or with `only_required` the required alone.
fn generated(file: File, only_required: bool) -> Vec<oracle::Line> {
    let schema: serde_json::Value =
        serde_json::from_str(&registry().json_schema(file)).expect("the schema is JSON");
    oracle::lines_of_block(&schema, file.root().name, 0, only_required)
}

/// What the reader says of `text` read as `file`: the line it refuses it
/// at and why, or nothing where it reads it.
fn the_reader_s_refusal(file: File, text: &str) -> Option<(u64, String)> {
    let refused = match file {
        File::Machine => atomos_yaml::read::<MachineFile>(text).err(),
        File::Project => atomos_yaml::read::<Project>(text).err(),
    };
    refused.map(|error| (error.location().line(), error.to_string()))
}

#[test]
fn a_document_the_json_schema_describes_is_read_by_the_reader() {
    // Requirement: Q-270, M3.2 -- the JSON Schema an editor checks a file
    // by says what the reader reads. Technique: generation from the
    // schema's own keywords. Oracle: the reader (atomos-yaml into the
    // reader's types), never a validator of ours.
    for file in File::ALL {
        for only_required in [false, true] {
            let text = oracle::document_of(&generated(file, only_required));
            assert_eq!(
                the_reader_s_refusal(file, &text),
                None,
                "{}:\n{text}",
                file.word()
            );
        }
        for (word, text) in oracle::every_word(&generated(file, false)) {
            assert_eq!(
                the_reader_s_refusal(file, &text),
                None,
                "{}: {word}:\n{text}",
                file.word()
            );
        }
    }
}

#[test]
fn each_single_violation_the_json_schema_forbids_is_refused_by_the_reader_at_its_line() {
    // Requirement: Q-270, M3.2 and rules.md E1 -- what the schema forbids
    // the reader refuses, where it is written. Technique: metamorphic --
    // one violation at a time of a document the reader takes: a key a
    // closed block does not take, a word outside its set, text for a
    // count or a truth value, a required key left out. Oracle: the
    // reader's refusal and its line.
    for file in File::ALL {
        let lines = generated(file, false);
        let violations = oracle::violations(&lines);
        assert!(
            violations.len() > 20,
            "{}: too few violations made",
            file.word()
        );
        for (what, text, line) in violations {
            let Some((at, why)) = the_reader_s_refusal(file, &text) else {
                panic!("{}: {what} is read:\n{text}", file.word());
            };
            if let Some(line) = line {
                assert_eq!(
                    at,
                    line as u64,
                    "{}: {what}, refused as {why}:\n{text}",
                    file.word()
                );
            }
        }
    }
}

#[test]
fn a_document_people_write_is_read_and_each_violation_made_of_it_is_refused() {
    // Requirement: Q-270, M3.2 and rules.md E1 -- what the JSON Schema
    // forbids the reader refuses, on the documents people write, not only
    // on ones the schema's own keywords generate. Technique: metamorphic
    // -- each of the reference's and the examples' documents read, then one
    // violation at a time made of a line the registry places by its path:
    // a word outside its set, text for a count or a truth value, a count
    // past the most its type holds, a key the block does not take, a
    // required key left out. Oracle: the reader's refusal and its line.
    let documents = written::written_documents();
    assert!(documents.len() > 15, "too few documents found");
    let mut made = 0;
    for (file, path) in documents {
        let text = std::fs::read_to_string(&path).expect("the document");
        assert_eq!(
            the_reader_s_refusal(file, &text),
            None,
            "{}",
            path.display()
        );
        for (what, broken, line) in written::violations_of(file, &text) {
            made += 1;
            let Some((at, why)) = the_reader_s_refusal(file, &broken) else {
                panic!("{}: {what} is read:\n{broken}", path.display());
            };
            if let Some(line) = line {
                assert_eq!(
                    at,
                    line,
                    "{}: {what}, refused as {why}:\n{broken}",
                    path.display()
                );
            }
        }
    }
    assert!(made > 200, "too few violations made: {made}");
}

#[test]
fn a_count_s_schema_holds_its_type_s_most() {
    // Requirement: Q-270 -- an editor refuses what the reader refuses: a
    // port of 70000 is no `u16`. Technique: boundary values. Oracle: the
    // types' own bounds.
    let schema: serde_json::Value =
        serde_json::from_str(&registry().json_schema(File::Project)).expect("the schema is JSON");
    let port = &schema["definitions"]["Link"]["properties"]["port"];
    assert_eq!(port["minimum"], 0);
    assert_eq!(port["maximum"], u16::MAX);
    // 70000, past the most, the schema refuses, and the reader too: the
    // violation each count's line is made into, in the generated documents
    // and in the ones people write.
    assert!(port["maximum"].as_u64() < Some(70_000));
}

/// The fields whose absence fills in a value no kind explains (rules.md
/// D1), by their block's type and their key: departures from the classes
/// the reader still has, each to become what its kind explains -- the part
/// of roadmap M3.56 that holds the reader's defaults to the classes. The
/// list only shrinks.
const FILLED: [&str; 13] = [
    "FileCopy.group",
    "FileCopy.owner",
    "FileCopy.recursive",
    "Link.port",
    "Mount.subvolume",
    "Pool.external",
    "Test.authenticated",
    "Test.holds",
    "Test.network",
    "Test.status",
    "TestFile.owner",
    "Tunnelled.port",
    "Variable.working_directory",
];

/// Every field of `blocks` whose absence its kind does not explain, as
/// its block's type and its key, in order.
fn unexplained(blocks: &[&Block]) -> Vec<String> {
    let mut found: Vec<String> = blocks
        .iter()
        .flat_map(|block| {
            block
                .fields
                .iter()
                .filter(|field| !field.kind.explains(field.absence))
                .map(|field| format!("{}.{}", block.name, field.key))
        })
        .collect();
    found.sort();
    found
}

#[test]
fn an_optional_field_s_absence_is_explained_by_its_kind() {
    // Requirement: M3.56, rules.md "Defaults and absence" (D1, D4 to D8)
    // -- absence means nothing, never something: what a field's absence
    // means follows from its class. Technique: invariant over every block,
    // its departures listed. Oracle: the classes' table, `Kind::explains`.
    assert_eq!(unexplained(registry().blocks()), FILLED);
}

/// Fields of a fixture's types, each described with an absence its kind
/// does not explain: the reader's own fields, mutated.
static BREAKERS: [Field; 13] = [
    Field::of(
        None::<&Option<String>>,
        "owner",
        Kind::Fact,
        Absence::Filled("root"),
        "Its owner.",
    ),
    Field::of(
        None::<&Option<bool>>,
        "external",
        Kind::Fact,
        Absence::Standard("false"),
        "Whether.",
    ),
    Field::of(
        None::<&Option<String>>,
        "keyboard",
        Kind::Choice,
        Absence::Nothing("none"),
        "A layout.",
    ),
    Field::of(
        None::<&Option<String>>,
        "keep",
        Kind::Choice,
        Absence::Filled("90d"),
        "How long.",
    ),
    Field::of(
        None::<&Option<String>>,
        "name",
        Kind::Identity,
        Absence::Nothing("none"),
        "A name.",
    ),
    Field::of(
        None::<&Option<bool>>,
        "dnssec",
        Kind::Standard,
        Absence::Derived("true"),
        "Checked.",
    ),
    Field::of(
        None::<&Option<String>>,
        "subdomain",
        Kind::Consequence,
        Absence::Nothing("none"),
        "A name.",
    ),
    Field::of(
        None::<&Option<String>>,
        "reachable_from",
        Kind::Opening,
        Absence::Standard("all"),
        "Who.",
    ),
    Field::of(
        None::<&String>,
        "ports",
        Kind::Narrowing,
        Absence::Refused("which ports are reached"),
        "Ports.",
    ),
    Field::of(
        None::<&Option<String>>,
        "timeout",
        Kind::Tool,
        Absence::Filled("10s"),
        "How long.",
    ),
    Field::of(
        None::<&Option<String>>,
        "journal",
        Kind::Part,
        Absence::Filled("90d"),
        "Its journal.",
    ),
    Field::of(
        None::<&Option<String>>,
        "kiosk",
        Kind::Feature,
        Absence::Standard("a browser"),
        "A kiosk.",
    ),
    Field::of(
        None::<&Option<String>>,
        "users",
        Kind::List,
        Absence::Assumed("one"),
        "Its people.",
    ),
];

/// The same fields, each described with an absence its kind explains.
static PASSERS: [Field; 13] = [
    Field::of(
        None::<&Option<String>>,
        "owner",
        Kind::Fact,
        Absence::Assumed("the least"),
        "Its owner.",
    ),
    Field::of(
        None::<&Option<bool>>,
        "external",
        Kind::Fact,
        Absence::Nothing("none"),
        "Whether.",
    ),
    Field::of(
        None::<&Option<String>>,
        "keyboard",
        Kind::Choice,
        Absence::Unwritten("where it applies"),
        "A layout.",
    ),
    Field::of(
        None::<&String>,
        "keep",
        Kind::Choice,
        Absence::Refused("the block's one field"),
        "How long.",
    ),
    Field::of(
        None::<&String>,
        "name",
        Kind::Identity,
        Absence::Refused("how it is named"),
        "A name.",
    ),
    Field::of(
        None::<&Option<bool>>,
        "dnssec",
        Kind::Standard,
        Absence::Standard("true"),
        "Checked.",
    ),
    Field::of(
        None::<&Option<String>>,
        "subdomain",
        Kind::Consequence,
        Absence::Derived("its name"),
        "A name.",
    ),
    Field::of(
        None::<&Option<String>>,
        "reachable_from",
        Kind::Opening,
        Absence::Nothing("nobody"),
        "Who.",
    ),
    Field::of(
        None::<&Option<String>>,
        "ports",
        Kind::Narrowing,
        Absence::Nothing("every port"),
        "Ports.",
    ),
    Field::of(
        None::<&Option<String>>,
        "timeout",
        Kind::Tool,
        Absence::Limit("10s"),
        "How long.",
    ),
    Field::of(
        None::<&Option<String>>,
        "journal",
        Kind::Part,
        Absence::Standard("the standard"),
        "Its journal.",
    ),
    Field::of(
        None::<&Option<String>>,
        "kiosk",
        Kind::Feature,
        Absence::Nothing("off"),
        "A kiosk.",
    ),
    Field::of(
        None::<&Option<String>>,
        "users",
        Kind::List,
        Absence::Nothing("none"),
        "Its people.",
    ),
];

#[test]
fn each_absence_no_kind_explains_is_found_and_each_one_its_kind_explains_passes() {
    // The breakers and passers of the invariant above: a field of each
    // kind, described with an absence its class does not explain, is found
    // -- FileCopy.owner's `root` among them -- and described with one it
    // explains passes. Technique: mutation of fixture types' descriptions.
    for field in &BREAKERS {
        let block = Block {
            name: "Fixture",
            help: "A fixture.",
            closed: true,
            fields: std::slice::from_ref(field),
        };
        assert_eq!(
            unexplained(&[&block]),
            [format!("Fixture.{}", field.key)],
            "a {} whose absence is {:?}",
            field.kind.word(),
            field.absence
        );
    }
    let block = Block {
        name: "Fixture",
        help: "A fixture.",
        closed: true,
        fields: &PASSERS,
    };
    assert_eq!(unexplained(&[&block]), Vec::<String>::new());
}

#[test]
fn a_choice_says_what_atomos_recommends_where_it_recommends_one_and_nothing_else_does() {
    // Requirement: decision 0100, rules.md D2 and D7 -- a choice is written
    // where it applies, and its refusal proposes what atomos recommends;
    // nothing but a choice has a recommendation. Technique: invariant over
    // every path, against what each absence says. Oracle: the absence's
    // own words, "... is recommended"; that each recommendation reads as
    // its field's value is the generated document's, which writes it.
    for file in File::ALL {
        for path in registry().paths(file) {
            let field = path.field;
            let says = field.absence.to_string().contains(" recommended");
            assert_eq!(
                field.recommend.is_some(),
                field.kind == Kind::Choice && says,
                "{}: {}",
                file.word(),
                path.path
            );
        }
    }
    let keyboard = registry()
        .paths(File::Machine)
        .into_iter()
        .find(|path| path.path == "keyboard")
        .and_then(|path| path.field.recommend)
        .expect("a recommended keyboard");
    assert_eq!(keyboard(), atomos_config::choices::KEYBOARD);
}

#[test]
fn every_key_of_the_schema_is_a_word_of_the_rules() {
    // Requirement: rules.md "Words" and "The glossary" -- every key a whole
    // English word in snake_case, none the glossary names as the one not
    // to use, no flag named negatively. Technique: invariant over every
    // path of the registry. Oracle: the glossary's list.
    let paths = checks::every_path();
    assert_eq!(
        checks::unruly_keys(paths.iter().map(String::as_str)),
        Vec::<String>::new()
    );
}

#[test]
fn a_key_that_is_no_word_of_the_rules_is_found() {
    // The breakers of the invariant above, and its passer.
    let found = checks::unruly_keys([
        "networks.ip",
        "enable_dhcp",
        "pools.datasetName",
        "use_feeds",
        "a__b",
        "2fa",
        "users.no_shell",
    ]);
    assert_eq!(found.len(), 7, "{found:?}");
    assert_eq!(
        checks::unruly_keys(["networks.address", "users.shell", "use", "tests.http2"]),
        Vec::<String>::new()
    );
}

#[test]
fn every_field_is_derived_into_an_expectation_or_listed_as_unassertable() {
    // Requirement: CONTRIBUTING §7 -- every field of the schema produces an
    // expectation, which carries its path as the place a failure points
    // at, or is listed with a reason in docs/unassertable-schema-fields.md;
    // a field in neither is a silent gap. Technique: coverage of every
    // path of the registry. Oracle: the derivation's string literals.
    let claimed = checks::claimed_under(&crate_dir().join("src/expectations"));
    let table =
        std::fs::read_to_string(crate_dir().join("../../docs/unassertable-schema-fields.md"))
            .expect("the table of fields nothing asserts");
    let exempt = checks::exempted(&table);
    assert_eq!(
        checks::unclaimed(&checks::every_path(), &claimed, &exempt),
        Vec::<String>::new(),
        "derive an expectation that names the path, or list it with its reason in \
         docs/unassertable-schema-fields.md"
    );
}

#[test]
fn a_field_neither_claimed_nor_exempted_is_found() {
    // The breakers and the passer of the coverage above: a path named only
    // in part, in a comment's backticks or by a reason is no claim.
    let literals = checks::literals(
        "let a = \"kiosk.command\"; // \"tests.on\"\nlet b = \"say \\\"files.to\\\" \\\n more\";",
    );
    assert_eq!(
        literals,
        [
            "kiosk.command",
            "tests.on",
            "say \\\"files.to\\\" \\\n more"
        ]
    );
    let exempt = checks::exempted(
        "| Field | Why |\n| --- | --- |\n| `links`, `links.peers` | `links.port` is claimed |\n",
    );
    assert_eq!(
        exempt.into_iter().collect::<Vec<_>>(),
        ["links", "links.peers"]
    );
    let paths: std::collections::BTreeSet<String> =
        ["kiosk.command", "files.to", "links.port", "links"]
            .map(str::to_owned)
            .into();
    let claimed = literals.into_iter().collect();
    let exempt = checks::exempted("| `links` | a block |\n");
    assert_eq!(
        checks::unclaimed(&paths, &claimed, &exempt),
        ["files.to", "links.port"]
    );
}

#[test]
fn the_crate_s_clippy_list_is_the_workspace_s_and_its_own_beside_it() {
    // Requirement: M3.56 -- `disallowed_methods` in atomos-config denies
    // filling in a field's absence; clippy reads the nearest clippy.toml
    // alone, so the crate's repeats the workspace's. Technique: the file
    // compared with the workspace's, its own entries before the list's end.
    let workspace = std::fs::read_to_string(crate_dir().join("../../clippy.toml"))
        .expect("the workspace's clippy.toml");
    let own =
        std::fs::read_to_string(crate_dir().join("clippy.toml")).expect("the crate's clippy.toml");
    let Some(kept) = workspace.strip_suffix("]\n") else {
        panic!("the workspace's clippy.toml ends with its list of methods");
    };
    let Some(added) = own.strip_prefix(kept) else {
        panic!("the crate's clippy.toml does not begin with the workspace's");
    };
    for method in [
        "core::option::Option::unwrap_or\"",
        "core::option::Option::unwrap_or_else\"",
    ] {
        assert!(added.contains(method), "{method} is not denied");
    }
}
