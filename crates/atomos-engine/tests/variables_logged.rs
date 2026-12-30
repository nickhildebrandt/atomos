// SPDX-License-Identifier: Apache-2.0

//! The log of the resolution phase, in a binary whose every test opens its
//! capture as its first act.
//!
//! `tracing` keeps one answer per statement for the whole process, whether
//! anyone listens to it, and while the process knows a single log it asks
//! the reaching thread's log alone, under no lock (tracing-core's
//! `Rebuilder::JustOne`): a test that reached the resolution's statement
//! first, beside this one's opening capture, could store "never" after the
//! capture's own answer, and every line of that statement went unheard
//! (atomos-testkit `tests/heard_first.rs` forces that order). Once a capture
//! is open the process knows two logs for good -- the test kit's
//! `UNHEARD` and the capture's -- and no statement is answered so. Here no
//! thread reaches a statement before its test's capture is open, so the
//! window never opens; in `variables.rs` beside the other tests it did.

use atomos_engine::variables;

/// Verifies: REQ-BUILD-717. Technique: equivalence partitioning over a
/// variable's origin -- a literal, a file, a command -- with a build from
/// a record and without. Oracle: REQ-BUILD-717 -- no
/// value of a variable goes into a log line; each is named, with where it
/// came from and how it was had.
#[test]
fn the_log_names_each_variable_and_where_it_came_from_and_never_its_value() {
    let heard = atomos_testkit::heard::listen();
    let place = tempfile::Builder::new()
        .prefix("atomos-variables-logged-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let directory = place.path();
    let source = "\
variables:
  - name: logged-literal
    value: literal-value-qx7
  - name: logged-file
    file: SECRET
  - name: logged-command
    command: [/usr/bin/printf, '%s%s', command-, value-qx7]
";
    std::fs::write(directory.join("SECRET"), "file-value-qx7\n").expect("the file");
    let declared =
        || atomos_config::schema::variables::declared("gw.yaml", source).expect("the list reads");
    let resolved = variables::resolve("gw.yaml", &declared(), directory, None)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let record: Vec<_> = resolved
        .how
        .iter()
        .map(|filled| variables::written("gw.yaml", filled))
        .collect();
    variables::resolve("gw.yaml", &declared(), directory, Some(&record))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let logged: Vec<String> = heard
        .heard()
        .into_iter()
        .map(|(_, line)| line)
        .filter(|line| line.contains("logged-"))
        .collect();
    let said = |start: &str| logged.iter().filter(|line| line.starts_with(start)).count();
    let printf = "/usr/bin/printf %s%s command- value-qx7";
    for (start, times) in [
        ("the variable logged-literal: a literal, in ".to_owned(), 2),
        (
            "the variable logged-file: read from the file SECRET, in ".to_owned(),
            1,
        ),
        (
            "the variable logged-file: read from the file SECRET, held to the record's SHA-256, \
             in "
            .to_owned(),
            1,
        ),
        (
            format!("the variable logged-command: printed by {printf}, in "),
            1,
        ),
        (
            format!(
                "the variable logged-command: taken from the record, as {printf} printed it, in "
            ),
            1,
        ),
    ] {
        assert_eq!(said(&start), times, "{start}: {logged:#?}");
    }
    // The command's arguments are where it came from; what it printed, its
    // value, is said in no line -- nor the literal's or the file's.
    for value in ["literal-value-qx7", "file-value-qx7", "command-value-qx7"] {
        assert!(
            !logged.iter().any(|line| line.contains(value)),
            "{value}: {logged:#?}"
        );
    }
    // And the record names the file by its digest alone.
    assert_eq!(
        record
            .iter()
            .map(|one| (one.name.as_str(), one.value.clone()))
            .collect::<Vec<_>>(),
        [
            ("logged-literal", atomos_json::json!("literal-value-qx7")),
            ("logged-file", atomos_json::Value::Null),
            ("logged-command", atomos_json::json!("command-value-qx7")),
        ]
    );
}
