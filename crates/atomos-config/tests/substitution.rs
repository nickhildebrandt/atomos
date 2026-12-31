// SPDX-License-Identifier: Apache-2.0

//! `${name}` substituted on the file read as YAML, never on its text
//! (decision 0282 section 4, T1-T5; Q-270; roadmap M3.1).
//!
//! Each test names the rule it holds, its technique and its oracle. The
//! values are given as the build's resolution phase gives them
//! (`substitution::Scope`); resolving them is `atomos-engine`'s, and tested
//! there.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use atomos_config::error::Error;
use atomos_config::schema::variables::Datum;
use atomos_config::substitution::{Inherited, Scope, Values, read};
use atomos_json::{Value as Json, json};
use proptest::prelude::*;

/// The machine's file the tests read.
const FILE: &str = "gw.atomos.yaml";

/// Values by name.
fn values(pairs: &[(&str, Datum)]) -> Values {
    pairs
        .iter()
        .map(|(name, datum)| ((*name).to_owned(), datum.clone()))
        .collect()
}

/// `source` read into a generic value with `own` its variables' values.
fn substituted(source: &str, own: &Values) -> Result<(Json, BTreeSet<String>), Error> {
    read::<Json>(
        FILE,
        source,
        &Scope {
            own: Some(own),
            project: None,
        },
    )
}

/// The declaration of each of `names`, as a file writes it before its other
/// lines.
fn declaring(names: &[&str]) -> String {
    let mut text = "variables:\n".to_owned();
    for name in names {
        let _ = write!(text, "  - name: {name}\n    value: x\n");
    }
    text
}

/// What `source` reads as, its variables left out.
fn without_variables(source: &str, own: &Values) -> Json {
    let (mut read, _) =
        substituted(source, own).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    if let Json::Object(map) = &mut read {
        map.remove("variables");
    }
    read
}

/// The refusal of `source` as a field's.
fn refusal_of(source: &str, own: &Values) -> atomos_config::error::Invalid {
    match substituted(source, own) {
        Err(Error::Invalid(invalid)) => *invalid,
        other => panic!("not refused for a field: {other:?}"),
    }
}

fn list_of_ports() -> Datum {
    Datum::List(vec![
        Datum::Text("tcp/80".to_owned()),
        Datum::Text("tcp/443".to_owned()),
    ])
}

#[test]
fn a_whole_value_takes_its_variable_s_value_with_its_kind() {
    // T2; technique: partition over the six kinds a value is, written plain
    // and in either quotes; oracle: the value as data, its kind kept.
    let own = values(&[
        ("t", Datum::Text("2.4.1".to_owned())),
        ("i", Datum::Number(8080)),
        ("d", Datum::Decimal(2.5)),
        ("b", Datum::Truth(true)),
        ("l", list_of_ports()),
        (
            "m",
            Datum::Table(BTreeMap::from([("k".to_owned(), Datum::Number(1))])),
        ),
    ]);
    let source = format!(
        "{}t: ${{t}}\ni: ${{i}}\nd: '${{d}}'\nb: \"${{b}}\"\nl: ${{l}}\nm: ${{m}}\nin: [\"${{i}}\", \
         '${{l}}']\n",
        declaring(&["t", "i", "d", "b", "l", "m"])
    );
    assert_eq!(
        without_variables(&source, &own),
        json!({
            "t": "2.4.1", "i": 8080, "d": 2.5, "b": true,
            "l": ["tcp/80", "tcp/443"], "m": {"k": 1},
            "in": [8080, ["tcp/80", "tcp/443"]],
        })
    );
}

#[test]
fn inside_text_a_variable_is_its_text_and_a_number_or_truth_its_written_form() {
    // T2; technique: partition (text, whole number, decimal, truth, several
    // in one text, a literal block); oracle: the form each prints as.
    let own = values(&[
        ("t", Datum::Text("gw".to_owned())),
        ("i", Datum::Number(-3)),
        ("d", Datum::Decimal(2.0)),
        ("b", Datum::Truth(false)),
    ]);
    let source = format!(
        "{}a: ${{t}}-${{i}}-${{d}}-${{b}}\nb: \"[${{t}}]\"\nc: |\n  ${{t}}\n  ${{i}}\n",
        declaring(&["t", "i", "d", "b"])
    );
    assert_eq!(
        without_variables(&source, &own),
        json!({"a": "gw--3-2.0-false", "b": "[gw]", "c": "gw\n-3\n"})
    );
}

#[test]
fn text_put_together_from_numbers_is_text_and_refused_where_a_number_goes() {
    // T2: what a splice makes is text, whatever it reads as. Technique:
    // boundary (two numbers side by side); oracle: the reader's refusal of
    // text where a number goes, at the `${`.
    #[derive(Debug, serde::Deserialize)]
    #[expect(dead_code, reason = "read only to be refused")]
    struct Port {
        port: u16,
    }
    let own = values(&[("a", Datum::Number(80)), ("b", Datum::Number(80))]);
    let source = format!("{}port: ${{a}}${{b}}\n", declaring(&["a", "b"]));
    let error = read::<Port>(
        FILE,
        &source,
        &Scope {
            own: Some(&own),
            project: None,
        },
    )
    .expect_err("text is no port");
    let said = error.to_string();
    assert!(said.starts_with("gw.atomos.yaml:6:7:"), "{said}");
    assert!(said.contains("found text"), "{said}");
    assert!(!said.contains("quotes"), "{said}");
}

#[test]
fn a_refusal_of_a_value_put_in_names_its_opening_and_the_variable() {
    // T5; technique: error guessing (a list where a number goes); oracle:
    // the `${`'s line and column, and the variable's name.
    #[derive(Debug, serde::Deserialize)]
    #[expect(dead_code, reason = "read only to be refused")]
    struct Port {
        port: u16,
    }
    let own = values(&[("ports", list_of_ports())]);
    let source = format!("{}port: \"${{ports}}\"\n", declaring(&["ports"]));
    let said = read::<Port>(
        FILE,
        &source,
        &Scope {
            own: Some(&own),
            project: None,
        },
    )
    .expect_err("a list is no port")
    .to_string();
    assert!(said.starts_with("gw.atomos.yaml:4:8:"), "{said}");
    assert!(said.contains("`${ports}` put in here"), "{said}");
}

#[test]
fn a_list_or_a_table_inside_text_is_refused_at_its_opening() {
    // T2; technique: partition (list, table) and boundary (first and later
    // in a text); oracle: the `${`'s line and column.
    let own = values(&[
        ("l", list_of_ports()),
        ("m", Datum::Table(BTreeMap::new())),
        ("t", Datum::Text("x".to_owned())),
    ]);
    for (line, column, kind) in [
        ("a: x${l}\n", 5, "a list"),
        ("a: ${t} ${m}\n", 9, "a table"),
    ] {
        let error = refusal_of(&format!("{}{line}", declaring(&["l", "m", "t"])), &own);
        assert_eq!(error.field, "a");
        assert_eq!(error.problem, format!("{kind} put into text"));
        assert_eq!((error.location.line, error.location.column), (8, column));
    }
    // In a literal block, behind a header whose comment holds a `${` of its
    // own: the place is the text's `${`, not the comment's.
    let error = refusal_of(
        &format!(
            "{}a: | # see ${{t}}\n  ${{t}} ${{l}}\n",
            declaring(&["l", "m", "t"])
        ),
        &own,
    );
    assert_eq!(error.problem, "a list put into text");
    assert_eq!((error.location.line, error.location.column), (9, 8));
}

#[test]
fn a_reference_inside_brackets_is_quoted_and_keeps_its_kind() {
    // T2 within YAML's flow collections, as the schema's README says;
    // technique: partition (plain, quoted, in `[ ]` and in `{ }`); oracle:
    // the plain form does not read, the quoted one is the whole value.
    let own = values(&[("i", Datum::Number(8080))]);
    for plain in ["p: [${i}]\n", "p: {k: ${i}}\n"] {
        assert!(
            substituted(&format!("{}{plain}", declaring(&["i"])), &own).is_err(),
            "{plain}"
        );
    }
    assert_eq!(
        without_variables(
            &format!("{}p: [\"${{i}}\"]\nq: {{k: '${{i}}'}}\n", declaring(&["i"])),
            &own
        ),
        json!({"p": [8080], "q": {"k": 8080}})
    );
}

#[test]
fn a_doubled_dollar_before_a_brace_is_the_characters_and_nothing_else_is_an_escape() {
    // T2's escape; technique: partition and boundary (`$${`, `$$`, a lone
    // `$`, a hash's `$6$`, three dollars); oracle: the text as specified.
    let own = values(&[("v", Datum::Text("x".to_owned()))]);
    let source = format!(
        "{}a: $${{v}}\nb: $$v $ $6$salt$hash\nc: $$${{v}}\nd: \"$${{v}} ${{v}}\"\n",
        declaring(&["v"])
    );
    assert_eq!(
        without_variables(&source, &own),
        json!({"a": "${v}", "b": "$$v $ $6$salt$hash", "c": "$${v}", "d": "${v} x"})
    );
}

#[test]
fn a_key_is_never_substituted() {
    // T2; technique: partition (a key, its value); oracle: the key as
    // written.
    let own = values(&[("v", Datum::Text("x".to_owned()))]);
    let source = format!("{}m:\n  ${{v}}: ${{v}}\n", declaring(&["v"]));
    assert_eq!(
        without_variables(&source, &own),
        json!({"m": {"${v}": "x"}})
    );
}

#[test]
fn an_opening_that_begins_no_variable_is_refused_at_it() {
    // T2/T5; technique: partition of malformed openings; oracle: the
    // `${`'s place and, where it is short and could be a name, its text.
    let own = values(&[("v", Datum::Text("x".to_owned()))]);
    for (value, column, found) in [
        ("x ${}", 6, "`${}`"),
        ("${Release}", 4, "`${Release}`"),
        ("${my_value}", 4, "`${my_value}`"),
        ("${v", 4, "`${` with no name and `}` after it"),
        ("${v} ${a b}", 9, "`${` with no name and `}` after it"),
    ] {
        let error = refusal_of(&format!("{}a: {value}\n", declaring(&["v"])), &own);
        assert_eq!(error.problem, "a `${` that begins no variable", "{value}");
        assert_eq!(error.found, found, "{value}");
        assert_eq!(
            (error.location.line, error.location.column),
            (4, column),
            "{value}"
        );
    }
}

#[test]
fn a_field_written_as_it_is_takes_no_variable() {
    // T6; technique: equivalence partitioning (the field whole, quoted,
    // inside text; a field beside it; the characters escaped); oracle:
    // decision 0352 and the refusal's place.
    let own = values(&[("ends", Datum::Text("2027-01-31".to_owned()))]);
    for (value, column) in [("${ends}", 12), ("\"${ends}\"", 13), ("day ${ends}", 16)] {
        let source = format!(
            "{}diagnostics:\n  debug: [everything]\n  expires: {value}\n",
            declaring(&["ends"])
        );
        let error = refusal_of(&source, &own);
        assert_eq!(error.field, "diagnostics.expires", "{value}");
        assert_eq!(
            error.problem, "a variable in a field written as it is",
            "{value}"
        );
        assert_eq!(error.found, "`${ends}`", "{value}");
        assert_eq!(
            (error.location.line, error.location.column),
            (6, column),
            "{value}"
        );
    }
    // Beside it a variable is put in, an entry of `debug`'s list; the
    // characters `${` are no variable.
    let read = without_variables(
        &format!(
            "{}diagnostics:\n  debug: [\"${{ends}}\"]\n  expires: $${{ends}}\n",
            declaring(&["ends"])
        ),
        &own,
    );
    assert_eq!(
        read,
        json!({"diagnostics": {"debug": ["2027-01-31"], "expires": "${ends}"}})
    );
}

#[test]
fn a_name_nobody_declared_is_refused_with_the_names_near_it() {
    // T5; technique: error guessing (a misspelling, a name far from any);
    // oracle: `near::nearest`'s answer in the remedy.
    let own = values(&[("release", Datum::Text("1".to_owned()))]);
    let near = refusal_of(
        &format!("{}a: ${{relase}}\n", declaring(&["release"])),
        &own,
    );
    assert_eq!(near.problem, "a variable no file declares here");
    assert_eq!(near.remedy, "did you mean `${release}`?");
    assert_eq!((near.location.line, near.location.column), (4, 4));
    // As near as each other: every one of them is said.
    let both = values(&[
        ("ab", Datum::Text("1".to_owned())),
        ("ac", Datum::Text("2".to_owned())),
    ]);
    let several = refusal_of(&format!("{}a: ${{aa}}\n", declaring(&["ab", "ac"])), &both);
    assert_eq!(several.remedy, "did you mean one of `${ab}`, `${ac}`?");
    let far = refusal_of(&format!("{}a: ${{zzz}}\n", declaring(&["release"])), &own);
    assert!(
        far.remedy.contains("declare it under `variables`"),
        "{}",
        far.remedy
    );
    assert!(far.expected.contains("release"), "{}", far.expected);
    let none = refusal_of("a: ${zzz}\n", &Values::new());
    assert!(
        none.expected.contains("of which there is none"),
        "{}",
        none.expected
    );
}

#[test]
fn a_declared_variable_read_without_its_value_is_refused_where_it_is_used() {
    // T4/§14b; technique: state (declared, not resolved); oracle: the
    // refusal names the declaration's line.
    let error = match read::<Json>(
        FILE,
        &format!("{}a: ${{v}}\n", declaring(&["v"])),
        &Scope::default(),
    ) {
        Err(Error::Invalid(invalid)) => invalid,
        other => panic!("{other:?}"),
    };
    assert_eq!(error.problem, "a variable whose value was not resolved");
    assert!(error.expected.contains("line 2"), "{}", error.expected);
}

#[test]
fn what_a_value_holds_is_never_substituted_again() {
    // T3; technique: error guessing (a value holding an opening, a
    // template's tags, a key's colon); oracle: the value's text, unchanged,
    // as a whole value and inside text alike.
    let held = "${v} {{ v }} {% if true %} $${v}\nkey: value\n- item";
    let own = values(&[
        ("v", Datum::Text("never".to_owned())),
        ("w", Datum::Text(held.to_owned())),
        ("l", Datum::List(vec![Datum::Text("${v}".to_owned())])),
    ]);
    let source = format!(
        "{}a: ${{w}}\nb: <${{w}}>\nc: ${{l}}\n",
        declaring(&["v", "w", "l"])
    );
    assert_eq!(
        without_variables(&source, &own),
        json!({"a": held, "b": format!("<{held}>"), "c": ["${v}"]})
    );
}

#[test]
fn the_names_a_file_used_are_said() {
    // T4's unused check reads these. Technique: state; oracle: the names
    // written.
    let own = values(&[("a", Datum::Number(1)), ("b", Datum::Number(2))]);
    let (_, used) =
        substituted(&format!("{}x: ${{a}}\n", declaring(&["a", "b"])), &own).expect("reads");
    assert_eq!(used, BTreeSet::from(["a".to_owned()]));
}

#[test]
fn values_past_what_a_file_holds_are_refused_before_they_are_made() {
    // A bound (the reader's own, MOST_VALUES); technique: boundary; oracle:
    // the refusal at the `${` that passes it.
    let many = Datum::List(vec![Datum::Number(0); 300_000]);
    let own = values(&[("l", many)]);
    let mut source = declaring(&["l"]);
    for key in 0..4 {
        let _ = writeln!(source, "k{key}: ${{l}}");
    }
    let error = refusal_of(&source, &own);
    assert_eq!(error.problem, "a value past what a file holds");
    assert_eq!(error.field, "k3");
    assert_eq!(error.location.line, 7);
    // Three of them are within it.
    source.truncate(source.rfind("k3").expect("the fourth"));
    substituted(&source, &own).expect("within the bound");
}

#[test]
fn text_spliced_past_what_a_file_holds_is_refused_before_it_is_made() {
    // A bound (the reader's own, MOST_BYTES), counted splice by splice so
    // that no text grows past it first; technique: boundary (as many
    // splices of a MiB as the bound holds, and one more); oracle: read, and
    // refused at the `${` that passes it.
    let mebibyte = Datum::Text("x".repeat(1 << 20));
    let own = values(&[("v", mebibyte)]);
    let splices = atomos_yaml::MOST_BYTES >> 20;
    let source = |count: usize| format!("{}a: {}\n", declaring(&["v"]), "${v}".repeat(count));
    substituted(&source(splices), &own).expect("within the bound");
    let error = refusal_of(&source(splices + 1), &own);
    assert_eq!(error.problem, "a value past what a file holds");
    assert_eq!(
        (error.location.line, error.location.column),
        (4, 4 + 4 * u64::try_from(splices).expect("a few"))
    );
}

#[test]
fn a_value_nested_past_what_a_file_holds_is_refused() {
    // A bound (the reader's own, MOST_DEPTH); technique: boundary (a list
    // nested as deep as the bound, put in one level down); oracle: the
    // refusal of the value.
    let mut deep = Datum::Number(0);
    for _ in 0..atomos_yaml::MOST_DEPTH {
        deep = Datum::List(vec![deep]);
    }
    let own = values(&[("d", deep)]);
    let error = refusal_of(&format!("{}a: ${{d}}\n", declaring(&["d"])), &own);
    assert_eq!(error.problem, "a value past what a file holds");
}

/// A project of one machine, `gw`, with `variables` its own, and the
/// machine's file `machine`: both read with `values` for their variables,
/// and assembled.
fn project_and_machine(
    project_variables: &str,
    project_values: &Values,
    machine: &str,
    machine_values: &Values,
) -> Result<atomos_config::schema::Config, Error> {
    use atomos_config::project;
    // The organisation and the title a project a person wrote has (Q-504),
    // after the variables, whose lines stay where they are.
    let project_source = format!(
        "{}{project_variables}organisation: Example Studio\ntitle: The studio's \
         gateway\nlanguage: en\n",
        project::alone_s("gw")
    );
    let read = project::read_with(
        project::FILE,
        &project_source,
        &Scope {
            own: Some(project_values),
            project: None,
        },
    )?;
    let machine_source =
        format!("target: installation\nkeyboard: us\nlocale: C.UTF-8\nsleep: allowed\n{machine}");
    let file = project::image_with(
        FILE,
        &machine_source,
        &Scope {
            own: Some(machine_values),
            project: Some(Inherited {
                file: project::FILE,
                declared: &read.variables,
                values: project_values,
            }),
        },
    )?;
    let mut assembled = project::assemble_every(
        &read,
        project::FILE,
        vec![(&read.machines[0], FILE.to_owned(), file)],
    )?;
    Ok(assembled.remove(0).2)
}

#[test]
fn a_project_s_variable_is_known_in_its_machine_s_file() {
    // T4; technique: state (declared in the project, used in a machine's
    // file); oracle: the machine's description.
    let project_values = values(&[("release", Datum::Text("2.4.1".to_owned()))]);
    let config = project_and_machine(
        "variables:\n  - name: release\n    value: 2.4.1\n",
        &project_values,
        "variables:\n  - name: revision\n    value: x\ndescription: \"gw ${release} (${revision})\"\n",
        &values(&[("revision", Datum::Text("85b6c9c".to_owned()))]),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        config.description.map(|description| description.value),
        Some("gw 2.4.1 (85b6c9c)".to_owned())
    );
}

#[test]
fn a_misspelt_name_in_a_machine_s_file_is_told_the_project_s_name_near_it() {
    // T4/T5; technique: error guessing (a project's name misspelt in a
    // machine's file); oracle: the remedy names the project's variable.
    let project_values = values(&[("release", Datum::Text("2.4.1".to_owned()))]);
    let Err(Error::Invalid(error)) = project_and_machine(
        "variables:\n  - name: release\n    value: 2.4.1\n",
        &project_values,
        "description: \"gw ${relase}\"\n",
        &Values::new(),
    ) else {
        panic!("a name nobody declared");
    };
    assert_eq!(error.problem, "a variable no file declares here");
    assert_eq!(error.remedy, "did you mean `${release}`?");
}

#[test]
fn a_name_the_project_and_a_machine_both_declare_is_refused_naming_both() {
    // T4 (no shadowing, no override); technique: state; oracle: both lines.
    let both = values(&[("release", Datum::Number(1))]);
    let Err(Error::Invalid(error)) = project_and_machine(
        "variables:\n  - name: release\n    value: 1\n",
        &both,
        "variables:\n  - name: release\n    value: 2\ndescription: ${release}\n",
        &both,
    ) else {
        panic!("one name, one value");
    };
    assert_eq!(error.path, FILE);
    assert_eq!(error.location.line, 6);
    assert_eq!(error.problem, "a name a variable of the project has");
    assert!(
        error
            .found
            .contains("atomos.project.yaml at line 12, column 11"),
        "{}",
        error.found
    );
}

#[test]
fn a_variable_nothing_uses_is_refused_at_its_name() {
    // T4; technique: partition (a machine's, a project's); oracle: the
    // refusal at the unused variable's name.
    let none = Values::new();
    let one = values(&[("spare", Datum::Number(1))]);
    let Err(Error::Invalid(machine)) = project_and_machine(
        "",
        &none,
        "variables:\n  - name: spare\n    value: 1\n",
        &one,
    ) else {
        panic!("a machine's variable nothing uses");
    };
    assert_eq!((machine.path.as_str(), machine.location.line), (FILE, 6));
    assert_eq!(machine.problem, "a variable nothing uses");
    let Err(Error::Invalid(project)) = project_and_machine(
        "variables:\n  - name: spare\n    value: 1\n",
        &one,
        "",
        &none,
    ) else {
        panic!("a project's variable nothing uses");
    };
    assert_eq!(project.path, atomos_config::project::FILE);
    assert_eq!(project.location.line, 12);
    assert!(
        project.expected.contains("any machine's file"),
        "{}",
        project.expected
    );
}

#[test]
fn a_project_s_variable_is_unused_only_once_every_machine_is_read() {
    // T4; technique: state over which of a project's two machines are
    // read (the one that does not use the project's variable alone, both,
    // both with neither using it); oracle: assembled, assembled, refused at
    // the variable's name -- only every machine read can say nothing uses
    // it.
    use atomos_config::project;
    let declared = "variables:\n  - name: release\n    value: 2.4.1\n";
    let project_source = format!(
        "name: two\nsites:\n  - name: office\n    timezone: UTC\n    people: 1\nmachines:\n  - \
         name: a\n    instances: one\n  - name: b\n    instances: one\nretention:\n  \
         security_evidence: 90d\n{declared}organisation: Example Studio\ntitle: Two \
         machines\nlanguage: en\n"
    );
    let project_values = values(&[("release", Datum::Text("2.4.1".to_owned()))]);
    let read = project::read_with(
        project::FILE,
        &project_source,
        &Scope {
            own: Some(&project_values),
            project: None,
        },
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let none = Values::new();
    let machine = |name: &str, rest: &str| {
        let at = format!("{name}.atomos.yaml");
        let file = project::image_with(
            &at,
            &format!("target: installation\nkeyboard: us\nlocale: C.UTF-8\nsleep: allowed\n{rest}"),
            &Scope {
                own: Some(&none),
                project: Some(Inherited {
                    file: project::FILE,
                    declared: &read.variables,
                    values: &project_values,
                }),
            },
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        (at, file)
    };
    let entry = |name: &str| {
        read.machines
            .iter()
            .find(|entry| entry.name.value == name)
            .expect("an entry")
    };
    let assembled = |files: Vec<(&str, &str)>| {
        project::assemble_every(
            &read,
            project::FILE,
            files
                .into_iter()
                .map(|(name, rest)| {
                    let (at, file) = machine(name, rest);
                    (entry(name), at, file)
                })
                .collect(),
        )
    };
    let uses = "description: \"b ${release}\"\n";
    assert!(assembled(vec![("a", "")]).is_ok(), "a alone");
    assert!(assembled(vec![("a", ""), ("b", uses)]).is_ok(), "both");
    let Err(Error::Invalid(refused)) = assembled(vec![("a", ""), ("b", "")]) else {
        panic!("both read, neither using it");
    };
    assert_eq!(
        (refused.path.as_str(), refused.problem.as_str()),
        (project::FILE, "a variable nothing uses")
    );
    assert_eq!(refused.location.line, 14);
}

#[test]
fn a_machine_s_variable_is_not_known_in_its_project_s_file() {
    // T4: a machine's file's variables are that file's alone. Technique:
    // state; oracle: the project's `${name}` refused as unknown.
    let error = match atomos_config::project::read_with(
        atomos_config::project::FILE,
        &format!(
            "{}description: ${{revision}}\n",
            atomos_config::project::alone_s("gw")
        ),
        &Scope::default(),
    ) {
        Err(Error::Invalid(invalid)) => invalid,
        other => panic!("{other:?}"),
    };
    assert_eq!(error.problem, "a variable no file declares here");
}

/// A piece of a YAML skeleton: where a value can stand.
#[derive(Debug, Clone)]
enum Skeleton {
    /// A whole value: `${v}`, plain or in double quotes.
    Whole(bool),
    /// `${v}` inside text, plain.
    Inside,
    /// A list of pieces, in a block.
    List(Vec<Skeleton>),
    /// A table of pieces, in a block, keyed `k0`, `k1`...
    Table(Vec<Skeleton>),
}

/// `skeleton` written at `indent`, after a key or a `- ` already written.
fn skeleton_written(skeleton: &Skeleton, indent: usize, text: &mut String) {
    let pad = " ".repeat(indent);
    match skeleton {
        Skeleton::Whole(false) => text.push_str(" ${v}\n"),
        Skeleton::Whole(true) => text.push_str(" \"${v}\"\n"),
        Skeleton::Inside => text.push_str(" a${v}b\n"),
        Skeleton::List(items) if items.is_empty() => text.push_str(" []\n"),
        Skeleton::Table(entries) if entries.is_empty() => text.push_str(" {}\n"),
        Skeleton::List(items) => {
            text.push('\n');
            for item in items {
                let _ = write!(text, "{pad}  -");
                skeleton_written(item, indent + 4, text);
            }
        }
        Skeleton::Table(entries) => {
            text.push('\n');
            for (index, entry) in entries.iter().enumerate() {
                let _ = write!(text, "{pad}  k{index}:");
                skeleton_written(entry, indent + 2, text);
            }
        }
    }
}

/// What `skeleton` reads as where `v` is `value`: the oracle -- the
/// skeleton's own shape, a whole value the value itself, text around it
/// the text with the value in it.
fn shape_of(skeleton: &Skeleton, value: &str) -> Json {
    match skeleton {
        Skeleton::Whole(_) => Json::String(value.to_owned()),
        Skeleton::Inside => Json::String(format!("a{value}b")),
        Skeleton::List(items) => {
            Json::Array(items.iter().map(|item| shape_of(item, value)).collect())
        }
        Skeleton::Table(entries) => Json::Object(
            entries
                .iter()
                .enumerate()
                .map(|(index, entry)| (format!("k{index}"), shape_of(entry, value)))
                .collect(),
        ),
    }
}

fn skeleton() -> impl Strategy<Value = Skeleton> {
    let leaf = prop_oneof![
        any::<bool>().prop_map(Skeleton::Whole),
        Just(Skeleton::Inside),
    ];
    leaf.prop_recursive(4, 24, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(Skeleton::List),
            prop::collection::vec(inner, 0..4).prop_map(Skeleton::Table),
        ]
    })
}

/// Text built of what makes YAML's structure, and anything else.
fn hostile() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop_oneof![
            Just("\n".to_owned()),
            Just(": ".to_owned()),
            Just("- ".to_owned()),
            Just("#".to_owned()),
            Just("'".to_owned()),
            Just("\"".to_owned()),
            Just("{%".to_owned()),
            Just("{{".to_owned()),
            Just("${v}".to_owned()),
            Just("$${".to_owned()),
            Just("[".to_owned()),
            Just("{".to_owned()),
            Just("|".to_owned()),
            Just("&a *a !!str".to_owned()),
            Just("---".to_owned()),
            "\\PC{0,4}",
        ],
        0..12,
    )
    .prop_map(|pieces| pieces.concat())
}

proptest! {
    // More than the tier's count: the value put in is the one input from
    // outside the file, and a case is read in memory.
    #![proptest_config(atomos_testkit::properties::with_cases(512))]

    /// T1/T2/T3: whatever a value holds, the file read with it put in has
    /// the shape the file has -- every whole value the value, every text
    /// with the value in it, nothing more, nothing less. Technique:
    /// property; oracle: the skeleton's own shape.
    #[test]
    fn any_value_put_in_anywhere_leaves_the_file_s_shape_as_written(
        skeleton in skeleton(),
        value in hostile(),
    ) {
        let mut source = declaring(&["v"]);
        source.push_str("root:");
        skeleton_written(&skeleton, 0, &mut source);
        let own = values(&[("v", Datum::Text(value.clone()))]);
        let read = without_variables(&source, &own);
        prop_assert_eq!(read, json!({ "root": shape_of(&skeleton, &value) }));
    }
}

/// Verifies: REQ-CONFIG-724. Technique: partition over where a value not
/// run stands -- the whole of a value, inside text beside a value that
/// was run, two in one text beside an escaped `$${`, in the `variables`
/// list itself, and not at all -- and over a `${` that begins no variable.
/// Oracle: the places `read` puts each value in at, its scalar's first
/// `${`, and the field as a refusal names it (T2, T3).
#[test]
fn every_place_a_value_not_run_stands_is_found_where_a_refusal_of_it_is_said() {
    use atomos_config::substitution::{Standing, standing};
    let names: BTreeSet<String> = ["release", "port"].map(str::to_owned).into();
    let source = "\
variables:
  - name: release
    command: [/usr/bin/git, describe]
  - name: kept
    value: x
description: \"${kept} at ${release}\"
users:
  - name: nick
    uid: ${port}
    comment: \"${release}-${port} $${release}\"
packages: [\"${kept}\", \"${nothing\"]
";
    let found = standing(FILE, source, &names).expect("YAML");
    let at = |line, column| atomos_config::error::Location { line, column };
    assert_eq!(
        found,
        [
            Standing {
                location: at(6, 15),
                field: "description".to_owned(),
                names: vec!["release".to_owned()],
            },
            Standing {
                location: at(9, 10),
                field: "users.uid".to_owned(),
                names: vec!["port".to_owned()],
            },
            Standing {
                location: at(10, 15),
                field: "users.comment".to_owned(),
                names: vec!["release".to_owned(), "port".to_owned()],
            },
        ]
    );
    assert_eq!(standing(FILE, source, &BTreeSet::new()).expect("YAML"), []);
    assert!(standing(FILE, "a: [", &names).is_err());
}
