// SPDX-License-Identifier: Apache-2.0

//! Templates rendered as Jinja2 renders them.
//!
//! Every case in `cases/` was rendered by Jinja2 3.1.6 and by this engine, and
//! records what the engine answers: its output, or its error as it prints --
//! said with every cause under it (CONTRIBUTING §5d rule 39). A
//! case Jinja2 answers the same way says nothing more. A case it answers
//! otherwise also records Jinja2's answer and names the difference, which is
//! one of [`DIFFERENCES`] -- the engine's own choices, which
//! [decision 0030](../../../docs/decisions/0030-the-template-engine-is-ours.md)
//! gives the reasons for. That the recorded answers are still Jinja2's is the
//! oracle's to say ([`jinja2_still_answers_as_recorded`]).
//!
//! The cases come from corpora written for the purpose: the language's
//! constructs one by one (`syntax`), the corners of each (`corners`),
//! undefined in every place it can be (`undefined`), every filter and test
//! against a spread of values (`matrix`), tables (`tables`), line breaks
//! (`newlines`), the paths coverage found the others leave out (`edges`),
//! samples of the printf and float corpora (`printf`, `printf-floats`,
//! `floats`), and the built-ins Q-127 added against a spread of values and
//! arguments (`builtins`).
//!
//! A case is a JSON object on a line of its own: `t`, the template; `out` or
//! `err`, the engine's answer; and where Jinja2 answers otherwise, `j2` or
//! `j2err` with its answer and `why` with the difference's name. Every
//! character past ASCII is written as JSON's `\u` escape, as every file in
//! this repository has its letters in ASCII (CONTRIBUTING §1).

use std::io::Write as _;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::process::Stdio;

use atomos_jinja::{Environment, Value};

/// The ways the engine answers otherwise than Jinja2 on purpose, by the name
/// a case gives them.
const DIFFERENCES: &[(&str, &str)] = &[
    (
        "table-order",
        "a table is in the order of its keys, not the order it was written in",
    ),
    (
        "unordered-key",
        "a namespace, a loop or a function is no table's key: a table orders its keys, and these have no order",
    ),
    ("tuple-is-list", "a tuple is a list, and prints as one"),
    (
        "list-not-generator",
        "a filter gives a list where Jinja2 gives a generator",
    ),
    ("range-is-list", "range() is the list of its numbers"),
    (
        "python-objects",
        "Python's methods and objects are not here, and print otherwise",
    ),
    (
        "one-template",
        "a template stands alone: no macros, blocks, includes or imports",
    ),
    (
        "builtin-not-here",
        "a Jinja2 filter or function this engine leaves out: pprint, urlize, random, lipsum",
    ),
    (
        "extra-here",
        "a filter or test this engine has and Jinja2 does not",
    ),
    (
        "refused-not-iterated",
        "refused at once where Jinja2 refuses once it is iterated",
    ),
    ("integers-128-bits", "an integer ends at 128 bits"),
    (
        "unicode-version",
        "a letter Unicode gave a case after the Python Jinja2 runs on changes case, as Rust's newer Unicode says",
    ),
    (
        "no-complex-numbers",
        "a power that would be a complex number is refused",
    ),
    (
        "no-unicode-tables",
        "a character named by Unicode's name, `\\N{...}`, is refused",
    ),
    (
        "bounded",
        "refused past a bound: 100,000 items, 16 MiB of text, a printf width of 65,535",
    ),
    (
        "refused-strictly",
        "refused where Jinja2 lets an undefined value or a mistake through",
    ),
    (
        "jinja2-mistake",
        "Jinja2 answers wrongly: `(-1) ** e` is `-(1 ** e)` in the code it writes",
    ),
];

/// The recorded files, by name.
const CASES: &[(&str, &str)] = &[
    ("syntax", include_str!("fixtures/jinja2/syntax.jsonl")),
    ("corners", include_str!("fixtures/jinja2/corners.jsonl")),
    ("undefined", include_str!("fixtures/jinja2/undefined.jsonl")),
    ("matrix", include_str!("fixtures/jinja2/matrix.jsonl")),
    ("tables", include_str!("fixtures/jinja2/tables.jsonl")),
    ("edges", include_str!("fixtures/jinja2/edges.jsonl")),
    ("newlines", include_str!("fixtures/jinja2/newlines.jsonl")),
    ("smoke", include_str!("fixtures/jinja2/smoke.jsonl")),
    ("printf", include_str!("fixtures/jinja2/printf.jsonl")),
    (
        "printf-floats",
        include_str!("fixtures/jinja2/printf-floats.jsonl"),
    ),
    ("floats", include_str!("fixtures/jinja2/floats.jsonl")),
    ("builtins", include_str!("fixtures/jinja2/builtins.jsonl")),
];

/// One recorded case.
struct Case {
    /// Where it is, for a failure to say.
    at: String,
    template: String,
    /// The output, or the error as it prints.
    answer: Result<String, String>,
    /// Jinja2's answer where it differs: its output, or the name of the
    /// exception it raises.
    jinja2: Option<Result<String, String>>,
    why: Option<String>,
}

fn text(case: &serde_json::Value, key: &str) -> Option<String> {
    case.get(key)
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
}

fn cases(name: &str, lines: &str) -> Vec<Case> {
    lines
        .lines()
        .enumerate()
        .map(|(index, line)| {
            let at = format!("fixtures/jinja2/{name}.jsonl:{}", index + 1);
            let case: serde_json::Value = serde_json::from_str(line)
                .unwrap_or_else(|error| panic!("{at}: {}", atomos_error::said(&error)));
            let template = text(&case, "t").unwrap_or_else(|| panic!("{at}: no template"));
            let answer = match (text(&case, "out"), text(&case, "err")) {
                (Some(output), None) => Ok(output),
                (None, Some(error)) => Err(error),
                _ => panic!("{at}: neither an output nor an error, or both"),
            };
            let jinja2 = match (text(&case, "j2"), text(&case, "j2err")) {
                (None, None) => None,
                (Some(output), None) => Some(Ok(output)),
                (None, Some(error)) => Some(Err(error)),
                _ => panic!("{at}: Jinja2 both rendered and refused"),
            };
            let why = text(&case, "why");
            Case {
                at,
                template,
                answer,
                jinja2,
                why,
            }
        })
        .collect()
}

/// How every case is rendered: as atomos renders, with the work bounded
/// lower, so that a case that runs away says so quickly.
fn render_case(template: &str) -> Result<String, String> {
    let mut environment = Environment::new();
    environment.set_fuel(1_000_000);
    let template = environment
        .template_from_named_str("case", template)
        .map_err(|error| atomos_error::said(&error))?;
    let mut out = Vec::new();
    template
        .render_to_write(Value::from(()), &mut out)
        .map_err(|error| atomos_error::said(&error))?;
    String::from_utf8(out).map_err(|error| format!("not UTF-8: {}", atomos_error::said(&error)))
}

/// Renders every case of `name` and says which answer otherwise than
/// recorded -- a panic is an answer too, and the worst one.
fn check(name: &str) {
    let lines = CASES
        .iter()
        .find_map(|(file, lines)| (*file == name).then_some(*lines))
        .unwrap_or_else(|| panic!("no cases named {name}"));
    let cases = cases(name, lines);
    let mut failures = Vec::new();
    for case in &cases {
        let answer = catch_unwind(AssertUnwindSafe(|| render_case(&case.template)))
            .unwrap_or_else(|_| Err("panicked".to_owned()));
        if answer != case.answer {
            failures.push(format!(
                "{}: {:?}\n    recorded {:?}\n    answered {:?}",
                case.at, case.template, case.answer, answer
            ));
        }
        match (&case.jinja2, &case.why) {
            (None, None) => {}
            (Some(_), Some(why)) => assert!(
                DIFFERENCES.iter().any(|(name, _)| name == why),
                "{}: {why:?} is no difference this engine makes",
                case.at
            ),
            _ => panic!(
                "{}: a difference without its reason, or a reason without one",
                case.at
            ),
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} cases answer otherwise than recorded:\n{}",
        failures.len(),
        cases.len(),
        failures
            .iter()
            .take(25)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
fn the_syntax_cases_render_as_jinja2_does() {
    check("syntax");
}

#[test]
fn the_corners_cases_render_as_jinja2_does() {
    check("corners");
}

#[test]
fn the_undefined_cases_render_as_jinja2_does() {
    check("undefined");
}

#[test]
fn the_matrix_cases_render_as_jinja2_does() {
    check("matrix");
}

#[test]
fn the_tables_cases_render_as_jinja2_does() {
    check("tables");
}

#[test]
fn the_edges_cases_render_as_jinja2_does() {
    check("edges");
}

#[test]
fn the_newlines_cases_render_as_jinja2_does() {
    check("newlines");
}

#[test]
fn the_smoke_cases_render_as_jinja2_does() {
    check("smoke");
}

#[test]
fn the_printf_cases_render_as_jinja2_does() {
    check("printf");
}

#[test]
fn the_printf_floats_cases_render_as_jinja2_does() {
    check("printf-floats");
}

#[test]
fn the_floats_cases_render_as_jinja2_does() {
    check("floats");
}

#[test]
fn the_builtins_cases_render_as_jinja2_does() {
    check("builtins");
}

/// Every difference is one some case shows: a name nobody uses is a claim
/// nothing holds the engine to.
#[test]
fn every_difference_is_shown() {
    let all: Vec<Case> = CASES
        .iter()
        .flat_map(|(name, lines)| cases(name, lines))
        .collect();
    for (difference, _) in DIFFERENCES {
        assert!(
            all.iter()
                .any(|case| case.why.as_deref() == Some(difference)),
            "no case shows {difference:?}"
        );
    }
}

/// Jinja2 renders every case: as recorded where nothing is said, and as its
/// recorded answer where a difference is. An object's address, which Jinja2
/// prints for a generator, is left out of the comparison.
///
/// The oracle: Python 3 with Jinja2 (`python3-jinja2`), which renders with
/// `StrictUndefined`, nothing escaped, the final line break kept and the `do`
/// statement, as atomos's templates are rendered.
#[test]
#[ignore = "an oracle: needs python3 with Jinja2, and the mechanism stage runs it"]
fn jinja2_still_answers_as_recorded() {
    let all: Vec<Case> = CASES
        .iter()
        .flat_map(|(name, lines)| cases(name, lines))
        .collect();
    let answers = jinja2(all.iter().map(|case| case.template.as_str()));
    let mut failures = Vec::new();
    for (case, theirs) in all.iter().zip(&answers) {
        let agrees = match (&case.jinja2, &case.answer, theirs) {
            (None, Ok(ours), Ok(theirs)) => ours == theirs,
            (None, Err(_), Err(_)) => true,
            (Some(Ok(recorded)), _, Ok(theirs)) => *recorded == without_addresses(theirs),
            (Some(Err(recorded)), _, Err(theirs)) => recorded == theirs,
            _ => false,
        };
        if !agrees {
            failures.push(format!(
                "{}: {:?}: Jinja2 answered {theirs:?}",
                case.at, case.template
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} cases Jinja2 answers otherwise than recorded:\n{}",
        failures.len(),
        all.len(),
        failures
            .iter()
            .take(25)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// Every character there is, but the halves of a pair.
fn every_character() -> Vec<String> {
    (0..=0x10_FFFF)
        .filter_map(char::from_u32)
        .map(String::from)
        .collect()
}

/// `text` as a template's string literal: as it is, but for the four
/// characters a literal reads otherwise.
fn literal(text: &str) -> String {
    let mut out = String::from("'");
    for c in text.chars() {
        match c {
            '\'' => out.push_str("\\'"),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

/// Renders through the engine and through Jinja2 a template for every
/// 4,096 of `items`, which `template` makes of their literals apart by
/// commas, and fails at the first the two answer otherwise -- showing where
/// their answers part, with what the engine does there as `what`.
fn alike_for_all(items: &[String], template: impl Fn(&str) -> String, what: &str) {
    let templates: Vec<String> = items
        .chunks(4096)
        .map(|chunk| {
            let literals: Vec<String> = chunk.iter().map(|item| literal(item)).collect();
            template(&literals.join(", "))
        })
        .collect();
    let answers = jinja2(templates.iter().map(String::as_str));
    for (template, theirs) in templates.iter().zip(&answers) {
        let ours = render_case(template);
        if ours != *theirs {
            let (ours, theirs) = (
                ours.unwrap_or_else(|error| error),
                theirs.clone().unwrap_or_else(|error| error),
            );
            let both = ours.len().min(theirs.len());
            let (at_ours, at_theirs) = ours
                .char_indices()
                .zip(theirs.char_indices())
                .find(|((_, ours), (_, theirs))| ours != theirs)
                .map_or((both, both), |((at_ours, _), (at_theirs, _))| {
                    (at_ours, at_theirs)
                });
            let near = |text: &str| text.chars().take(40).collect::<String>();
            panic!(
                "a character {what} otherwise than in Jinja2: {:?} where Jinja2 has {:?} -- if \
                 Python's Unicode is newer, the tables in src/unicode.rs are generated again \
                 as it says",
                near(&ours[at_ours..]),
                near(&theirs[at_theirs..])
            );
        }
    }
}

/// Every character prints inside a list as Jinja2 prints it: as it is where
/// Python calls it printable, as its code where not -- the engine's table of
/// which are, held to the Python Jinja2 runs on.
#[test]
#[ignore = "an oracle: needs python3 with Jinja2, and the mechanism stage runs it"]
fn every_character_prints_in_a_list_as_jinja2_prints_it() {
    alike_for_all(
        &every_character(),
        |items| format!("{{{{ [{items}] }}}}"),
        "prints",
    );
}

/// Every character is a word, or none, as `wordcount` counts it: the
/// engine's table of what Python's `\w` matches, held to that Python.
#[test]
#[ignore = "an oracle: needs python3 with Jinja2, and the mechanism stage runs it"]
fn every_character_is_a_word_as_jinja2_counts_one() {
    alike_for_all(
        &every_character(),
        |items| format!("{{{{ [{items}]|map('wordcount')|join }}}}"),
        "counts as a word",
    );
}

/// Every character is a letter, or not, as `wordwrap` cuts a hyphenated word
/// at its hyphen only between letters -- `\w` that is no `\d`, which holds
/// the table of digits to Python as well.
#[test]
#[ignore = "an oracle: needs python3 with Jinja2, and the mechanism stage runs it"]
fn every_character_is_a_letter_as_jinja2_wraps_one() {
    let items: Vec<String> = every_character()
        .iter()
        .map(|c| format!("{c}{c}-{c}{c}"))
        .collect();
    alike_for_all(
        &items,
        |items| format!("{{{{ [{items}]|map('wordwrap', 4, false)|list }}}}"),
        "wraps",
    );
}

/// Every character is space, or not, as `striptags` puts one space where
/// Python's `str.split()` splits.
#[test]
#[ignore = "an oracle: needs python3 with Jinja2, and the mechanism stage runs it"]
fn every_character_is_space_as_jinja2_strips_tags_around_it() {
    let items: Vec<String> = every_character().iter().map(|c| format!("a{c}b")).collect();
    alike_for_all(
        &items,
        |items| format!("{{{{ [{items}]|map('striptags')|list }}}}"),
        "is space",
    );
}

/// Every character is space, or not, as `trim` takes it from the ends --
/// Python's `str.strip()`.
#[test]
#[ignore = "an oracle: needs python3 with Jinja2, and the mechanism stage runs it"]
fn every_character_is_space_as_jinja2_trims_it() {
    let items: Vec<String> = every_character()
        .iter()
        .map(|c| format!("{c}ab{c}cd{c}"))
        .collect();
    alike_for_all(
        &items,
        |items| format!("{{{{ [{items}]|map('trim')|list }}}}"),
        "is space",
    );
}

/// Every character changes case as Jinja2 changes it -- by `upper`, `lower`,
/// `title` and `capitalize` -- but where Rust's Unicode, newer than the
/// Python Jinja2 runs on, gives a letter a case that Python's does not yet
/// (`unicode-version`): there, and only there, Python leaves the character
/// as it is.
#[test]
#[ignore = "an oracle: needs python3 with Jinja2, and the mechanism stage runs it"]
fn every_character_changes_case_as_jinja2_changes_it_where_python_knows_its_case() {
    let characters = every_character();
    let filters = ["upper", "lower", "title", "capitalize"];
    let templates: Vec<String> = characters
        .chunks(4096)
        .flat_map(|chunk| {
            let literals: Vec<String> = chunk.iter().map(|item| literal(item)).collect();
            let items = literals.join(", ");
            filters.map(|filter| format!("{{{{ [{items}]|map('{filter}')|list|tojson }}}}"))
        })
        .collect();
    let answers = jinja2(templates.iter().map(String::as_str));
    let mut newer = 0;
    for (index, (template, theirs)) in templates.iter().zip(&answers).enumerate() {
        let chunk = &characters[index / filters.len() * 4096..];
        let read = |answer: &Result<String, String>| -> Vec<String> {
            serde_json::from_str(answer.as_deref().unwrap_or_else(|why| panic!("{why}")))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        };
        let (ours, theirs) = (read(&render_case(template)), read(theirs));
        for ((ours, theirs), c) in ours.iter().zip(&theirs).zip(chunk) {
            if ours != theirs {
                assert_eq!(
                    theirs, c,
                    "{c:?} changes case otherwise than in Jinja2, which knows its case: {ours:?}"
                );
                newer += 1;
            }
        }
    }
    assert!(
        newer > 0,
        "no letter is newer here: unicode-version is gone"
    );
}

/// Every character is read into a number as `int` and `float` read it, as
/// Python's `int()` and `float()` do: a digit of any script as its value --
/// alone, through `int` -- space past ASCII as space -- around a digit,
/// through `float` -- and anything else as no number. Both read text the
/// same way.
#[test]
#[ignore = "an oracle: needs python3 with Jinja2, and the mechanism stage runs it"]
fn every_character_is_read_into_a_number_as_jinja2_reads_it() {
    alike_for_all(
        &every_character(),
        |items| format!("{{{{ [{items}]|map('int')|list }}}}"),
        "reads as a number",
    );
    let around: Vec<String> = every_character()
        .iter()
        .map(|c| format!("{c}1{c}"))
        .collect();
    alike_for_all(
        &around,
        |items| format!("{{{{ [{items}]|map('float')|list }}}}"),
        "reads as a number",
    );
}

/// Every character is written in JSON, and quoted for a URL, as `tojson` and
/// `urlencode` write it.
#[test]
#[ignore = "an oracle: needs python3 with Jinja2, and the mechanism stage runs it"]
fn every_character_is_json_and_quoted_as_jinja2_writes_it() {
    alike_for_all(
        &every_character(),
        |items| format!("{{{{ [{items}]|tojson }}}}{{{{ [{items}]|map('urlencode')|list }}}}"),
        "is written",
    );
}

/// Every character reference reads as Python's `html.unescape` reads it, as
/// `striptags` ends with: every number one can name, written both ways, and
/// every name HTML has -- alone, before more letters, and after text.
#[test]
#[ignore = "an oracle: needs python3 with Jinja2, and the mechanism stage runs it"]
fn every_character_reference_unescapes_as_jinja2_reads_it() {
    let names = python_says("import html.entities; print('\\n'.join(html.entities.html5))");
    let mut items: Vec<String> = (0..=0x11_0001_u32).map(|n| format!("&#{n};")).collect();
    items.extend((0..=0x11_0001_u32).step_by(3).map(|n| format!("&#x{n:X}")));
    items.extend(["&#", "&#;", "&#x;", "&#99999999999999999999999;", "&"].map(str::to_owned));
    for name in names.lines() {
        items.push(format!("&{name}"));
        items.push(format!("&{name}xyz;"));
        items.push(format!("x&{name}&{name}"));
    }
    alike_for_all(
        &items,
        |items| format!("{{{{ [{items}]|map('striptags')|list }}}}"),
        "reference reads",
    );
}

/// What a Python program prints.
fn python_says(program: &str) -> String {
    let output = atomos_testkit::run::command("python3")
        .args(["-c", program])
        .output()
        .unwrap_or_else(|error| panic!("python3: {}", atomos_error::said(&error)));
    assert!(output.status.success(), "python3 failed");
    String::from_utf8(output.stdout)
        .unwrap_or_else(|error| panic!("python3 printed {}", atomos_error::said(&error)))
}

/// What Jinja2 answers for each template: its output, or the name of the
/// exception it raises.
fn jinja2<'a>(templates: impl Iterator<Item = &'a str>) -> Vec<Result<String, String>> {
    const PROGRAM: &str = r"
import json, sys
import jinja2
env = jinja2.Environment(undefined=jinja2.StrictUndefined, autoescape=False,
                         keep_trailing_newline=True, extensions=['jinja2.ext.do'])
for line in sys.stdin:
    try:
        answer = {'ok': env.from_string(json.loads(line)).render()}
    except Exception as error:
        answer = {'error': type(error).__name__}
    print(json.dumps(answer))
";
    let mut python = atomos_testkit::run::command("python3")
        .args(["-W", "ignore::SyntaxWarning", "-c", PROGRAM])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| panic!("python3: {}", atomos_error::said(&error)));
    let mut input = String::new();
    for template in templates {
        input.push_str(&serde_json::Value::from(template).to_string());
        input.push('\n');
    }
    let mut stdin = python
        .stdin
        .take()
        .unwrap_or_else(|| panic!("python3's input"));
    let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    // A run through every character, which took up to 98 s whole on the build
    // machines (2026-12-24): far past a program's start, a scenario's length.
    let output = atomos_testkit::run::finished(python, atomos_testkit::timeout::Timeout::Scenario)
        .unwrap_or_else(|error| panic!("python3: {}", atomos_error::said(&error)));
    writer
        .join()
        .unwrap_or_else(|_| panic!("writing to python3"))
        .unwrap_or_else(|error| panic!("writing to python3: {}", atomos_error::said(&error)));
    assert!(
        output.status.success(),
        "python3 with Jinja2 failed: is python3-jinja2 installed?"
    );
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|line| {
            let answer: serde_json::Value = serde_json::from_str(line)
                .unwrap_or_else(|error| panic!("{line}: {}", atomos_error::said(&error)));
            match (text(&answer, "ok"), text(&answer, "error")) {
                (Some(output), _) => Ok(output),
                (None, Some(error)) => Err(error),
                (None, None) => panic!("{line}: no answer"),
            }
        })
        .collect()
}

fn without_addresses(text: &str) -> String {
    let mut rv = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(" at 0x") {
        rv.push_str(&rest[..at + " at 0x".len()]);
        rest = rest[at + " at 0x".len()..].trim_start_matches(|c: char| c.is_ascii_hexdigit());
    }
    rv.push_str(rest);
    rv
}
