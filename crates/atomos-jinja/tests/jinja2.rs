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
//! The same holds for safe text and escaping in both of the engine's modes
//! (`markup`), and for the inputs of `MiniJinja`'s own tests this language
//! has, each ported once as a case that names its input (`upstream`, with
//! the list of every input in `fixtures/minijinja/inputs.tsv`).
//!
//! A case is a JSON object on a line of its own: `t`, the template; `out` or
//! `err`, the engine's answer; and where Jinja2 answers otherwise, `j2` or
//! `j2err` with its answer and `why` with the difference's name -- or the
//! names of several, apart by `, `, where a case shows more. `html`, where
//! it is `true`, renders the case with every template HTML, as the website
//! renders (`Environment::set_html_escaped`; Jinja2's `autoescape=True`);
//! `from` names the upstream input a case ports; `cve` names the advisory
//! against Jinja2 a case holds this engine clear of. Every character past ASCII
//! is written as JSON's `\u` escape, as every file in this repository has its
//! letters in ASCII (CONTRIBUTING §1).
//!
//! Beyond the cases written down, templates drawn from a grammar of the
//! language are rendered by the engine and by Jinja2, and every difference is
//! a finding ([`templates_drawn_from_the_grammar_render_as_jinja2_renders_them`]).

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::{BufRead as _, BufReader, Write as _};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::process::{Child, ChildStdin, ChildStdout, Stdio};

use atomos_jinja::{Environment, Value};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestRng, TestRunner};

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
        "a filter, a test, an argument or a form of a statement this engine takes and Jinja2 \
         does not",
    ),
    (
        "refused-not-iterated",
        "refused at once where Jinja2 refuses once it is iterated",
    ),
    ("integers-128-bits", "an integer ends at 128 bits"),
    (
        "unicode-version",
        "a character Unicode assigned after the Python Jinja2 runs on is printed, matched, read and cased as the tree's one newer version says",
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
        "no-surrogates",
        "an escape of half a UTF-16 pair is refused: text holds characters, where Python's \
         holds the halves",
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
        "Jinja2 answers wrongly: `(-1) ** e` is `-(1 ** e)` in the code it writes, and its \
         `~` joins safe text as plain text where it folds constants or where an `autoescape` \
         block's switch is a name, though its render joins safe text as markup",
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
    ("markup", include_str!("fixtures/jinja2/markup.jsonl")),
    ("upstream", include_str!("fixtures/jinja2/upstream.jsonl")),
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
    /// Whether every template is HTML, as the website renders them.
    html: bool,
    /// The input of `MiniJinja`'s tests the case ports.
    from: Option<String>,
    /// The advisory against Jinja2 -- a way out of its sandbox -- the case
    /// holds this engine clear of, by its CVE identifier.
    advisory: Option<String>,
}

fn text(case: &atomos_json::Value, key: &str) -> Option<String> {
    case.get(key)
        .and_then(atomos_json::Value::as_str)
        .map(str::to_owned)
}

fn cases(name: &str, lines: &str) -> Vec<Case> {
    lines
        .lines()
        .enumerate()
        .map(|(index, line)| {
            let at = format!("fixtures/jinja2/{name}.jsonl:{}", index + 1);
            let case: atomos_json::Value = atomos_json::from_str(line)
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
            let html = match case.get("html") {
                None => false,
                Some(atomos_json::Value::Bool(true)) => true,
                Some(other) => panic!("{at}: html is true where it is given, not {other}"),
            };
            let from = text(&case, "from");
            let advisory = text(&case, "cve");
            if let Some(advisory) = &advisory {
                let number = advisory
                    .strip_prefix("CVE-")
                    .and_then(|number| number.split_once('-'));
                assert!(
                    number.is_some_and(|(year, serial)| year.len() == 4
                        && serial.len() >= 4
                        && year
                            .bytes()
                            .chain(serial.bytes())
                            .all(|b| b.is_ascii_digit())),
                    "{at}: {advisory:?} is no CVE identifier"
                );
            }
            Case {
                at,
                template,
                answer,
                jinja2,
                why,
                html,
                from,
                advisory,
            }
        })
        .collect()
}

/// How every case is rendered: as atomos renders -- every template HTML, as
/// the website renders, where `html` -- with the work bounded lower, so that
/// a case that runs away says so quickly.
fn render_case(template: &str, html: bool) -> Result<String, String> {
    let mut environment = Environment::new();
    environment.set_fuel(1_000_000);
    if html {
        environment.set_html_escaped();
    }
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
        let answer = catch_unwind(AssertUnwindSafe(|| render_case(&case.template, case.html)))
            .unwrap_or_else(|_| Err("panicked".to_owned()));
        if answer != case.answer {
            failures.push(format!(
                "{}: {:?}\n    recorded {:?}\n    answered {:?}",
                case.at, case.template, case.answer, answer
            ));
        }
        match (&case.jinja2, &case.why) {
            (None, None) => {}
            (Some(_), Some(why)) => {
                for name in why.split(", ") {
                    assert!(
                        DIFFERENCES
                            .iter()
                            .any(|(difference, _)| *difference == name),
                        "{}: {name:?} is no difference this engine makes",
                        case.at
                    );
                }
            }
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

/// Verifies: REQ-TEMPLATE-1, REQ-TEMPLATE-3, REQ-TEMPLATE-4. Technique: partition. Oracle: reference.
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

/// Verifies: REQ-TEMPLATE-11. The ways out of Jinja2's sandbox through
/// Python's `str.format` and through `attr`, each refused here: there are no Python objects, and so no
/// method or attribute of one to reach. Each case is held to its recorded
/// refusal by [`the_edges_cases_render_as_jinja2_does`]; this holds that
/// every advisory has its case, and that each such case is a refusal --
/// also once Python's string methods come.
///
/// Technique: equivalence partition, a case for each advisory. Oracle: the
/// advisories, and Jinja2's own answer recorded beside each.
#[test]
fn every_advisory_against_jinja2_s_sandbox_is_refused_here() {
    let lines = CASES
        .iter()
        .find_map(|(file, lines)| (*file == "edges").then_some(*lines))
        .expect("the edges cases");
    let advised: Vec<Case> = cases("edges", lines)
        .into_iter()
        .filter(|case| case.advisory.is_some())
        .collect();
    for advisory in [
        "CVE-2016-10745",
        "CVE-2019-10906",
        "CVE-2024-56326",
        "CVE-2025-27516",
    ] {
        assert!(
            advised
                .iter()
                .any(|case| case.advisory.as_deref() == Some(advisory)),
            "no case holds {advisory}"
        );
    }
    for case in &advised {
        assert!(
            case.answer.is_err() && case.jinja2.as_ref().is_some_and(Result::is_ok),
            "{}: {:?} is refused here and answered by Jinja2",
            case.at,
            case.template
        );
    }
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

/// Verifies: REQ-TEMPLATE-5. Technique: partition. Oracle: reference.
#[test]
fn the_markup_cases_render_as_jinja2_does() {
    check("markup");
}

/// Verifies: REQ-TEMPLATE-8. Technique: partition. Oracle: reference.
#[test]
fn the_upstream_cases_render_as_jinja2_does() {
    check("upstream");
}

/// Why an input of `MiniJinja`'s tests is ported as no case, each reason a
/// part of decision 0030's language that is not this engine's.
const NOT_PORTED: &[(&str, &str)] = &[
    (
        "one-template",
        "macros, blocks, includes, imports, `extends`, `self` and `super()`: a template stands alone",
    ),
    (
        "no-loop-controls",
        "`break` and `continue`, an extension of Jinja2's this language does not take",
    ),
    (
        "one-syntax",
        "other delimiters, line statements or `trim_blocks` and `lstrip_blocks`: one syntax",
    ),
    (
        "minijinja-api",
        "`MiniJinja`'s Rust interface: its functions and iterators handed in, its debug \
         output, its lenient and chainable undefined",
    ),
];

/// Every input of `MiniJinja`'s tests at the commit the crate follows is
/// listed once, ported as the one case that names it or named a reason it
/// is not: a list the upstream watch (roadmap M3.88) reads again at each
/// change upstream.
///
/// Verifies: REQ-TEMPLATE-8. Technique: partition. Oracle: specification.
#[test]
fn every_upstream_input_is_ported_once_or_says_why_not() {
    let list = include_str!("fixtures/minijinja/inputs.tsv");
    let mut ported = BTreeSet::new();
    let mut listed = BTreeSet::new();
    for (index, line) in list
        .lines()
        .enumerate()
        .filter(|(_, line)| !line.starts_with('#'))
    {
        let at = format!("fixtures/minijinja/inputs.tsv:{}", index + 1);
        let (input, disposition) = line
            .split_once('\t')
            .unwrap_or_else(|| panic!("{at}: an input and its disposition, apart by a tab"));
        assert!(listed.insert(input), "{at}: {input} is listed twice");
        if disposition == "ported" {
            ported.insert(input);
        } else {
            assert!(
                NOT_PORTED.iter().any(|(reason, _)| *reason == disposition),
                "{at}: {disposition:?} is neither `ported` nor a reason of NOT_PORTED"
            );
        }
    }
    let cases = cases("upstream", include_str!("fixtures/jinja2/upstream.jsonl"));
    let mut named = BTreeSet::new();
    for case in &cases {
        let from = case
            .from
            .as_deref()
            .unwrap_or_else(|| panic!("{}: an upstream case names its input", case.at));
        assert!(named.insert(from), "{}: {from} is ported twice", case.at);
    }
    assert_eq!(
        named, ported,
        "the cases port exactly the inputs listed as ported"
    );
    for (reason, _) in NOT_PORTED {
        assert!(
            list.lines()
                .any(|line| line.ends_with(&format!("\t{reason}"))),
            "no input is left out for {reason:?}"
        );
    }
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
            all.iter().any(|case| case
                .why
                .as_deref()
                .is_some_and(|why| why.split(", ").any(|name| name == *difference))),
            "no case shows {difference:?}"
        );
    }
}

/// Jinja2 renders every case: as recorded where nothing is said, and as its
/// recorded answer where a difference is. An object's address, which Jinja2
/// prints for a generator, is left out of the comparison.
///
/// The oracle: Python 3 with Jinja2 (`python3-jinja2`), which renders with
/// `StrictUndefined`, nothing escaped -- or every template HTML, where a case
/// says so -- the final line break kept and the `do` statement, as atomos's
/// templates are rendered.
///
/// Verifies: REQ-TEMPLATE-8. Technique: partition. Oracle: reference.
#[test]
#[ignore = "an oracle: needs python3 with Jinja2, and the mechanism stage runs it"]
fn jinja2_still_answers_as_recorded() {
    let all: Vec<Case> = CASES
        .iter()
        .flat_map(|(name, lines)| cases(name, lines))
        .collect();
    let mut oracle = Jinja2::start(true);
    let mut failures = Vec::new();
    for case in &all {
        let theirs = &oracle.answer(&case.template, case.html);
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
    let mut oracle = Jinja2::start(true);
    for template in &templates {
        let theirs = &oracle.answer(template, false);
        let ours = render_case(template, false);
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
                "a character {what} otherwise than in Jinja2: {:?} where Jinja2 has {:?}",
                near(&ours[at_ours..]),
                near(&theirs[at_theirs..])
            );
        }
    }
}

/// The characters the Python Jinja2 runs on leaves unassigned: those its
/// `unicodedata` says are of the General Category `Cn`.
fn unassigned_in_python() -> BTreeSet<char> {
    let marks = python_says(
        "import unicodedata; print(''.join('1' if unicodedata.category(chr(c)) == 'Cn' \
         else '0' for c in range(0x110000)))",
    );
    (0..=0x10_FFFF)
        .zip(marks.trim_end().chars())
        .filter(|&(_, mark)| mark == '1')
        .filter_map(|(code, _)| char::from_u32(code))
        .collect()
}

/// Renders through the engine and through Jinja2, for every 4,096
/// characters of `characters`, a template that `template` makes of the
/// literals `item` makes of each, which answers a list of text, an answer
/// an item -- and holds every answer alike, but where the Python Jinja2
/// runs on leaves the character unassigned and the tree's newer version of
/// Unicode assigns it (`unicode-version`): there, and only there, the two
/// may part, and how often they do is the answer.
fn alike_where_python_assigns(
    characters: &[char],
    item: impl Fn(char) -> String,
    template: impl Fn(&str) -> String,
    what: &str,
) -> usize {
    let unassigned = unassigned_in_python();
    let mut oracle = Jinja2::start(true);
    let read = |answer: Result<String, String>| -> Vec<String> {
        atomos_json::from_str(&answer.unwrap_or_else(|why| panic!("{why}")))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    let mut newer = 0;
    for chunk in characters.chunks(4096) {
        let literals: Vec<String> = chunk.iter().map(|&c| item(c)).collect();
        let template = template(&literals.join(", "));
        let theirs = read(oracle.answer(&template, false));
        let ours = read(render_case(&template, false));
        assert_eq!(ours.len(), theirs.len(), "{template}");
        for ((ours, theirs), c) in ours.iter().zip(&theirs).zip(chunk) {
            if ours != theirs {
                assert!(
                    unassigned.contains(c),
                    "{c:?} {what} otherwise than in Jinja2, whose Unicode assigns it: {ours:?} \
                     where Jinja2 has {theirs:?}"
                );
                newer += 1;
            }
        }
    }
    newer
}

/// Every character there is, but the halves of a pair, as characters.
fn every_char() -> Vec<char> {
    (0..=0x10_FFFF).filter_map(char::from_u32).collect()
}

/// Every character prints inside a list as Jinja2 prints it: as it is where
/// Python calls it printable, as its code where not -- the engine's table of
/// which are, held to the Python Jinja2 runs on, but where Unicode assigned
/// the character after that Python's version (`unicode-version`).
#[test]
#[ignore = "an oracle: needs python3 with Jinja2, and the mechanism stage runs it"]
fn every_character_prints_in_a_list_as_jinja2_prints_it_where_python_assigns_it() {
    let newer = alike_where_python_assigns(
        &every_char(),
        |c| format!("[{}]", literal(&c.to_string())),
        |items| format!("{{{{ [{items}]|map('string')|list|tojson }}}}"),
        "prints",
    );
    assert!(
        newer > 0,
        "no character is newer here: unicode-version is gone"
    );
}

/// Every character is a word, or none, as `wordcount` counts it: the
/// engine's table of what Python's `\w` matches, held to that Python but
/// where Unicode assigned the character after its version.
#[test]
#[ignore = "an oracle: needs python3 with Jinja2, and the mechanism stage runs it"]
fn every_character_is_a_word_as_jinja2_counts_one_where_python_assigns_it() {
    let newer = alike_where_python_assigns(
        &every_char(),
        |c| literal(&c.to_string()),
        |items| format!("{{{{ [{items}]|map('wordcount')|map('string')|list|tojson }}}}"),
        "counts as a word",
    );
    assert!(
        newer > 0,
        "no character is newer here: unicode-version is gone"
    );
}

/// Every character is a letter, or not, as `wordwrap` cuts a hyphenated word
/// at its hyphen only between letters -- `\w` that is no `\d`, which holds
/// the table of digits to Python as well, but where Unicode assigned the
/// character after its version.
#[test]
#[ignore = "an oracle: needs python3 with Jinja2, and the mechanism stage runs it"]
fn every_character_is_a_letter_as_jinja2_wraps_one_where_python_assigns_it() {
    let newer = alike_where_python_assigns(
        &every_char(),
        |c| literal(&format!("{c}{c}-{c}{c}")),
        |items| format!("{{{{ [{items}]|map('wordwrap', 4, false)|list|tojson }}}}"),
        "wraps",
    );
    assert!(
        newer > 0,
        "no character is newer here: unicode-version is gone"
    );
}

/// Every character is space, or not, as `striptags` puts one space where
/// Python's `str.split()` splits -- written in JSON, whose escapes are
/// ASCII's, so that what Python calls printable, which is of its own
/// version of Unicode, plays no part (`unicode-version`).
#[test]
#[ignore = "an oracle: needs python3 with Jinja2, and the mechanism stage runs it"]
fn every_character_is_space_as_jinja2_strips_tags_around_it() {
    let items: Vec<String> = every_character().iter().map(|c| format!("a{c}b")).collect();
    alike_for_all(
        &items,
        |items| format!("{{{{ [{items}]|map('striptags')|list|tojson }}}}"),
        "is space",
    );
}

/// Every character is space, or not, as `trim` takes it from the ends --
/// Python's `str.strip()` -- written in JSON, as `striptags` is.
#[test]
#[ignore = "an oracle: needs python3 with Jinja2, and the mechanism stage runs it"]
fn every_character_is_space_as_jinja2_trims_it() {
    let items: Vec<String> = every_character()
        .iter()
        .map(|c| format!("{c}ab{c}cd{c}"))
        .collect();
    alike_for_all(
        &items,
        |items| format!("{{{{ [{items}]|map('trim')|list|tojson }}}}"),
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
    let mut oracle = Jinja2::start(true);
    let mut newer = 0;
    for (index, template) in templates.iter().enumerate() {
        let theirs = &oracle.answer(template, false);
        let chunk = &characters[index / filters.len() * 4096..];
        let read = |answer: &Result<String, String>| -> Vec<String> {
            atomos_json::from_str(answer.as_deref().unwrap_or_else(|why| panic!("{why}")))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        };
        let (ours, theirs) = (read(&render_case(template, false)), read(theirs));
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
/// through `float` -- and anything else as no number, but where Unicode
/// assigned the character after Python's version (`unicode-version`). Both
/// read text the same way.
#[test]
#[ignore = "an oracle: needs python3 with Jinja2, and the mechanism stage runs it"]
fn every_character_is_read_into_a_number_as_jinja2_reads_it_where_python_assigns_it() {
    let newer = alike_where_python_assigns(
        &every_char(),
        |c| literal(&c.to_string()),
        |items| format!("{{{{ [{items}]|map('int')|map('string')|list|tojson }}}}"),
        "reads as a number",
    );
    assert!(newer > 0, "no digit is newer here: unicode-version is gone");
    alike_where_python_assigns(
        &every_char(),
        |c| literal(&format!("{c}1{c}")),
        |items| format!("{{{{ [{items}]|map('float')|map('string')|list|tojson }}}}"),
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
/// every name HTML has -- alone, before more letters, and after text --
/// written in JSON, as the characters of space are.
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
        |items| format!("{{{{ [{items}]|map('striptags')|list|tojson }}}}"),
        "reference reads",
    );
}

/// What a Python program prints.
fn python_says(program: &str) -> String {
    let output = atomos_testkit::run::command("python3")
        .args(["-I", "-c", program])
        .output()
        .unwrap_or_else(|error| panic!("python3: {}", atomos_error::said(&error)));
    assert!(output.status.success(), "python3 failed");
    String::from_utf8(output.stdout)
        .unwrap_or_else(|error| panic!("python3 printed {}", atomos_error::said(&error)))
}

/// Jinja2 on Python, one process answering template after template over a
/// pipe: its output, or the name of the exception it raises.
struct Jinja2 {
    python: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}

impl Jinja2 {
    /// The program: a template a line, as JSON with whether it is HTML; an
    /// answer a line, as soon as it is known. Its argument says whether
    /// Jinja2 folds constants as it compiles.
    const PROGRAM: &str = r"
import json, sys
import jinja2
def environment(html):
    folding = sys.argv[1] == 'folding'
    env = jinja2.Environment(undefined=jinja2.StrictUndefined, autoescape=html,
                             keep_trailing_newline=True, extensions=['jinja2.ext.do'],
                             optimized=folding)
    if not folding:
        env.filters['sort'] = strict_sort(env.filters['sort'])
    return env
def strict_sort(sort):
    @jinja2.pass_environment
    def sorted_strictly(environment, value, *args, **kwargs):
        items = list(value)
        if kwargs.get('attribute') is None and len(args) < 3:
            for item in items:
                if isinstance(item, jinja2.Undefined):
                    item._fail_with_undefined_error()
        return sort(environment, items, *args, **kwargs)
    return sorted_strictly
environments = {False: environment(False), True: environment(True)}
for line in sys.stdin:
    case = json.loads(line)
    try:
        answer = {'ok': environments[case['html']].from_string(case['t']).render()}
    except Exception as error:
        answer = {'error': type(error).__name__}
    print(json.dumps(answer), flush=True)
";

    /// Jinja2 as it is configured by default, folding constants as it
    /// compiles where `folding`; otherwise its language as its render runs
    /// it, without the folding, whose mistakes the recorded cases name
    /// (`jinja2-mistake`) and a drawn template would meet at random -- and
    /// with its `sort` refusing an undefined item, also the one of a list of
    /// one that Jinja2 never compares, as this engine does
    /// (`refused-strictly`), which a drawn template would meet as often.
    fn start(folding: bool) -> Jinja2 {
        let mut python = atomos_testkit::run::command("python3")
            .args(["-I", "-W", "ignore::SyntaxWarning", "-c", Self::PROGRAM])
            .arg(if folding { "folding" } else { "unfolded" })
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap_or_else(|error| panic!("python3: {}", atomos_error::said(&error)));
        let input = python
            .stdin
            .take()
            .unwrap_or_else(|| panic!("python3's input"));
        let output = BufReader::new(
            python
                .stdout
                .take()
                .unwrap_or_else(|| panic!("python3's output")),
        );
        Jinja2 {
            python,
            input,
            output,
        }
    }

    /// What Jinja2 answers for `template`, every template HTML where `html`.
    fn answer(&mut self, template: &str, html: bool) -> Result<String, String> {
        let case = atomos_json::json!({ "t": template, "html": html });
        writeln!(self.input, "{case}")
            .and_then(|()| self.input.flush())
            .unwrap_or_else(|error| panic!("writing to python3: {}", atomos_error::said(&error)));
        let mut line = String::new();
        let read = self
            .output
            .read_line(&mut line)
            .unwrap_or_else(|error| panic!("reading python3: {}", atomos_error::said(&error)));
        assert!(
            read > 0,
            "python3 with Jinja2 ended: is python3-jinja2 installed? ({:?})",
            self.python.try_wait()
        );
        let answer: atomos_json::Value = atomos_json::from_str(&line)
            .unwrap_or_else(|error| panic!("{line}: {}", atomos_error::said(&error)));
        match (text(&answer, "ok"), text(&answer, "error")) {
            (Some(output), _) => Ok(output),
            (None, Some(error)) => Err(error),
            (None, None) => panic!("{line}: no answer"),
        }
    }
}

impl Drop for Jinja2 {
    fn drop(&mut self) {
        // Ended and reaped, so that no process outlives the test.
        self.python.kill().ok();
        self.python.wait().ok();
    }
}

// --- the differential test --------------------------------------------------

/// Names a drawn template reads, set before it: a number, text with each of
/// the characters escaping changes, safe text, a list, a list of text and a
/// namespace.
const PREAMBLE: &str = "{% set n = 3 %}{% set s = '<a&b>' %}{% set m = '<i>'|safe %}\
                        {% set l = [1, 2, 3] %}{% set w = ['b', \"it's\", 'a'] %}\
                        {% set ns = namespace(x=1) %}";

/// The filters a drawn expression applies, each with its arguments: those
/// that give text, a number or a list, and those that give what Jinja2 makes
/// a generator only with `|list` after them (`list-not-generator`). Not
/// `unique`: of lists, which Python cannot hash, it would meet
/// `tuple-is-list` at every draw that nests one, and its cases are recorded.
const FILTERS: &[&str] = &[
    "upper",
    "lower",
    "length",
    "abs",
    "string",
    "join",
    "first",
    "last",
    "trim",
    "title",
    "capitalize",
    "escape",
    "e",
    "int",
    "float",
    "default('d')",
    "list",
    "sum",
    "min",
    "max",
    "count",
    "center(7)",
    "replace('a', '<')",
    "round",
    "wordcount",
    "reverse|list",
    "sort|list",
    "join('|')",
    "tojson",
    "indent(2)",
    "truncate(9)",
    "striptags",
    "forceescape",
    "batch(2)|list",
    "slice(2)|list",
];

/// The tests a drawn expression applies.
const TESTS: &[&str] = &[
    "even",
    "odd",
    "number",
    "string",
    "defined",
    "undefined",
    "none",
    "divisibleby(2)",
    "in(l)",
    "eq(3)",
    "sequence",
    "mapping",
    "iterable",
    "lower",
    "upper",
    "boolean",
];

/// An expression of the language: literals and the preamble's names, joined
/// by every operator, filter, test, lookup and `if` expression the grammar
/// has -- with brackets left out as often as written, so that the two
/// parsers' precedence decides -- but for what a named difference makes
/// print otherwise: tuples, tables, ranges and what Jinja2 makes a
/// generator. Text is repeated a few times at most; safe text is only ever
/// a name's, since Jinja2's folding joins constants as plain text
/// (`jinja2-mistake`); and only what is a sequence is sliced, since slicing
/// anything else is undefined in Jinja2 and refused here
/// (`refused-strictly`).
fn expression() -> impl Strategy<Value = String> {
    let leaf = prop_oneof![
        (-3i32..12).prop_map(|n| n.to_string()),
        prop::sample::select(vec![
            "''", "'a'", "'<b>'", "'x&y'", "\"it's\"", "'A b'", "n", "s", "m", "l", "w", "ns.x",
            "true", "false", "none", "[]", "[1, 'a']", "1.5", "x", "y",
        ])
        .prop_map(str::to_owned),
    ];
    leaf.prop_recursive(4, 48, 3, |inner| {
        let operator = prop::sample::select(vec![
            "+", "-", "~", "==", "!=", "<", ">=", "and", "or", "//", "/",
        ]);
        let filter = prop::sample::select(FILTERS.to_vec());
        let test = prop::sample::select(TESTS.to_vec());
        prop_oneof![
            (inner.clone(), operator, inner.clone(), any::<bool>()).prop_map(
                |(left, operator, right, bracketed)| {
                    let right = if matches!(operator, "and" | "or") {
                        right
                    } else {
                        operand(right)
                    };
                    let joined = format!("{left} {operator} {right}");
                    if bracketed {
                        format!("({joined})")
                    } else {
                        joined
                    }
                }
            ),
            // `in` and `not in` look in a sequence that is never empty: an
            // undefined value looked for in an empty one is refused here and
            // false to Jinja2 (`refused-strictly`).
            (
                inner.clone(),
                prop::sample::select(vec!["in", "not in"]),
                prop::sample::select(vec!["l", "w", "s", "m", "[1, 'a']", "'A b'"]),
            )
                .prop_map(|(value, operator, sequence)| format!("({value} {operator} {sequence})")),
            (inner.clone(), 0u8..4).prop_map(|(text, times)| format!("({text}) * {times}")),
            inner
                .clone()
                .prop_map(|value| format!("-{}", operand(value))),
            inner.clone().prop_map(|value| format!("not {value}")),
            (inner.clone(), filter).prop_map(|(value, filter)| format!("{value}|{filter}")),
            (inner.clone(), test, any::<bool>()).prop_map(|(value, test, negated)| {
                format!("({value} is {}{test})", if negated { "not " } else { "" })
            }),
            (inner.clone(), -3i32..4).prop_map(|(value, index)| format!("{value}[{index}]")),
            (sequence(inner.clone()), -3i32..4, -3i32..4)
                .prop_map(|(value, start, end)| { format!("{value}[{start}:{end}]") }),
            (sequence(inner.clone()), 1i32..3)
                .prop_map(|(value, step)| format!("{value}[::-{step}]")),
            (inner.clone(), inner.clone(), inner.clone(), any::<bool>()).prop_map(
                |(then, test, otherwise, bracketed)| {
                    let chosen = format!("{then} if {test} else {otherwise}");
                    if bracketed {
                        format!("({chosen})")
                    } else {
                        chosen
                    }
                }
            ),
            prop::collection::vec(inner, 0..3).prop_map(|items| format!("[{}]", items.join(", "))),
        ]
    })
}

/// `value` as the operand of a sign, or the right one of an operator but
/// `and` and `or`: bracketed where it begins with `not`, which there is the
/// name `not` to both parsers -- and Jinja2 then lets that name take an empty
/// subscript, `not []`, which this engine refuses (`refused-strictly`).
fn operand(value: String) -> String {
    if value.starts_with("not ") {
        format!("({value})")
    } else {
        value
    }
}

/// A sequence: text, safe text, a list, or a list written of `items`.
fn sequence(items: impl Strategy<Value = String>) -> impl Strategy<Value = String> {
    prop_oneof![
        prop::sample::select(vec!["s", "m", "l", "w", "'abc'", "''"]).prop_map(str::to_owned),
        prop::collection::vec(items, 0..4).prop_map(|items| format!("[{}]", items.join(", "))),
    ]
}

/// A template of the language: text, values printed, and every statement --
/// assignments, the blocks that capture or escape, conditions with their
/// `elif`s, loops with their `else` and `loop`, `with` and a namespace's
/// attribute set -- nested in each other, after the [`PREAMBLE`].
fn template() -> impl Strategy<Value = String> {
    let name = prop::sample::select(vec!["x", "y", "n", "s"]);
    let leaf = prop_oneof![
        prop::sample::select(vec!["a", " <b> ", "\n", "&"]).prop_map(str::to_owned),
        expression().prop_map(|value| format!("{{{{ {value} }}}}")),
        (name.clone(), expression())
            .prop_map(|(name, value)| format!("{{% set {name} = {value} %}}")),
        expression().prop_map(|value| format!("{{% set ns.x = {value} %}}")),
        Just("{{ loop.index if loop is defined else '-' }}".to_owned()),
    ];
    leaf.prop_recursive(3, 24, 4, move |inner| {
        let body = prop::collection::vec(inner, 0..4).prop_map(|parts| parts.concat());
        let filter = prop::sample::select(vec!["upper", "lower", "trim", "escape", "indent(1)"]);
        prop_oneof![
            body.clone(),
            (name.clone(), body.clone())
                .prop_map(|(name, body)| format!("{{% set {name} %}}{body}{{% endset %}}")),
            (filter, body.clone()).prop_map(|(filter, body)| format!(
                "{{% filter {filter} %}}{body}{{% endfilter %}}"
            )),
            (any::<bool>(), body.clone()).prop_map(|(on, body)| format!(
                "{{% autoescape {on} %}}{body}{{% endautoescape %}}"
            )),
            (
                prop::collection::vec((expression(), body.clone()), 1..4),
                prop::option::of(body.clone())
            )
                .prop_map(|(branches, otherwise)| {
                    let mut written = branches.iter().enumerate().fold(
                        String::new(),
                        |mut written, (index, (test, body))| {
                            let keyword = if index == 0 { "if" } else { "elif" };
                            write!(written, "{{% {keyword} {test} %}}{body}")
                                .expect("a string takes what is written");
                            written
                        },
                    );
                    if let Some(otherwise) = otherwise {
                        written = format!("{written}{{% else %}}{otherwise}");
                    }
                    written + "{% endif %}"
                }),
            (expression(), body.clone(), prop::option::of(body.clone())).prop_map(
                |(items, body, otherwise)| {
                    let otherwise =
                        otherwise.map_or_else(String::new, |body| format!("{{% else %}}{body}"));
                    format!("{{% for x in {items} %}}{body}{otherwise}{{% endfor %}}")
                }
            ),
            (expression(), body)
                .prop_map(|(value, body)| format!("{{% with y = {value} %}}{body}{{% endwith %}}")),
        ]
    })
    .prop_map(|body| format!("{PREAMBLE}{body}"))
}

/// Whether the engine's answer and Jinja2's agree: the same output, or both
/// refusing -- what each says on refusing is its own.
fn agree(ours: &Result<String, String>, theirs: &Result<String, String>) -> bool {
    match (ours, theirs) {
        (Ok(ours), Ok(theirs)) => ours == theirs,
        (Err(_), Err(_)) => true,
        _ => false,
    }
}

/// Templates drawn from the language's grammar render as Jinja2 renders
/// them, plain and as HTML: any difference is a finding, a defect of the
/// engine's or a difference to name -- and the drawn template is shrunk to
/// the smallest that still shows it.
///
/// A short run with a fixed seed is a test of the `oracle` stage; a long one
/// is the same test with `ATOMOS_JINJA_DIFFERENTIAL_CASES` set high and
/// `ATOMOS_JINJA_DIFFERENTIAL_SEED` changed, which keeps each failure's seed
/// in the file `ATOMOS_JINJA_DIFFERENTIAL_FINDINGS` names.
///
/// Verifies: REQ-TEMPLATE-8. Technique: differential, syntax. Oracle: reference.
#[test]
#[ignore = "an oracle: needs python3 with Jinja2, and the mechanism stage runs it"]
fn templates_drawn_from_the_grammar_render_as_jinja2_renders_them() {
    let setting = |name: &str, default: u64| {
        std::env::var(name).map_or(default, |value| {
            value
                .parse()
                .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)))
        })
    };
    let cases = u32::try_from(setting("ATOMOS_JINJA_DIFFERENTIAL_CASES", 2_000))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut seed = [0u8; 32];
    seed[..8].copy_from_slice(&setting("ATOMOS_JINJA_DIFFERENTIAL_SEED", 0x0030).to_le_bytes());
    // Its own count, not the tier's: each case asks the one Python process,
    // and the long run on the router's VM sets it high by the environment.
    let mut config = Config::with_cases(cases);
    config.failure_persistence = std::env::var("ATOMOS_JINJA_DIFFERENTIAL_FINDINGS")
        .ok()
        .map(|path| {
            let path: &'static str = Box::leak(path.into_boxed_str());
            Box::new(proptest::test_runner::FileFailurePersistence::Direct(path))
                as Box<dyn proptest::test_runner::FailurePersistence>
        });
    let mut runner =
        TestRunner::new_with_rng(config, TestRng::from_seed(RngAlgorithm::ChaCha, &seed));
    // One process for every case, which the run's closure asks in turn.
    let oracle = RefCell::new(Jinja2::start(false));
    let outcome = runner.run(&(template(), any::<bool>()), |(template, html)| {
        // A panic is a finding whatever Jinja2 answers.
        let Ok(ours) = catch_unwind(AssertUnwindSafe(|| render_case(&template, html))) else {
            return Err(TestCaseError::fail(format!(
                "{template:?} (html: {html}): the engine panicked"
            )));
        };
        let theirs = oracle.borrow_mut().answer(&template, html);
        if agree(&ours, &theirs) {
            Ok(())
        } else {
            Err(TestCaseError::fail(format!(
                "{template:?} (html: {html}): the engine answered {ours:?}, Jinja2 {theirs:?}"
            )))
        }
    });
    if let Err(error) = outcome {
        panic!("{}", atomos_error::said(&error));
    }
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
