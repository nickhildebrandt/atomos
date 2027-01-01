// SPDX-License-Identifier: Apache-2.0

//! CONTRIBUTING §7, "Formal models of the protocols atomos composes": every
//! formal model under [`MODELS`] announces what `ProVerif` must say of it,
//! in their form, and shows that it runs.
//!
//! A model is one `ProVerif` file, `*.pv`, of the typed pi calculus, which
//! carries what the `models` stage holds it to in comments of two forms,
//! each a line of its own:
//!
//! - `(* query <name>: <verdict>[; broken by <guard>, <guard>] *)` right
//!   before each `query` statement, one query a statement: the verdict
//!   ([`Announced`]) `ProVerif` must give it as written, and the guards
//!   whose removal must give the other;
//! - `(* guard <name> *)` before the declarations that are the guard,
//!   then `(* breaker <name>` and, up to a line `*)`, the declarations put
//!   in their place in the guard's breaker.
//!
//! A guard no query names is a guard nothing is shown to need, and a query
//! naming a guard the model does not mark names nothing. A model with no
//! query announced `reached` shows no run of its own, and proves every
//! property vacuously once its honest parties stop reaching their end.
//!
//! [`read`] is the one reader of the announcements: the `lint` stage's rule
//! here holds every model of the tree to their form in stage 1, in
//! milliseconds and without `ProVerif`, and the `models` stage of stage 3
//! (`atomos-ci`'s `protocol_models`) reads each model by it before it runs
//! `ProVerif` over the model as written and without each of its guards.

use std::fmt;
use std::ops::Range;
use std::path::Path;

use crate::{Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-MODELS-1";

/// Where the models are, from the repository's root: one directory a
/// subject, one file a model.
pub const MODELS: &str = "models/";

/// The places the rule reads.
const PLACES: &[&str] = &[MODELS];

/// A model in its form: a guard, its breaker, a property it names and the
/// executability.
const FORMED: &str = "\
(* SPDX-License-Identifier: Apache-2.0 *)
free c: channel.
(* guard binding *)
letfun bound(n: bitstring) = (n, c).
(* breaker binding
letfun bound(n: bitstring) = n.
*)
(* query agreement: true; broken by binding *)
query x: bitstring; event(Accepted(x)) ==> event(Proved(x)).
(* query accepting: reached *)
query x: bitstring; event(Accepted(x)).
process 0
";

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every formal model under models/ announces each query's verdict and the guards that \
            turn it, each guard with its breaker and named by a query, and a query its honest \
            run reaches",
    verifies: &[],
    // Positive (decision 0279): every model's announcements are read
    // against their grammar and matched to one another, both ways.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::File {
        kinds: &["pv"],
        context: &[],
    },
    places: PLACES,
    reads: Reads::Text,
    check,
    breakers: Cases::of(&[
        crate::Breaker {
            name: "a query statement without its announcement",
            files: &[(
                "models/link/m.pv",
                "(* query accepting: reached *)\nquery event(A).\nquery event(B).\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "models/link/m.pv",
                line: 3,
                says: "a query statement without its announcement \"(* query <name>: <verdict> *)\"",
            }]),
        },
        crate::Breaker {
            name: "a guard no query names",
            files: &[(
                "models/link/m.pv",
                "(* guard g *)\n(* breaker g\n*)\n(* query accepting: reached *)\nquery \
                 event(A).\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "models/link/m.pv",
                line: 1,
                says: "guard g is broken by no query: nothing is shown to need it",
            }]),
        },
        crate::Breaker {
            name: "a model with no query its honest run reaches, only a finding announced false",
            files: &[(
                "models/link/m.pv",
                "(* query shown: false *)\nquery attacker(s).\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "models/link/m.pv",
                line: 0,
                says: "the model shows no run of its own: no query is announced reached, a reachability its honest run reaches (CONTRIBUTING \u{a7}7)",
            }]),
        },
        crate::Breaker {
            name: "a correspondence announced reached",
            files: &[(
                "models/link/m.pv",
                "(* query accepting: reached *)\nquery event(A) ==> event(B).\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "models/link/m.pv",
                line: 2,
                says: "query accepting is announced reached and is no reachability of events: \"query ... event(E).\", without \"==>\" or \"attacker\"",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "a model in its form, and a file beside it that is no model",
            files: &[
                ("models/link/m.pv", FORMED),
                ("models/README.md", "(* query x *)\nquery\n"),
            ],
            links: &[],
        },
        Case {
            name: "a malformed model outside the models' place",
            files: &[("docs/m.pv", "query event(A).\n")],
            links: &[],
        },
    ]),
};

/// Every way a model of the tree is out of its form, each at its line.
fn check(tree: &Tree) -> Vec<Finding> {
    let (_, malformed) = models(tree);
    malformed
        .into_iter()
        .map(|(path, malformed)| Finding {
            path,
            line: malformed.line,
            column: 0,
            rule: ID,
            message: malformed.why,
        })
        .collect()
}

/// Whether the file at `path` is a model: its extension `pv`, as
/// `ProVerif` reads it.
fn modelled(path: &str) -> bool {
    Path::new(path)
        .extension()
        .is_some_and(|extension| extension == "pv")
}

/// What a model announces `ProVerif` must say of a query as it is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Announced {
    /// The property holds: for a correspondence or a secrecy, for
    /// unbounded sessions; for a reachability, no trace reaches it.
    True,
    /// `ProVerif` finds a trace that falsifies it: a finding the model
    /// states as what it is.
    False,
    /// The honest run reaches it: a reachability of events, whose
    /// `ProVerif` verdict is false ("not event ... is false"), the
    /// executability that shows the model runs.
    Reached,
}

impl Announced {
    /// The word a model writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::True => "true",
            Self::False => "false",
            Self::Reached => "reached",
        }
    }

    /// Whether `ProVerif` must find the query true as the model is
    /// written: a query announced `false` or `reached` it must find false.
    #[must_use]
    pub fn holds(self) -> bool {
        self == Self::True
    }
}

impl fmt::Display for Announced {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// A query as its model announces it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    /// Its name.
    pub name: String,
    /// What `ProVerif` must say of it as the model is written.
    pub announced: Announced,
    /// The guards whose breakers must turn it.
    pub broken_by: Vec<String>,
    /// Its lines, by the model's line numbers counted from zero: its
    /// announcement up to the one that ends its statement with a full stop.
    pub lines: Range<usize>,
}

/// A guard: the lines that are it and the lines its breaker puts in their
/// place, by the model's line numbers counted from zero.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Guard {
    /// Its name.
    pub name: String,
    /// The lines that are the guard: from the one after its `(* guard *)`
    /// line up to the one before its breaker's.
    pub lines: Range<usize>,
    /// The breaker's comment, its opening and its closing line included.
    pub comment: Range<usize>,
}

/// A model, as its file announces it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Model {
    /// Its path, from the root.
    pub path: String,
    /// Its text.
    pub text: String,
    /// Its queries, in their order.
    pub queries: Vec<Query>,
    /// Its guards, in their order.
    pub guards: Vec<Guard>,
}

/// One way a model is out of its form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Malformed {
    /// Its line, counted from one; 0 for the model as a whole.
    pub line: usize,
    /// What is wrong.
    pub why: String,
}

/// Whether `name` is a name of a query or a guard: lower-case ASCII
/// letters and digits, words joined by hyphens.
fn named(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && !name.ends_with('-')
        && !name.contains("--")
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// How a query's announcement is out of its form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unannounced {
    /// It is not `<name>: <verdict>[; broken by <guard>, ...]`.
    #[error("a query's announcement is \"<name>: <verdict>[; broken by <guard>, ...]\"")]
    Form,
    /// Its name is no name.
    #[error("\"{0}\" is no query's name: lower-case letters and digits, words joined by hyphens")]
    Name(String),
    /// Its verdict is none of the three.
    #[error("query {query} expects \"{verdict}\": a query expects true, false or reached")]
    Verdict {
        /// The query.
        query: String,
        /// What it expects.
        verdict: String,
    },
    /// A guard it names is no name.
    #[error("query {query} is broken by \"{guard}\", which is no guard's name")]
    Guard {
        /// The query.
        query: String,
        /// The guard named.
        guard: String,
    },
}

/// A query's announcement, the text between `(* query ` and ` *)`.
fn announced(text: &str) -> Result<Query, Unannounced> {
    let (name, rest) = text.split_once(": ").ok_or(Unannounced::Form)?;
    if !named(name) {
        return Err(Unannounced::Name(name.to_owned()));
    }
    let (verdict, broken) = match rest.split_once("; broken by ") {
        Some((verdict, broken)) => (verdict, Some(broken)),
        None => (rest, None),
    };
    let announced = match verdict {
        "true" => Announced::True,
        "false" => Announced::False,
        "reached" => Announced::Reached,
        other => {
            return Err(Unannounced::Verdict {
                query: name.to_owned(),
                verdict: other.to_owned(),
            });
        }
    };
    let broken_by: Vec<String> = broken.map_or_else(Vec::new, |broken| {
        broken.split(", ").map(str::to_owned).collect()
    });
    if let Some(guard) = broken_by.iter().find(|guard| !named(guard)) {
        return Err(Unannounced::Guard {
            query: name.to_owned(),
            guard: guard.clone(),
        });
    }
    Ok(Query {
        name: name.to_owned(),
        announced,
        broken_by,
        lines: 0..0,
    })
}

/// Whether `statement`, a query statement's lines, is a reachability of
/// events, as a query announced `reached` is: an event asked, and neither
/// a correspondence (`==>`) nor what the attacker knows.
fn reachability(statement: &str) -> bool {
    statement.contains("event(") && !statement.contains("==>") && !statement.contains("attacker(")
}

/// How a breaker's comment reads: the guard it closes and the line of its
/// closing `*)`, or why the reading goes on past it or stops.
enum Breaker {
    /// It closes a guard; its closing line.
    Closed(Guard, usize),
    /// It follows no guard: the reading goes on at the next line.
    Unopened,
    /// It has no closing line: the reading stops.
    Unclosed,
}

/// The breaker `name` whose comment opens at `index` of `lines`, `open`
/// the guard opened before it, each way it is out of its form noted in
/// `found` by its line, from zero.
fn breaker(
    lines: &[&str],
    index: usize,
    name: &str,
    open: Option<(usize, String)>,
    found: &mut Vec<(usize, String)>,
) -> Breaker {
    let Some((at, guard)) = open else {
        found.push((index, format!("the breaker {name} follows no guard")));
        return Breaker::Unopened;
    };
    if name != guard {
        found.push((
            index,
            format!(
                "the breaker {name} follows guard {guard}, opened at line {}",
                at + 1
            ),
        ));
    }
    let Some(end) = (index + 1..lines.len()).find(|at| lines[*at].trim() == "*)") else {
        found.push((
            index,
            format!("the breaker {name} has no closing line \"*)\""),
        ));
        return Breaker::Unclosed;
    };
    if let Some(nested) =
        (index + 1..end).find(|at| lines[*at].contains("(*") || lines[*at].contains("*)"))
    {
        found.push((
            nested,
            format!("the breaker {name} holds a comment, which would end it early"),
        ));
    }
    Breaker::Closed(
        Guard {
            name: guard,
            lines: at + 1..index,
            comment: index..end + 1,
        },
        end,
    )
}

/// How `queries` and `guards` fail to answer each other: a query broken
/// by a guard the model does not mark, a guard no query names; each with
/// its line, from one.
fn unanswered(queries: &[Query], guards: &[Guard]) -> Vec<Malformed> {
    let mut found = Vec::new();
    for (at, query) in queries.iter().enumerate() {
        for guard in &query.broken_by {
            if !guards.iter().any(|marked| &marked.name == guard) {
                found.push(Malformed {
                    line: query.lines.start + 1,
                    why: format!(
                        "query {} (the {}. query) is broken by {guard}, a guard the model does \
                         not mark",
                        query.name,
                        at + 1
                    ),
                });
            }
        }
    }
    for guard in guards {
        if !queries
            .iter()
            .any(|query| query.broken_by.contains(&guard.name))
        {
            found.push(Malformed {
                line: guard.lines.start,
                why: format!(
                    "guard {} is broken by no query: nothing is shown to need it",
                    guard.name
                ),
            });
        }
    }
    found
}

/// The model at `path` with the text `text` as it announces itself, or
/// every way its announcements are out of their form.
///
/// # Errors
///
/// Each way the model is out of its form, at its line.
pub fn read(path: &str, text: &str) -> Result<Model, Vec<Malformed>> {
    let lines: Vec<&str> = text.lines().collect();
    // Each way out of the form, by its line from zero.
    let mut found: Vec<(usize, String)> = Vec::new();
    let mut queries = Vec::new();
    let mut guards: Vec<Guard> = Vec::new();
    let mut pending: Option<(usize, Query)> = None;
    let mut open: Option<(usize, String)> = None;
    let unfollowed = |at: usize, query: &Query| {
        (
            at,
            format!(
                "query {} is announced and no query statement follows",
                query.name
            ),
        )
    };
    let mut index = 0;
    while index < lines.len() {
        let line = lines[index].trim();
        if let Some(name) = line
            .strip_prefix("(* guard ")
            .and_then(|rest| rest.strip_suffix(" *)"))
        {
            let why = if let Some((at, outer)) = &open {
                Some(format!(
                    "guard {name} opens inside guard {outer}, opened at line {}",
                    at + 1
                ))
            } else if !named(name) {
                Some(format!("\"{name}\" is no guard's name"))
            } else if guards.iter().any(|guard| guard.name == name) {
                Some(format!("guard {name} is marked twice"))
            } else {
                open = Some((index, name.to_owned()));
                None
            };
            found.extend(why.map(|why| (index, why)));
        } else if let Some(name) = line.strip_prefix("(* breaker ") {
            match breaker(&lines, index, name, open.take(), &mut found) {
                Breaker::Closed(guard, end) => {
                    guards.push(guard);
                    index = end;
                }
                Breaker::Unopened => {}
                Breaker::Unclosed => break,
            }
        } else if let Some(announcement) = line
            .strip_prefix("(* query ")
            .and_then(|rest| rest.strip_suffix(" *)"))
        {
            if let Some((at, query)) = &pending {
                found.push(unfollowed(*at, query));
            }
            pending = match announced(announcement) {
                Ok(query) => Some((index, query)),
                Err(why) => {
                    found.push((index, why.to_string()));
                    None
                }
            };
        } else if line.starts_with("query ") || line == "query" {
            let Some(end) = (index..lines.len()).find(|at| lines[*at].trim_end().ends_with('.'))
            else {
                found.push((index, "a query statement that no full stop ends".to_owned()));
                break;
            };
            match pending.take() {
                Some((at, query)) => queries.push(Query {
                    lines: at..end + 1,
                    ..query
                }),
                None => found.push((
                    index,
                    "a query statement without its announcement \"(* query <name>: <verdict> *)\""
                        .to_owned(),
                )),
            }
            index = end;
        }
        index += 1;
    }
    if let Some((at, query)) = &pending {
        found.push(unfollowed(*at, query));
    }
    if let Some((at, guard)) = open {
        found.push((at, format!("guard {guard} has no breaker")));
    }
    formed(path, text, found, queries, guards)
}

/// Each query of `queries`, read from `lines`, that is announced `reached`
/// and is no reachability of events: by the line of its statement, from
/// one.
fn unreached(lines: &[&str], queries: &[Query]) -> Vec<Malformed> {
    queries
        .iter()
        .filter(|query| {
            query.announced == Announced::Reached
                && !reachability(&lines[query.lines.clone()].join("\n"))
        })
        .map(|query| Malformed {
            // The statement's first line, after its announcement's.
            line: query.lines.start + 2,
            why: format!(
                "query {} is announced reached and is no reachability of events: \
                 \"query ... event(E).\", without \"==>\" or \"attacker\"",
                query.name
            ),
        })
        .collect()
}

/// The model at `path` with the text `text`, its `queries` and `guards`,
/// or its findings: `found`, each way out of the form by its line from
/// zero, each query announced `reached` that is no reachability, and how
/// its queries and guards fail to answer each other.
fn formed(
    path: &str,
    text: &str,
    found: Vec<(usize, String)>,
    queries: Vec<Query>,
    guards: Vec<Guard>,
) -> Result<Model, Vec<Malformed>> {
    let lines: Vec<&str> = text.lines().collect();
    let mut findings: Vec<Malformed> = found
        .into_iter()
        .map(|(line, why)| Malformed {
            line: line + 1,
            why,
        })
        .chain(unreached(&lines, &queries))
        .chain(unanswered(&queries, &guards))
        .collect();
    if findings.is_empty() && queries.is_empty() {
        findings.push(Malformed {
            line: 0,
            why: "the model announces no query".to_owned(),
        });
    } else if findings.is_empty()
        && !queries
            .iter()
            .any(|query| query.announced == Announced::Reached)
    {
        findings.push(Malformed {
            line: 0,
            why: "the model shows no run of its own: no query is announced reached, a \
                  reachability its honest run reaches (CONTRIBUTING \u{a7}7)"
                .to_owned(),
        });
    }
    if findings.is_empty() {
        Ok(Model {
            path: path.to_owned(),
            text: text.to_owned(),
            queries,
            guards,
        })
    } else {
        Err(findings)
    }
}

impl Model {
    /// The queries `guard`'s breaker must turn, in their order.
    pub fn broken_by<'a>(&'a self, guard: &'a Guard) -> impl Iterator<Item = &'a Query> {
        self.queries
            .iter()
            .filter(move |query| query.broken_by.contains(&guard.name))
    }

    /// The model's text with `guard`'s lines -- one of the guards it marks
    /// -- replaced by its breaker's, the breaker's comment left out, and of
    /// the queries only those the breaker must turn, so that `ProVerif`
    /// spends no time on the others.
    #[must_use]
    pub fn without(&self, guard: &Guard) -> String {
        let lines: Vec<&str> = self.text.lines().collect();
        let unjudged = |index: usize| {
            self.queries
                .iter()
                .any(|query| query.lines.contains(&index) && !query.broken_by.contains(&guard.name))
        };
        let mut text = String::new();
        for (index, line) in lines.iter().enumerate() {
            if unjudged(index) {
                continue;
            }
            if guard.lines.contains(&index) || guard.comment.contains(&index) {
                if index == guard.comment.start {
                    // The breaker's own lines, between its opening and its
                    // closing line.
                    for replacing in &lines[guard.comment.start + 1..guard.comment.end - 1] {
                        text.push_str(replacing);
                        text.push('\n');
                    }
                }
                continue;
            }
            text.push_str(line);
            text.push('\n');
        }
        text
    }
}

/// The models the tree holds -- each file under [`MODELS`] ending in `.pv`
/// -- and how each other one is out of its form, by its path.
#[must_use]
pub fn models(tree: &Tree) -> (Vec<Model>, Vec<(String, Malformed)>) {
    let mut models = Vec::new();
    let mut malformed = Vec::new();
    for (path, bytes) in tree.under(PLACES) {
        if !modelled(path) {
            continue;
        }
        match read(path, &String::from_utf8_lossy(bytes)) {
            Ok(model) => models.push(model),
            Err(found) => malformed.extend(found.into_iter().map(|why| (path.to_owned(), why))),
        }
    }
    (models, malformed)
}

#[cfg(test)]
mod tests {
    use super::{Announced, FORMED, Query, RULE, Tree, models, read};

    /// The reasons of every finding of `text` read as a model, each with
    /// its line.
    fn malformed(text: &str) -> Vec<String> {
        read("models/link/m.pv", text)
            .expect_err("findings")
            .iter()
            .map(|found| format!("m.pv:{}: {}", found.line, found.why))
            .collect()
    }

    /// Verifies: REQ-CI-676. Technique: equivalence partitioning of a
    /// model's announcements. Oracle: specification -- the two comment
    /// forms of CONTRIBUTING §7, a query's verdict and its guards, a
    /// guard's lines and its breaker's.
    #[test]
    fn a_model_announces_its_queries_and_its_guards() {
        let model = read("models/link/m.pv", FORMED).expect("a model");
        assert_eq!(
            model.queries,
            [
                Query {
                    name: "agreement".to_owned(),
                    announced: Announced::True,
                    broken_by: vec!["binding".to_owned()],
                    lines: 7..9,
                },
                Query {
                    name: "accepting".to_owned(),
                    announced: Announced::Reached,
                    broken_by: Vec::new(),
                    lines: 9..11,
                },
            ]
        );
        assert_eq!(model.guards.len(), 1);
        let guard = &model.guards[0];
        assert_eq!((guard.lines.clone(), guard.comment.clone()), (3..4, 4..7));
        let broken = model.without(guard);
        assert!(
            broken.contains(
                "(* guard binding *)\nletfun bound(n: bitstring) = n.\n(* query agreement"
            ),
            "{broken}"
        );
        assert!(
            !broken.contains("(n, c)")
                && !broken.contains("(* breaker")
                && !broken.contains("accepting"),
            "{broken}"
        );
        assert_eq!(
            model
                .broken_by(guard)
                .map(|query| query.name.as_str())
                .collect::<Vec<_>>(),
            ["agreement"]
        );
        let announced = [Announced::True, Announced::False, Announced::Reached];
        assert_eq!(
            announced.map(|announced| announced.to_string()),
            ["true", "false", "reached"]
        );
        assert_eq!(announced.map(Announced::holds), [true, false, false]);
    }

    /// Verifies: REQ-CI-676. Technique: error guessing, one breaker for
    /// each way an announcement can be out of its form. Oracle:
    /// specification -- each fails the model, naming its line.
    #[test]
    fn an_announcement_out_of_its_form_fails_the_model() {
        let query = "(* query q: reached *)\nquery event(E).\n";
        let cases: [(String, &str); 21] = [
            ("query event(E).\n".to_owned(), "m.pv:1: a query statement without its announcement"),
            ("(* query q true *)\nquery event(E).\n".to_owned(), "m.pv:1: a query's announcement is"),
            ("(* query Q: reached *)\nquery event(E).\n".to_owned(), "\"Q\" is no query's name"),
            ("(* query q: maybe *)\nquery event(E).\n".to_owned(), "query q expects \"maybe\": a query expects true, false or reached"),
            ("(* query q: true; broken by -x *)\nquery event(E).\n".to_owned(), "broken by \"-x\", which is no guard's name"),
            ("(* query q: reached *)\n(* query r: reached *)\nquery event(E).\n".to_owned(), "m.pv:1: query q is announced and no query statement follows"),
            ("(* query q: reached *)\n".to_owned(), "m.pv:1: query q is announced and no query statement follows"),
            (format!("(* guard g *)\n(* guard h *)\n(* breaker g\n*)\n{query}"), "m.pv:2: guard h opens inside guard g, opened at line 1"),
            (format!("(* guard G *)\n{query}"), "\"G\" is no guard's name"),
            (format!("(* breaker g\n*)\n{query}"), "m.pv:1: the breaker g follows no guard"),
            (format!("(* guard g *)\n(* breaker h\n*)\n{query}"), "m.pv:2: the breaker h follows guard g, opened at line 1"),
            ("(* guard g *)\n(* breaker g\nquery event(E).\n".to_owned(), "m.pv:2: the breaker g has no closing line"),
            ("(* guard g *)\n(* breaker g\n(* inside *)\n*)\n(* query q: reached; broken by g *)\nquery event(E).\n".to_owned(), "m.pv:3: the breaker g holds a comment"),
            (format!("(* guard g *)\n{query}"), "m.pv:1: guard g has no breaker"),
            ("(* query q: reached; broken by g *)\nquery event(E).\n".to_owned(), "query q (the 1. query) is broken by g, a guard the model does not mark"),
            (format!("(* guard g *)\n(* breaker g\n*)\n{query}"), "m.pv:1: guard g is broken by no query: nothing is shown to need it"),
            ("process 0\n".to_owned(), "m.pv:0: the model announces no query"),
            ("(* query q: true *)\nquery event(E).\n(* query f: false *)\nquery attacker(s).\n".to_owned(), "m.pv:0: the model shows no run of its own: no query is announced reached"),
            ("(* query q: reached *)\nquery event(E)\n".to_owned(), "m.pv:2: a query statement that no full stop ends"),
            ("(* query q: reached *)\nquery x: bitstring;\n  event(A(x)) ==> event(B(x)).\n".to_owned(), "m.pv:2: query q is announced reached and is no reachability of events"),
            ("(* query q: reached *)\nquery attacker(s).\n".to_owned(), "m.pv:2: query q is announced reached and is no reachability of events"),
        ];
        for (text, why) in &cases {
            let found = malformed(text);
            assert!(
                found.iter().any(|finding| finding.contains(why)),
                "{text:?}: {found:?}"
            );
        }
        let twice = "(* guard g *)\n(* breaker g\n*)\n(* guard g *)\n(* breaker g\n*)\n\
             (* query q: reached; broken by g *)\nquery event(E).\n";
        assert!(
            malformed(twice)
                .iter()
                .any(|finding| finding.contains("m.pv:4: guard g is marked twice"))
        );
    }

    /// Verifies: REQ-CI-676. Technique: equivalence partitioning of the
    /// files under the models' place. Oracle: specification -- each model
    /// read, each other `.pv` file's findings by its path, and every other
    /// file left alone; the rule says each finding at its line.
    #[test]
    fn every_model_of_the_tree_is_read_and_each_finding_said_at_its_line() {
        let mut tree = Tree::new();
        tree.insert("models/link/m.pv", FORMED);
        tree.insert("models/link/n.pv", "query event(E).\n");
        tree.insert("models/README.md", "query event(E).\n");
        let (read, malformed) = models(&tree);
        assert_eq!(
            read.iter()
                .map(|model| model.path.as_str())
                .collect::<Vec<_>>(),
            ["models/link/m.pv"]
        );
        assert_eq!(
            malformed
                .iter()
                .map(|(path, found)| (path.as_str(), found.line))
                .collect::<Vec<_>>(),
            [("models/link/n.pv", 1)]
        );
        let said: Vec<String> = (RULE.check)(&tree)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].starts_with("models/link/n.pv:1:0: a query statement without its announcement")
                && said[0].contains("C-MODELS-1"),
            "{said:?}"
        );
    }
}
