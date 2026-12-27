// SPDX-License-Identifier: Apache-2.0

//! §10: the slowdowns the bench accepts, `ci/bench-accepted.tsv` (roadmap
//! M15.49, docs/ci.md).
//!
//! A candidate that is to be slower on purpose -- an example grown, a
//! feature that costs time -- names in the list the scenario, the factor of
//! processor time it accepts, the commit of `main` the line is written
//! against, why, and the roadmap row that makes it slower: five fields, a
//! tab apart; a line that is blank or begins with `#` says nothing. This
//! module reads that form once ([`lines`], by the workspace's one reader of
//! a table, `atomos_tsv`), for this rule and for the bench
//! (`atomos_ci::bench::accepted`), and the rule holds the list to it over
//! the tree a commit holds: its head declaring the form's columns
//! (`# columns:`), every line as the form says, its scenario one
//! of the bench's -- a `name` of `crates/atomos-ci/src/bench/scenario.rs`,
//! read as the compiler reads it -- and its row one of the roadmap's
//! milestones', as `crate::roadmap` reads them.
//!
//! What it cannot see, said: whether a line's base is still `main`. That
//! needs the repository's history, not the tree; the bench knows `main`, and
//! refuses to run while a line written against another is in the list.

use std::collections::BTreeSet;

use atomos_tsv::{Fields, Form, Refused};
use syn::visit::Visit;

use crate::{Case, Class, Finding, Reach, Rule, Set, Tree, roadmap, syntax};

/// The rule's id (decision 0279).
const ID: &str = "C-BENCH-1";

/// The list.
pub const LIST: &str = "ci/bench-accepted.tsv";

/// The bench's scenarios, by their names.
const SCENARIOS: &str = "crates/atomos-ci/src/bench/scenario.rs";

/// The roadmap, whose rows the lines name.
const ROADMAP: &str = roadmap::PATH;

/// What the rule reads.
const PLACES: &[&str] = &[LIST, SCENARIOS, ROADMAP];

/// One line of the list, as its form says.
#[derive(Debug, Clone, PartialEq)]
pub struct Line<'a> {
    /// Its number in the file, from 1.
    pub number: usize,
    /// The scenario.
    pub scenario: &'a str,
    /// The factor of its processor time accepted: above 1.
    pub factor: f64,
    /// The commit of `main` it is written against, in full.
    pub base: &'a str,
    /// Why.
    pub reason: &'a str,
    /// The roadmap row that makes it slower.
    pub row: &'a str,
}

/// A line not as the form says: its number, from 1, and what is wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wrong {
    /// Its number in the file, from 1.
    pub number: usize,
    /// What is wrong with it.
    pub why: String,
}

/// The list's columns, as its head declares them: the scenario, the factor,
/// the commit of `main` it is written against, why, and the roadmap row.
const ACCEPTED: Form<5> = Form::new(["scenario", "factor", "base", "why", "row"]);
/// What a list of this form names first: the bench's scenarios, or the
/// programs a release ships (`ci/size-accepted.tsv`, whose growths the
/// `package` stage accepts; `atomos_ci::hardening::sizes`).
pub const SCENARIOS_NAMED: &str = "scenario (cargo xtask bench --list)";

/// Every line of the list's `text` that says something, in order: as its
/// form says, or what is wrong with it. `known` says whether a name is one
/// of the list's -- a scenario of the bench's, or another `kind` of name,
/// as [`SCENARIOS_NAMED`] says the bench's; a name named a second time is
/// wrong.
pub fn lines<'a>(
    text: &'a str,
    known: &dyn Fn(&str) -> bool,
    kind: &str,
) -> Vec<Result<Line<'a>, Wrong>> {
    let mut named = BTreeSet::new();
    ACCEPTED
        .rows(text)
        .map(|row| {
            let Fields {
                line: number,
                values: [scenario, factor, base, reason, row],
            } = match row {
                Ok(fields) => fields,
                Err(Refused { line, misfit }) => {
                    return Err(Wrong {
                        number: line,
                        why: atomos_error::said(&misfit),
                    });
                }
            };
            let wrong = |why: String| Wrong { number, why };
            if !known(scenario) {
                return Err(wrong(format!("{scenario} is no {kind}")));
            }
            let Some(factor) = factor
                .parse::<f64>()
                .ok()
                .filter(|factor| factor.is_finite() && *factor > 1.0)
            else {
                return Err(wrong(format!("{factor} is no factor above 1")));
            };
            if base.len() != 40 || !base.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(wrong(format!("{base} is no commit named in full")));
            }
            if !roadmap::is_id(row) {
                return Err(wrong(format!("{row} is no roadmap row, as M15.49")));
            }
            if !named.insert(scenario) {
                return Err(wrong(format!("{scenario} is accepted twice")));
            }
            Ok(Line {
                number,
                scenario,
                factor,
                base,
                reason,
                row,
            })
        })
        .collect()
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    paragraph: "§10",
    holds: "every slowdown the bench accepts is a line of ci/bench-accepted.tsv as its head \
            says: a scenario of the bench's, a factor above 1, the commit of main in full, why, \
            and a row of the roadmap's milestones",
    // A table matched to the tree: each line's scenario and row are the
    // tree's own.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    check,
    breakers: BREAKERS,
    passers: PASSERS,
};

/// Every place in `tree` that breaks the rule.
fn check(tree: &Tree) -> Vec<Finding> {
    let found = |path: &str, line: usize, message: String| Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    };
    let file = |path: &str| tree.under(PLACES).find(|(at, _)| *at == path);
    // A tree without the list accepts nothing, and breaks nothing: the
    // CI's run says a rule that read no file of the index
    // (`atomos_ci::rules`), as for every rule.
    let Some((_, list)) = file(LIST) else {
        return Vec::new();
    };
    let Ok(list) = std::str::from_utf8(list) else {
        return vec![found(LIST, 0, "is no UTF-8 text".to_owned())];
    };
    if let Err(undeclared) = ACCEPTED.declared(list) {
        return vec![found(LIST, 0, atomos_error::said(&undeclared))];
    }
    let scenarios = match file(SCENARIOS).map(|(path, bytes)| syntax::read(path, bytes, ID)) {
        Some(Ok(source)) => Ok(named(&source)),
        Some(Err(unread)) => Err(unread),
        None => Err(found(
            SCENARIOS,
            0,
            "is missing: the bench's scenarios, which the list's lines name".to_owned(),
        )),
    };
    let read = lines(
        list,
        &|name| {
            scenarios
                .as_ref()
                .is_ok_and(|scenarios| scenarios.contains(name))
        },
        SCENARIOS_NAMED,
    );
    // A list of its head alone names nothing to hold to the bench.
    if read.is_empty() {
        return Vec::new();
    }
    if let Err(unread) = scenarios {
        return vec![unread];
    }
    let page = file(ROADMAP).map(|(_, bytes)| String::from_utf8_lossy(bytes));
    let rows = page.as_deref().map_or_else(BTreeSet::new, milestones);
    read.into_iter()
        .filter_map(|line| match line {
            Ok(line) if rows.contains(line.row) => None,
            Ok(line) => Some(found(
                LIST,
                line.number,
                format!("{} is no row of the milestones of {ROADMAP}", line.row),
            )),
            Err(wrong) => Some(found(LIST, wrong.number, wrong.why)),
        })
        .collect()
}

/// The names of the bench's scenarios: every string a field `name` of a
/// struct is given in `source`.
fn named(source: &syn::File) -> BTreeSet<String> {
    /// The names found so far.
    struct Names(BTreeSet<String>);
    impl<'ast> Visit<'ast> for Names {
        fn visit_field_value(&mut self, field: &'ast syn::FieldValue) {
            if let (syn::Member::Named(member), syn::Expr::Lit(literal)) =
                (&field.member, &field.expr)
                && member == "name"
                && let syn::Lit::Str(name) = &literal.lit
            {
                self.0.insert(name.value());
            }
            syn::visit::visit_field_value(self, field);
        }
    }
    let mut names = Names(BTreeSet::new());
    names.visit_file(source);
    names.0
}

/// The ids of the rows of the roadmap `text`'s milestones: what a
/// slowdown can be made by (the table of what was dropped or changed names
/// a row again, and is not it).
fn milestones(text: &str) -> BTreeSet<&str> {
    roadmap::rows(text)
        .into_iter()
        .filter(|row| row.part == roadmap::Part::Milestones)
        .map(|row| row.id)
        .collect()
}

/// A scenario file that names two scenarios.
const BENCH: (&str, &str) = (
    SCENARIOS,
    "const SCENARIOS: &[Scenario] = &[\n    Scenario { name: \"office-cold\", rounds: 6 },\n    \
     Scenario { name: \"lobby-warm\", rounds: 12 },\n];\n",
);
/// A roadmap of one row, and of one that its table of what was dropped or
/// changed alone names.
const ROADMAP_OF_ONE: (&str, &str) = (
    ROADMAP,
    "| Row | What |\n|---|---|\n| M15.49 | the bench |\n\
     ## Dropped or changed\n| Was | Now | Why |\n|---|---|---|\n| M15.50 | dropped | why |\n",
);

/// The breakers.
const BREAKERS: &[Case] = &[
    Case {
        name: "a scenario the bench does not have",
        files: &[
            BENCH,
            ROADMAP_OF_ONE,
            (
                LIST,
                "# head\n# kind: data\n# columns:\tscenario\tfactor\tbase\twhy\trow\n\
                 office-hot\t1.15\t0123456789abcdef0123456789abcdef01234567\twhy\tM15.49\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "a row the roadmap does not have",
        files: &[
            BENCH,
            ROADMAP_OF_ONE,
            (
                LIST,
                "# kind: data\n# columns:\tscenario\tfactor\tbase\twhy\trow\n\
                 office-cold\t1.15\t0123456789abcdef0123456789abcdef01234567\twhy\tM99.1\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "a row the table of what was dropped or changed alone names",
        files: &[
            BENCH,
            ROADMAP_OF_ONE,
            (
                LIST,
                "# kind: data\n# columns:\tscenario\tfactor\tbase\twhy\trow\n\
                 office-cold\t1.15\t0123456789abcdef0123456789abcdef01234567\twhy\tM15.50\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "a factor that accepts nothing slower, and a line of four fields",
        files: &[
            BENCH,
            ROADMAP_OF_ONE,
            (
                LIST,
                "# kind: data\n# columns:\tscenario\tfactor\tbase\twhy\trow\n\
                 office-cold\t0.9\t0123456789abcdef0123456789abcdef01234567\twhy\tM15.49\n\
                 lobby-warm\t1.1\t0123456789abcdef0123456789abcdef01234567\tM15.49\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "a line, and no scenarios to name",
        files: &[
            ROADMAP_OF_ONE,
            (
                LIST,
                "# kind: data\n# columns:\tscenario\tfactor\tbase\twhy\trow\n\
                 office-cold\t1.15\t0123456789abcdef0123456789abcdef01234567\twhy\tM15.49\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "a line, and scenarios that are no Rust",
        files: &[
            (SCENARIOS, "const S = {"),
            (
                LIST,
                "# kind: data\n# columns:\tscenario\tfactor\tbase\twhy\trow\n\
                 office-cold\t1.15\t0123456789abcdef0123456789abcdef01234567\twhy\tM15.49\n",
            ),
        ],
        links: &[],
    },
    Case {
        name: "a list whose head declares other columns",
        files: &[
            BENCH,
            ROADMAP_OF_ONE,
            (
                LIST,
                "# kind: data\n# columns:\tscenario\tfactor\tbase\trow\twhy\n\
                 office-cold\t1.15\t0123456789abcdef0123456789abcdef01234567\tM15.49\twhy\n",
            ),
        ],
        links: &[],
    },
];

/// The passers.
const PASSERS: &[Case] = &[
    Case {
        name: "no list: nothing accepted, and the CI says a rule that read no file",
        files: &[BENCH, ROADMAP_OF_ONE],
        links: &[],
    },
    Case {
        name: "a list of its head alone, with nothing else to read",
        files: &[(
            LIST,
            "# head\n# kind: data\n# columns:\tscenario\tfactor\tbase\twhy\trow\n\n",
        )],
        links: &[],
    },
    Case {
        name: "a slowdown accepted for a scenario of the bench's, by a row of the roadmap",
        files: &[
            BENCH,
            ROADMAP_OF_ONE,
            (
                LIST,
                "# head\n# kind: data\n# columns:\tscenario\tfactor\tbase\twhy\trow\n\
                 lobby-warm\t1.15\t0123456789abcdef0123456789abcdef01234567\t\
                 the lobby grows a page\tM15.49\n",
            ),
        ],
        links: &[],
    },
];

#[cfg(test)]
mod tests {
    use super::{LIST, Line, SCENARIOS_NAMED, Tree, Wrong, check, lines};

    /// A commit named in full.
    const BASE: &str = "0123456789abcdef0123456789abcdef01234567";

    /// The lines of `text`, `office-cold` and `lobby-warm` the scenarios.
    fn read(text: &str) -> Vec<Result<Line<'_>, Wrong>> {
        lines(
            text,
            &|name| ["office-cold", "lobby-warm"].contains(&name),
            SCENARIOS_NAMED,
        )
    }

    #[test]
    fn a_line_as_the_form_says_is_read_and_one_not_is_refused_by_what_is_wrong() {
        // Technique: equivalence classes of each field, one wrong at a
        // time, and boundary values of the factor (1 and above) and the
        // base (40 hexadecimal digits). Oracle: the list's head -- five
        // fields, a known scenario, a factor above 1, a commit in full, a
        // why, a row -- each refusal naming its line and its fault.
        let good = ["office-cold", "1.15", BASE, "why", "M15.70"];
        let text = format!("# head\n\n{}\n", good.join("\t"));
        let read_good = read(&text);
        assert_eq!(
            read_good,
            [Ok(Line {
                number: 3,
                scenario: "office-cold",
                factor: 1.15,
                base: BASE,
                reason: "why",
                row: "M15.70",
            })]
        );
        let with = |at: usize, value: &str| {
            let mut fields = good;
            fields[at] = value;
            fields.join("\t")
        };
        let forty_g = "g".repeat(40);
        for (line, fault) in [
            (
                with(0, "nowhere"),
                "nowhere is no scenario (cargo xtask bench --list)",
            ),
            (with(1, "1"), "1 is no factor above 1"),
            (with(1, "fast"), "fast is no factor above 1"),
            (with(1, "inf"), "inf is no factor above 1"),
            (with(2, "0123abc"), "0123abc is no commit named in full"),
            (
                with(2, &forty_g),
                &format!("{forty_g} is no commit named in full"),
            ),
            (
                with(3, " "),
                "has the column `why` empty: every row writes every column",
            ),
            (with(4, "15.70"), "15.70 is no roadmap row, as M15.49"),
            (with(4, "M15"), "M15 is no roadmap row, as M15.49"),
            (with(4, "M.7"), "M.7 is no roadmap row, as M15.49"),
            (with(4, "M15.x"), "M15.x is no roadmap row, as M15.49"),
            (
                "office-cold\t1.15".to_owned(),
                "has no column `base`: write it, a tab before it",
            ),
            (
                format!("{}\tmore", good.join("\t")),
                "has more columns than its 5, from `more` on",
            ),
        ] {
            assert_eq!(
                read(&format!("# head\n{line}\n")),
                [Err(Wrong {
                    number: 2,
                    why: fault.to_owned()
                })],
                "{line}"
            );
        }
        let text = format!("{}\n{}\n", good.join("\t"), good.join("\t"));
        let twice = read(&text);
        assert!(twice[0].is_ok());
        assert_eq!(
            twice[1],
            Err(Wrong {
                number: 2,
                why: "office-cold is accepted twice".to_owned()
            })
        );
    }

    #[test]
    fn a_list_that_is_no_text_is_found_whole() {
        // Technique: fault injection, bytes that are no UTF-8, and a tree
        // without the list. Oracle: the rule fails closed, at the file as
        // a whole; a tree without it accepts nothing and breaks nothing,
        // the CI saying a rule that read no file.
        let mut tree = Tree::new();
        assert_eq!(check(&tree), Vec::new());
        tree.insert(LIST, b"\xff\xfe".to_vec());
        let found = check(&tree);
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].path.as_str(), found[0].line), (LIST, 0));
        assert_eq!(found[0].message, "is no UTF-8 text");
    }

    /// Verifies: REQ-CI-6087. Technique: partition over the list's head --
    /// the columns the form reads, other columns, none declared. Oracle:
    /// specification (CONTRIBUTING §10's `# columns:`; the head the list's
    /// own comment states: scenario, factor, base, why, row).
    #[test]
    fn the_list_s_head_declares_the_form_its_lines_are_read_by() {
        let line = format!("office-cold\t1.15\t{BASE}\twhy\tM15.49\n");
        let found = |head: &str| {
            let mut tree = Tree::new();
            tree.insert(LIST, format!("{head}{line}").into_bytes());
            check(&tree)
                .into_iter()
                .map(|finding| (finding.line, finding.message))
                .collect::<Vec<_>>()
        };
        // The scenarios are not in the tree: a list its head declares is
        // read on, to the scenarios it names.
        let declared = found("# kind: data\n# columns:\tscenario\tfactor\tbase\twhy\trow\n");
        assert_eq!(declared.len(), 1);
        assert_eq!(declared[0].0, 0);
        assert!(declared[0].1.starts_with("is missing"), "{declared:?}");
        assert_eq!(
            found("# kind: data\n# columns:\tscenario\tfactor\twhy\trow\n"),
            [(
                0,
                "declares the columns `scenario factor why row`, where its reader reads \
                 `scenario factor base why row`"
                    .to_owned()
            )]
        );
        let undeclared = found("# head\n");
        assert_eq!(undeclared.len(), 1);
        assert!(
            undeclared[0].1.starts_with("line 0 declares no kind"),
            "{undeclared:?}"
        );
    }
}
