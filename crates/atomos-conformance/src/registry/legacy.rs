// SPDX-License-Identifier: Apache-2.0

//! The checks of the shell's script and the rules each holds: the one
//! reader of [`TABLE`], `ci/rules/legacy-checks.tsv` (decision 0279,
//! sections 1, 2 and 5).
//!
//! Until the shell driver goes (decision 0200's CI-8), the checks of
//! `ci/legacy.sh` -- each `check_*` function a stage runs, and each program
//! of `ci/` a stage runs itself as a check -- name the rules they hold and
//! their class in this one table, a list of exceptions of CONTRIBUTING
//! §10's grammar, declared
//!
//! each `<TAB>` a tab:
//!
//! ```text
//! # kind: exceptions
//! # columns:<TAB>check<TAB>stage<TAB>rules<TAB>class<TAB>why
//! ```
//!
//! each row a debt -- `until:` and `row:` before its why -- since every
//! check of the shell is one until it is ported or replaced by a
//! construction (section 5). The CI's driver hands each stage of the
//! script exactly its rows ([`of`]), so that the script runs what the
//! table lists and nothing beside it; the registry reads the rules each
//! holds (`holders`).
//!
//! The table is read by the lists' own declaration and row reader
//! ([`atomos_tsv`]); what this reader adds is the table's own grammar of
//! a row's cells, each condition a refusal that names its line.

use atomos_tsv::declaration::{Column, Kind, declared};
use atomos_tsv::list::{Row, rows};

use crate::{Class, Tree};

/// The table of the shell's checks, from the repository's root.
pub const TABLE: &str = "ci/rules/legacy-checks.tsv";

/// The table's named columns, in order, its reason last.
const COLUMNS: [&str; 5] = ["check", "stage", "rules", "class", "why"];

/// How a check of the shell is classed (decision 0279, section 2): a class
/// a check may be, or one of the two classes a check is only as a debt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CheckClass {
    /// One of the five classes a check may be.
    Admitted(Class),
    /// `R`: a scan for a forbidden text.
    RuleScan,
    /// `H`: a guard of one incident's symptom, or of a former name.
    Historical,
}

impl CheckClass {
    /// Every class a row may name, in decision 0279's order.
    pub const ALL: [Self; 7] = [
        Self::Admitted(Class::Positive),
        Self::Admitted(Class::Construction),
        Self::Admitted(Class::TestRegistry),
        Self::Admitted(Class::Budget),
        Self::Admitted(Class::Security),
        Self::RuleScan,
        Self::Historical,
    ];

    /// The class's letter, as decision 0279 and the table write it.
    #[must_use]
    pub fn letter(self) -> char {
        match self {
            Self::Admitted(class) => class.letter(),
            Self::RuleScan => 'R',
            Self::Historical => 'H',
        }
    }

    /// The class a check may be, where it is one; none for a debt's class.
    #[must_use]
    pub fn admitted(self) -> Option<Class> {
        match self {
            Self::Admitted(class) => Some(class),
            Self::RuleScan | Self::Historical => None,
        }
    }

    /// The class `said` is the letter of, where it is one.
    fn written(said: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|class| said.chars().eq([class.letter()]))
    }
}

/// A check of the shell's script: a row of [`TABLE`], read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    /// Its line in the table, from one.
    pub line: usize,
    /// Its name: a function of `ci/legacy.sh`, `check_<name>`, or a program
    /// of `ci/`, `ci/<name>.py`.
    pub check: String,
    /// The stage of the script that runs it, by its word: `contract`.
    pub stage: String,
    /// The ids of the rules it holds, in the row's order: each a rule's id
    /// in decision 0279's grammar.
    pub rules: Vec<String>,
    /// Its class.
    pub class: CheckClass,
}

/// The checks [`TABLE`]'s text `text` lists, in its order, each line that
/// is no check apart (nought for the table as a whole) with why. It reads
/// the table by the lists' one declaration and row reader, and never
/// panics.
///
/// # Errors
///
/// Every line that is no check -- a declaration other than the table's, a
/// row not of its columns, a cell not of its grammar, a row that is no
/// debt, a check a stage runs twice -- with why, in the order of the lines.
pub fn read(text: &str) -> Result<Vec<Check>, Vec<(usize, String)>> {
    let declaration = declared(text, false).map_err(|wrong| {
        wrong
            .into_iter()
            .map(|(line, why)| (line, why.to_string()))
            .collect::<Vec<_>>()
    })?;
    let expected: Vec<Column> = COLUMNS
        .iter()
        .map(|name| Column::Named((*name).to_owned()))
        .collect();
    if declaration.kind != Kind::Exceptions
        || declaration.columns != expected
        || declaration.whole.is_some()
    {
        return Err(vec![(
            0,
            format!(
                "declares another list than {TABLE}: write `# kind: exceptions` and `# \
                 columns:<TAB>check<TAB>stage<TAB>rules<TAB>class<TAB>why`, and no `# whole:`"
            ),
        )]);
    }
    let (read, misread) = rows(text, &declaration);
    let mut wrong: Vec<(usize, String)> = misread
        .into_iter()
        .map(|(line, why)| (line, why.to_string()))
        .collect();
    let mut checks: Vec<Check> = Vec::new();
    for row in &read {
        match check(row) {
            Ok(check) => {
                if checks
                    .iter()
                    .any(|seen| seen.check == check.check && seen.stage == check.stage)
                {
                    wrong.push((
                        row.line,
                        format!(
                            "lists `{}` in the stage `{}` again: a stage runs a check once, by \
                             one row",
                            check.check, check.stage
                        ),
                    ));
                } else {
                    checks.push(check);
                }
            }
            Err(why) => wrong.extend(why.into_iter().map(|why| (row.line, why))),
        }
    }
    if wrong.is_empty() {
        Ok(checks)
    } else {
        wrong.sort();
        Err(wrong)
    }
}

/// The checks of `checks` the stage `stage` runs, by their names, in the
/// table's order: what the CI's driver hands the stage.
#[must_use]
pub fn of<'a>(checks: &'a [Check], stage: &str) -> Vec<&'a str> {
    checks
        .iter()
        .filter(|check| check.stage == stage)
        .map(|check| check.check.as_str())
        .collect()
}

/// Every rule [`TABLE`] in `tree` names as held: one holder for each id of
/// each row, by the row's check and line, its class where the check's is a
/// class a check may be. A tree without the table, or whose table does not
/// read, names none: what does not read is the lists' rules' finding.
pub(crate) fn holders(tree: &Tree) -> Vec<super::holders::Holder> {
    let Some(checks) = tree
        .file(TABLE)
        .and_then(|bytes| read(&String::from_utf8_lossy(bytes)).ok())
    else {
        return Vec::new();
    };
    checks
        .into_iter()
        .flat_map(|check| {
            let Check {
                line,
                check: name,
                rules,
                class,
                ..
            } = check;
            rules.into_iter().map(move |id| super::holders::Holder {
                id,
                check: super::holders::Check::Legacy(name.clone()),
                class: class.admitted(),
                path: TABLE.to_owned(),
                line,
            })
        })
        .collect()
}

/// The check `row` is, or every cell of it that does not read.
fn check(row: &Row) -> Result<Check, Vec<String>> {
    let mut wrong = Vec::new();
    let mut cells = row.subject.split('\t');
    let mut next = || cells.next().unwrap_or_default().to_owned();
    let (name, stage, said_rules, said_class) = (next(), next(), next(), next());
    if !is_check(&name) {
        wrong.push(format!(
            "names the check `{name}`: write a function of ci/legacy.sh, `check_<name>`, or a \
             program of ci/, `ci/<name>.py` -- lower-case letters, digits, and `_` in a \
             function's name, `-` in a program's"
        ));
    }
    if stage.is_empty() || !stage.bytes().all(|byte| byte.is_ascii_lowercase()) {
        wrong.push(format!(
            "names the stage `{stage}`: write the stage of ci/legacy.sh that runs the check, by \
             its word, lower-case letters"
        ));
    }
    let rules: Vec<String> = said_rules.split(", ").map(str::to_owned).collect();
    for (index, id) in rules.iter().enumerate() {
        if !super::well_formed(id) {
            wrong.push(format!(
                "names `{id}` among the rules it holds: write each rule's id bare, in decision \
                 0279's grammar, `, ` between two"
            ));
        } else if rules.iter().take(index).any(|earlier| earlier == id) {
            wrong.push(format!(
                "names `{id}` twice among the rules it holds: name each rule once"
            ));
        }
    }
    let class = CheckClass::written(&said_class);
    if class.is_none() {
        wrong.push(format!(
            "names the class `{said_class}`: write one letter of decision 0279's, P, C, T, B or \
             S, or R or H for a check that is a debt's"
        ));
    }
    if row.until.is_none() || row.ended_by.is_none() || row.granted.is_some() {
        wrong.push(
            "is no debt: every check of the shell is one until the script goes -- write `until: \
             <YYYY-MM-DD>` and `row: M<milestone>.<item>`, the row of its port, before its why, \
             and no grant"
                .to_owned(),
        );
    }
    match class {
        Some(class) if wrong.is_empty() => Ok(Check {
            line: row.line,
            check: name,
            stage,
            rules,
            class,
        }),
        _ => Err(wrong),
    }
}

/// Whether `name` is a check's name: `check_` and lower-case letters,
/// digits and `_`, or `ci/`, lower-case letters, digits and `-`, and `.py`.
fn is_check(name: &str) -> bool {
    let function = name.strip_prefix("check_").is_some_and(|rest| {
        !rest.is_empty()
            && rest
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    });
    let program = name
        .strip_prefix("ci/")
        .and_then(|rest| rest.strip_suffix(".py"))
        .is_some_and(|rest| {
            !rest.is_empty()
                && rest
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        });
    function || program
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Check, CheckClass, TABLE, holders, of, read};
    use crate::registry::holders::{Check as Held, Holder};
    use crate::{Class, Tree};

    /// The table's header.
    const HEADER: &str =
        "# The table.\n# kind: exceptions\n# columns:\tcheck\tstage\trules\tclass\twhy\n";

    /// A debt's columns.
    const DEBT: &str = "until: 2027-01-31\trow: M0.87";

    /// A row of the table, `cells` its check, stage, rules and class.
    fn row(cells: &str) -> String {
        format!("{cells}\t{DEBT}\tthe check's why\n")
    }

    /// The table's text whose rows are `rows`.
    fn table(rows: &[&str]) -> String {
        let rows: String = rows.iter().map(|cells| row(cells)).collect();
        format!("{HEADER}{rows}")
    }

    /// Each line that does not read, as `<line>: <why>`.
    fn refused(text: &str) -> Vec<String> {
        match read(text) {
            Ok(checks) => panic!("{text:?} read as {checks:?}"),
            Err(wrong) => wrong
                .into_iter()
                .map(|(line, why)| format!("{line}: {why}"))
                .collect(),
        }
    }

    /// Example: each form of a row that reads -- a function and a program,
    /// one rule and several, an admitted class and a
    /// debt's -- into its check, cell by cell, and the stage's checks in
    /// the table's order.
    ///
    /// Verifies: REQ-CI-470, REQ-CI-468. Technique: partition. Oracle: specification.
    #[test]
    fn each_row_of_the_table_reads_into_its_check() {
        let text = table(&[
            "check_readme\tcontract\tC-README-1\tP",
            "ci/fuzz-seeds.py\tfuzz\tC-FUZZ-1, R6.5, C-FUZZ-5\tB",
            "check_epoch_unshipped\tcontract\tAPI-012\tR",
            "check_manual\tdocbuild\tC-DOCS-2\tH",
        ]);
        let checks = read(&text).expect("read");
        assert_eq!(
            checks[1],
            Check {
                line: 5,
                check: "ci/fuzz-seeds.py".to_owned(),
                stage: "fuzz".to_owned(),
                rules: vec![
                    "C-FUZZ-1".to_owned(),
                    "R6.5".to_owned(),
                    "C-FUZZ-5".to_owned()
                ],
                class: CheckClass::Admitted(Class::Budget),
            }
        );
        assert_eq!(
            checks.iter().map(|check| check.class).collect::<Vec<_>>(),
            [
                CheckClass::Admitted(Class::Positive),
                CheckClass::Admitted(Class::Budget),
                CheckClass::RuleScan,
                CheckClass::Historical
            ]
        );
        assert_eq!(
            of(&checks, "contract"),
            ["check_readme", "check_epoch_unshipped"]
        );
        assert_eq!(of(&checks, "deps"), Vec::<&str>::new());
        assert_eq!(read(HEADER), Ok(Vec::new()));
    }

    /// Partition over the ways a text is not the table, each against
    /// CONTRIBUTING §10's grammar and the table's: no declaration, another
    /// declaration, a row not of the columns, and each cell out of its
    /// grammar -- each refusal at its line, saying what to write.
    ///
    /// Verifies: REQ-CI-470, REQ-CI-468. Technique: partition, error guessing. Oracle: specification.
    #[test]
    fn each_line_that_is_no_check_is_refused_at_its_line() {
        assert!(refused("check_readme\tcontract\n")[0].starts_with("0: declares no kind"));
        for header in [
            HEADER.replace("exceptions", "data"),
            HEADER.replace("\tclass", ""),
            format!("{HEADER}# whole: #lines\n"),
        ] {
            assert_eq!(
                refused(&header),
                [format!(
                    "0: declares another list than {TABLE}: write `# kind: exceptions` and `# \
                     columns:<TAB>check<TAB>stage<TAB>rules<TAB>class<TAB>why`, and no `# whole:`"
                )]
            );
        }
        assert_eq!(
            refused(&format!("{HEADER}check_readme\tcontract\tC-README-1\n")),
            ["4: has no column `class`, which its list declares: write it, a tab before it"]
        );
        for (cells, why) in [
            (
                "check_\tcontract\tC-README-1\tP",
                "names the check `check_`",
            ),
            (
                "check_Readme\tcontract\tC-README-1\tP",
                "names the check `check_Readme`",
            ),
            (
                "readme\tcontract\tC-README-1\tP",
                "names the check `readme`",
            ),
            (
                "ci/.py\tcontract\tC-README-1\tP",
                "names the check `ci/.py`",
            ),
            (
                "ci/read_me.py\tcontract\tC-README-1\tP",
                "names the check `ci/read_me.py`",
            ),
            (
                "ci/readme.sh\tcontract\tC-README-1\tP",
                "names the check `ci/readme.sh`",
            ),
            (
                "check_readme\tContract\tC-README-1\tP",
                "names the stage `Contract`",
            ),
            (
                "check_readme\tstage-2\tC-README-1\tP",
                "names the stage `stage-2`",
            ),
            (
                "check_readme\tcontract\tCONTRIBUTING:C-DOCS-2\tP",
                "names `CONTRIBUTING:C-DOCS-2` among the rules it holds",
            ),
            (
                "check_readme\tcontract\tC-DOCS-2,C-DOCS-4\tP",
                "names `C-DOCS-2,C-DOCS-4` among the rules it holds",
            ),
            (
                "check_readme\tcontract\tC-DOCS-2, \tP",
                "names `` among the rules it holds",
            ),
            (
                "check_readme\tcontract\tC-DOCS-2, C-DOCS-2\tP",
                "names `C-DOCS-2` twice among the rules it holds",
            ),
            (
                "check_readme\tcontract\tC-README-1\tX",
                "names the class `X`",
            ),
            (
                "check_readme\tcontract\tC-README-1\tPP",
                "names the class `PP`",
            ),
        ] {
            let said = refused(&table(&[cells]));
            assert!(
                said.len() == 1 && said[0].starts_with(&format!("4: {why}")),
                "{cells:?}: {said:?}"
            );
        }
        // Every cell out of its grammar at once: each said at the line.
        assert_eq!(refused(&table(&["readme\tStage\tc-1\tp"])).len(), 4);
    }

    /// Partition over the ways a row of the table's cells is still no
    /// check: a row that is no debt, a check a stage runs twice, and lines
    /// that do not read said in their order -- each refusal at its line.
    ///
    /// Verifies: REQ-CI-470. Technique: partition, error guessing. Oracle: specification.
    #[test]
    fn a_row_that_is_no_debt_or_runs_twice_is_refused_at_its_line() {
        // A row that is no debt: no last day, no row of its port, or a
        // grant in their place.
        for debt in [
            "row: M0.87",
            "until: 2027-01-31",
            "until: 2027-01-31\trow: M0.87\tgranted: Q-1",
            "granted: Q-1",
        ] {
            let said = refused(&format!(
                "{HEADER}check_readme\tcontract\tC-README-1\tP\t{debt}\twhy\n"
            ));
            assert!(
                said.len() == 1 && said[0].starts_with("4: is no debt: every check of the shell"),
                "{debt}: {said:?}"
            );
        }
        // A check twice in one stage is refused at its second row; in two
        // stages it is two checks.
        assert_eq!(
            refused(&table(&[
                "ci/flakes.py\tcontract\tC-README-1\tP",
                "ci/flakes.py\tflakes\tC-README-1\tP",
                "ci/flakes.py\tcontract\tC-README-1\tT",
            ])),
            [
                "6: lists `ci/flakes.py` in the stage `contract` again: a stage runs a check once, \
                 by one row"
            ]
        );
        // Each line that does not read is said, in the order of the lines.
        let said = refused(&format!(
            "{HEADER}{}check_readme\n{}",
            row("check_\tcontract\tC-README-1\tP"),
            row("check_readme\tcontract\tC-README-1\tQ")
        ));
        assert_eq!(
            said.iter()
                .map(|said| said.split(':').next().unwrap_or_default())
                .collect::<Vec<_>>(),
            ["4", "5", "6"]
        );
    }

    /// Example: the holders of a tree's table, one for each id of each row
    /// by the row's check, line and class -- none for a debt's class -- and
    /// none for a tree without the table or whose table does not read.
    ///
    /// Verifies: REQ-CI-470, REQ-CI-459. Technique: partition. Oracle: specification.
    #[test]
    fn the_table_holds_each_rule_its_rows_name() {
        let mut tree = Tree::new();
        assert_eq!(holders(&tree), Vec::<Holder>::new());
        tree.insert(
            TABLE,
            table(&[
                "check_readme\tcontract\tC-DOCS-2, C-README-1\tP",
                "check_epoch_unshipped\tcontract\tC-README-1\tR",
            ]),
        );
        let holder = |id: &str, check: &str, class, line| Holder {
            id: id.to_owned(),
            check: Held::Legacy(check.to_owned()),
            class,
            path: TABLE.to_owned(),
            line,
        };
        assert_eq!(
            holders(&tree),
            [
                holder("C-DOCS-2", "check_readme", Some(Class::Positive), 4),
                holder("C-README-1", "check_readme", Some(Class::Positive), 4),
                holder("C-README-1", "check_epoch_unshipped", None, 5),
            ]
        );
        tree.insert(TABLE, format!("{HEADER}check_readme\n"));
        assert_eq!(holders(&tree), Vec::<Holder>::new());
    }

    /// The repository's table reads: every row a check of the shell, the
    /// table the driver hands the stages.
    ///
    /// Verifies: REQ-CI-470. Technique: exhaustive. Oracle: specification.
    #[test]
    fn the_repository_s_table_of_the_shell_s_checks_reads() {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../ci/rules/legacy-checks.tsv"
        ))
        .expect("the table read");
        let checks = read(&text).unwrap_or_else(|wrong| panic!("{TABLE}: {wrong:?}"));
        let rows = text
            .lines()
            .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
            .count();
        assert_ne!(rows, 0, "{TABLE} lists no check");
        assert_eq!(checks.len(), rows, "a row of {TABLE} is no check");
    }

    /// Each name a row's check may have: a function's or a program's.
    fn a_check_name() -> impl Strategy<Value = String> {
        prop_oneof![
            "[a-z0-9_]{1,24}".prop_map(|name| format!("check_{name}")),
            "[a-z0-9-]{1,24}".prop_map(|name| format!("ci/{name}.py")),
        ]
    }

    /// Each id a row's rules may name: a book's own, the rulebook's or a
    /// topic's.
    fn a_rule_id() -> impl Strategy<Value = String> {
        prop_oneof![
            "[A-BD-RT-Z][A-Z]{0,3}-[1-9][0-9]{0,2}",
            "R[1-9][0-9]?\\.[1-9][0-9]?",
            "C-[A-Z]{1,8}-[1-9][0-9]{0,2}",
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Property: any text as the table is read without a panic -- its
        /// checks, or each line that does not read, by a line of the text.
        ///
        /// Verifies: REQ-CI-470. Technique: property. Oracle: specification.
        #[test]
        fn any_text_as_the_legacy_table_is_read_without_a_panic(
            text in ".{0,400}",
            rows in "[a-zA-Z0-9:,?\t ./_-]{0,300}",
        ) {
            for text in [text, format!("{HEADER}{rows}")] {
                if let Err(wrong) = read(&text) {
                    let lines = text.lines().count();
                    prop_assert!(wrong.iter().all(|(line, _)| *line <= lines), "{:?}", wrong);
                }
            }
        }

        /// Property (round trip): rows written in the table's grammar --
        /// any check, stage, rules and class -- read back into the checks
        /// they were written from, in their order, each at its line; each
        /// stage's checks those of its rows.
        ///
        /// Verifies: REQ-CI-470, REQ-CI-468. Technique: property. Oracle: model.
        #[test]
        fn rows_written_in_the_legacy_table_s_grammar_read_back(
            written in prop::collection::btree_map(
                (a_check_name(), "[a-z]{1,12}"),
                (prop::collection::vec(a_rule_id(), 1..4), 0..CheckClass::ALL.len()),
                0..12,
            ),
        ) {
            let expected: Vec<Check> = written
                .into_iter()
                .enumerate()
                .map(|(index, ((check, stage), (mut rules, class)))| {
                    let mut seen = Vec::new();
                    rules.retain(|id| {
                        let first = !seen.contains(id);
                        seen.push(id.clone());
                        first
                    });
                    Check {
                        line: index + 4,
                        check,
                        stage,
                        rules,
                        class: CheckClass::ALL[class],
                    }
                })
                .collect();
            let text: String = expected
                .iter()
                .map(|check| {
                    row(&format!(
                        "{}\t{}\t{}\t{}",
                        check.check,
                        check.stage,
                        check.rules.join(", "),
                        check.class.letter()
                    ))
                })
                .collect();
            let checks = read(&format!("{HEADER}{text}"));
            prop_assert_eq!(checks.as_ref(), Ok(&expected));
            for check in &expected {
                prop_assert!(of(&expected, &check.stage).contains(&check.check.as_str()));
            }
            for class in CheckClass::ALL {
                prop_assert_eq!(
                    class.admitted().is_some(),
                    !matches!(class, CheckClass::RuleScan | CheckClass::Historical)
                );
            }
        }
    }
}
