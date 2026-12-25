// SPDX-License-Identifier: Apache-2.0

//! `ci/fuzz-regressions.tsv`: each input of the router's results whose
//! regression is a unit test rather than a file of its target's corpus --
//! a text beyond ASCII, which no file of the repository may be
//! (CONTRIBUTING §1), or an input past a seed's budget (§7) -- and the
//! test that holds it, written by whoever writes the test: the input's
//! file among the results (`crashes/<target>/<name>` or
//! `corpus/<target>/<name>`), the test as `<file>::<function>` from the
//! repository's root, and why. An import closes such a crash's row only
//! once the test it names is there: its file is, and defines the function
//! as a test ([`defines`]).

use super::{Misread, line, rows};
use crate::continuous::tables::crashes::is_input;

/// The table's path in the repository.
pub const PATH: &str = "ci/fuzz-regressions.tsv";

/// A row: an input and the test that holds it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Regression {
    /// The input's file among the router's results.
    pub input: String,
    /// The test's file, from the repository's root.
    pub file: String,
    /// The test's function.
    pub function: String,
    /// What the input is, and why its regression is a unit test.
    pub why: String,
}

impl Regression {
    /// The test, as the table names it.
    #[must_use]
    pub fn test(&self) -> String {
        format!("{}::{}", self.file, self.function)
    }

    /// The row as a line of the table, its end included.
    ///
    /// # Errors
    ///
    /// [`atomos_tsv::Unwritable`]: a column no row may hold.
    pub fn line(&self) -> Result<String, atomos_tsv::Unwritable> {
        line(&REGRESSIONS_FORM, [&self.input, &self.test(), &self.why])
    }
}

/// The columns of a row, as the table's header declares them.
const REGRESSIONS_FORM: atomos_tsv::Form<3> = atomos_tsv::Form::new(["input", "test", "why"]);

/// Whether `name` is a Rust identifier of ASCII.
fn is_identifier(name: &str) -> bool {
    name.bytes()
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// Whether `file` is a Rust file of the repository, named from its root.
fn is_source(file: &str) -> bool {
    std::path::Path::new(file)
        .extension()
        .is_some_and(|extension| extension == "rs")
        && std::path::Path::new(file)
            .components()
            .all(|part| matches!(part, std::path::Component::Normal(_)))
}

/// The file and the function a test named `<file>::<function>` is: a Rust
/// file within the repository, from its root, and an identifier; none
/// where `test` is not of that form.
#[must_use]
pub fn test_of(test: &str) -> Option<(&str, &str)> {
    test.rsplit_once("::")
        .filter(|(file, function)| is_source(file) && is_identifier(function))
}

/// The rows the table `text` holds, in its order.
///
/// # Errors
///
/// The first row out of the form: not three columns, an input that is no
/// file of a target among the results, a test that is no
/// `<file>::<function>` of a Rust file within the repository.
pub fn read(text: &str) -> Result<Vec<Regression>, Misread> {
    let mut regressions = Vec::new();
    for (line, [input, test, why]) in rows(&REGRESSIONS_FORM, text)? {
        let target = input.split('/').nth(1).unwrap_or_default();
        if !is_input(target, input) {
            return Err(Misread {
                line,
                why: "an input that is no file of a target among the results".to_owned(),
            });
        }
        let Some((file, function)) = test_of(test) else {
            return Err(Misread {
                line,
                why: "a test that is no <file>::<function> of a Rust file of the repository"
                    .to_owned(),
            });
        };
        regressions.push(Regression {
            input: input.to_owned(),
            file: file.to_owned(),
            function: function.to_owned(),
            why: why.to_owned(),
        });
    }
    Ok(regressions)
}

/// Whether the Rust text `text` defines the test `function`: a line that
/// is `fn`, the name, and its parameters' parenthesis or its generics'
/// angle -- `pub` before it allowed -- under attributes, and
/// comments among them, one of which is `#[test]`. A name in a comment, a
/// string or a function that is no test defines none.
#[must_use]
pub fn defines(text: &str, function: &str) -> bool {
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    lines.iter().enumerate().any(|(at, line)| {
        let named = line
            .strip_prefix("pub ")
            .unwrap_or(line)
            .strip_prefix("fn ")
            .and_then(|rest| rest.strip_prefix(function))
            .is_some_and(|after| after.starts_with(['(', '<']));
        named
            && lines[..at]
                .iter()
                .rev()
                .take_while(|above| above.starts_with("#[") || above.starts_with("//"))
                .any(|above| *above == "#[test]")
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Regression, defines, read};

    /// Specification: each row of the table reads as its input, its test's
    /// file and function, and why, and is written as it was read.
    #[test]
    fn a_row_names_an_input_and_the_test_that_holds_it() {
        let text = "# kind: data\n\
                    crashes/relay_push/12f93e62f5deaa68\tcrates/atomos-update/src/push.rs::a_writer_s_refusal\tenquiries beyond ASCII\n\
                    corpus/edit/id:000001,src:000000\tcrates/x/tests/y.rs::slow_one\tpast the budget\n";
        let rows = read(text).expect("read");
        assert_eq!(
            rows[0],
            Regression {
                input: "crashes/relay_push/12f93e62f5deaa68".to_owned(),
                file: "crates/atomos-update/src/push.rs".to_owned(),
                function: "a_writer_s_refusal".to_owned(),
                why: "enquiries beyond ASCII".to_owned(),
            }
        );
        assert_eq!(rows[1].test(), "crates/x/tests/y.rs::slow_one");
        assert_eq!(
            rows.iter()
                .map(Regression::line)
                .collect::<Result<String, _>>(),
            Ok(text.split_once('\n').expect("a header").1.to_owned())
        );
        // A row no line may hold is refused, never written.
        let mut empty = rows[1].clone();
        empty.why = " ".to_owned();
        assert_eq!(empty.line(), Err(atomos_tsv::Unwritable::Empty("why")));
    }

    /// Partition of the rows out of form: an input of no target's file, a
    /// test with no function, a function that is no identifier, a file
    /// that is no Rust file, or one outside the repository.
    #[test]
    fn a_row_out_of_form_is_refused_with_why() {
        for (row, why) in [
            ("a1\tcrates/x.rs::f\tw", "an input that is no file"),
            (
                "crashes/edit/../a\tcrates/x.rs::f\tw",
                "an input that is no file",
            ),
            ("crashes/edit/a1\tcrates/x.rs\tw", "a test that is no"),
            ("crashes/edit/a1\tcrates/x.rs::9f\tw", "a test that is no"),
            ("crashes/edit/a1\tcrates/x.py::f\tw", "a test that is no"),
            ("crashes/edit/a1\t../x.rs::f\tw", "a test that is no"),
            ("crashes/edit/a1\t/x.rs::f\tw", "a test that is no"),
        ] {
            let misread = read(row).expect_err(row);
            assert!(misread.why.starts_with(why), "{row}: {}", misread.why);
        }
    }

    /// Partition of where a test's name stands in a file: a test with
    /// parameters or generics, under other attributes and its comment, at
    /// the file's start; and what only looks like it -- a longer name, a
    /// call, a name in a comment's prose, a function that is no test, an
    /// attribute that is not `#[test]`.
    #[test]
    fn a_file_defines_a_test_only_by_its_own_fn_under_test() {
        assert!(defines("#[test]\nfn f() {}", "f"));
        assert!(defines("    #[test]\n    fn f<T>() {}", "f"));
        assert!(defines(
            "#[test]\n#[track_caller]\n/// Why.\npub fn the_test() {}",
            "the_test"
        ));
        assert!(!defines("#[test]\nfn f_longer() {}", "f"));
        assert!(!defines("#[test]\nfn g() { f(); }", "f"));
        assert!(!defines("#[test]\n// the fn f()", "f"));
        assert!(!defines("/// replaces fn f(x)\nfn g() {}", "f"));
        assert!(!defines("fn f() {}", "f"));
        assert!(!defines("#[tokio::test]\nfn f() {}", "f"));
        assert!(!defines("#[test]\nlet x = 1;\nfn f() {}", "f"));
        assert!(!defines("", "f"));
    }

    /// Specification: the repository's own table reads in its form, and
    /// holds rows. That each test it names is there the import holds,
    /// which keeps a crash's row open, a task, until it is.
    #[test]
    fn the_repository_s_table_reads_in_its_form() {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../ci/fuzz-regressions.tsv"
        ))
        .expect("the table");
        assert_ne!(read(&text).expect("in its form"), []);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Property (round trip): any row the table can hold reads as
        /// itself once written.
        #[test]
        fn any_row_written_reads_as_itself(
            target in "[a-z][a-z0-9_]{0,15}",
            name in "[a-z0-9][a-z0-9_.-]{0,15}",
            kept in prop::sample::select(vec!["crashes", "corpus"]),
            file in "crates/[a-z-]{1,10}/(src|tests)/[a-z_]{1,10}\\.rs",
            function in "[a-z_][a-z0-9_]{0,20}",
            why in "[a-zA-Z0-9 ,.]{1,40}",
        ) {
            let why = why.trim().to_owned();
            prop_assume!(!why.is_empty() && why != "-");
            let row = Regression {
                input: format!("{kept}/{target}/{name}"),
                file,
                function,
                why,
            };
            prop_assert_eq!(read(&row.line().expect("a line")), Ok(vec![row]));
        }
    }
}
