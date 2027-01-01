// SPDX-License-Identifier: Apache-2.0

//! What `cargo tree --prefix none --format '{p}\t{f}'` answers: every crate
//! a build compiles, as `name version`, with the features cargo resolved
//! for it -- the one reading of that answer, for the CI's driver, which
//! writes the workspace's resolved features from it ([`super::resolved`]),
//! and for a recipe of the base line built by cargo, whose effective
//! features it is (`atomos-recipe`'s `effective`).
//!
//! `{p}` is the name, `v` and the version, then a path or `(proc-macro)`
//! where cargo adds one; `{f}` the features, comma-separated, empty where
//! none is on; ` (*)` follows a crate said again, its dependencies said
//! already. The root of the tree is its first line.

/// One line of the answer: a crate and the features resolved for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// The crate, as `name version`.
    pub package: String,
    /// Its features, comma-separated as cargo prints them; empty where
    /// none is on.
    pub features: String,
}

atomos_error::error! {
    /// A line of the answer that is no crate and its features.
    #[error("line {line}, {text:?}, is no package and its features")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unrowed {
        /// Which line, counting from one.
        pub line: usize,
        /// What it says.
        pub text: String,
    }
}

/// The answer, read: each line but the empty ones, in its order -- the
/// root first.
///
/// # Errors
///
/// [`Unrowed`], for the first line that is neither empty nor a crate and
/// its features.
pub fn read(answer: &str) -> Result<Vec<Row>, Unrowed> {
    let mut rows = Vec::new();
    for (at, line) in answer.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        let refused = || Unrowed {
            line: at + 1,
            text: line.to_owned(),
        };
        let (package, features) = line
            .strip_suffix(" (*)")
            .unwrap_or(line)
            .split_once('\t')
            .ok_or_else(refused)?;
        let mut words = package.split(' ');
        let (Some(name), Some(version)) = (
            words.next().filter(|name| !name.is_empty()),
            words
                .next()
                .and_then(|version| version.strip_prefix('v'))
                .filter(|version| !version.is_empty()),
        ) else {
            return Err(refused());
        };
        if features.contains([' ', '\t']) {
            return Err(refused());
        }
        rows.push(Row {
            package: format!("{name} {version}"),
            features: features.to_owned(),
        });
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop, prop_assert_eq, proptest};

    use super::{Row, read};

    /// Requirement: the answer is read as each crate and its features, in
    /// cargo's order, the root first. Technique: example-based. Oracle:
    /// cargo tree's `{p}` -- name, `v` and version, then a path or
    /// `(proc-macro)` -- and `{f}`, features comma-separated, ` (*)` after
    /// a crate said again.
    #[test]
    fn a_tree_is_read_as_each_crate_and_its_features_in_order() {
        let read = read(
            "a v0.1.0 (/w/crates/a)\tgz,std\n\
             serde_json v1.0.140\tdefault,std (*)\n\n\
             indoc v2.0.7 (proc-macro)\t\n",
        )
        .expect("read");
        let row = |package: &str, features: &str| Row {
            package: package.to_owned(),
            features: features.to_owned(),
        };
        assert_eq!(
            read,
            [
                row("a 0.1.0", "gz,std"),
                row("serde_json 1.0.140", "default,std"),
                row("indoc 2.0.7", ""),
            ]
        );
    }

    /// Requirement: a line that is no crate and its features is refused by
    /// its place. Technique: error guessing, one form a case. Oracle: the
    /// line said, counting from one.
    #[test]
    fn a_line_that_is_no_crate_and_its_features_is_refused_by_its_place() {
        for (answer, line) in [
            ("a v1.0.0\t\nno tab here\n", 2),
            ("\tstd\n", 1),
            ("a 1.0.0\tstd\n", 1),
            ("a v\tstd\n", 1),
            ("a v1.0.0\tstd extra\n", 1),
        ] {
            let refused = read(answer).expect_err(answer);
            assert_eq!(refused.line, line, "{answer:?}");
            let said = atomos_error::said(&refused);
            assert!(said.starts_with(&format!("line {line}, ")), "{said}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Requirement: any text is read or refused, and the line cargo
        /// prints for a crate reads back as that crate. Technique:
        /// property. Oracle: no panic, and the row's parts are the line's.
        #[test]
        fn any_answer_is_read_or_refused_and_a_line_cargo_prints_is_its_crate(
            answer in ".{0,200}",
            name in "[a-z_-]{1,10}",
            version in "[0-9]\\.[0-9]{1,2}\\.[0-9]",
            features in prop::collection::btree_set("[a-z_]{1,8}", 0..4),
        ) {
            let _ = read(&answer);
            let joined = features.iter().cloned().collect::<Vec<_>>().join(",");
            let rows = read(&format!("{name} v{version}\t{joined}\n")).expect("read");
            prop_assert_eq!(
                rows,
                vec![Row { package: format!("{name} {version}"), features: joined }]
            );
        }
    }
}
