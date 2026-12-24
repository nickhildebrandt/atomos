// SPDX-License-Identifier: Apache-2.0

//! What a revision stated makes the build script of atomos-version say
//! (decision 0068): the statement read both or neither, and the three lines
//! it says to Cargo -- one line each, nothing in them but what was stated.

use atomos_revision::{BuiltFrom, Error, stated};
use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};

/// A commit's name.
const NAME: &str = "7d6ca9a5fba5136ca01cf9e01841ccc61f334bbf";

#[test]
fn a_revision_stated_whole_is_said_whole() {
    let built_from = stated(Some(NAME), Some("2026-12-13")).expect("a revision");
    assert_eq!(built_from.to_string(), format!("{NAME} 2026-12-13"));
    assert_eq!(
        built_from.commit().map(ToString::to_string),
        Some(NAME.to_owned())
    );
    assert_eq!(
        built_from.date().map(ToString::to_string),
        Some("2026-12-13".to_owned())
    );
    assert_eq!(
        built_from.directives("0.1.0"),
        [
            format!("cargo:rustc-env=ATOMOS_VERSION_STATED=0.1.0 ({NAME} 2026-12-13)"),
            format!("cargo:rustc-env=ATOMOS_VERSION_COMMIT={NAME}"),
            "cargo:rustc-env=ATOMOS_VERSION_DAY=2026-12-13".to_owned(),
        ]
    );
}

#[test]
fn a_dirty_tree_is_said_with_its_commit() {
    let dirty = format!("{NAME}-dirty");
    let built_from = stated(Some(&dirty), Some("2026-12-13")).expect("a revision");
    assert!(
        built_from
            .commit()
            .is_some_and(atomos_revision::Commit::dirty)
    );
    assert_eq!(built_from.to_string(), format!("{dirty} 2026-12-13"));
    assert_eq!(
        built_from.directives("0.1.0")[1],
        format!("cargo:rustc-env=ATOMOS_VERSION_COMMIT={dirty}")
    );
}

#[test]
fn nothing_stated_is_unknown_and_the_version_is_said_all_the_same() {
    let built_from = stated(None, None).expect("nothing stated");
    assert_eq!(built_from, BuiltFrom::Unknown);
    assert_eq!(built_from.commit(), None);
    assert_eq!(built_from.date(), None);
    assert_eq!(
        built_from.directives("0.1.0"),
        [
            "cargo:rustc-env=ATOMOS_VERSION_STATED=0.1.0 (unknown)".to_owned(),
            "cargo:rustc-env=ATOMOS_VERSION_COMMIT=".to_owned(),
            "cargo:rustc-env=ATOMOS_VERSION_DAY=".to_owned(),
        ]
    );
}

#[test]
fn half_a_revision_or_one_written_otherwise_is_refused() {
    assert_eq!(stated(Some(NAME), None), Err(Error::Half));
    assert_eq!(stated(None, Some("2026-12-13")), Err(Error::Half));
    assert_eq!(
        Error::Half.to_string(),
        "ATOMOS_COMMIT and ATOMOS_COMMIT_DATE state a revision together: one is set without the \
         other"
    );
    let refused = stated(Some("HEAD"), Some("2026-12-13")).expect_err("no commit");
    assert_eq!(refused, Error::Commit("HEAD".to_owned()));
    assert_eq!(
        refused.to_string(),
        "\"HEAD\" is no commit's name: forty hexadecimal digits in lower case, and `-dirty` \
         after them where the tree was not the commit"
    );
    let refused = stated(Some(NAME), Some("13.12.2026")).expect_err("no date");
    assert_eq!(refused, Error::Date("13.12.2026".to_owned()));
    assert_eq!(
        refused.to_string(),
        "\"13.12.2026\" is no date: YYYY-MM-DD, four digits, a hyphen, two, a hyphen, two"
    );
    // The commit is read first: both wrong, the commit is said.
    assert_eq!(
        stated(Some("x"), Some("y")),
        Err(Error::Commit("x".to_owned()))
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn whatever_is_stated_every_line_said_is_one_line_of_what_was_stated(
        commit in proptest::option::of(any::<String>()),
        date in proptest::option::of(any::<String>()),
        version in "[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}",
    ) {
        match stated(commit.as_deref(), date.as_deref()) {
            Ok(built_from) => {
                let lines = built_from.directives(&version);
                for line in &lines {
                    prop_assert!(line.starts_with("cargo:rustc-env=ATOMOS_VERSION_"), "{line:?}");
                    prop_assert!(!line.chars().any(char::is_control), "{line:?}");
                }
                let inside = match (&commit, &date) {
                    (Some(commit), Some(date)) => format!("{commit} {date}"),
                    _ => "unknown".to_owned(),
                };
                prop_assert_eq!(
                    &lines[0],
                    &format!("cargo:rustc-env=ATOMOS_VERSION_STATED={version} ({inside})")
                );
                prop_assert!(
                    inside.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"- ".contains(&byte)),
                    "{inside:?}"
                );
            }
            Err(Error::Half) => prop_assert!(commit.is_some() != date.is_some()),
            Err(Error::Commit(written)) => prop_assert_eq!(Some(written), commit),
            Err(Error::Date(written)) => prop_assert_eq!(Some(written), date),
        }
    }

    #[test]
    fn every_commit_and_date_of_the_form_is_taken_as_written(
        name in "[0-9a-f]{40}",
        dirty in any::<bool>(),
        date in "[0-9]{4}-[0-9]{2}-[0-9]{2}",
    ) {
        let commit = if dirty { format!("{name}-dirty") } else { name };
        let built_from = stated(Some(&commit), Some(&date));
        prop_assert_eq!(
            built_from.map(|built_from| built_from.to_string()),
            Ok(format!("{commit} {date}"))
        );
    }
}
